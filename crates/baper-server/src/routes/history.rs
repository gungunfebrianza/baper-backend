use crate::auth::{vault_member_user_ids, verify_vault_role, AuthContext};
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ResultExt};
use crate::routes::blobs::blob_available;
use crate::routes::sync::{normalize_path_for, vault_is_e2ee};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::Json;
use baper_sync_proto::paths::case_fold_key;
use baper_sync_proto::{
    CommittedFile, FileEntry, HistoryResponse, RestoreRevisionRequest, RevisionInfo, VaultRole, WsEvent,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct HistoryQuery {
    pub path: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
}

fn default_limit() -> i64 {
    100
}

/// `GET /v1/vaults/{id}/history?path=...&limit=...` — server-side file revision timeline.
pub async fn list_history(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Query(q): Query<HistoryQuery>,
) -> AppResult<Json<HistoryResponse>> {
    let limit = q.limit.clamp(1, 500);

    let resp = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let path_norm = match q.path {
                Some(ref raw) if !raw.trim().is_empty() => {
                    Some(normalize_path_for(raw, vault_is_e2ee(conn, &vault_id)?)?)
                }
                _ => None,
            };
            let revisions = if let Some(ref p) = path_norm {
                let mut stmt = conn.prepare(
                    "SELECT id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta
                     FROM revisions
                     WHERE vault_id = ?1 AND path = ?2
                     ORDER BY rev DESC, id DESC
                     LIMIT ?3",
                )?;
                let rows = stmt.query_map(params![&vault_id, p, limit], map_rev)?.collect::<Result<Vec<_>, _>>()?;
                rows
            } else {
                let mut stmt = conn.prepare(
                    "SELECT id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta
                     FROM revisions
                     WHERE vault_id = ?1
                     ORDER BY id DESC
                     LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![&vault_id, limit], map_rev)?.collect::<Result<Vec<_>, _>>()?;
                rows
            };
            Ok(HistoryResponse { vault_id, path: path_norm, revisions })
        })
        .await
        .context("list_history: load revisions")?;

    Ok(Json(resp))
}

fn map_rev(r: &rusqlite::Row<'_>) -> rusqlite::Result<RevisionInfo> {
    Ok(RevisionInfo {
        id: r.get(0)?,
        path: r.get(1)?,
        rev: r.get(2)?,
        hash: r.get(3)?,
        size: r.get(4)?,
        mtime_ms: r.get(5)?,
        deleted: r.get::<_, i64>(6)? != 0,
        device_id: r.get(7)?,
        created_at: r.get(8)?,
        meta: r.get(9)?,
    })
}

/// `GET /v1/vaults/{id}/trash` — list soft-deleted files still recoverable from retention history.
pub async fn list_trash(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
) -> AppResult<Json<Vec<FileEntry>>> {
    let items = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let mut stmt = conn.prepare(
                "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                 FROM files
                 WHERE vault_id = ?1 AND deleted = 1
                 ORDER BY deleted_at DESC",
            )?;
            let rows = stmt
                .query_map([&vault_id], |r| {
                    Ok(FileEntry {
                        path: r.get(0)?,
                        rev: r.get(1)?,
                        hash: r.get(2)?,
                        size: r.get(3)?,
                        mtime_ms: r.get(4)?,
                        deleted: r.get::<_, i64>(5)? != 0,
                        updated_by: r.get(6)?,
                        updated_at: r.get(7)?,
                        meta: r.get(8)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
        .context("list_trash: load deleted files")?;
    Ok(Json(items))
}

/// `POST /v1/vaults/{id}/restore` — restore a file (or soft-deleted file) to historical revision `rev`.
pub async fn restore_revision(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Json(req): Json<RestoreRevisionRequest>,
) -> AppResult<Json<CommittedFile>> {
    let now = now_ms();
    let blobs_store = state.blobs.clone();
    let device_id_ws = auth.device_id.clone();
    let v_id_ws = vault_id.clone();

    let (committed, members) = state
        .db
        .run(move |conn| {
            // IMMEDIATE: the blob check below and the write happen under SQLite's write
            // lock, which excludes a garbage collector in another process (CLI `gc`).
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            verify_vault_role(&tx, &vault_id, &auth.user_id, VaultRole::Editor)?;
            let path = normalize_path_for(&req.path, vault_is_e2ee(&tx, &vault_id)?)?;

            let target: Option<(String, i64, bool, Option<String>)> = tx
                .query_row(
                    "SELECT hash, size, deleted, meta FROM revisions
                     WHERE vault_id = ?1 AND path = ?2 AND rev = ?3
                     ORDER BY id DESC LIMIT 1",
                    params![&vault_id, &path, req.rev],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0, r.get(3)?)),
                )
                .optional()?;

            let Some((mut hash, mut size, was_deleted, mut meta)) = target else {
                return Err(AppError::not_found(format!("revision {} of {} not found", req.rev, path)));
            };
            if was_deleted || hash.is_empty() {
                // Restoring a tombstone means "undelete": bring back the newest live
                // revision recorded before it.
                let before: Option<(String, i64, Option<String>)> = tx
                    .query_row(
                        "SELECT hash, size, meta FROM revisions
                         WHERE vault_id = ?1 AND path = ?2 AND rev < ?3 AND deleted = 0 AND hash != ''
                         ORDER BY rev DESC, id DESC LIMIT 1",
                        params![&vault_id, &path, req.rev],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let Some((h, s, m)) = before else {
                    return Err(AppError::bad_request(format!(
                        "revision {} of {path} is a deletion with no earlier content to restore",
                        req.rev
                    )));
                };
                hash = h;
                size = s;
                meta = m;
            }
            if !blob_available(&tx, &blobs_store, &vault_id, &hash)? {
                return Err(AppError::not_found(format!("blob {hash} for revision {} was already pruned", req.rev)));
            }

            let cur_rev: i64 = crate::routes::sync::fetch_file_or_purged(&tx, &vault_id, &path)?.map_or(0, |c| c.rev);
            let latest_seq: i64 =
                tx.query_row("SELECT latest_seq FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;

            let next_rev = cur_rev + 1;
            let next_seq = latest_seq + 1;
            let path_lower = case_fold_key(&path);

            tx.execute(
                "INSERT INTO files (
                    vault_id, path, path_lower, rev, hash, size, mtime_ms,
                    deleted, deleted_at, updated_by, updated_at, meta
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, NULL, ?8, ?7, ?9)
                 ON CONFLICT(vault_id, path) DO UPDATE SET
                    rev = excluded.rev,
                    hash = excluded.hash,
                    size = excluded.size,
                    mtime_ms = excluded.mtime_ms,
                    deleted = 0,
                    deleted_at = NULL,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at,
                    meta = excluded.meta",
                params![&vault_id, &path, &path_lower, next_rev, &hash, size, now, &auth.device_id, &meta],
            )?;
            tx.execute(
                "INSERT INTO changes (vault_id, seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?7, ?9)",
                params![&vault_id, next_seq, &path, next_rev, &hash, size, now, &auth.device_id, &meta],
            )?;
            tx.execute(
                "INSERT INTO revisions (vault_id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?6, ?8)",
                params![&vault_id, &path, next_rev, &hash, size, now, &auth.device_id, &meta],
            )?;
            tx.execute(
                "UPDATE vault_blobs SET committed = 1 WHERE vault_id = ?1 AND hash = ?2 AND committed = 0",
                params![&vault_id, &hash],
            )?;
            tx.execute(
                "UPDATE vaults SET latest_seq = ?1, updated_at = ?2 WHERE id = ?3",
                params![next_seq, now, &vault_id],
            )?;
            let members = vault_member_user_ids(&tx, &vault_id)?;
            tx.commit()?;

            Ok((CommittedFile { path, rev: next_rev, seq: next_seq, deleted: false }, members))
        })
        .await
        .context("restore_revision: apply restore")?;

    let ev = WsEvent::VaultChanged { vault_id: v_id_ws, seq: committed.seq, origin_device_id: Some(device_id_ws) };
    for uid in members {
        state.ws.publish(&uid, ev.clone());
    }

    Ok(Json(committed))
}
