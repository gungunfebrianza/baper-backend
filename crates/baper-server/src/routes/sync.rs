use crate::auth::{vault_member_user_ids, verify_vault_role, AuthContext};
use crate::db::now_ms;
use crate::error::{AppError, AppResult};
use crate::routes::blobs::blob_available;
use crate::routes::coded::{ApiResult, CodedError};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::Json;
use baper_sync_proto::paths::{case_fold_key, normalize_e2ee_vault_path, normalize_vault_path};
use baper_sync_proto::rules::is_always_excluded;
use baper_sync_proto::{
    is_valid_sha256, CommitOp, CommitRequest, CommitResponse, CommittedFile, ConflictDetail, FileEntry,
    ManifestResponse, VaultRole, WsEvent, MAX_CLIENT_META_BYTES,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;

const MAX_COMMIT_OPS: usize = 500;

#[derive(Debug, Deserialize)]
pub struct ManifestQuery {
    #[serde(default)]
    pub include_deleted: bool,
}

/// `GET /v1/vaults/{id}/manifest` — full vault snapshot at current `seq` for initial clone.
pub async fn get_manifest(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Query(q): Query<ManifestQuery>,
) -> AppResult<Json<ManifestResponse>> {
    let resp = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let seq: i64 = conn.query_row("SELECT latest_seq FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;
            let sql = if q.include_deleted {
                "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                 FROM files WHERE vault_id = ?1 ORDER BY path ASC"
            } else {
                "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                 FROM files WHERE vault_id = ?1 AND deleted = 0 ORDER BY path ASC"
            };
            let mut stmt = conn.prepare(sql)?;
            let files = stmt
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
            Ok(ManifestResponse { vault_id, seq, files })
        })
        .await?;
    Ok(Json(resp))
}

/// Whether `vault_id` is an E2EE vault (its paths are cipher text).
pub(crate) fn vault_is_e2ee(conn: &Connection, vault_id: &str) -> AppResult<bool> {
    conn.query_row("SELECT e2ee != 0 FROM vaults WHERE id = ?1", [vault_id], |r| r.get(0))
        .optional()?
        .ok_or_else(|| AppError::NotFound(format!("vault {vault_id} not found")))
}

/// Normalize a vault path with the limits for the vault kind: E2EE vaults accept
/// 1024-byte segments and 4096-byte paths (encrypted names are long).
pub(crate) fn normalize_path_for(raw: &str, e2ee: bool) -> AppResult<String> {
    let res = if e2ee { normalize_e2ee_vault_path(raw) } else { normalize_vault_path(raw) };
    res.map_err(|e| AppError::BadRequest(e.to_string()))
}

/// Normalize a path that a commit writes to; on plaintext vaults also refuse the
/// hard-excluded set (`.git/`, `.baper/cache/`, ...) that no client ever syncs.
fn validate_write_path(raw: &str, e2ee: bool) -> ApiResult<String> {
    let path = normalize_path_for(raw, e2ee)?;
    if !e2ee && is_always_excluded(&path) {
        return Err(CodedError::path_excluded(&path).into());
    }
    Ok(path)
}

/// Whether a commit's `base_rev` matches the current row. A tombstone may be recreated
/// from `base_rev` 0 (the client never saw the file) or the tombstone's own rev.
fn base_rev_matches(cur: Option<&CurrentRow>, base_rev: i64, recreate_ok: bool) -> bool {
    match cur {
        None => base_rev == 0,
        Some(c) if c.deleted && recreate_ok => base_rev == 0 || base_rev == c.rev,
        Some(c) => base_rev == c.rev,
    }
}

/// Validate opaque client metadata: at most [`MAX_CLIENT_META_BYTES`]; empty = none.
fn validate_meta(meta: Option<String>, path: &str) -> AppResult<Option<String>> {
    match meta {
        Some(m) if m.len() > MAX_CLIENT_META_BYTES => {
            Err(AppError::BadRequest(format!("meta for {path} exceeds {MAX_CLIENT_META_BYTES} bytes")))
        }
        Some(m) if m.is_empty() => Ok(None),
        other => Ok(other),
    }
}

/// A validated commit op; renames are flattened into Delete(from) + Put(to).
enum FlatOp {
    Put { path: String, base_rev: i64, hash: String, size: i64, mtime_ms: i64, meta: Option<String> },
    Delete { path: String, base_rev: i64 },
}

#[derive(Debug)]
struct CurrentRow {
    rev: i64,
    hash: String,
    size: i64,
    deleted: bool,
}

fn fetch_file(conn: &Connection, vault_id: &str, path: &str) -> AppResult<Option<CurrentRow>> {
    conn.query_row(
        "SELECT rev, hash, size, deleted FROM files WHERE vault_id = ?1 AND path = ?2",
        params![vault_id, path],
        |r| Ok(CurrentRow { rev: r.get(0)?, hash: r.get(1)?, size: r.get(2)?, deleted: r.get::<_, i64>(3)? != 0 }),
    )
    .optional()
    .map_err(AppError::from)
}

fn check_case_collision(conn: &Connection, vault_id: &str, path: &str, path_lower: &str) -> AppResult<Option<String>> {
    conn.query_row(
        "SELECT path FROM files WHERE vault_id = ?1 AND path_lower = ?2 AND path != ?3 AND deleted = 0 LIMIT 1",
        params![vault_id, path_lower, path],
        |r| r.get(0),
    )
    .optional()
    .map_err(AppError::from)
}

/// `POST /v1/vaults/{id}/commit` — atomic batch commit with optimistic `base_rev` CAS.
pub async fn commit_changes(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Json(req): Json<CommitRequest>,
) -> ApiResult<Json<CommitResponse>> {
    if req.ops.is_empty() {
        return Err(AppError::BadRequest("commit ops cannot be empty".into()).into());
    }
    if req.ops.len() > MAX_COMMIT_OPS {
        return Err(AppError::BadRequest(format!("too many ops in one commit (max {MAX_COMMIT_OPS})")).into());
    }

    // The vault kind decides path limits and whether sync rules apply (it never changes).
    let v_id = vault_id.clone();
    let u_id = auth.user_id.clone();
    let e2ee = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Editor)?;
            vault_is_e2ee(conn, &v_id)
        })
        .await?;

    // Flatten Rename ops into Delete(from) + Put(to) and validate every path up front.
    // Deletes of hard-excluded paths stay allowed so clients can clean them up.
    let max_blob = state.config.max_blob_bytes as i64;
    let mut flat = Vec::with_capacity(req.ops.len());
    for op in req.ops {
        match op {
            CommitOp::Put { path, base_rev, hash, size, mtime_ms, meta } => {
                let path = validate_write_path(&path, e2ee)?;
                let meta = validate_meta(meta, &path)?;
                let hash = hash.trim().to_lowercase();
                if !is_valid_sha256(&hash) {
                    return Err(AppError::BadRequest(format!("invalid sha256 for {path}")).into());
                }
                if size < 0 || size > max_blob {
                    return Err(AppError::PayloadTooLarge(format!("invalid size for {path}")).into());
                }
                flat.push(FlatOp::Put { path, base_rev, hash, size, mtime_ms, meta });
            }
            CommitOp::Delete { path, base_rev } => {
                let path = normalize_path_for(&path, e2ee)?;
                flat.push(FlatOp::Delete { path, base_rev });
            }
            CommitOp::Rename { from_path, from_base_rev, to_path, to_base_rev, hash, size, mtime_ms, meta } => {
                let from_path = normalize_path_for(&from_path, e2ee)?;
                let to_path = validate_write_path(&to_path, e2ee)?;
                let meta = validate_meta(meta, &to_path)?;
                let hash = hash.trim().to_lowercase();
                if !is_valid_sha256(&hash) {
                    return Err(AppError::BadRequest(format!("invalid sha256 for {to_path}")).into());
                }
                if size < 0 || size > max_blob {
                    return Err(AppError::PayloadTooLarge(format!("invalid size for {to_path}")).into());
                }
                flat.push(FlatOp::Delete { path: from_path, base_rev: from_base_rev });
                flat.push(FlatOp::Put { path: to_path, base_rev: to_base_rev, hash, size, mtime_ms, meta });
            }
        }
    }

    let now = now_ms();
    let blobs_store = state.blobs.clone();
    let device_id_ws = auth.device_id.clone();
    let (resp, notify_users) = state
        .db
        .run(move |conn| {
            let tx = conn.transaction()?;
            verify_vault_role(&tx, &vault_id, &auth.user_id, VaultRole::Editor)?;

            let (owner_id, mut latest_seq, quota_bytes): (String, i64, Option<i64>) = tx.query_row(
                "SELECT user_id, latest_seq, quota_bytes FROM vaults WHERE id = ?1",
                [&vault_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let user_quota_bytes: Option<i64> =
                tx.query_row("SELECT quota_bytes FROM users WHERE id = ?1", [&owner_id], |r| r.get(0))?;
            let mut total_bytes: i64 = tx.query_row(
                "SELECT COALESCE(SUM(size), 0) FROM files WHERE vault_id = ?1 AND deleted = 0",
                [&vault_id],
                |r| r.get(0),
            )?;
            let mut account_total_bytes: i64 = tx.query_row(
                "SELECT COALESCE(SUM(f.size), 0)
                 FROM files f
                 JOIN vaults v ON v.id = f.vault_id
                 WHERE v.user_id = ?1 AND f.deleted = 0",
                [&owner_id],
                |r| r.get(0),
            )?;

            let mut conflicts = Vec::new();
            let mut committed = Vec::with_capacity(flat.len());

            for op in flat {
                match op {
                    FlatOp::Put { path, base_rev, hash, size, mtime_ms, meta } => {
                        // Blob must be uploaded to (or already referenced by) this vault.
                        if !blob_available(&tx, &blobs_store, &vault_id, &hash)? {
                            return Err(AppError::BadRequest(format!(
                                "blob {hash} for {path} must be uploaded before commit"
                            )));
                        }

                        let cur = fetch_file(&tx, &vault_id, &path)?;
                        let cur_rev = cur.as_ref().map_or(0, |c| c.rev);
                        if !base_rev_matches(cur.as_ref(), base_rev, true) {
                            conflicts.push(ConflictDetail {
                                path,
                                expected_rev: base_rev,
                                current_rev: cur_rev,
                                current_hash: cur.as_ref().map_or_else(String::new, |c| c.hash.clone()),
                                current_deleted: cur.as_ref().is_some_and(|c| c.deleted),
                                reason: "revision mismatch".into(),
                            });
                            continue;
                        }

                        let path_lower = case_fold_key(&path);
                        if let Some(other) = check_case_collision(&tx, &vault_id, &path, &path_lower)? {
                            conflicts.push(ConflictDetail {
                                path,
                                expected_rev: base_rev,
                                current_rev: cur_rev,
                                current_hash: String::new(),
                                current_deleted: false,
                                reason: format!("case-insensitive path collision with existing file '{other}'"),
                            });
                            continue;
                        }

                        let old_live_size = cur.as_ref().filter(|c| !c.deleted).map_or(0, |c| c.size);
                        let delta = size - old_live_size;
                        let next_total = total_bytes + delta;
                        let next_account_total = account_total_bytes + delta;
                        if let Some(quota) = quota_bytes {
                            if next_total > quota {
                                return Err(AppError::QuotaExceeded(format!(
                                    "vault quota of {quota} bytes exceeded"
                                )));
                            }
                        }
                        if let Some(uquota) = user_quota_bytes {
                            if next_account_total > uquota {
                                return Err(AppError::QuotaExceeded(format!(
                                    "account storage quota of {uquota} bytes exceeded"
                                )));
                            }
                        }
                        total_bytes = next_total;
                        account_total_bytes = next_account_total;

                        let next_rev = cur_rev + 1;
                        latest_seq += 1;
                        tx.execute(
                            "INSERT INTO files (
                                vault_id, path, path_lower, rev, hash, size, mtime_ms,
                                deleted, deleted_at, updated_by, updated_at, meta
                             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, NULL, ?8, ?9, ?10)
                             ON CONFLICT(vault_id, path) DO UPDATE SET
                                path_lower = excluded.path_lower,
                                rev = excluded.rev,
                                hash = excluded.hash,
                                size = excluded.size,
                                mtime_ms = excluded.mtime_ms,
                                deleted = 0,
                                deleted_at = NULL,
                                updated_by = excluded.updated_by,
                                updated_at = excluded.updated_at,
                                meta = excluded.meta",
                            params![vault_id, path, path_lower, next_rev, hash, size, mtime_ms, auth.device_id, now, meta],
                        )?;
                        tx.execute(
                            "INSERT INTO changes (vault_id, seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10)",
                            params![vault_id, latest_seq, path, next_rev, hash, size, mtime_ms, auth.device_id, now, meta],
                        )?;
                        tx.execute(
                            "INSERT INTO revisions (vault_id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9)",
                            params![vault_id, path, next_rev, hash, size, mtime_ms, auth.device_id, now, meta],
                        )?;
                        committed.push(CommittedFile { path, rev: next_rev, seq: latest_seq, deleted: false });
                    }
                    FlatOp::Delete { path, base_rev } => {
                        let cur = fetch_file(&tx, &vault_id, &path)?;
                        let cur_rev = cur.as_ref().map_or(0, |c| c.rev);
                        if !base_rev_matches(cur.as_ref(), base_rev, false) {
                            conflicts.push(ConflictDetail {
                                path,
                                expected_rev: base_rev,
                                current_rev: cur_rev,
                                current_hash: cur.as_ref().map_or_else(String::new, |c| c.hash.clone()),
                                current_deleted: cur.as_ref().is_some_and(|c| c.deleted),
                                reason: "revision mismatch".into(),
                            });
                            continue;
                        }
                        if let Some(c) = cur.as_ref() {
                            if !c.deleted {
                                total_bytes = (total_bytes - c.size).max(0);
                                account_total_bytes = (account_total_bytes - c.size).max(0);
                            }
                        }
                        let next_rev = cur_rev + 1;
                        latest_seq += 1;
                        let path_lower = case_fold_key(&path);
                        let prev_hash = cur.as_ref().map_or_else(String::new, |c| c.hash.clone());
                        tx.execute(
                            "INSERT INTO files (
                                vault_id, path, path_lower, rev, hash, size, mtime_ms,
                                deleted, deleted_at, updated_by, updated_at
                             ) VALUES (?1, ?2, ?3, ?4, '', 0, ?5, 1, ?5, ?6, ?5)
                             ON CONFLICT(vault_id, path) DO UPDATE SET
                                rev = excluded.rev,
                                hash = '',
                                size = 0,
                                mtime_ms = excluded.mtime_ms,
                                deleted = 1,
                                deleted_at = excluded.deleted_at,
                                updated_by = excluded.updated_by,
                                updated_at = excluded.updated_at,
                                meta = NULL",
                            params![vault_id, path, path_lower, next_rev, now, auth.device_id],
                        )?;
                        tx.execute(
                            "INSERT INTO changes (vault_id, seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at)
                             VALUES (?1, ?2, ?3, ?4, '', 0, ?5, 1, ?6, ?5)",
                            params![vault_id, latest_seq, path, next_rev, now, auth.device_id],
                        )?;
                        tx.execute(
                            "INSERT INTO revisions (vault_id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at)
                             VALUES (?1, ?2, ?3, ?4, 0, ?5, 1, ?6, ?5)",
                            params![vault_id, path, next_rev, prev_hash, now, auth.device_id],
                        )?;
                        committed.push(CommittedFile { path, rev: next_rev, seq: latest_seq, deleted: true });
                    }
                }
            }

            if !conflicts.is_empty() {
                // Transaction drops and rolls back atomically.
                return Err(AppError::Conflict(conflicts));
            }

            tx.execute(
                "UPDATE vaults SET latest_seq = ?1, updated_at = ?2 WHERE id = ?3",
                params![latest_seq, now, vault_id],
            )?;
            let members = vault_member_user_ids(&tx, &vault_id)?;
            tx.commit()?;
            Ok((CommitResponse { vault_id, latest_seq, committed }, members))
        })
        .await?;

    let ev = WsEvent::VaultChanged {
        vault_id: resp.vault_id.clone(),
        seq: resp.latest_seq,
        origin_device_id: Some(device_id_ws),
    };
    for uid in notify_users {
        state.ws.publish(&uid, ev.clone());
    }

    Ok(Json(resp))
}
