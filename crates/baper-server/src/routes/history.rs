use crate::auth::{path_matches_prefix, sql_prefix_bounds, vault_member_user_ids, verify_vault_role, ScopedAuth};
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ResultExt};
use crate::routes::blobs::{blob_available, load_blob_bytes};
use crate::routes::sync::{check_case_collision, fetch_file_or_purged, manifest_at, normalize_path_for, vault_is_e2ee};
use crate::state::AppState;
use crate::state_hash;
use axum::extract::{Path, Query, State};
use axum::Json;
use baper_sync_proto::paths::case_fold_key;
use baper_sync_proto::{
    BatchRestoreItem, BatchRestoreRequest, BatchRestoreResponse, CommittedFile, ConflictDetail, DiffResponse,
    FileEntry, HistoryResponse, PurgeTrashRequest, PurgeTrashResponse, QuotaInfo, RestoreRevisionRequest,
    RevisionInfo, VaultRole, WsEvent,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct HistoryQuery {
    pub path: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// When `true` and `path` is set, follow `prev_path` across renames (`rename_lineage`).
    #[serde(default)]
    pub follow_renames: bool,
}

fn default_limit() -> i64 {
    100
}

/// `GET /v1/vaults/{id}/history?path=...&limit=...&follow_renames=true` — server-side file revision timeline.
pub async fn list_history(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Query(q): Query<HistoryQuery>,
) -> AppResult<Json<HistoryResponse>> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    let limit = q.limit.clamp(1, 500);
    let follow = q.follow_renames;
    let scope_prefix = auth.path_prefix_restriction().map(str::to_string);

    let resp = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let path_norm = match q.path {
                Some(ref raw) if !raw.trim().is_empty() => {
                    let norm = normalize_path_for(raw, vault_is_e2ee(conn, &vault_id)?)?;
                    auth.check_scope(&vault_id, VaultRole::Viewer, Some(&norm))?;
                    Some(norm)
                }
                _ => None,
            };
            let revisions = if let Some(ref p) = path_norm {
                if !follow {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, prev_path
                         FROM revisions
                         WHERE vault_id = ?1 AND path = ?2
                         ORDER BY rev DESC, id DESC
                         LIMIT ?3",
                    )?;
                    let rows = stmt
                        .query_map(params![&vault_id, p, limit], map_rev)?
                        .collect::<Result<Vec<_>, _>>()?;
                    rows
                } else {
                    // Walk rename chain backwards through `prev_path` (bounded to 32 hops),
                    // stopping if a path-scoped PAT leaves its allowed prefix.
                    let mut collected = Vec::new();
                    let mut cur_path = p.clone();
                    let mut max_created = i64::MAX;
                    let mut visited = std::collections::HashSet::new();
                    for _ in 0..32 {
                        if let Some(ref sp) = scope_prefix {
                            if !path_matches_prefix(&cur_path, sp) {
                                break;
                            }
                        }
                        if !visited.insert(cur_path.clone()) || collected.len() as i64 >= limit {
                            break;
                        }
                        let rem = limit - collected.len() as i64;
                        let mut stmt = conn.prepare_cached(
                            "SELECT id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, prev_path
                             FROM revisions
                             WHERE vault_id = ?1 AND path = ?2 AND created_at <= ?3
                             ORDER BY rev DESC, id DESC
                             LIMIT ?4",
                        )?;
                        let batch = stmt
                            .query_map(params![&vault_id, &cur_path, max_created, rem], map_rev)?
                            .collect::<Result<Vec<_>, _>>()?;
                        let next_hop = batch
                            .iter()
                            .rev()
                            .find_map(|r| r.prev_path.as_ref().map(|pp| (pp.clone(), r.created_at)));
                        collected.extend(batch);
                        match next_hop {
                            Some((pp, ts)) => {
                                cur_path = pp;
                                max_created = ts;
                            }
                            None => break,
                        }
                    }
                    collected
                }
            } else if let Some(ref sp) = scope_prefix {
                let (exact, like) = sql_prefix_bounds(sp);
                let mut stmt = conn.prepare_cached(
                    "SELECT id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, prev_path
                     FROM revisions
                     WHERE vault_id = ?1 AND (path = ?2 OR path LIKE ?3 ESCAPE '\\')
                     ORDER BY id DESC
                     LIMIT ?4",
                )?;
                let rows = stmt
                    .query_map(params![&vault_id, exact, like, limit], map_rev)?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            } else {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, prev_path
                     FROM revisions
                     WHERE vault_id = ?1
                     ORDER BY id DESC
                     LIMIT ?2",
                )?;
                let rows = stmt
                    .query_map(params![&vault_id, limit], map_rev)?
                    .collect::<Result<Vec<_>, _>>()?;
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
        prev_path: r.get(10)?,
    })
}

/// `GET /v1/vaults/{id}/trash` — list soft-deleted files still recoverable from retention history.
pub async fn list_trash(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
) -> AppResult<Json<Vec<FileEntry>>> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    let scope_prefix = auth.path_prefix_restriction().map(str::to_string);
    let items = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let mut stmt = conn.prepare_cached(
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
            let rows = match scope_prefix {
                Some(ref sp) => rows.into_iter().filter(|f| path_matches_prefix(&f.path, sp)).collect(),
                None => rows,
            };
            Ok(rows)
        })
        .await
        .context("list_trash: load deleted files")?;
    Ok(Json(items))
}

/// `DELETE /v1/vaults/{id}/trash` — permanently purge soft-deleted tombstones (all or selected
/// paths) so users can reclaim retention space immediately instead of waiting for GC expiry.
pub async fn purge_trash(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    body: Option<Json<PurgeTrashRequest>>,
) -> AppResult<Json<PurgeTrashResponse>> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
    let req_paths = body.map(|b| b.0.paths).unwrap_or_default();
    let scope_prefix = auth.path_prefix_restriction().map(str::to_string);

    let resp = state
        .db
        .run(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            verify_vault_role(&tx, &vault_id, &auth.user_id, VaultRole::Editor)?;
            let e2ee = vault_is_e2ee(&tx, &vault_id)?;
            let target_paths: Vec<String> = if req_paths.is_empty() {
                let mut stmt = tx.prepare("SELECT path FROM files WHERE vault_id = ?1 AND deleted = 1")?;
                let rows = stmt.query_map([&vault_id], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
                match scope_prefix {
                    Some(ref sp) => rows.into_iter().filter(|p| path_matches_prefix(p, sp)).collect(),
                    None => rows,
                }
            } else {
                let mut norm = Vec::with_capacity(req_paths.len());
                for p in req_paths {
                    let np = normalize_path_for(&p, e2ee)?;
                    auth.check_scope(&vault_id, VaultRole::Editor, Some(&np))?;
                    norm.push(np);
                }
                norm
            };
            let mut purged_files = 0usize;
            let mut purged_revisions = 0usize;
            for p in &target_paths {
                let n = tx.execute(
                    "DELETE FROM files WHERE vault_id = ?1 AND path = ?2 AND deleted = 1",
                    params![&vault_id, p],
                )?;
                if n > 0 {
                    purged_files += n;
                    purged_revisions += tx.execute(
                        "DELETE FROM revisions WHERE vault_id = ?1 AND path = ?2",
                        params![&vault_id, p],
                    )?;
                }
            }
            tx.commit()?;
            Ok(PurgeTrashResponse { vault_id, purged_files, purged_revisions })
        })
        .await
        .context("purge_trash: delete tombstones")?;

    Ok(Json(resp))
}

/// Resolve the content `(hash, authoritative_size, meta)` to restore for `(path, rev)`.
fn resolve_restore_target(
    tx: &rusqlite::Connection,
    blobs_store: &crate::blobs::BlobStore,
    vault_id: &str,
    path: &str,
    rev: i64,
) -> AppResult<(String, i64, Option<String>)> {
    let target: Option<(String, i64, bool, Option<String>)> = tx
        .query_row(
            "SELECT hash, size, deleted, meta FROM revisions
             WHERE vault_id = ?1 AND path = ?2 AND rev = ?3
             ORDER BY id DESC LIMIT 1",
            params![vault_id, path, rev],
            |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0, r.get(3)?)),
        )
        .optional()?;

    let Some((mut hash, mut size, was_deleted, mut meta)) = target else {
        return Err(AppError::not_found(format!("revision {rev} of {path} not found")));
    };
    if was_deleted || hash.is_empty() {
        let before: Option<(String, i64, Option<String>)> = tx
            .query_row(
                "SELECT hash, size, meta FROM revisions
                 WHERE vault_id = ?1 AND path = ?2 AND rev < ?3 AND deleted = 0 AND hash != ''
                 ORDER BY rev DESC, id DESC LIMIT 1",
                params![vault_id, path, rev],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((h, s, m)) = before else {
            return Err(AppError::bad_request(format!(
                "revision {rev} of {path} is a deletion with no earlier content to restore"
            )));
        };
        hash = h;
        size = s;
        meta = m;
    }
    if !blob_available(tx, blobs_store, vault_id, &hash)? {
        return Err(AppError::not_found(format!("blob {hash} for revision {rev} was already pruned")));
    }
    let authoritative_size: i64 =
        tx.query_row("SELECT raw_size FROM blobs WHERE hash = ?1", [&hash], |r| r.get(0)).unwrap_or(size);
    Ok((hash, authoritative_size, meta))
}

/// `POST /v1/vaults/{id}/restore` — restore a file (or soft-deleted file) to historical revision `rev`.
/// Enforces vault/account quotas, case-insensitive collision protection, and optional `base_rev` CAS.
pub async fn restore_revision(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Json(req): Json<RestoreRevisionRequest>,
) -> AppResult<Json<CommittedFile>> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
    let now = now_ms();
    let blobs_store = state.blobs.clone();
    let device_id_ws = auth.device_id.clone();
    let v_id_ws = vault_id.clone();

    let (committed, members) = state
        .db
        .run(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            verify_vault_role(&tx, &vault_id, &auth.user_id, VaultRole::Editor)?;
            let path = normalize_path_for(&req.path, vault_is_e2ee(&tx, &vault_id)?)?;
            auth.check_scope(&vault_id, VaultRole::Editor, Some(&path))?;

            let (hash, size, meta) = resolve_restore_target(&tx, &blobs_store, &vault_id, &path, req.rev)?;

            let cur = fetch_file_or_purged(&tx, &vault_id, &path)?;
            let cur_rev = cur.as_ref().map_or(0, |c| c.rev);
            if let Some(expected) = req.base_rev {
                if expected != cur_rev {
                    return Err(AppError::sync_conflict(vec![ConflictDetail {
                        path,
                        expected_rev: expected,
                        current_rev: cur_rev,
                        current_hash: cur.as_ref().map_or_else(String::new, |c| c.hash.clone()),
                        current_deleted: cur.as_ref().is_some_and(|c| c.deleted),
                        reason: "revision mismatch on restore".into(),
                        base_hash: None,
                        current_device_name: None,
                        current_updated_at: cur.as_ref().and_then(|c| (c.updated_at > 0).then_some(c.updated_at)),
                        current_meta: cur.as_ref().and_then(|c| c.meta.clone()),
                    }]));
                }
            }

            let path_lower = case_fold_key(&path);
            if let Some(other) = check_case_collision(&tx, &vault_id, &path, &path_lower)? {
                return Err(AppError::sync_conflict(vec![ConflictDetail {
                    path,
                    expected_rev: req.base_rev.unwrap_or(cur_rev),
                    current_rev: cur_rev,
                    current_hash: String::new(),
                    current_deleted: false,
                    reason: format!("case-insensitive path collision with existing file '{other}'"),
                    base_hash: None,
                    current_device_name: None,
                    current_updated_at: None,
                    current_meta: None,
                }]));
            }

            // Enforce vault & account quotas just like commit.
            let (owner_id, latest_seq, quota_bytes, vault_live, cur_state_hex): (
                String,
                i64,
                Option<i64>,
                i64,
                String,
            ) = tx.query_row(
                "SELECT user_id, latest_seq, quota_bytes, live_bytes, state_hash FROM vaults WHERE id = ?1",
                [&vault_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;
            let user_quota_bytes: Option<i64> =
                tx.query_row("SELECT quota_bytes FROM users WHERE id = ?1", [&owner_id], |r| r.get(0))?;
            let account_live: i64 = tx.query_row(
                "SELECT COALESCE(SUM(live_bytes), 0) FROM vaults WHERE user_id = ?1",
                [&owner_id],
                |r| r.get(0),
            )?;
            let old_live_size = cur.as_ref().filter(|c| !c.deleted).map_or(0, |c| c.size);
            let delta = size - old_live_size;
            if let Some(q) = quota_bytes {
                if vault_live + delta > q {
                    return Err(AppError::quota(QuotaInfo {
                        scope: "vault".into(),
                        quota_bytes: q,
                        used_bytes: vault_live,
                        needed_bytes: delta,
                    }));
                }
            }
            if let Some(uq) = user_quota_bytes {
                if account_live + delta > uq {
                    return Err(AppError::quota(QuotaInfo {
                        scope: "account".into(),
                        quota_bytes: uq,
                        used_bytes: account_live,
                        needed_bytes: delta,
                    }));
                }
            }

            let next_rev = cur_rev + 1;
            let next_seq = latest_seq + 1;
            let mut state_root = state_hash::decode_root(&cur_state_hex);
            let old_pair = cur.as_ref().filter(|c| !c.deleted).map(|c| (c.rev, c.hash.as_str()));
            state_hash::apply_transition(&mut state_root, &path, old_pair, Some((next_rev, &hash)));
            let next_state_hex = state_hash::encode_root(&state_root);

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
                "INSERT INTO changes (vault_id, seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, op)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?7, ?9, 'restore')",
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
                "UPDATE vaults SET latest_seq = ?1, state_hash = ?2, updated_at = ?3 WHERE id = ?4",
                params![next_seq, next_state_hex, now, &vault_id],
            )?;
            let members = vault_member_user_ids(&tx, &vault_id)?;
            tx.commit()?;

            Ok((CommittedFile { path, rev: next_rev, seq: next_seq, deleted: false }, members))
        })
        .await
        .context("restore_revision: apply restore")?;

    let ev = WsEvent::VaultChanged { vault_id: v_id_ws.clone(), seq: committed.seq, origin_device_id: Some(device_id_ws) };
    for uid in members {
        state.ws.publish(&uid, ev.clone());
    }
    crate::webhooks::dispatch_vault_webhooks(
        state.db.clone(),
        state.secret_key,
        v_id_ws,
        "restore",
        committed.seq,
        vec![committed.path.clone()],
    );

    Ok(Json(committed))
}

/// `POST /v1/vaults/{id}/restore-batch` — atomically restore a list of `(path, rev)` items
/// or rewind the vault (or a folder `prefix`) to a point-in-time timestamp `at` (`dry_run` supported).
pub async fn batch_restore(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Json(req): Json<BatchRestoreRequest>,
) -> AppResult<Json<BatchRestoreResponse>> {
    auth.check_scope(&vault_id, VaultRole::Editor, req.prefix.as_deref())?;
    if req.items.is_empty() && req.at.is_none() {
        return Err(AppError::bad_request("provide either `items` or `at` timestamp for batch restore"));
    }
    if req.items.len() > 2000 {
        return Err(AppError::bad_request("too many items in one batch restore (max 2000)"));
    }
    let retention_days = state.config.retention_days;
    if let Some(at) = req.at {
        let oldest = now_ms() - (retention_days as i64) * 24 * 3600 * 1000;
        if at < oldest {
            return Err(AppError::bad_request(format!(
                "`at` is older than the {retention_days}-day history retention"
            )));
        }
    }

    let now = now_ms();
    let blobs_store = state.blobs.clone();
    let device_id_ws = auth.device_id.clone();
    let v_id_ws = vault_id.clone();
    let dry_run = req.dry_run;

    let (resp, members) = state
        .db
        .run(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            verify_vault_role(&tx, &vault_id, &auth.user_id, VaultRole::Editor)?;
            let e2ee = vault_is_e2ee(&tx, &vault_id)?;
            let prefix = req.prefix.as_deref().map(|p| p.trim().trim_start_matches('/')).filter(|p| !p.is_empty());

            let scope_prefix = auth.path_prefix_restriction().map(str::to_string);
            let items: Vec<BatchRestoreItem> = if let Some(at) = req.at {
                let snap = manifest_at(&tx, vault_id.clone(), at, false, "", None, prefix)?;
                snap.files
                    .into_iter()
                    .filter(|f| scope_prefix.as_deref().is_none_or(|sp| path_matches_prefix(&f.path, sp)))
                    .map(|f| BatchRestoreItem { path: f.path, rev: f.rev })
                    .collect()
            } else {
                req.items
            };

            let (owner_id, mut latest_seq, quota_bytes, vault_live, cur_state_hex): (
                String,
                i64,
                Option<i64>,
                i64,
                String,
            ) = tx.query_row(
                "SELECT user_id, latest_seq, quota_bytes, live_bytes, state_hash FROM vaults WHERE id = ?1",
                [&vault_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;
            let user_quota_bytes: Option<i64> =
                tx.query_row("SELECT quota_bytes FROM users WHERE id = ?1", [&owner_id], |r| r.get(0))?;
            let account_live: i64 = tx.query_row(
                "SELECT COALESCE(SUM(live_bytes), 0) FROM vaults WHERE user_id = ?1",
                [&owner_id],
                |r| r.get(0),
            )?;
            let mut state_root = state_hash::decode_root(&cur_state_hex);
            let mut delta_total = 0i64;
            let mut restored = Vec::new();
            let mut skipped = Vec::new();

            for item in items {
                let path = normalize_path_for(&item.path, e2ee)?;
                auth.check_scope(&vault_id, VaultRole::Editor, Some(&path))?;
                let (hash, size, meta) = match resolve_restore_target(&tx, &blobs_store, &vault_id, &path, item.rev) {
                    Ok(v) => v,
                    Err(_) => {
                        skipped.push(path);
                        continue;
                    }
                };
                let cur = fetch_file_or_purged(&tx, &vault_id, &path)?;
                // Skip if live file already has exact same content hash.
                if cur.as_ref().is_some_and(|c| !c.deleted && c.hash == hash) {
                    continue;
                }
                let path_lower = case_fold_key(&path);
                if check_case_collision(&tx, &vault_id, &path, &path_lower)?.is_some() {
                    skipped.push(path);
                    continue;
                }
                let old_live_size = cur.as_ref().filter(|c| !c.deleted).map_or(0, |c| c.size);
                delta_total += size - old_live_size;
                if let Some(q) = quota_bytes {
                    if vault_live + delta_total > q {
                        return Err(AppError::quota(QuotaInfo {
                            scope: "vault".into(),
                            quota_bytes: q,
                            used_bytes: vault_live,
                            needed_bytes: delta_total,
                        }));
                    }
                }
                if let Some(uq) = user_quota_bytes {
                    if account_live + delta_total > uq {
                        return Err(AppError::quota(QuotaInfo {
                            scope: "account".into(),
                            quota_bytes: uq,
                            used_bytes: account_live,
                            needed_bytes: delta_total,
                        }));
                    }
                }

                let cur_rev = cur.as_ref().map_or(0, |c| c.rev);
                let next_rev = cur_rev + 1;
                latest_seq += 1;
                let old_pair = cur.as_ref().filter(|c| !c.deleted).map(|c| (c.rev, c.hash.as_str()));
                state_hash::apply_transition(&mut state_root, &path, old_pair, Some((next_rev, &hash)));

                if !dry_run {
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
                        "INSERT INTO changes (vault_id, seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, op)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?7, ?9, 'restore')",
                        params![&vault_id, latest_seq, &path, next_rev, &hash, size, now, &auth.device_id, &meta],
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
                }
                restored.push(CommittedFile { path, rev: next_rev, seq: latest_seq, deleted: false });
            }

            let members = if !dry_run && !restored.is_empty() {
                tx.execute(
                    "UPDATE vaults SET latest_seq = ?1, state_hash = ?2, updated_at = ?3 WHERE id = ?4",
                    params![latest_seq, state_hash::encode_root(&state_root), now, &vault_id],
                )?;
                let m = vault_member_user_ids(&tx, &vault_id)?;
                tx.commit()?;
                m
            } else {
                drop(tx);
                Vec::new()
            };

            Ok((BatchRestoreResponse { vault_id, latest_seq, dry_run, restored, skipped }, members))
        })
        .await
        .context("batch_restore: apply")?;

    if !dry_run && !resp.restored.is_empty() {
        let ev = WsEvent::VaultChanged {
            vault_id: v_id_ws.clone(),
            seq: resp.latest_seq,
            origin_device_id: Some(device_id_ws),
        };
        for uid in members {
            state.ws.publish(&uid, ev.clone());
        }
        let paths: Vec<String> = resp.restored.iter().map(|c| c.path.clone()).collect();
        crate::webhooks::dispatch_vault_webhooks(state.db.clone(), state.secret_key, v_id_ws, "restore", resp.latest_seq, paths);
    }

    Ok(Json(resp))
}

#[derive(Debug, Deserialize)]
pub struct DiffQuery {
    pub path: String,
    pub from_rev: i64,
    pub to_rev: i64,
}

/// `GET /v1/vaults/{id}/diff?path=...&from_rev=A&to_rev=B` — server-side unified line diff
/// between two historical revisions of a plaintext text file (≤ 1 MiB).
pub async fn diff_revisions(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Query(q): Query<DiffQuery>,
) -> AppResult<Json<DiffResponse>> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    let v_id = vault_id.clone();
    let raw_path = q.path.clone();
    let (from_rev, to_rev) = (q.from_rev, q.to_rev);
    let (norm_path, from_hash, to_hash) = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &auth.user_id, VaultRole::Viewer)?;
            if vault_is_e2ee(conn, &v_id)? {
                return Err(AppError::bad_request("server-side diff is disabled on E2EE vaults"));
            }
            let p = normalize_path_for(&raw_path, false)?;
            auth.check_scope(&v_id, VaultRole::Viewer, Some(&p))?;
            let fetch = |rev: i64| -> AppResult<(String, i64)> {
                conn.query_row(
                    "SELECT hash, size FROM revisions WHERE vault_id = ?1 AND path = ?2 AND rev = ?3 AND deleted = 0 ORDER BY id DESC LIMIT 1",
                    params![&v_id, &p, rev],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .ok_or_else(|| AppError::not_found(format!("live revision {rev} of {p} not found")))
            };
            let (fh, fs) = fetch(from_rev)?;
            let (th, ts) = fetch(to_rev)?;
            const MAX_DIFF_BYTES: i64 = 1024 * 1024;
            if fs > MAX_DIFF_BYTES || ts > MAX_DIFF_BYTES {
                return Err(AppError::payload_too_large("files larger than 1 MiB cannot be diffed server-side"));
            }
            Ok((p, fh, th))
        })
        .await?;

    let a_bytes = load_blob_bytes(&state, &from_hash).await?;
    let b_bytes = load_blob_bytes(&state, &to_hash).await?;
    let a_str = String::from_utf8(a_bytes).map_err(|_| AppError::bad_request("from_rev is binary, not UTF-8 text"))?;
    let b_str = String::from_utf8(b_bytes).map_err(|_| AppError::bad_request("to_rev is binary, not UTF-8 text"))?;

    let (unified, added_lines, removed_lines) = compute_unified_diff(&norm_path, from_rev, to_rev, &a_str, &b_str);
    Ok(Json(DiffResponse { vault_id, path: norm_path, from_rev, to_rev, added_lines, removed_lines, unified }))
}

fn compute_unified_diff(path: &str, from_rev: i64, to_rev: i64, old: &str, new: &str) -> (String, usize, usize) {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let (m, n) = (a.len(), b.len());
    let mut dp = vec![0u32; (m + 1) * (n + 1)];
    if m.saturating_mul(n) <= 4_000_000 {
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * (n + 1) + j] = if a[i] == b[j] {
                    dp[(i + 1) * (n + 1) + (j + 1)] + 1
                } else {
                    dp[(i + 1) * (n + 1) + j].max(dp[i * (n + 1) + (j + 1)])
                };
            }
        }
    }
    let mut out = format!("--- a/{path} (rev {from_rev})\n+++ b/{path} (rev {to_rev})\n");
    let (mut i, mut j) = (0usize, 0usize);
    let (mut added, mut removed) = (0usize, 0usize);
    if m.saturating_mul(n) > 4_000_000 {
        for line in &a {
            out.push('-');
            out.push_str(line);
            out.push('\n');
            removed += 1;
        }
        for line in &b {
            out.push('+');
            out.push_str(line);
            out.push('\n');
            added += 1;
        }
        return (out, added, removed);
    }
    while i < m && j < n {
        if a[i] == b[j] {
            out.push(' ');
            out.push_str(a[i]);
            out.push('\n');
            i += 1;
            j += 1;
        } else if dp[(i + 1) * (n + 1) + j] >= dp[i * (n + 1) + (j + 1)] {
            out.push('-');
            out.push_str(a[i]);
            out.push('\n');
            removed += 1;
            i += 1;
        } else {
            out.push('+');
            out.push_str(b[j]);
            out.push('\n');
            added += 1;
            j += 1;
        }
    }
    while i < m {
        out.push('-');
        out.push_str(a[i]);
        out.push('\n');
        removed += 1;
        i += 1;
    }
    while j < n {
        out.push('+');
        out.push_str(b[j]);
        out.push('\n');
        added += 1;
        j += 1;
    }
    (out, added, removed)
}
