use crate::auth::{vault_member_user_ids, verify_vault_role, AuthContext};
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ErrorCode, ResultExt};
use crate::idempotency;
use crate::routes::blobs::blob_available;
use crate::routes::coded;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::header::{ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baper_sync_proto::paths::{case_fold_key, normalize_e2ee_vault_path, normalize_vault_path};
use baper_sync_proto::rules::is_always_excluded;
use baper_sync_proto::{
    is_valid_sha256, CommitOp, CommitPreflightResponse, CommitRequest, CommitResponse, CommittedFile, ConflictDetail,
    FileEntry, ManifestResponse, QuotaInfo, VaultRole, WsEvent, MAX_CLIENT_META_BYTES,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;

const MAX_COMMIT_OPS: usize = 500;
const MAX_MANIFEST_PAGE_LIMIT: usize = 5_000;

#[derive(Debug, Deserialize)]
pub struct ManifestQuery {
    #[serde(default)]
    pub include_deleted: bool,
    /// Unix ms: return the vault as it was at that moment (feature `manifest_at`). Must be
    /// within the `retention_days` window, whose starting state GC always keeps.
    pub at: Option<i64>,
    /// Optional path cursor for paginated manifest reads (feature `manifest_pagination`).
    pub after: Option<String>,
    /// Optional page size (1..=5000); when omitted, the full manifest is returned as before.
    pub limit: Option<usize>,
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let target = etag.trim().strip_prefix("W/").unwrap_or(etag.trim());
    if_none_match.split(',').any(|part| {
        let p = part.trim();
        p == "*" || p.strip_prefix("W/").unwrap_or(p) == target
    })
}

/// `GET /v1/vaults/{id}/manifest` — full (or cursor-paginated) vault snapshot at current `seq`.
/// Sends `ETag: "seq-<N>"` and honours `If-None-Match` (`304 Not Modified`, zero row scan).
pub async fn get_manifest(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Query(q): Query<ManifestQuery>,
    headers: HeaderMap,
) -> AppResult<Response> {
    if let Some(at) = q.at {
        let oldest = now_ms() - (state.config.retention_days as i64) * 24 * 3600 * 1000;
        if at < oldest {
            return Err(AppError::bad_request(format!(
                "`at` is older than the {}-day history retention; the vault cannot be reconstructed that far back",
                state.config.retention_days
            )));
        }
        let include_deleted = q.include_deleted;
        let resp = state
            .db
            .run_read(move |conn| {
                verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
                manifest_at(conn, vault_id, at, include_deleted)
            })
            .await
            .context("get_manifest: load historical manifest")?;
        return Ok(Json(resp).into_response());
    }

    let if_none_match = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()).map(str::to_string);
    let paginated = q.limit.is_some() || q.after.is_some();
    let page_limit = q.limit.map(|l| l.clamp(1, MAX_MANIFEST_PAGE_LIMIT));
    let after = q.after.unwrap_or_default();
    let include_deleted = q.include_deleted;

    enum ManifestOutcome {
        NotModified(String),
        Full(ManifestResponse, Option<String>),
    }

    let outcome = state
        .db
        .run_read(move |conn| -> AppResult<ManifestOutcome> {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let seq: i64 = conn.query_row("SELECT latest_seq FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;
            let etag = if !paginated {
                let tag = format!("\"seq-{seq}{}\"", if include_deleted { "-all" } else { "" });
                if if_none_match.as_deref().is_some_and(|inm| etag_matches(inm, &tag)) {
                    return Ok(ManifestOutcome::NotModified(tag));
                }
                Some(tag)
            } else {
                None
            };

            let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<FileEntry> {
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
            };

            let (files, has_more, next_cursor) = if let Some(limit) = page_limit {
                let sql = if include_deleted {
                    "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                     FROM files WHERE vault_id = ?1 AND path > ?2 ORDER BY path ASC LIMIT ?3"
                } else {
                    "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                     FROM files WHERE vault_id = ?1 AND deleted = 0 AND path > ?2 ORDER BY path ASC LIMIT ?3"
                };
                let mut stmt = conn.prepare(sql)?;
                let mut rows = stmt
                    .query_map(params![&vault_id, &after, (limit + 1) as i64], map_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                let more = rows.len() > limit;
                if more {
                    rows.truncate(limit);
                }
                let cursor = if more { rows.last().map(|f| f.path.clone()) } else { None };
                (rows, Some(more), cursor)
            } else {
                let sql = if include_deleted {
                    "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                     FROM files WHERE vault_id = ?1 AND path > ?2 ORDER BY path ASC"
                } else {
                    "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                     FROM files WHERE vault_id = ?1 AND deleted = 0 AND path > ?2 ORDER BY path ASC"
                };
                let mut stmt = conn.prepare(sql)?;
                let rows = stmt.query_map(params![&vault_id, &after], map_row)?.collect::<Result<Vec<_>, _>>()?;
                (rows, None, None)
            };
            Ok(ManifestOutcome::Full(ManifestResponse { vault_id, seq, files, has_more, next_cursor }, etag))
        })
        .await
        .context("get_manifest: load manifest")?;

    match outcome {
        ManifestOutcome::NotModified(tag) => {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            if let Ok(v) = HeaderValue::from_str(&tag) {
                resp.headers_mut().insert(ETAG, v);
            }
            Ok(resp)
        }
        ManifestOutcome::Full(body, etag) => {
            let mut resp = Json(body).into_response();
            if let Some(tag) = etag {
                if let Ok(v) = HeaderValue::from_str(&tag) {
                    resp.headers_mut().insert(ETAG, v);
                }
            }
            Ok(resp)
        }
    }
}

/// The vault as it was at `at` (Unix ms): for every path its newest revision recorded at or
/// before `at`. Complete for any `at` inside the retention window, because GC keeps each
/// path's newest pre-cutoff revision. `seq` is the newest change at or before `at` still in
/// the log (it can be lower than it was when nothing changed between the GC cutoff and
/// `at`). Restore files from it with `POST /v1/vaults/{id}/restore` using the returned `rev`s.
fn manifest_at(conn: &Connection, vault_id: String, at: i64, include_deleted: bool) -> AppResult<ManifestResponse> {
    let seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM changes WHERE vault_id = ?1 AND created_at <= ?2",
        params![&vault_id, at],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT r.path, r.rev, r.hash, r.size, r.mtime_ms, r.deleted, r.device_id, r.created_at, r.meta
         FROM revisions r
         WHERE r.vault_id = ?1 AND r.created_at <= ?2
           AND r.id = (SELECT r2.id FROM revisions r2
                       WHERE r2.vault_id = r.vault_id AND r2.path = r.path AND r2.created_at <= ?2
                       ORDER BY r2.rev DESC, r2.id DESC LIMIT 1)
         ORDER BY r.path ASC",
    )?;
    let files = stmt
        .query_map(params![&vault_id, at], |r| {
            let deleted = r.get::<_, i64>(5)? != 0;
            Ok(FileEntry {
                path: r.get(0)?,
                rev: r.get(1)?,
                // Tombstone revisions keep the previous hash for undelete; a manifest
                // entry for a deleted file has none.
                hash: if deleted { String::new() } else { r.get(2)? },
                size: if deleted { 0 } else { r.get(3)? },
                mtime_ms: r.get(4)?,
                deleted,
                updated_by: r.get(6)?,
                updated_at: r.get(7)?,
                meta: if deleted { None } else { r.get(8)? },
            })
        })?
        .filter(|e| include_deleted || e.as_ref().map_or(true, |f| !f.deleted))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ManifestResponse { vault_id, seq, files, has_more: None, next_cursor: None })
}

/// Whether `vault_id` is an E2EE vault (its paths are cipher text).
pub(crate) fn vault_is_e2ee(conn: &Connection, vault_id: &str) -> AppResult<bool> {
    conn.query_row("SELECT e2ee != 0 FROM vaults WHERE id = ?1", [vault_id], |r| r.get(0))
        .optional()?
        .ok_or_else(|| AppError::not_found(format!("vault {vault_id} not found")))
}

/// Normalize a vault path with the limits for the vault kind: E2EE vaults accept
/// 1024-byte segments and 4096-byte paths (encrypted names are long).
pub(crate) fn normalize_path_for(raw: &str, e2ee: bool) -> AppResult<String> {
    let res = if e2ee { normalize_e2ee_vault_path(raw) } else { normalize_vault_path(raw) };
    res.map_err(|e| AppError::bad_request(e.to_string()))
}

/// Normalize a path that a commit writes to; on plaintext vaults also refuse the
/// hard-excluded set (`.git/`, `.baper/cache/`, ...) that no client ever syncs.
fn validate_write_path(raw: &str, e2ee: bool) -> AppResult<String> {
    let path = normalize_path_for(raw, e2ee)?;
    if !e2ee && is_always_excluded(&path) {
        return Err(coded::path_excluded(&path));
    }
    Ok(path)
}

/// Whether a commit's `base_rev` matches the current row. A tombstone may be recreated
/// from `base_rev` 0 (the client never saw the file) or the tombstone's own rev.
fn base_rev_matches(cur: Option<&CurrentRow>, base_rev: i64, recreate_ok: bool) -> bool {
    match cur {
        None => base_rev == 0,
        // A purged tombstone also accepts 0 for deletes: before GC removed its row the
        // path looked unknown to devices that never saw it, and they may delete with 0.
        Some(c) if c.deleted && (recreate_ok || c.purged) => base_rev == 0 || base_rev == c.rev,
        Some(c) => base_rev == c.rev,
    }
}

/// Validate opaque client metadata: at most [`MAX_CLIENT_META_BYTES`]; empty = none.
fn validate_meta(meta: Option<String>, path: &str) -> AppResult<Option<String>> {
    match meta {
        Some(m) if m.len() > MAX_CLIENT_META_BYTES => {
            Err(AppError::bad_request(format!("meta for {path} exceeds {MAX_CLIENT_META_BYTES} bytes")))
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
pub(crate) struct CurrentRow {
    pub rev: i64,
    pub hash: String,
    pub size: i64,
    pub deleted: bool,
    /// Synthetic tombstone of a path whose row GC purged (see [`fetch_file_or_purged`]).
    pub purged: bool,
}

/// The path's current row or, when garbage collection purged its tombstone, a synthetic
/// tombstone at the last revision the change log recorded for it (GC always keeps the
/// newest change per path). Revision numbers of a path therefore never restart at 1, and
/// a device holding that tombstone's rev can still recreate the file.
pub(crate) fn fetch_file_or_purged(conn: &Connection, vault_id: &str, path: &str) -> AppResult<Option<CurrentRow>> {
    if let Some(row) = fetch_file(conn, vault_id, path)? {
        return Ok(Some(row));
    }
    let last: Option<i64> = conn.query_row(
        "SELECT MAX(rev) FROM changes WHERE vault_id = ?1 AND path = ?2",
        params![vault_id, path],
        |r| r.get(0),
    )?;
    Ok(last.map(|rev| CurrentRow { rev, hash: String::new(), size: 0, deleted: true, purged: true }))
}

fn fetch_file(conn: &Connection, vault_id: &str, path: &str) -> AppResult<Option<CurrentRow>> {
    conn.query_row(
        "SELECT rev, hash, size, deleted FROM files WHERE vault_id = ?1 AND path = ?2",
        params![vault_id, path],
        |r| {
            Ok(CurrentRow {
                rev: r.get(0)?,
                hash: r.get(1)?,
                size: r.get(2)?,
                deleted: r.get::<_, i64>(3)? != 0,
                purged: false,
            })
        },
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

#[derive(Debug, Deserialize)]
pub struct CommitQuery {
    /// Check the commit (conflicts, missing blobs, quota) and roll back (`commit_preflight`).
    #[serde(default)]
    pub dry_run: bool,
}

/// What applying a batch of ops did (or, in preflight, would do).
struct Applied {
    latest_seq: i64,
    committed: Vec<CommittedFile>,
    conflicts: Vec<ConflictDetail>,
    missing_blobs: Vec<String>,
    quota: Option<QuotaInfo>,
    delta_bytes: i64,
}

/// Apply `flat` inside `tx`. A real commit fails fast on a missing blob or an exceeded
/// quota (exactly as before); a `preflight` collects them and keeps checking every op.
fn apply_ops(
    tx: &Connection,
    blobs_store: &crate::blobs::BlobStore,
    vault_id: &str,
    device_id: &str,
    flat: Vec<FlatOp>,
    now: i64,
    preflight: bool,
) -> AppResult<Applied> {
    let (owner_id, mut latest_seq, quota_bytes, vault_live): (String, i64, Option<i64>, i64) = tx.query_row(
        "SELECT user_id, latest_seq, quota_bytes, live_bytes FROM vaults WHERE id = ?1",
        [vault_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let user_quota_bytes: Option<i64> =
        tx.query_row("SELECT quota_bytes FROM users WHERE id = ?1", [&owner_id], |r| r.get(0))?;
    // Live-byte counters (kept by triggers on `files`): O(vaults), not O(files).
    let account_live: i64 =
        tx.query_row("SELECT COALESCE(SUM(live_bytes), 0) FROM vaults WHERE user_id = ?1", [&owner_id], |r| r.get(0))?;
    let mut delta_total: i64 = 0;

    let mut out = Applied {
        latest_seq,
        committed: Vec::with_capacity(flat.len()),
        conflicts: Vec::new(),
        missing_blobs: Vec::new(),
        quota: None,
        delta_bytes: 0,
    };

    for op in flat {
        match op {
            FlatOp::Put { path, base_rev, hash, size, mtime_ms, meta } => {
                // Blob must be uploaded to (or already referenced by) this vault.
                if !blob_available(tx, blobs_store, vault_id, &hash)? {
                    if !preflight {
                        return Err(AppError::new(
                            ErrorCode::BlobNotUploaded,
                            format!("blob {hash} for {path} must be uploaded before commit"),
                        ));
                    }
                    if !out.missing_blobs.contains(&hash) {
                        out.missing_blobs.push(hash.clone());
                    }
                }

                let cur = fetch_file_or_purged(tx, vault_id, &path)?;
                let cur_rev = cur.as_ref().map_or(0, |c| c.rev);
                if !base_rev_matches(cur.as_ref(), base_rev, true) {
                    out.conflicts.push(ConflictDetail {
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
                if let Some(other) = check_case_collision(tx, vault_id, &path, &path_lower)? {
                    out.conflicts.push(ConflictDetail {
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
                let next_delta = delta_total + size - old_live_size;
                if out.quota.is_none() {
                    let over = match (quota_bytes, user_quota_bytes) {
                        (Some(q), _) if vault_live + next_delta > q => Some(QuotaInfo {
                            scope: "vault".into(),
                            quota_bytes: q,
                            used_bytes: vault_live,
                            needed_bytes: next_delta,
                        }),
                        (_, Some(uq)) if account_live + next_delta > uq => Some(QuotaInfo {
                            scope: "account".into(),
                            quota_bytes: uq,
                            used_bytes: account_live,
                            needed_bytes: next_delta,
                        }),
                        _ => None,
                    };
                    if let Some(info) = over {
                        if !preflight {
                            return Err(AppError::quota(info));
                        }
                        out.quota = Some(info);
                    }
                }
                delta_total = next_delta;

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
                    params![vault_id, path, path_lower, next_rev, hash, size, mtime_ms, device_id, now, meta],
                )?;
                tx.execute(
                    "INSERT INTO changes (vault_id, seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10)",
                    params![vault_id, latest_seq, path, next_rev, hash, size, mtime_ms, device_id, now, meta],
                )?;
                tx.execute(
                    "INSERT INTO revisions (vault_id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9)",
                    params![vault_id, path, next_rev, hash, size, mtime_ms, device_id, now, meta],
                )?;
                tx.execute(
                    "UPDATE vault_blobs SET committed = 1 WHERE vault_id = ?1 AND hash = ?2 AND committed = 0",
                    params![vault_id, hash],
                )?;
                out.committed.push(CommittedFile { path, rev: next_rev, seq: latest_seq, deleted: false });
            }
            FlatOp::Delete { path, base_rev } => {
                let cur = fetch_file_or_purged(tx, vault_id, &path)?;
                let cur_rev = cur.as_ref().map_or(0, |c| c.rev);
                if !base_rev_matches(cur.as_ref(), base_rev, false) {
                    out.conflicts.push(ConflictDetail {
                        path,
                        expected_rev: base_rev,
                        current_rev: cur_rev,
                        current_hash: cur.as_ref().map_or_else(String::new, |c| c.hash.clone()),
                        current_deleted: cur.as_ref().is_some_and(|c| c.deleted),
                        reason: "revision mismatch".into(),
                    });
                    continue;
                }
                if let Some(c) = cur.as_ref().filter(|c| !c.deleted) {
                    delta_total -= c.size;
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
                    params![vault_id, path, path_lower, next_rev, now, device_id],
                )?;
                tx.execute(
                    "INSERT INTO changes (vault_id, seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at)
                     VALUES (?1, ?2, ?3, ?4, '', 0, ?5, 1, ?6, ?5)",
                    params![vault_id, latest_seq, path, next_rev, now, device_id],
                )?;
                tx.execute(
                    "INSERT INTO revisions (vault_id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at)
                     VALUES (?1, ?2, ?3, ?4, 0, ?5, 1, ?6, ?5)",
                    params![vault_id, path, next_rev, prev_hash, now, device_id],
                )?;
                out.committed.push(CommittedFile { path, rev: next_rev, seq: latest_seq, deleted: true });
            }
        }
    }
    out.latest_seq = latest_seq;
    out.delta_bytes = delta_total;
    Ok(out)
}

/// `POST /v1/vaults/{id}/commit` — atomic batch commit with optimistic `base_rev` CAS.
/// With `?dry_run=true` it answers a [`CommitPreflightResponse`] and writes nothing.
pub async fn commit_changes(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Query(cq): Query<CommitQuery>,
    headers: HeaderMap,
    Json(req): Json<CommitRequest>,
) -> AppResult<Response> {
    if req.ops.is_empty() {
        return Err(AppError::bad_request("commit ops cannot be empty"));
    }
    if req.ops.len() > MAX_COMMIT_OPS {
        return Err(AppError::bad_request(format!("too many ops in one commit (max {MAX_COMMIT_OPS})")));
    }

    let idem_scope = format!("commit:{vault_id}");
    let idem = if cq.dry_run { None } else { idempotency::prepare(&headers, &req)? };
    if let Some(check) = &idem {
        if let Some(replayed) = idempotency::lookup(&state.db, &auth.user_id, &idem_scope, check).await? {
            return Ok(replayed);
        }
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
                    return Err(AppError::bad_request(format!("invalid sha256 for {path}")));
                }
                if size < 0 || size > max_blob {
                    return Err(AppError::payload_too_large(format!("invalid size for {path}")));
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
                    return Err(AppError::bad_request(format!("invalid sha256 for {to_path}")));
                }
                if size < 0 || size > max_blob {
                    return Err(AppError::payload_too_large(format!("invalid size for {to_path}")));
                }
                flat.push(FlatOp::Delete { path: from_path, base_rev: from_base_rev });
                flat.push(FlatOp::Put { path: to_path, base_rev: to_base_rev, hash, size, mtime_ms, meta });
            }
        }
    }

    let now = now_ms();
    let blobs_store = state.blobs.clone();
    let device_id = auth.device_id.clone();

    if cq.dry_run {
        // Same logic in a transaction that is always rolled back. The writer is used so the
        // answer reflects exactly what a commit right now would see.
        let resp = state
            .db
            .run(move |conn| {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                verify_vault_role(&tx, &vault_id, &auth.user_id, VaultRole::Editor)?;
                let base_seq: i64 =
                    tx.query_row("SELECT latest_seq FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;
                let applied = apply_ops(&tx, &blobs_store, &vault_id, &device_id, flat, now, true)?;
                drop(tx); // roll back
                Ok(CommitPreflightResponse {
                    vault_id,
                    latest_seq: base_seq,
                    ok: applied.conflicts.is_empty() && applied.quota.is_none(),
                    would_commit: applied.committed.len(),
                    conflicts: applied.conflicts,
                    missing_blobs: applied.missing_blobs,
                    quota: applied.quota,
                    delta_bytes: applied.delta_bytes,
                })
            })
            .await?;
        return Ok(Json(resp).into_response());
    }

    enum CommitOutcome {
        Committed(CommitResponse, Vec<String>),
        Replayed(Response),
    }

    let outcome = state
        .db
        .run(move |conn| -> AppResult<CommitOutcome> {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if let Some(check) = &idem {
                if let Some(replayed) = idempotency::lookup_in_tx(&tx, &auth.user_id, &idem_scope, check, now)? {
                    return Ok(CommitOutcome::Replayed(replayed));
                }
            }
            verify_vault_role(&tx, &vault_id, &auth.user_id, VaultRole::Editor)?;
            let applied = apply_ops(&tx, &blobs_store, &vault_id, &device_id, flat, now, false)?;
            if !applied.conflicts.is_empty() {
                // Transaction drops and rolls back atomically.
                return Err(AppError::sync_conflict(applied.conflicts));
            }
            tx.execute(
                "UPDATE vaults SET latest_seq = ?1, updated_at = ?2 WHERE id = ?3",
                params![applied.latest_seq, now, vault_id],
            )?;
            let members = vault_member_user_ids(&tx, &vault_id)?;
            let body = CommitResponse { vault_id, latest_seq: applied.latest_seq, committed: applied.committed };
            if let Some(check) = &idem {
                idempotency::save_in_tx(&tx, &auth.user_id, &idem_scope, check, StatusCode::OK, &body, now)?;
            }
            tx.commit()?;
            Ok(CommitOutcome::Committed(body, members))
        })
        .await
        .context("commit: apply batch")?;

    let (resp, notify_users) = match outcome {
        CommitOutcome::Replayed(replayed) => return Ok(replayed),
        CommitOutcome::Committed(resp, members) => (resp, members),
    };

    let ev = WsEvent::VaultChanged {
        vault_id: resp.vault_id.clone(),
        seq: resp.latest_seq,
        origin_device_id: Some(auth.device_id),
    };
    for uid in notify_users {
        state.ws.publish(&uid, ev.clone());
    }

    Ok(Json(resp).into_response())
}
