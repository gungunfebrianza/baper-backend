use crate::auth::{path_matches_prefix, sql_prefix_bounds, vault_member_user_ids, verify_vault_role, ScopedAuth};
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ErrorCode, ResultExt};
use crate::idempotency;
use crate::routes::blobs::{
    blob_available, check_pending_upload_quota, load_blob_bytes, maybe_replicate_to_s3, record_blob, record_inline_blob,
};
use crate::routes::coded;
use crate::state::AppState;
use crate::state_hash;
use axum::extract::{Path, Query, State};
use axum::http::header::{ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baper_sync_proto::paths::{case_fold_key, normalize_e2ee_vault_path, normalize_vault_path};
use baper_sync_proto::rules::is_always_excluded;
use baper_sync_proto::{
    is_valid_sha256, sha256_hex, CommitOp, CommitPreflightResponse, CommitRequest, CommitResponse, CommittedFile,
    ConflictDetail, FileEntry, ManifestResponse, QuotaInfo, VaultRole, WsEvent, MAX_CLIENT_META_BYTES,
};
use base64::Engine;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use std::collections::HashMap;

const MAX_COMMIT_OPS: usize = 500;
const MAX_MANIFEST_PAGE_LIMIT: usize = 5_000;
/// Cap JSON DOM base blob size during server-side `json_patch` to prevent OOM.
const MAX_JSON_PATCH_BASE_BYTES: usize = 8 * 1024 * 1024;
/// Cumulative RAM ceiling across all `CommitOp::Patch` reconstructions in one commit batch.
const MAX_COMMIT_PATCH_TOTAL_BYTES: i64 = 32 * 1024 * 1024;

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
    /// Optional path prefix for sparse/selective sync (`feature: sparse_sync`).
    pub prefix: Option<String>,
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let target = etag.trim().strip_prefix("W/").unwrap_or(etag.trim());
    if_none_match.split(',').any(|part| {
        let p = part.trim();
        p == "*" || p.strip_prefix("W/").unwrap_or(p) == target
    })
}

/// `GET /v1/vaults/{id}/manifest` — full (or cursor-paginated / prefix-filtered) vault snapshot
/// at current `seq`, or historical point-in-time (`?at=<unix ms>`).
/// Sends `ETag: "seq-<N>"`, `X-Vault-State-Hash`, and honours `If-None-Match` (`304 Not Modified`).
pub async fn get_manifest(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Query(q): Query<ManifestQuery>,
    headers: HeaderMap,
) -> AppResult<Response> {
    auth.check_scope(&vault_id, VaultRole::Viewer, q.prefix.as_deref())?;
    let page_limit = q.limit.map(|l| l.clamp(1, MAX_MANIFEST_PAGE_LIMIT));
    let after = q.after.unwrap_or_default();
    let prefix = q.prefix.map(|p| p.trim().trim_start_matches('/').to_string()).filter(|p| !p.is_empty());
    let scope_prefix = auth.path_prefix_restriction().map(str::to_string);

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
                let mut snap = manifest_at(conn, vault_id, at, include_deleted, &after, None, prefix.as_deref())?;
                if let Some(ref sp) = scope_prefix {
                    snap.files.retain(|f| path_matches_prefix(&f.path, sp));
                }
                if let Some(limit) = page_limit {
                    let more = snap.files.len() > limit;
                    if more {
                        snap.files.truncate(limit);
                    }
                    snap.has_more = Some(more);
                    snap.next_cursor = if more { snap.files.last().map(|f| f.path.clone()) } else { None };
                }
                Ok(snap)
            })
            .await
            .context("get_manifest: load historical manifest")?;
        return Ok(Json(resp).into_response());
    }

    let if_none_match = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()).map(str::to_string);
    let paginated = page_limit.is_some() || !after.is_empty() || prefix.is_some() || scope_prefix.is_some();
    let include_deleted = q.include_deleted;

    enum ManifestOutcome {
        NotModified(String, String),
        Full(ManifestResponse, Option<String>, String),
    }

    let outcome = state
        .db
        .run_read(move |conn| -> AppResult<ManifestOutcome> {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let (seq, st_hash): (i64, String) = conn.query_row(
                "SELECT latest_seq, state_hash FROM vaults WHERE id = ?1",
                [&vault_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let etag = if !paginated {
                let tag = format!("\"seq-{seq}{}\"", if include_deleted { "-all" } else { "" });
                if if_none_match.as_deref().is_some_and(|inm| etag_matches(inm, &tag)) {
                    return Ok(ManifestOutcome::NotModified(tag, st_hash));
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

            let pref_like = prefix.as_deref().map(|p| format!("{}%", p.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")));
            let (files, has_more, next_cursor) = if let Some(ref sp) = scope_prefix {
                let (exact, dir) = sql_prefix_bounds(sp);
                let sql = if include_deleted {
                    "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                     FROM files WHERE vault_id = ?1 AND path > ?2 AND (path = ?3 OR substr(path, 1, length(?4)) = ?4) ORDER BY path ASC"
                } else {
                    "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                     FROM files WHERE vault_id = ?1 AND deleted = 0 AND path > ?2 AND (path = ?3 OR substr(path, 1, length(?4)) = ?4) ORDER BY path ASC"
                };
                let mut stmt = conn.prepare_cached(sql)?;
                let mut rows = stmt
                    .query_map(params![&vault_id, &after, exact, dir], map_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                if let Some(ref pref) = prefix {
                    rows.retain(|f| f.path.starts_with(pref.as_str()));
                }
                if let Some(limit) = page_limit {
                    let more = rows.len() > limit;
                    if more {
                        rows.truncate(limit);
                    }
                    let cursor = if more { rows.last().map(|f| f.path.clone()) } else { None };
                    (rows, Some(more), cursor)
                } else {
                    (rows, None, None)
                }
            } else if let Some(limit) = page_limit {
                let sql = match (include_deleted, pref_like.is_some()) {
                    (true, true) => {
                        "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                         FROM files WHERE vault_id = ?1 AND path > ?2 AND path LIKE ?3 ESCAPE '\\' ORDER BY path ASC LIMIT ?4"
                    }
                    (false, true) => {
                        "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                         FROM files WHERE vault_id = ?1 AND deleted = 0 AND path > ?2 AND path LIKE ?3 ESCAPE '\\' ORDER BY path ASC LIMIT ?4"
                    }
                    (true, false) => {
                        "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                         FROM files WHERE vault_id = ?1 AND path > ?2 ORDER BY path ASC LIMIT ?3"
                    }
                    (false, false) => {
                        "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                         FROM files WHERE vault_id = ?1 AND deleted = 0 AND path > ?2 ORDER BY path ASC LIMIT ?3"
                    }
                };
                let mut stmt = conn.prepare_cached(sql)?;
                let mut rows = if let Some(ref pl) = pref_like {
                    stmt.query_map(params![&vault_id, &after, pl, (limit + 1) as i64], map_row)?
                        .collect::<Result<Vec<_>, _>>()?
                } else {
                    stmt.query_map(params![&vault_id, &after, (limit + 1) as i64], map_row)?
                        .collect::<Result<Vec<_>, _>>()?
                };
                let more = rows.len() > limit;
                if more {
                    rows.truncate(limit);
                }
                let cursor = if more { rows.last().map(|f| f.path.clone()) } else { None };
                (rows, Some(more), cursor)
            } else {
                let sql = match (include_deleted, pref_like.is_some()) {
                    (true, true) => {
                        "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                         FROM files WHERE vault_id = ?1 AND path > ?2 AND path LIKE ?3 ESCAPE '\\' ORDER BY path ASC"
                    }
                    (false, true) => {
                        "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                         FROM files WHERE vault_id = ?1 AND deleted = 0 AND path > ?2 AND path LIKE ?3 ESCAPE '\\' ORDER BY path ASC"
                    }
                    (true, false) => {
                        "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                         FROM files WHERE vault_id = ?1 AND path > ?2 ORDER BY path ASC"
                    }
                    (false, false) => {
                        "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                         FROM files WHERE vault_id = ?1 AND deleted = 0 AND path > ?2 ORDER BY path ASC"
                    }
                };
                let mut stmt = conn.prepare_cached(sql)?;
                let rows = if let Some(ref pl) = pref_like {
                    stmt.query_map(params![&vault_id, &after, pl], map_row)?.collect::<Result<Vec<_>, _>>()?
                } else {
                    stmt.query_map(params![&vault_id, &after], map_row)?.collect::<Result<Vec<_>, _>>()?
                };
                (rows, None, None)
            };
            Ok(ManifestOutcome::Full(ManifestResponse { vault_id, seq, files, has_more, next_cursor }, etag, st_hash))
        })
        .await
        .context("get_manifest: load manifest")?;

    match outcome {
        ManifestOutcome::NotModified(tag, st_hash) => {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            if let Ok(v) = HeaderValue::from_str(&tag) {
                resp.headers_mut().insert(ETAG, v);
            }
            if !st_hash.is_empty() {
                if let Ok(v) = HeaderValue::from_str(&st_hash) {
                    resp.headers_mut().insert(HeaderName::from_static("x-vault-state-hash"), v);
                }
            }
            Ok(resp)
        }
        ManifestOutcome::Full(body, etag, st_hash) => {
            let mut resp = Json(body).into_response();
            if let Some(tag) = etag {
                if let Ok(v) = HeaderValue::from_str(&tag) {
                    resp.headers_mut().insert(ETAG, v);
                }
            }
            if !st_hash.is_empty() {
                if let Ok(v) = HeaderValue::from_str(&st_hash) {
                    resp.headers_mut().insert(HeaderName::from_static("x-vault-state-hash"), v);
                }
            }
            Ok(resp)
        }
    }
}

/// The vault as it was at `at` (Unix ms): uses a single-pass `ROW_NUMBER()` window query
/// backed by `idx_revisions_vault_created_path` (O(N log N) instead of O(N²) correlated subquery)
/// and supports cursor pagination + sparse prefix filtering.
pub(crate) fn manifest_at(
    conn: &Connection,
    vault_id: String,
    at: i64,
    include_deleted: bool,
    after: &str,
    page_limit: Option<usize>,
    prefix: Option<&str>,
) -> AppResult<ManifestResponse> {
    let seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM changes WHERE vault_id = ?1 AND created_at <= ?2",
        params![&vault_id, at],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare_cached(
        "WITH ranked AS (
             SELECT path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta,
                    ROW_NUMBER() OVER (PARTITION BY path ORDER BY rev DESC, id DESC) AS rn
             FROM revisions
             WHERE vault_id = ?1 AND created_at <= ?2
         )
         SELECT path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta
         FROM ranked
         WHERE rn = 1 AND path > ?3
         ORDER BY path ASC",
    )?;
    let mut files: Vec<FileEntry> = stmt
        .query_map(params![&vault_id, at, after], |r| {
            let deleted = r.get::<_, i64>(5)? != 0;
            Ok(FileEntry {
                path: r.get(0)?,
                rev: r.get(1)?,
                hash: if deleted { String::new() } else { r.get(2)? },
                size: if deleted { 0 } else { r.get(3)? },
                mtime_ms: r.get(4)?,
                deleted,
                updated_by: r.get(6)?,
                updated_at: r.get(7)?,
                meta: if deleted { None } else { r.get(8)? },
            })
        })?
        .filter(|e| {
            e.as_ref().map_or(true, |f| (include_deleted || !f.deleted) && prefix.is_none_or(|p| f.path.starts_with(p)))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let (has_more, next_cursor) = if let Some(limit) = page_limit {
        let more = files.len() > limit;
        if more {
            files.truncate(limit);
        }
        let cursor = if more { files.last().map(|f| f.path.clone()) } else { None };
        (Some(more), cursor)
    } else {
        (None, None)
    };
    Ok(ManifestResponse { vault_id, seq, files, has_more, next_cursor })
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
pub(crate) fn validate_write_path(raw: &str, e2ee: bool) -> AppResult<String> {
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
        Some(c) if c.deleted && (recreate_ok || c.purged) => base_rev == 0 || base_rev == c.rev,
        Some(c) => base_rev == c.rev,
    }
}

/// Validate opaque client metadata: at most [`MAX_CLIENT_META_BYTES`]; empty = none.
pub(crate) fn validate_meta(meta: Option<String>, path: &str) -> AppResult<Option<String>> {
    match meta {
        Some(m) if m.len() > MAX_CLIENT_META_BYTES => {
            Err(AppError::bad_request(format!("meta for {path} exceeds {MAX_CLIENT_META_BYTES} bytes")))
        }
        Some(m) if m.is_empty() => Ok(None),
        other => Ok(other),
    }
}

/// A validated commit op; renames preserve `prev_path` lineage and `op` kind.
enum FlatOp {
    Put {
        path: String,
        base_rev: i64,
        hash: String,
        size: i64,
        mtime_ms: i64,
        meta: Option<String>,
        prev_path: Option<String>,
        op_kind: &'static str,
    },
    Delete {
        path: String,
        base_rev: i64,
        op_kind: &'static str,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct CurrentRow {
    pub rev: i64,
    pub hash: String,
    pub size: i64,
    pub deleted: bool,
    pub purged: bool,
    pub updated_by: Option<String>,
    pub updated_at: i64,
    pub meta: Option<String>,
}

/// The path's current row or, when garbage collection purged its tombstone, a synthetic
/// tombstone at the last revision the change log recorded for it.
pub(crate) fn fetch_file_or_purged(conn: &Connection, vault_id: &str, path: &str) -> AppResult<Option<CurrentRow>> {
    if let Some(row) = fetch_file(conn, vault_id, path)? {
        return Ok(Some(row));
    }
    let last: Option<i64> = conn.query_row(
        "SELECT MAX(rev) FROM changes WHERE vault_id = ?1 AND path = ?2",
        params![vault_id, path],
        |r| r.get(0),
    )?;
    Ok(last.map(|rev| CurrentRow {
        rev,
        hash: String::new(),
        size: 0,
        deleted: true,
        purged: true,
        updated_by: None,
        updated_at: 0,
        meta: None,
    }))
}

fn fetch_file(conn: &Connection, vault_id: &str, path: &str) -> AppResult<Option<CurrentRow>> {
    conn.query_row(
        "SELECT rev, hash, size, deleted, updated_by, updated_at, meta FROM files WHERE vault_id = ?1 AND path = ?2",
        params![vault_id, path],
        |r| {
            Ok(CurrentRow {
                rev: r.get(0)?,
                hash: r.get(1)?,
                size: r.get(2)?,
                deleted: r.get::<_, i64>(3)? != 0,
                purged: false,
                updated_by: r.get(4)?,
                updated_at: r.get(5)?,
                meta: r.get(6)?,
            })
        },
    )
    .optional()
    .map_err(AppError::from)
}

pub(crate) fn check_case_collision(
    conn: &Connection,
    vault_id: &str,
    path: &str,
    path_lower: &str,
) -> AppResult<Option<String>> {
    conn.query_row(
        "SELECT path FROM files WHERE vault_id = ?1 AND path_lower = ?2 AND path != ?3 AND deleted = 0 LIMIT 1",
        params![vault_id, path_lower, path],
        |r| r.get(0),
    )
    .optional()
    .map_err(AppError::from)
}

/// Build an enriched [`ConflictDetail`] including common-ancestor `base_hash`, device name,
/// timestamp, and metadata for client-side 3-way merge & conflict UX.
fn build_conflict(
    conn: &Connection,
    vault_id: &str,
    path: String,
    expected_rev: i64,
    cur: Option<&CurrentRow>,
    reason: String,
) -> ConflictDetail {
    let base_hash = if expected_rev > 0 {
        conn.query_row(
            "SELECT hash FROM revisions WHERE vault_id = ?1 AND path = ?2 AND rev = ?3 AND deleted = 0 AND hash != '' ORDER BY id DESC LIMIT 1",
            params![vault_id, &path, expected_rev],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
    } else {
        None
    };
    let current_device_name = cur.and_then(|c| c.updated_by.as_deref()).and_then(|did| {
        conn.query_row("SELECT name FROM devices WHERE id = ?1", [did], |r| r.get::<_, String>(0))
            .optional()
            .ok()
            .flatten()
    });
    ConflictDetail {
        path,
        expected_rev,
        current_rev: cur.map_or(0, |c| c.rev),
        current_hash: cur.map_or_else(String::new, |c| c.hash.clone()),
        current_deleted: cur.is_some_and(|c| c.deleted),
        reason,
        base_hash,
        current_device_name,
        current_updated_at: cur.and_then(|c| (c.updated_at > 0).then_some(c.updated_at)),
        current_meta: cur.and_then(|c| c.meta.clone()),
    }
}

#[derive(Debug, Deserialize)]
pub struct CommitQuery {
    /// Check the commit (conflicts, missing blobs, quota) without writing (`commit_preflight`).
    #[serde(default)]
    pub dry_run: bool,
}

struct Applied {
    latest_seq: i64,
    state_hash: String,
    committed: Vec<CommittedFile>,
    conflicts: Vec<ConflictDetail>,
}

/// Evaluate `dry_run=true` preflight completely read-only on a WAL reader connection (never
/// acquires the exclusive SQLite writer lock!). Uses an in-memory overlay map so multi-op
/// batches (like Rename or duplicate paths) simulate exact transaction semantics.
fn preflight_ops_readonly(
    conn: &Connection,
    blobs_store: &crate::blobs::BlobStore,
    vault_id: &str,
    flat: &[FlatOp],
    in_flight_blobs: &HashMap<String, i64>,
) -> AppResult<CommitPreflightResponse> {
    let (owner_id, latest_seq, quota_bytes, vault_live): (String, i64, Option<i64>, i64) = conn.query_row(
        "SELECT user_id, latest_seq, quota_bytes, live_bytes FROM vaults WHERE id = ?1",
        [vault_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let user_quota_bytes: Option<i64> =
        conn.query_row("SELECT quota_bytes FROM users WHERE id = ?1", [&owner_id], |r| r.get(0))?;
    let account_live: i64 =
        conn.query_row("SELECT COALESCE(SUM(live_bytes), 0) FROM vaults WHERE user_id = ?1", [&owner_id], |r| {
            r.get(0)
        })?;

    let mut overlay: HashMap<String, CurrentRow> = HashMap::new();
    let mut overlay_lower: HashMap<String, Option<String>> = HashMap::new();
    let mut delta_total: i64 = 0;
    let mut would_commit = 0usize;
    let mut conflicts = Vec::new();
    let mut missing_blobs = Vec::new();
    let mut quota: Option<QuotaInfo> = None;

    for op in flat {
        match op {
            FlatOp::Put { path, base_rev, hash, size, meta, .. } => {
                let size = *size;
                let base_rev = *base_rev;
                if let Some(&patched_sz) = in_flight_blobs.get(hash) {
                    if patched_sz != size {
                        return Err(AppError::bad_request(format!(
                            "declared size {size} for {path} does not match reconstructed blob size {patched_sz}"
                        )));
                    }
                } else if !blob_available(conn, blobs_store, vault_id, hash)? {
                    if !missing_blobs.contains(hash) {
                        missing_blobs.push(hash.clone());
                    }
                } else {
                    let actual_size: Option<i64> = conn
                        .query_row("SELECT raw_size FROM blobs WHERE hash = ?1", [hash], |r| r.get(0))
                        .optional()?;
                    if let Some(actual) = actual_size {
                        if actual != size {
                            return Err(AppError::bad_request(format!(
                                "declared size {size} for {path} does not match stored blob size {actual}"
                            )));
                        }
                    }
                }

                let cur = match overlay.get(path) {
                    Some(r) => Some(r.clone()),
                    None => fetch_file_or_purged(conn, vault_id, path)?,
                };
                let cur_rev = cur.as_ref().map_or(0, |c| c.rev);
                if !base_rev_matches(cur.as_ref(), base_rev, true) {
                    conflicts.push(build_conflict(
                        conn,
                        vault_id,
                        path.clone(),
                        base_rev,
                        cur.as_ref(),
                        "revision mismatch".into(),
                    ));
                    continue;
                }

                let path_lower = case_fold_key(path);
                let live_collision = match overlay_lower.get(&path_lower) {
                    Some(Some(other)) if other != path => Some(other.clone()),
                    Some(_) => None,
                    None => check_case_collision(conn, vault_id, path, &path_lower)?,
                };
                if let Some(other) = live_collision {
                    conflicts.push(build_conflict(
                        conn,
                        vault_id,
                        path.clone(),
                        base_rev,
                        cur.as_ref(),
                        format!("case-insensitive path collision with existing file '{other}'"),
                    ));
                    continue;
                }

                let old_live_size = cur.as_ref().filter(|c| !c.deleted).map_or(0, |c| c.size);
                let next_delta = delta_total + size - old_live_size;
                if quota.is_none() {
                    quota = match (quota_bytes, user_quota_bytes) {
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
                }
                delta_total = next_delta;
                let next_rev = cur_rev + 1;
                overlay.insert(
                    path.clone(),
                    CurrentRow {
                        rev: next_rev,
                        hash: hash.clone(),
                        size,
                        deleted: false,
                        purged: false,
                        updated_by: None,
                        updated_at: 0,
                        meta: meta.clone(),
                    },
                );
                overlay_lower.insert(path_lower, Some(path.clone()));
                would_commit += 1;
            }
            FlatOp::Delete { path, base_rev, .. } => {
                let base_rev = *base_rev;
                let cur = match overlay.get(path) {
                    Some(r) => Some(r.clone()),
                    None => fetch_file_or_purged(conn, vault_id, path)?,
                };
                let cur_rev = cur.as_ref().map_or(0, |c| c.rev);
                if !base_rev_matches(cur.as_ref(), base_rev, false) {
                    conflicts.push(build_conflict(
                        conn,
                        vault_id,
                        path.clone(),
                        base_rev,
                        cur.as_ref(),
                        "revision mismatch".into(),
                    ));
                    continue;
                }
                if let Some(c) = cur.as_ref().filter(|c| !c.deleted) {
                    delta_total -= c.size;
                }
                let next_rev = cur_rev + 1;
                let path_lower = case_fold_key(path);
                overlay.insert(
                    path.clone(),
                    CurrentRow {
                        rev: next_rev,
                        hash: String::new(),
                        size: 0,
                        deleted: true,
                        purged: false,
                        updated_by: None,
                        updated_at: 0,
                        meta: None,
                    },
                );
                overlay_lower.insert(path_lower, None);
                would_commit += 1;
            }
        }
    }

    Ok(CommitPreflightResponse {
        vault_id: vault_id.to_string(),
        latest_seq,
        ok: conflicts.is_empty() && quota.is_none(),
        would_commit,
        conflicts,
        missing_blobs,
        quota,
        delta_bytes: delta_total,
    })
}

/// Apply `flat` inside an `IMMEDIATE` writer transaction. Enforces authoritative blob sizes
/// (`blobs.raw_size`), quotas, case collisions, rename lineage, and rolling `state_hash`.
fn apply_ops(
    tx: &Connection,
    blobs_store: &crate::blobs::BlobStore,
    vault_id: &str,
    device_id: &str,
    flat: Vec<FlatOp>,
    now: i64,
) -> AppResult<Applied> {
    let (owner_id, mut latest_seq, quota_bytes, vault_live, cur_state_hex): (String, i64, Option<i64>, i64, String) =
        tx.query_row(
            "SELECT user_id, latest_seq, quota_bytes, live_bytes, state_hash FROM vaults WHERE id = ?1",
            [vault_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
    let user_quota_bytes: Option<i64> =
        tx.query_row("SELECT quota_bytes FROM users WHERE id = ?1", [&owner_id], |r| r.get(0))?;
    let account_live: i64 =
        tx.query_row("SELECT COALESCE(SUM(live_bytes), 0) FROM vaults WHERE user_id = ?1", [&owner_id], |r| r.get(0))?;
    let mut delta_total: i64 = 0;
    let mut state_root = state_hash::decode_root(&cur_state_hex);

    let mut out = Applied {
        latest_seq,
        state_hash: cur_state_hex,
        committed: Vec::with_capacity(flat.len()),
        conflicts: Vec::new(),
    };

    for op in flat {
        match op {
            FlatOp::Put { path, base_rev, hash, size, mtime_ms, meta, prev_path, op_kind } => {
                if !blob_available(tx, blobs_store, vault_id, &hash)? {
                    return Err(AppError::new(
                        ErrorCode::BlobNotUploaded,
                        format!("blob {hash} for {path} must be uploaded before commit"),
                    ));
                }
                // Authoritative size enforcement: never trust client-declared size for quotas/manifests.
                let actual_size: i64 =
                    tx.query_row("SELECT raw_size FROM blobs WHERE hash = ?1", [&hash], |r| r.get(0))?;
                if size != actual_size {
                    return Err(AppError::bad_request(format!(
                        "declared size {size} for {path} does not match stored blob size {actual_size}"
                    )));
                }

                let cur = fetch_file_or_purged(tx, vault_id, &path)?;
                let cur_rev = cur.as_ref().map_or(0, |c| c.rev);
                if !base_rev_matches(cur.as_ref(), base_rev, true) {
                    out.conflicts.push(build_conflict(
                        tx,
                        vault_id,
                        path,
                        base_rev,
                        cur.as_ref(),
                        "revision mismatch".into(),
                    ));
                    continue;
                }

                let path_lower = case_fold_key(&path);
                if let Some(other) = check_case_collision(tx, vault_id, &path, &path_lower)? {
                    out.conflicts.push(build_conflict(
                        tx,
                        vault_id,
                        path,
                        base_rev,
                        cur.as_ref(),
                        format!("case-insensitive path collision with existing file '{other}'"),
                    ));
                    continue;
                }

                let old_live_size = cur.as_ref().filter(|c| !c.deleted).map_or(0, |c| c.size);
                let next_delta = delta_total + actual_size - old_live_size;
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
                    return Err(AppError::quota(info));
                }
                delta_total = next_delta;

                let next_rev = cur_rev + 1;
                latest_seq += 1;
                let old_live_pair = cur.as_ref().filter(|c| !c.deleted).map(|c| (c.rev, c.hash.as_str()));
                state_hash::apply_transition(&mut state_root, &path, old_live_pair, Some((next_rev, &hash)));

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
                    params![vault_id, path, path_lower, next_rev, hash, actual_size, mtime_ms, device_id, now, meta],
                )?;
                tx.execute(
                    "INSERT INTO changes (vault_id, seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, prev_path, op)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, ?11, ?12)",
                    params![
                        vault_id,
                        latest_seq,
                        path,
                        next_rev,
                        hash,
                        actual_size,
                        mtime_ms,
                        device_id,
                        now,
                        meta,
                        prev_path,
                        op_kind
                    ],
                )?;
                tx.execute(
                    "INSERT INTO revisions (vault_id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, prev_path)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9, ?10)",
                    params![vault_id, path, next_rev, hash, actual_size, mtime_ms, device_id, now, meta, prev_path],
                )?;
                tx.execute(
                    "UPDATE vault_blobs SET committed = 1 WHERE vault_id = ?1 AND hash = ?2 AND committed = 0",
                    params![vault_id, hash],
                )?;
                out.committed.push(CommittedFile { path, rev: next_rev, seq: latest_seq, deleted: false });
            }
            FlatOp::Delete { path, base_rev, op_kind } => {
                let cur = fetch_file_or_purged(tx, vault_id, &path)?;
                let cur_rev = cur.as_ref().map_or(0, |c| c.rev);
                if !base_rev_matches(cur.as_ref(), base_rev, false) {
                    out.conflicts.push(build_conflict(
                        tx,
                        vault_id,
                        path,
                        base_rev,
                        cur.as_ref(),
                        "revision mismatch".into(),
                    ));
                    continue;
                }
                if let Some(c) = cur.as_ref().filter(|c| !c.deleted) {
                    delta_total -= c.size;
                    state_hash::apply_transition(&mut state_root, &path, Some((c.rev, c.hash.as_str())), None);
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
                    "INSERT INTO changes (vault_id, seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, op)
                     VALUES (?1, ?2, ?3, ?4, '', 0, ?5, 1, ?6, ?5, ?7)",
                    params![vault_id, latest_seq, path, next_rev, now, device_id, op_kind],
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
    out.state_hash = state_hash::encode_root(&state_root);
    Ok(out)
}

/// Reconstruct a patched blob in memory from `base_hash` + `patch_b64` using `json_patch`
/// (RFC 6902, capped at 8 MiB base) or `zstd_dict`, verifying `sha256 == expected_hash` &
/// `len == expected_size`. Supports inline SQLite blobs and S3 hydration; does not write to disk.
async fn reconstruct_patch_blob(
    state: &AppState,
    vault_id: &str,
    base_hash: &str,
    expected_hash: &str,
    expected_size: i64,
    codec: &str,
    patch_b64: &str,
) -> AppResult<Vec<u8>> {
    let base_h = base_hash.trim().to_lowercase();
    if !is_valid_sha256(&base_h) {
        return Err(AppError::bad_request("invalid base_hash in patch op"));
    }
    let v_id = vault_id.to_string();
    let bh_c = base_h.clone();
    let store_c = state.blobs.clone();
    let avail = state.db.run_read(move |c| blob_available(c, &store_c, &v_id, &bh_c)).await?;
    if !avail {
        return Err(AppError::new(
            ErrorCode::BlobNotUploaded,
            format!("base blob {base_h} is not available in this vault"),
        ));
    }
    let patch_bytes = base64::engine::general_purpose::STANDARD
        .decode(patch_b64.trim())
        .map_err(|_| AppError::bad_request("invalid base64 in patch_b64"))?;
    let base_bytes = load_blob_bytes(state, &base_h).await?;
    let max_blob = state.blobs.max_blob_bytes();
    let codec_owned = codec.trim().to_ascii_lowercase();
    let expected_sz = expected_size;

    let reconstructed = tokio::task::spawn_blocking(move || -> AppResult<Vec<u8>> {
        match codec_owned.as_str() {
            "json_patch" => {
                if base_bytes.len() > MAX_JSON_PATCH_BASE_BYTES {
                    return Err(AppError::payload_too_large(format!(
                        "json_patch base blob exceeds {MAX_JSON_PATCH_BASE_BYTES} bytes"
                    )));
                }
                let mut doc: serde_json::Value = serde_json::from_slice(&base_bytes)
                    .map_err(|e| AppError::bad_request(format!("base blob is not valid JSON: {e}")))?;
                let patch_val: serde_json::Value = serde_json::from_slice(&patch_bytes)
                    .map_err(|e| AppError::bad_request(format!("patch_b64 is not valid JSON: {e}")))?;
                let ops =
                    patch_val.as_array().ok_or_else(|| AppError::bad_request("json_patch must be a JSON array"))?;
                baper_sync_proto::merge::apply_json_patch(&mut doc, ops).map_err(AppError::bad_request)?;
                Ok(serde_json::to_vec(&doc)?)
            }
            "zstd_dict" => {
                if expected_sz < 0 || expected_sz as u64 > max_blob {
                    return Err(AppError::payload_too_large("patched target exceeds max_blob_bytes"));
                }
                let mut decomp = zstd::bulk::Decompressor::with_dictionary(&base_bytes)
                    .map_err(|e| AppError::bad_request(format!("invalid zstd_dict base: {e}")))?;
                let cap = (expected_sz as usize).max(1);
                decomp
                    .decompress(&patch_bytes, cap)
                    .map_err(|e| AppError::bad_request(format!("zstd_dict decompression failed: {e}")))
            }
            other => {
                Err(AppError::bad_request(format!("unsupported patch codec '{other}' (use json_patch or zstd_dict)")))
            }
        }
    })
    .await??;

    if reconstructed.len() as i64 != expected_size {
        return Err(AppError::bad_request(format!(
            "patched size {} does not match declared size {expected_size}",
            reconstructed.len()
        )));
    }
    let actual_hash = sha256_hex(&reconstructed);
    if actual_hash != expected_hash {
        return Err(AppError::bad_request(format!(
            "patched sha256 mismatch: expected {expected_hash}, got {actual_hash}"
        )));
    }
    Ok(reconstructed)
}

/// `POST /v1/vaults/{id}/commit` — atomic batch commit with optimistic `base_rev` CAS.
/// With `?dry_run=true` it answers a [`CommitPreflightResponse`] read-only on the WAL reader pool.
pub async fn commit_changes(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Query(cq): Query<CommitQuery>,
    headers: HeaderMap,
    Json(req): Json<CommitRequest>,
) -> AppResult<Response> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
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

    let v_id = vault_id.clone();
    let u_id = auth.user_id.clone();
    let e2ee = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Editor)?;
            vault_is_e2ee(conn, &v_id)
        })
        .await?;

    let max_blob = state.config.max_blob_bytes as i64;
    let mut flat = Vec::with_capacity(req.ops.len());
    let mut pending_patches: HashMap<String, Vec<u8>> = HashMap::new();
    let mut in_flight_sizes: HashMap<String, i64> = HashMap::new();
    let mut patch_ram_total: i64 = 0;
    for op in req.ops {
        match op {
            CommitOp::Put { path, base_rev, hash, size, mtime_ms, meta } => {
                let path = validate_write_path(&path, e2ee)?;
                auth.check_scope(&vault_id, VaultRole::Editor, Some(&path))?;
                let meta = validate_meta(meta, &path)?;
                let hash = hash.trim().to_lowercase();
                if !is_valid_sha256(&hash) {
                    return Err(AppError::bad_request(format!("invalid sha256 for {path}")));
                }
                if size < 0 || size > max_blob {
                    return Err(AppError::payload_too_large(format!("invalid size for {path}")));
                }
                flat.push(FlatOp::Put { path, base_rev, hash, size, mtime_ms, meta, prev_path: None, op_kind: "put" });
            }
            CommitOp::Delete { path, base_rev } => {
                let path = normalize_path_for(&path, e2ee)?;
                auth.check_scope(&vault_id, VaultRole::Editor, Some(&path))?;
                flat.push(FlatOp::Delete { path, base_rev, op_kind: "delete" });
            }
            CommitOp::Rename { from_path, from_base_rev, to_path, to_base_rev, hash, size, mtime_ms, meta } => {
                let from_path = normalize_path_for(&from_path, e2ee)?;
                let to_path = validate_write_path(&to_path, e2ee)?;
                if from_path == to_path {
                    return Err(AppError::bad_request("rename from_path and to_path must differ"));
                }
                auth.check_scope(&vault_id, VaultRole::Editor, Some(&from_path))?;
                auth.check_scope(&vault_id, VaultRole::Editor, Some(&to_path))?;
                let meta = validate_meta(meta, &to_path)?;
                let hash = hash.trim().to_lowercase();
                if !is_valid_sha256(&hash) {
                    return Err(AppError::bad_request(format!("invalid sha256 for {to_path}")));
                }
                if size < 0 || size > max_blob {
                    return Err(AppError::payload_too_large(format!("invalid size for {to_path}")));
                }
                flat.push(FlatOp::Delete { path: from_path.clone(), base_rev: from_base_rev, op_kind: "rename" });
                flat.push(FlatOp::Put {
                    path: to_path,
                    base_rev: to_base_rev,
                    hash,
                    size,
                    mtime_ms,
                    meta,
                    prev_path: Some(from_path),
                    op_kind: "rename",
                });
            }
            CommitOp::Patch { path, base_rev, base_hash, hash, size, mtime_ms, codec, patch_b64, meta } => {
                if e2ee {
                    return Err(AppError::bad_request("server-side delta patch is disabled on E2EE vaults"));
                }
                let path = validate_write_path(&path, e2ee)?;
                auth.check_scope(&vault_id, VaultRole::Editor, Some(&path))?;
                let meta = validate_meta(meta, &path)?;
                let hash = hash.trim().to_lowercase();
                if !is_valid_sha256(&hash) {
                    return Err(AppError::bad_request(format!("invalid sha256 for {path}")));
                }
                if size < 0 || size > max_blob {
                    return Err(AppError::payload_too_large(format!("invalid size for {path}")));
                }
                patch_ram_total = patch_ram_total.saturating_add(size);
                if patch_ram_total > MAX_COMMIT_PATCH_TOTAL_BYTES {
                    return Err(AppError::payload_too_large(format!(
                        "total patched bytes in one commit exceeds {MAX_COMMIT_PATCH_TOTAL_BYTES} bytes; split into smaller commits"
                    )));
                }
                let reconstructed =
                    reconstruct_patch_blob(&state, &vault_id, &base_hash, &hash, size, &codec, &patch_b64).await?;
                in_flight_sizes.insert(hash.clone(), size);
                pending_patches.entry(hash.clone()).or_insert(reconstructed);
                flat.push(FlatOp::Put {
                    path,
                    base_rev,
                    hash,
                    size,
                    mtime_ms,
                    meta,
                    prev_path: None,
                    op_kind: "patch",
                });
            }
        }
    }

    let now = now_ms();
    let blobs_store = state.blobs.clone();
    let device_id = auth.device_id.clone();

    if cq.dry_run {
        // Purely read-only on WAL reader pool: zero writer-lock contention and zero disk writes.
        let resp = state
            .db
            .run_read(move |conn| {
                verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Editor)?;
                preflight_ops_readonly(conn, &blobs_store, &vault_id, &flat, &in_flight_sizes)
            })
            .await?;
        return Ok(Json(resp).into_response());
    }

    // Before writing any patched blobs to disk, verify CAS `base_rev`, quotas, and pending upload
    // quota so a conflicting or over-quota patch commit never writes stray blobs.
    let mut patched_disk_blobs: Vec<crate::blobs::StoredBlob> = Vec::new();
    let mut patched_inline_blobs: Vec<(String, Vec<u8>)> = Vec::new();
    if !pending_patches.is_empty() {
        let total_patch_bytes: i64 = pending_patches.values().map(|v| v.len() as i64).sum();
        let pending_limit = state.config.max_pending_blob_bytes;
        let v_pre = vault_id.clone();
        let u_pre = auth.user_id.clone();
        let store_pre = state.blobs.clone();
        // Move `flat` into precheck and return it back to avoid cloning `FlatOp`.
        let (pre, flat_back) = state
            .db
            .run_read(move |conn| {
                verify_vault_role(conn, &v_pre, &u_pre, VaultRole::Editor)?;
                check_pending_upload_quota(conn, &v_pre, total_patch_bytes, pending_limit)?;
                let pre = preflight_ops_readonly(conn, &store_pre, &v_pre, &flat, &in_flight_sizes)?;
                Ok((pre, flat))
            })
            .await?;
        flat = flat_back;
        if !pre.conflicts.is_empty() {
            return Err(AppError::sync_conflict(pre.conflicts));
        }
        if let Some(q) = pre.quota {
            return Err(AppError::quota(q));
        }
        let inline_limit = state.config.inline_blob_max_bytes;
        for (h, bytes) in pending_patches {
            if inline_limit > 0 && (bytes.len() as u64) <= inline_limit {
                patched_inline_blobs.push((h, bytes));
            } else {
                let stored = state.blobs.put_bytes(&h, bytes::Bytes::from(bytes)).await?;
                patched_disk_blobs.push(stored);
            }
        }
    }

    enum CommitOutcome {
        Committed(CommitResponse, Vec<String>),
        Replayed(Response),
    }

    let s3_targets: Vec<(String, i64)> = patched_disk_blobs.iter().map(|b| (b.hash.clone(), b.raw_size)).collect();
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
            for rec in &patched_disk_blobs {
                record_blob(&tx, &blobs_store, &vault_id, rec, now)?;
            }
            for (h, raw) in &patched_inline_blobs {
                record_inline_blob(&tx, &blobs_store, &vault_id, h, raw, now)?;
            }
            let applied = apply_ops(&tx, &blobs_store, &vault_id, &device_id, flat, now)?;
            if !applied.conflicts.is_empty() {
                return Err(AppError::sync_conflict(applied.conflicts));
            }
            tx.execute(
                "UPDATE vaults SET latest_seq = ?1, state_hash = ?2, updated_at = ?3 WHERE id = ?4",
                params![applied.latest_seq, applied.state_hash, now, vault_id],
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

    for (h, sz) in s3_targets {
        maybe_replicate_to_s3(&state, h, sz);
    }

    let ev = WsEvent::VaultChanged {
        vault_id: resp.vault_id.clone(),
        seq: resp.latest_seq,
        origin_device_id: Some(auth.device_id),
    };
    for uid in notify_users {
        state.ws.publish(&uid, ev.clone());
    }
    let changed_paths: Vec<String> = resp.committed.iter().map(|c| c.path.clone()).collect();
    crate::webhooks::dispatch_vault_webhooks(
        state.db.clone(),
        state.secret_keys.clone(),
        resp.vault_id.clone(),
        "commit",
        resp.latest_seq,
        changed_paths,
    );

    Ok(Json(resp).into_response())
}
