use crate::auth::{sql_prefix_bounds, verify_vault_role, ScopedAuth};
use crate::error::{AppResult, ResultExt};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::header::{ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baper_sync_proto::{ChangeEntry, ChangesResponse, VaultRole};
use rusqlite::params;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct ChangesQuery {
    #[serde(default)]
    pub since: i64,
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Optional path prefix for sparse/selective sync (`feature: sparse_sync`).
    pub prefix: Option<String>,
}

fn default_limit() -> i64 {
    500
}

/// `HEAD /v1/vaults/{id}/seq` — ultra-cheap check of current vault sequence number and
/// rolling cryptographic state root (`X-Vault-Seq`, `X-Vault-State-Hash`, `ETag`, `304`).
pub async fn head_seq(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
) -> AppResult<Response> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    let (latest_seq, state_hash) = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let row: (i64, String) =
                conn.query_row("SELECT latest_seq, state_hash FROM vaults WHERE id = ?1", [&vault_id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            Ok(row)
        })
        .await
        .context("head_seq: load latest seq")?;

    let etag = format!("\"seq-{latest_seq}\"");
    if headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()).is_some_and(|m| m.trim() == etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        if !state_hash.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&state_hash) {
                resp.headers_mut().insert(HeaderName::from_static("x-vault-state-hash"), v);
            }
        }
        return Ok(resp);
    }

    let mut resp = StatusCode::OK.into_response();
    if let Ok(v) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert(ETAG, v);
    }
    if let Ok(v) = HeaderValue::from_str(&latest_seq.to_string()) {
        resp.headers_mut().insert(HeaderName::from_static("x-vault-seq"), v);
    }
    if !state_hash.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&state_hash) {
            resp.headers_mut().insert(HeaderName::from_static("x-vault-state-hash"), v);
        }
    }
    Ok(resp)
}

/// `GET /v1/vaults/{id}/changes?since=N&limit=M&prefix=...` — monotonic cursor-based delta feed.
pub async fn list_changes(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Query(q): Query<ChangesQuery>,
    headers: HeaderMap,
) -> AppResult<Response> {
    auth.check_scope(&vault_id, VaultRole::Viewer, q.prefix.as_deref())?;
    let since = q.since.max(0);
    let limit = q.limit.clamp(1, 2000);
    let prefix = q.prefix.map(|p| p.trim().trim_start_matches('/').to_string()).filter(|p| !p.is_empty());
    let scope_prefix = auth.path_prefix_restriction().map(str::to_string);

    let resp = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let latest_seq: i64 =
                conn.query_row("SELECT latest_seq FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;

            let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ChangeEntry> {
                Ok(ChangeEntry {
                    seq: r.get(0)?,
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
                    op: r.get(11)?,
                })
            };

            let mut rows = if let Some(ref sp) = scope_prefix {
                let (exact, dir) = sql_prefix_bounds(sp);
                if let Some(ref pref) = prefix {
                    let pref_like =
                        format!("{}%", pref.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
                    let mut stmt = conn.prepare_cached(
                        "SELECT seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, prev_path, op
                         FROM changes
                         WHERE vault_id = ?1 AND seq > ?2
                           AND (path = ?3 OR substr(path, 1, length(?4)) = ?4)
                           AND path LIKE ?5 ESCAPE '\\'
                         ORDER BY seq ASC
                         LIMIT ?6",
                    )?;
                    let rows = stmt
                        .query_map(params![&vault_id, since, exact, dir, pref_like, limit + 1], map_row)?
                        .collect::<Result<Vec<_>, _>>()?;
                    rows
                } else {
                    let mut stmt = conn.prepare_cached(
                        "SELECT seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, prev_path, op
                         FROM changes
                         WHERE vault_id = ?1 AND seq > ?2 AND (path = ?3 OR substr(path, 1, length(?4)) = ?4)
                         ORDER BY seq ASC
                         LIMIT ?5",
                    )?;
                    let rows = stmt
                        .query_map(params![&vault_id, since, exact, dir, limit + 1], map_row)?
                        .collect::<Result<Vec<_>, _>>()?;
                    rows
                }
            } else if let Some(ref pref) = prefix {
                let like = format!("{}%", pref.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
                let mut stmt = conn.prepare_cached(
                    "SELECT seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, prev_path, op
                     FROM changes
                     WHERE vault_id = ?1 AND seq > ?2 AND path LIKE ?3 ESCAPE '\\'
                     ORDER BY seq ASC
                     LIMIT ?4",
                )?;
                let rows = stmt
                    .query_map(params![&vault_id, since, like, limit + 1], map_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            } else {
                let mut stmt = conn.prepare_cached(
                    "SELECT seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, prev_path, op
                     FROM changes
                     WHERE vault_id = ?1 AND seq > ?2
                     ORDER BY seq ASC
                     LIMIT ?3",
                )?;
                let rows = stmt
                    .query_map(params![&vault_id, since, limit + 1], map_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };

            let has_more = rows.len() as i64 > limit;
            if has_more {
                rows.truncate(limit as usize);
            }

            Ok(ChangesResponse { vault_id, since, latest_seq, has_more, changes: rows })
        })
        .await
        .context("list_changes: query changes")?;

    let etag = format!("\"seq-{}\"", resp.latest_seq);
    if resp.changes.is_empty()
        && headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()).is_some_and(|m| m.trim() == etag)
    {
        return Ok(StatusCode::NOT_MODIFIED.into_response());
    }

    let mut out = Json(resp).into_response();
    if let Ok(v) = HeaderValue::from_str(&etag) {
        out.headers_mut().insert(ETAG, v);
    }
    Ok(out)
}
