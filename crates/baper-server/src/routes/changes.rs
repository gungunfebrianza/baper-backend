use crate::auth::{verify_vault_role, AuthContext};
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
}

fn default_limit() -> i64 {
    500
}

/// `HEAD /v1/vaults/{id}/seq` — ultra-cheap check of current vault sequence number (`X-Vault-Seq`, `ETag`, `304`).
pub async fn head_seq(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let latest_seq = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let seq: i64 = conn.query_row("SELECT latest_seq FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;
            Ok(seq)
        })
        .await
        .context("head_seq: load latest seq")?;

    let etag = format!("\"seq-{latest_seq}\"");
    if headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()).is_some_and(|m| m.trim() == etag) {
        return Ok(StatusCode::NOT_MODIFIED.into_response());
    }

    let mut resp = StatusCode::OK.into_response();
    if let Ok(v) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert(ETAG, v);
    }
    if let Ok(v) = HeaderValue::from_str(&latest_seq.to_string()) {
        resp.headers_mut().insert(HeaderName::from_static("x-vault-seq"), v);
    }
    Ok(resp)
}

/// `GET /v1/vaults/{id}/changes?since=N&limit=M` — monotonic cursor-based delta feed (supports ETag/304).
pub async fn list_changes(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Query(q): Query<ChangesQuery>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let since = q.since.max(0);
    let limit = q.limit.clamp(1, 2000);

    let resp = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let latest_seq: i64 =
                conn.query_row("SELECT latest_seq FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;

            let mut stmt = conn.prepare(
                "SELECT seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta
                 FROM changes
                 WHERE vault_id = ?1 AND seq > ?2
                 ORDER BY seq ASC
                 LIMIT ?3",
            )?;
            let mut rows = stmt
                .query_map(params![&vault_id, since, limit + 1], |r| {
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
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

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
