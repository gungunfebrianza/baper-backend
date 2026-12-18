//! Idempotency-Key support for mutating HTTP endpoints (`POST /v1/vaults`,
//! `POST /v1/vaults/{id}/commit`, `POST /v1/vaults/{id}/uploads`).
//!
//! When a client sends `Idempotency-Key: <token>`, the server hashes the request payload
//! and stores the JSON response in `idempotency_keys` (inside the same SQLite transaction
//! when possible). Retrying with the same key and payload replays the original response
//! with `Idempotency-Replayed: true`; reusing the key with a different payload returns
//! `409 idempotency_conflict`.

use crate::db::{now_ms, Db};
use crate::error::{AppError, AppResult, ErrorCode};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use baper_sync_proto::{sha256_hex, IDEMPOTENCY_KEY_HEADER, IDEMPOTENCY_REPLAYED_HEADER};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

/// Keys expire after 24 hours (pruned by GC and ignored on lookup once expired).
pub const IDEMPOTENCY_TTL_MS: i64 = 24 * 3600 * 1000;
const MAX_KEY_LEN: usize = 128;

/// Validated client idempotency key alongside the SHA-256 of the request payload.
#[derive(Debug, Clone)]
pub struct IdempotencyCheck {
    pub key: String,
    pub request_hash: String,
}

/// Extract and validate the optional `Idempotency-Key` header and hash `payload`.
pub fn prepare<T: Serialize>(headers: &HeaderMap, payload: &T) -> AppResult<Option<IdempotencyCheck>> {
    let Some(raw) = headers.get(IDEMPOTENCY_KEY_HEADER) else {
        return Ok(None);
    };
    let key = raw
        .to_str()
        .map(str::trim)
        .map_err(|_| AppError::bad_request("Idempotency-Key must be valid ASCII"))?;
    if key.is_empty() || key.len() > MAX_KEY_LEN || !key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(AppError::bad_request(format!(
            "Idempotency-Key must be 1..={MAX_KEY_LEN} printable ASCII characters without spaces"
        )));
    }
    let bytes = serde_json::to_vec(payload)?;
    Ok(Some(IdempotencyCheck { key: key.to_string(), request_hash: sha256_hex(&bytes) }))
}

fn build_replay(status_i64: i64, json_body: String) -> Response {
    let status = StatusCode::from_u16(status_i64 as u16).unwrap_or(StatusCode::OK);
    let mut resp = (status, [(CONTENT_TYPE, "application/json")], json_body).into_response();
    resp.headers_mut().insert(HeaderName::from_static(IDEMPOTENCY_REPLAYED_HEADER), HeaderValue::from_static("true"));
    resp
}

/// Authoritative idempotency lookup inside an active SQLite transaction (eliminates TOCTOU
/// races when two identical retries arrive concurrently).
pub fn lookup_in_tx(
    conn: &Connection,
    user_id: &str,
    scope: &str,
    check: &IdempotencyCheck,
    now: i64,
) -> AppResult<Option<Response>> {
    let cutoff = now - IDEMPOTENCY_TTL_MS;
    let row: Option<(String, i64, String)> = conn
        .query_row(
            "SELECT request_hash, status, response_json
             FROM idempotency_keys
             WHERE user_id = ?1 AND scope = ?2 AND key = ?3 AND created_at >= ?4",
            params![user_id, scope, &check.key, cutoff],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    let Some((stored_hash, status_i64, json_body)) = row else {
        return Ok(None);
    };
    if stored_hash != check.request_hash {
        return Err(AppError::new(
            ErrorCode::IdempotencyConflict,
            "Idempotency-Key was already used with a different request payload",
        ));
    }
    Ok(Some(build_replay(status_i64, json_body)))
}

/// Fast read-pool pre-check for `(user_id, scope, check.key)`. Mutating handlers must also
/// call [`lookup_in_tx`] inside their `IMMEDIATE` writer transaction to stay race-free.
pub async fn lookup(db: &Db, user_id: &str, scope: &str, check: &IdempotencyCheck) -> AppResult<Option<Response>> {
    let uid = user_id.to_string();
    let sc = scope.to_string();
    let check_c = check.clone();
    let now = now_ms();
    db.run_read(move |conn| lookup_in_tx(conn, &uid, &sc, &check_c, now)).await
}

/// Persist the response for `(user_id, scope, check.key)` inside an active SQLite transaction
/// (atomic with the mutation).
pub fn save_in_tx<T: Serialize>(
    conn: &Connection,
    user_id: &str,
    scope: &str,
    check: &IdempotencyCheck,
    status: StatusCode,
    body: &T,
    now: i64,
) -> AppResult<()> {
    let json = serde_json::to_string(body)?;
    conn.execute(
        "INSERT OR REPLACE INTO idempotency_keys
         (user_id, scope, key, request_hash, status, response_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![user_id, scope, &check.key, &check.request_hash, i64::from(status.as_u16()), json, now],
    )?;
    Ok(())
}

/// Persist the response on the writer connection when the mutation cannot share a transaction
/// (e.g. after creating an upload file on disk).
pub async fn save<T: Serialize>(
    db: &Db,
    user_id: &str,
    scope: &str,
    check: &IdempotencyCheck,
    status: StatusCode,
    body: &T,
) -> AppResult<()> {
    let json = serde_json::to_string(body)?;
    let uid = user_id.to_string();
    let sc = scope.to_string();
    let key = check.key.clone();
    let req_hash = check.request_hash.clone();
    let code = i64::from(status.as_u16());
    let now = now_ms();
    db.run(move |conn| {
        conn.execute(
            "INSERT OR REPLACE INTO idempotency_keys
             (user_id, scope, key, request_hash, status, response_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![uid, sc, key, req_hash, code, json, now],
        )?;
        Ok(())
    })
    .await
}

/// Remove expired idempotency rows (called during GC).
pub fn prune_expired(conn: &Connection, now: i64) -> AppResult<usize> {
    let cutoff = now - IDEMPOTENCY_TTL_MS;
    Ok(conn.execute("DELETE FROM idempotency_keys WHERE created_at < ?1", [cutoff])?)
}
