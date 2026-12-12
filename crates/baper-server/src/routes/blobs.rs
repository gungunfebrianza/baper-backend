use crate::auth::{verify_vault_role, AuthContext};
use crate::blobs::{BlobStore, StoredBlob};
use crate::db::now_ms;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baper_sync_proto::{is_valid_sha256, BlobUploadResponse, MissingBlobsRequest, MissingBlobsResponse, VaultRole};
use rusqlite::{params, Connection};
use std::collections::HashSet;

const MAX_MISSING_CHECK_BATCH: usize = 5_000;

/// Whether blob `hash` is visible to `vault_id` (referenced by the vault or uploaded to
/// it) and its metadata row exists. Storage is shared, visibility is per vault.
pub(crate) fn blob_visible(conn: &Connection, vault_id: &str, hash: &str) -> AppResult<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM vault_blobs vb JOIN blobs b ON b.hash = vb.hash
            WHERE vb.vault_id = ?1 AND vb.hash = ?2
         )",
        params![vault_id, hash],
        |r| r.get(0),
    )?)
}

/// Record a stored blob's metadata and make it visible to `vault_id`. Re-uploads refresh
/// `created_at` so garbage collection's grace window restarts.
pub(crate) fn record_blob(conn: &Connection, vault_id: &str, stored: &StoredBlob, now: i64) -> AppResult<()> {
    conn.execute(
        "INSERT INTO blobs (hash, raw_size, stored_size, compressed, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(hash) DO UPDATE SET created_at = MAX(blobs.created_at, excluded.created_at)",
        params![stored.hash, stored.raw_size, stored.stored_size, stored.compressed as i64, now],
    )?;
    conn.execute(
        "INSERT INTO vault_blobs (vault_id, hash, created_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(vault_id, hash) DO UPDATE SET created_at = excluded.created_at",
        params![vault_id, stored.hash, now],
    )?;
    Ok(())
}

/// Visible to the vault and present on disk.
pub(crate) fn blob_available(conn: &Connection, store: &BlobStore, vault_id: &str, hash: &str) -> AppResult<bool> {
    Ok(blob_visible(conn, vault_id, hash)? && store.exists(hash))
}

/// `POST /v1/vaults/{id}/blobs/missing` — return which SHA-256 blobs this vault cannot use yet.
/// A blob stored for another vault is reported missing until it is uploaded to this one.
pub async fn check_missing_blobs(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Json(req): Json<MissingBlobsRequest>,
) -> AppResult<Json<MissingBlobsResponse>> {
    if req.hashes.len() > MAX_MISSING_CHECK_BATCH {
        return Err(AppError::BadRequest(format!("too many hashes in one batch (max {MAX_MISSING_CHECK_BATCH})")));
    }
    let mut unique = Vec::with_capacity(req.hashes.len());
    let mut seen = HashSet::new();
    for h in req.hashes {
        let low = h.trim().to_lowercase();
        if !is_valid_sha256(&low) {
            return Err(AppError::BadRequest(format!("invalid sha256 hash: {h}")));
        }
        if seen.insert(low.clone()) {
            unique.push(low);
        }
    }

    let blobs_store = state.blobs.clone();
    let missing = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Editor)?;
            let mut stmt = conn.prepare(
                "SELECT 1 FROM vault_blobs vb JOIN blobs b ON b.hash = vb.hash
                 WHERE vb.vault_id = ?1 AND vb.hash = ?2",
            )?;
            let mut out = Vec::new();
            for h in unique {
                let visible = stmt.exists(params![&vault_id, &h])?;
                if !visible || !blobs_store.exists(&h) {
                    out.push(h);
                }
            }
            Ok(out)
        })
        .await?;

    Ok(Json(MissingBlobsResponse { missing }))
}

/// `PUT /v1/vaults/{id}/blobs/{hash}` — stream upload into CAS store, verify SHA-256,
/// record metadata and make the blob visible to the vault.
pub async fn upload_blob(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((vault_id, hash)): Path<(String, String)>,
    body: Body,
) -> AppResult<Json<BlobUploadResponse>> {
    let hash = hash.trim().to_lowercase();
    if !is_valid_sha256(&hash) {
        return Err(AppError::BadRequest("invalid sha256 hash".into()));
    }
    // Verify caller may write to the vault before accepting upload bytes.
    let v_id = vault_id.clone();
    let u_id = auth.user_id.clone();
    state.db.run_read(move |conn| verify_vault_role(conn, &v_id, &u_id, VaultRole::Editor).map(|_| ())).await?;

    let stored = state.blobs.put_stream(&hash, body.into_data_stream()).await?;
    let now = now_ms();
    let rec = stored.clone();
    state.db.run(move |conn| record_blob(conn, &vault_id, &rec, now)).await?;

    Ok(Json(BlobUploadResponse {
        hash: stored.hash,
        raw_size: stored.raw_size,
        stored_size: stored.stored_size,
        deduplicated: stored.deduplicated,
    }))
}

/// `GET /v1/vaults/{id}/blobs/{hash}` — stream original blob bytes with immutable ETag caching.
/// 404 unless the blob is visible to the vault.
pub async fn download_blob(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((vault_id, hash)): Path<(String, String)>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let hash = hash.trim().to_lowercase();
    if !is_valid_sha256(&hash) {
        return Err(AppError::BadRequest("invalid sha256 hash".into()));
    }
    let v_id = vault_id.clone();
    let u_id = auth.user_id.clone();
    let h_check = hash.clone();
    let visible = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Viewer)?;
            blob_visible(conn, &v_id, &h_check)
        })
        .await?;
    if !visible {
        return Err(AppError::NotFound(format!("blob {hash} not found")));
    }

    let etag = format!("\"{hash}\"");
    if let Some(inm) = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        if inm.trim() == etag || inm.trim() == hash {
            return Ok(StatusCode::NOT_MODIFIED.into_response());
        }
    }

    let stream = state.blobs.open_decompressed_stream(&hash).await?;
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(val) = HeaderValue::from_str(&etag) {
        h.insert(ETAG, val);
    }
    h.insert(CACHE_CONTROL, HeaderValue::from_static("private, max-age=31536000, immutable"));
    Ok(resp)
}
