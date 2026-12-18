use crate::auth::{verify_vault_role, AuthContext};
use crate::blobs::{BlobStore, StoredBlob};
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ErrorCode, QuotaInfo, ResultExt};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, IF_NONE_MATCH, IF_RANGE, RANGE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baper_sync_proto::{is_valid_sha256, BlobUploadResponse, MissingBlobsRequest, MissingBlobsResponse, VaultRole};
use rusqlite::{params, Connection, OptionalExtension};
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

/// 503 `retry_upload`: the blob file vanished (garbage collection removed it) between the
/// upload and its bookkeeping; uploading again stores it afresh.
pub(crate) fn retry_upload_error(hash: &str) -> AppError {
    AppError::new(
        ErrorCode::RetryUpload,
        format!("blob {hash} was removed while it was being uploaded; upload it again"),
    )
    .retry_after(1)
}

/// Record a stored blob's metadata and make it visible to `vault_id`. Re-uploads refresh
/// `created_at` so garbage collection's grace window restarts.
///
/// Must run inside an IMMEDIATE transaction on the writer: garbage collection (in this
/// process or a CLI `gc` in another one) deletes blob files only while it holds SQLite's
/// write lock, before committing. Checking the file under that lock (after `put_stream`,
/// which may have taken the deduplicated shortcut on a file GC was about to remove) means
/// a recorded blob can never point at a deleted file.
pub(crate) fn record_blob(
    conn: &Connection,
    store: &BlobStore,
    vault_id: &str,
    stored: &StoredBlob,
    now: i64,
) -> AppResult<()> {
    if !store.exists(&stored.hash) {
        return Err(retry_upload_error(&stored.hash));
    }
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
        return Err(AppError::bad_request(format!("too many hashes in one batch (max {MAX_MISSING_CHECK_BATCH})")));
    }
    let mut unique = Vec::with_capacity(req.hashes.len());
    let mut seen = HashSet::new();
    for h in req.hashes {
        let low = h.trim().to_lowercase();
        if !is_valid_sha256(&low) {
            return Err(AppError::bad_request(format!("invalid sha256 hash: {h}")));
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

/// Enforce `max_pending_blob_bytes` (active partial uploads + uncommitted vault blobs)
/// before writing new blob data to disk so an over-quota/misbehaving client cannot exhaust
/// disk space during the GC grace window. Returns the current pending byte count so
/// streaming uploads can also enforce the ceiling when `Content-Length` is omitted.
pub(crate) fn check_pending_upload_quota(
    conn: &Connection,
    vault_id: &str,
    incoming_bytes: i64,
    limit: u64,
) -> AppResult<i64> {
    if limit == 0 {
        return Ok(0);
    }
    let active_uploads: i64 =
        conn.query_row("SELECT COALESCE(SUM(size), 0) FROM uploads WHERE vault_id = ?1", [vault_id], |r| r.get(0))?;
    // Uses partial index `idx_vault_blobs_uncommitted` (O(uncommitted) instead of O(all blobs)).
    let uncommitted_blobs: i64 = conn.query_row(
        "SELECT COALESCE(SUM(b.raw_size), 0)
         FROM vault_blobs vb
         JOIN blobs b ON b.hash = vb.hash
         WHERE vb.vault_id = ?1 AND vb.committed = 0",
        [vault_id],
        |r| r.get(0),
    )?;
    let used = active_uploads.saturating_add(uncommitted_blobs);
    let needed = incoming_bytes.max(0);
    if used.saturating_add(needed) > limit as i64 {
        return Err(AppError::quota(QuotaInfo {
            scope: "pending_uploads".into(),
            quota_bytes: limit as i64,
            used_bytes: used,
            needed_bytes: needed,
        }));
    }
    Ok(used)
}

/// `PUT /v1/vaults/{id}/blobs/{hash}` — stream upload into CAS store, verify SHA-256,
/// record metadata and make the blob visible to the vault.
pub async fn upload_blob(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((vault_id, hash)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AppResult<Json<BlobUploadResponse>> {
    let hash = hash.trim().to_lowercase();
    if !is_valid_sha256(&hash) {
        return Err(AppError::bad_request("invalid sha256 hash"));
    }
    let declared_len: i64 = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(0);
    // Verify caller may write and compute pending-upload headroom before accepting bytes.
    let v_id = vault_id.clone();
    let u_id = auth.user_id.clone();
    let h_c = hash.clone();
    let store_c = state.blobs.clone();
    let pending_limit = state.config.max_pending_blob_bytes;
    let pending_quota: Option<(i64, i64)> = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Editor)?;
            if blob_available(conn, &store_c, &v_id, &h_c)? || pending_limit == 0 {
                return Ok(None);
            }
            let used = check_pending_upload_quota(conn, &v_id, declared_len, pending_limit)?;
            Ok(Some((used, pending_limit as i64)))
        })
        .await
        .context("upload_blob: precheck")?;

    let stored = state.blobs.put_stream_with_pending_quota(&hash, body.into_data_stream(), pending_quota).await?;
    let now = now_ms();
    let rec = stored.clone();
    let store = state.blobs.clone();
    state
        .db
        .run(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            record_blob(&tx, &store, &vault_id, &rec, now)?;
            tx.commit()?;
            Ok(())
        })
        .await
        .context("upload_blob: record blob")?;

    Ok(Json(BlobUploadResponse {
        hash: stored.hash,
        raw_size: stored.raw_size,
        stored_size: stored.stored_size,
        deduplicated: stored.deduplicated,
    }))
}

/// A parsed single `Range: bytes=...` request against a blob of `size` bytes.
#[derive(Debug, PartialEq, Eq)]
enum RangeReq {
    /// No (usable) range: send the whole blob with 200.
    Full,
    /// Inclusive byte range `start..=end`: send 206.
    Part { start: u64, end: u64 },
    /// Syntactically valid but outside the blob: 416.
    Unsatisfiable,
}

/// Parse a `Range` header value. Multiple ranges and other units fall back to [`RangeReq::Full`]
/// (allowed by RFC 9110), as does anything malformed.
fn parse_range(value: &str, size: u64) -> RangeReq {
    let Some(spec) = value.trim().strip_prefix("bytes=") else { return RangeReq::Full };
    if spec.contains(',') {
        return RangeReq::Full;
    }
    let Some((a, b)) = spec.trim().split_once('-') else { return RangeReq::Full };
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() {
        // Suffix range: the last `b` bytes.
        let Ok(n) = b.parse::<u64>() else { return RangeReq::Full };
        if n == 0 || size == 0 {
            return RangeReq::Unsatisfiable;
        }
        let n = n.min(size);
        return RangeReq::Part { start: size - n, end: size - 1 };
    }
    let Ok(start) = a.parse::<u64>() else { return RangeReq::Full };
    let end = if b.is_empty() {
        size.saturating_sub(1)
    } else {
        match b.parse::<u64>() {
            Ok(e) if e >= start => e.min(size.saturating_sub(1)),
            _ => return RangeReq::Full,
        }
    };
    if start >= size {
        return RangeReq::Unsatisfiable;
    }
    RangeReq::Part { start, end }
}

/// `GET /v1/vaults/{id}/blobs/{hash}` — stream original blob bytes with immutable ETag caching.
/// 404 unless the blob is visible to the vault. Sends `Content-Length` and
/// `Accept-Ranges: bytes`; a single `Range` gets `206` (resumable downloads, progress bars,
/// PDF viewers fetching pages on demand), honouring `If-Range`.
pub async fn download_blob(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((vault_id, hash)): Path<(String, String)>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let hash = hash.trim().to_lowercase();
    if !is_valid_sha256(&hash) {
        return Err(AppError::bad_request("invalid sha256 hash"));
    }
    let v_id = vault_id.clone();
    let u_id = auth.user_id.clone();
    let h_check = hash.clone();
    let raw_size: Option<i64> = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Viewer)?;
            Ok(conn
                .query_row(
                    "SELECT b.raw_size FROM vault_blobs vb JOIN blobs b ON b.hash = vb.hash
                     WHERE vb.vault_id = ?1 AND vb.hash = ?2",
                    params![v_id, h_check],
                    |r| r.get(0),
                )
                .optional()?)
        })
        .await?;
    let Some(raw_size) = raw_size else {
        return Err(AppError::not_found(format!("blob {hash} not found")));
    };
    let size = raw_size.max(0) as u64;

    let etag = format!("\"{hash}\"");
    if let Some(inm) = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        if inm.trim() == etag || inm.trim() == hash {
            return Ok(StatusCode::NOT_MODIFIED.into_response());
        }
    }

    // `If-Range` with anything but our (strong, immutable) ETag means "send it all".
    let if_range_ok =
        headers.get(IF_RANGE).and_then(|v| v.to_str().ok()).is_none_or(|v| v.trim() == etag || v.trim() == hash);
    let range = match headers.get(RANGE).and_then(|v| v.to_str().ok()) {
        Some(v) if if_range_ok => parse_range(v, size),
        _ => RangeReq::Full,
    };

    let (status, start, len) = match range {
        RangeReq::Full => (StatusCode::OK, 0, size),
        RangeReq::Part { start, end } => (StatusCode::PARTIAL_CONTENT, start, end - start + 1),
        RangeReq::Unsatisfiable => {
            let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{size}")) {
                resp.headers_mut().insert(CONTENT_RANGE, v);
            }
            return Ok(resp);
        }
    };

    let stream = state.blobs.open_range_stream(&hash, start, Some(len)).await?;
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(CONTENT_LENGTH, HeaderValue::from(len));
    h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if status == StatusCode::PARTIAL_CONTENT {
        if let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{}/{size}", start + len - 1)) {
            h.insert(CONTENT_RANGE, v);
        }
    }
    if let Ok(val) = HeaderValue::from_str(&etag) {
        h.insert(ETAG, val);
    }
    h.insert(CACHE_CONTROL, HeaderValue::from_static("private, max-age=31536000, immutable"));
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::{blob_available, parse_range, record_blob, RangeReq};
    use crate::blobs::BlobStore;
    use crate::db::Db;
    use crate::error::ErrorCode;
    use baper_sync_proto::sha256_hex;

    /// The GC/upload race, replayed step by step: an upload takes the deduplicated
    /// shortcut on a file GC then deletes; recording it must fail (client re-uploads)
    /// instead of creating a row that points at nothing.
    #[tokio::test]
    async fn recording_a_blob_whose_file_gc_removed_asks_for_a_retry() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("baper.db")).unwrap();
        let store = BlobStore::open(&dir.path().join("blobs"), 1 << 20, 3).unwrap();
        db.with_conn(|c| {
            c.execute_batch(
                "INSERT INTO users (id, email, password_hash, created_at, updated_at) VALUES ('u', 'u@x', 'h', 0, 0);
                 INSERT INTO vaults (id, user_id, name, created_at, updated_at) VALUES ('v', 'u', 'V', 0, 0);",
            )?;
            Ok(())
        })
        .unwrap();
        let data = b"orphan that is about to be collected".to_vec();
        let h = sha256_hex(&data);
        let first = store.put_bytes(&h, bytes::Bytes::from(data.clone())).await.unwrap();
        db.with_conn(|c| record_blob(c, &store, "v", &first, 0)).unwrap(); // autocommit is fine single-threaded

        // Upload of the same bytes: file exists, so only hashed (deduplicated)...
        let again = store.put_bytes(&h, bytes::Bytes::from(data)).await.unwrap();
        assert!(again.deduplicated);
        // ...GC removes the unreferenced blob before the upload records it...
        let rep = crate::gc::run_gc(&db, &store, 0, false).unwrap();
        assert_eq!(rep.pruned_blobs, 1);
        // ...so recording fails with a retryable error, and the blob stays unusable.
        let err = db.with_conn(|c| record_blob(c, &store, "v", &again, 1)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::RetryUpload);
        assert!(!db.with_conn(|c| blob_available(c, &store, "v", &h)).unwrap());
    }

    #[test]
    fn parses_single_byte_ranges() {
        assert_eq!(parse_range("bytes=0-99", 1000), RangeReq::Part { start: 0, end: 99 });
        assert_eq!(parse_range("bytes=900-", 1000), RangeReq::Part { start: 900, end: 999 });
        assert_eq!(parse_range("bytes=-100", 1000), RangeReq::Part { start: 900, end: 999 });
        assert_eq!(parse_range("bytes=-5000", 1000), RangeReq::Part { start: 0, end: 999 });
        assert_eq!(parse_range("bytes=990-5000", 1000), RangeReq::Part { start: 990, end: 999 });
        assert_eq!(parse_range("bytes=1000-", 1000), RangeReq::Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 1000), RangeReq::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-", 0), RangeReq::Unsatisfiable);
        // Multi-range, other units and garbage are served whole.
        assert_eq!(parse_range("bytes=0-1,5-6", 1000), RangeReq::Full);
        assert_eq!(parse_range("items=0-1", 1000), RangeReq::Full);
        assert_eq!(parse_range("bytes=abc", 1000), RangeReq::Full);
        assert_eq!(parse_range("bytes=50-10", 1000), RangeReq::Full);
    }
}
