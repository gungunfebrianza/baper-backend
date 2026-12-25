use crate::auth::{sql_prefix_bounds, verify_vault_role, ScopedAuth};
use crate::blobs::{BlobStore, StoredBlob};
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ErrorCode, QuotaInfo, ResultExt};
use crate::state::AppState;
use axum::body::{Body, HttpBody};
use axum::extract::{Path, Query, State};
use axum::http::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
    IF_NONE_MATCH, IF_RANGE, LOCATION, RANGE, VARY,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baper_sync_proto::{is_valid_sha256, sha256_hex, BlobUploadResponse, MissingBlobsRequest, MissingBlobsResponse, VaultRole};
use base64::Engine;
use futures_util::StreamExt;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;

const MAX_MISSING_CHECK_BATCH: usize = 5_000;
const MAX_BATCH_BLOBS: usize = 256;
const MAX_CONCURRENT_S3_UPLOADS: usize = 4;

fn s3_replication_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_S3_UPLOADS)))
}

fn blob_in_prefix(conn: &Connection, vault_id: &str, hash: &str, prefix: &str) -> AppResult<bool> {
    let (exact, like) = sql_prefix_bounds(prefix);
    Ok(conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM files WHERE vault_id = ?1 AND hash = ?2 AND (path = ?3 OR path LIKE ?4 ESCAPE '\\')
            UNION ALL
            SELECT 1 FROM revisions WHERE vault_id = ?1 AND hash = ?2 AND (path = ?3 OR path LIKE ?4 ESCAPE '\\')
        )",
        params![vault_id, hash, exact, like],
        |r| r.get(0),
    )?)
}

fn client_accepts_zstd(headers: &HeaderMap) -> bool {
    headers
        .get(ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|p| p.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("zstd")))
}

/// Unified blob reader checking diskless SQLite `blob_inline` first, then local CAS disk,
/// then S3/R2 hydration when `s3_synced == 1`.
pub(crate) async fn load_blob_bytes(state: &AppState, hash: &str) -> AppResult<Vec<u8>> {
    let h = hash.to_string();
    let meta: Option<(String, bool, Option<Vec<u8>>)> = state
        .db
        .run_read(move |conn| {
            let row: Option<(String, i64)> = conn
                .query_row("SELECT storage, s3_synced FROM blobs WHERE hash = ?1", [&h], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            let Some((storage, s3_synced)) = row else {
                return Ok(None);
            };
            let inline = if storage == "inline" {
                conn.query_row("SELECT data FROM blob_inline WHERE hash = ?1", [&h], |r| r.get::<_, Vec<u8>>(0))
                    .optional()?
            } else {
                None
            };
            Ok(Some((storage, s3_synced != 0, inline)))
        })
        .await?;
    if let Some((_, _, Some(data))) = meta {
        return Ok(data);
    }
    match state.blobs.get_bytes(hash).await {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.is(ErrorCode::NotFound) => {
            if let (Some((_, true, _)), Some(ref s3)) = (meta, &state.s3) {
                s3.hydrate_to_store(hash, &state.blobs).await?;
                return state.blobs.get_bytes(hash).await;
            }
            Err(e)
        }
        Err(e) => Err(e),
    }
}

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
/// `created_at` so garbage collection's grace window restarts, and transition any stale
/// `'inline'` row cleanly to `'file'` so quarantined inline blobs can always heal via disk upload.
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
        "INSERT INTO blobs (hash, raw_size, stored_size, compressed, created_at, storage)
         VALUES (?1, ?2, ?3, ?4, ?5, 'file')
         ON CONFLICT(hash) DO UPDATE SET
            raw_size = excluded.raw_size,
            stored_size = excluded.stored_size,
            compressed = excluded.compressed,
            storage = CASE WHEN blobs.storage = 'virtual' THEN 'virtual' ELSE 'file' END,
            created_at = MAX(blobs.created_at, excluded.created_at)",
        params![stored.hash, stored.raw_size, stored.stored_size, stored.compressed as i64, now],
    )?;
    conn.execute("DELETE FROM blob_inline WHERE hash = ?1", [&stored.hash])?;
    conn.execute(
        "INSERT INTO vault_blobs (vault_id, hash, created_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(vault_id, hash) DO UPDATE SET created_at = excluded.created_at",
        params![vault_id, stored.hash, now],
    )?;
    Ok(())
}

/// Record a diskless inline micro-blob inside `blobs` + `blob_inline` and make it visible to `vault_id`.
/// Preserves existing `'file'`/`'virtual'` storage if already on disk; replaces missing/quarantined
/// `blob_inline` rows cleanly when `storage = 'inline'`.
pub(crate) fn record_inline_blob(
    conn: &Connection,
    vault_id: &str,
    hash: &str,
    raw_bytes: &[u8],
    now: i64,
) -> AppResult<bool> {
    let existing_storage: Option<String> =
        conn.query_row("SELECT storage FROM blobs WHERE hash = ?1", [hash], |r| r.get(0)).optional()?;
    let existed = existing_storage.is_some();
    let sz = raw_bytes.len() as i64;
    match existing_storage.as_deref() {
        None | Some("inline") => {
            conn.execute(
                "INSERT INTO blobs (hash, raw_size, stored_size, compressed, created_at, storage)
                 VALUES (?1, ?2, ?2, 0, ?3, 'inline')
                 ON CONFLICT(hash) DO UPDATE SET
                    raw_size = excluded.raw_size,
                    stored_size = excluded.stored_size,
                    storage = 'inline',
                    created_at = MAX(blobs.created_at, excluded.created_at)",
                params![hash, sz, now],
            )?;
            conn.execute("INSERT OR REPLACE INTO blob_inline (hash, data) VALUES (?1, ?2)", params![hash, raw_bytes])?;
        }
        Some(_) => {
            conn.execute("UPDATE blobs SET created_at = MAX(created_at, ?2) WHERE hash = ?1", params![hash, now])?;
        }
    }
    conn.execute(
        "INSERT INTO vault_blobs (vault_id, hash, created_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(vault_id, hash) DO UPDATE SET created_at = excluded.created_at",
        params![vault_id, hash, now],
    )?;
    Ok(existed)
}

/// Visible to the vault and present on disk, inline in SQLite, or synced to S3.
pub(crate) fn blob_available(conn: &Connection, store: &BlobStore, vault_id: &str, hash: &str) -> AppResult<bool> {
    let row: Option<(String, i64)> = conn
        .query_row(
            "SELECT b.storage, b.s3_synced FROM vault_blobs vb JOIN blobs b ON b.hash = vb.hash
             WHERE vb.vault_id = ?1 AND vb.hash = ?2",
            params![vault_id, hash],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        None => Ok(false),
        Some((ref st, _)) if st == "inline" => Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM blob_inline WHERE hash = ?1)",
            [hash],
            |r| r.get(0),
        )?),
        Some((_, s3)) => Ok(store.exists(hash) || s3 != 0),
    }
}

/// `POST /v1/vaults/{id}/blobs/missing` — return which SHA-256 blobs this vault cannot use yet.
pub async fn check_missing_blobs(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Json(req): Json<MissingBlobsRequest>,
) -> AppResult<Json<MissingBlobsResponse>> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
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
    if unique.is_empty() {
        return Ok(Json(MissingBlobsResponse { missing: Vec::new() }));
    }

    let hashes_json = serde_json::to_string(&unique)?;
    let v_id = vault_id.clone();
    let u_id = auth.user_id.clone();
    let visible: std::collections::HashMap<String, (String, bool)> = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Editor)?;
            let mut stmt = conn.prepare_cached(
                "SELECT vb.hash, b.storage, b.s3_synced
                 FROM json_each(?1) je
                 JOIN vault_blobs vb ON vb.vault_id = ?2 AND vb.hash = je.value
                 JOIN blobs b ON b.hash = vb.hash",
            )?;
            let mut map = std::collections::HashMap::new();
            for row in stmt.query_map(params![hashes_json, &v_id], |r| {
                Ok((r.get::<_, String>(0)?, (r.get::<_, String>(1)?, r.get::<_, i64>(2)? != 0)))
            })? {
                let (h, info) = row?;
                map.insert(h, info);
            }
            Ok(map)
        })
        .await?;

    let store = state.blobs.clone();
    let missing = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for h in unique {
            match visible.get(&h) {
                Some((st, _)) if st == "inline" => {}
                Some((_, true)) => {}
                Some(_) => {
                    if !store.exists(&h) {
                        out.push(h);
                    }
                }
                None => out.push(h),
            }
        }
        out
    })
    .await?;

    Ok(Json(MissingBlobsResponse { missing }))
}

/// Enforce `max_pending_blob_bytes` (active partial uploads + uncommitted vault blobs).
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

/// Spawn bounded background S3 cold-tier replication (max 4 concurrent uploads with 1 retry)
/// when `state.s3` is configured and blob size meets `s3_cold_threshold_bytes`.
pub(crate) fn maybe_replicate_to_s3(state: &AppState, hash: String, raw_size: i64) {
    let Some(ref s3) = state.s3 else {
        return;
    };
    if (raw_size.max(0) as u64) < s3.cold_threshold_bytes {
        return;
    }
    let s3_c = s3.clone();
    let store = state.blobs.clone();
    let db = state.db.clone();
    tokio::spawn(async move {
        let Ok(_permit) = s3_replication_semaphore().acquire().await else {
            return;
        };
        let mut res = s3_c.put_blob_from_store(&hash, &store).await;
        if res.is_err() {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            res = s3_c.put_blob_from_store(&hash, &store).await;
        }
        match res {
            Ok(()) => {
                let h = hash.clone();
                let _ = db
                    .run(move |c| {
                        c.execute("UPDATE blobs SET s3_synced = 1 WHERE hash = ?1", [&h])?;
                        Ok(())
                    })
                    .await;
            }
            Err(e) => tracing::warn!(%hash, error = %e, "background S3 cold-tier replication failed"),
        }
    });
}

/// `PUT /v1/vaults/{id}/blobs/{hash}` — stream upload into CAS store (or diskless SQLite
/// `blob_inline` when `inline_blob_max_bytes` is enabled and blob fits), verify SHA-256,
/// record metadata, and optionally replicate large blobs to S3/R2.
pub async fn upload_blob(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path((vault_id, hash)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AppResult<Json<BlobUploadResponse>> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
    let hash = hash.trim().to_lowercase();
    if !is_valid_sha256(&hash) {
        return Err(AppError::bad_request("invalid sha256 hash"));
    }
    let declared_len: Option<i64> = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .or_else(|| body.size_hint().exact().map(|n| n as i64));
    let wire_zstd = headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("zstd"));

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
            let used = check_pending_upload_quota(conn, &v_id, declared_len.unwrap_or(0), pending_limit)?;
            Ok(Some((used, pending_limit as i64)))
        })
        .await
        .context("upload_blob: precheck")?;

    // Truly diskless inline micro-blob path: avoids creating a tiny file & `sync_dir` on disk.
    let inline_limit = state.config.inline_blob_max_bytes;
    if inline_limit > 0 && !wire_zstd && declared_len.is_some_and(|l| l >= 0 && (l as u64) <= inline_limit) {
        let raw = axum::body::to_bytes(body, inline_limit as usize)
            .await
            .map_err(|e| AppError::bad_request(format!("upload stream interrupted: {e}")))?;
        let actual = sha256_hex(&raw);
        if actual != hash {
            return Err(AppError::bad_request(format!("sha256 mismatch: expected {hash}, got {actual}")));
        }
        let now = now_ms();
        let raw_len = raw.len() as i64;
        let h_db = hash.clone();
        let raw_vec = raw.to_vec();
        let deduplicated = state
            .db
            .run(move |conn| {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let existed = record_inline_blob(&tx, &vault_id, &h_db, &raw_vec, now)?;
                tx.commit()?;
                Ok(existed)
            })
            .await
            .context("upload_blob: record inline blob")?;
        return Ok(Json(BlobUploadResponse { hash, raw_size: raw_len, stored_size: raw_len, deduplicated }));
    }

    let stored = if wire_zstd {
        // Stream compressed upload into a temp file, then stream-decompress in O(1) RAM into CAS.
        let max_bytes = state.blobs.max_blob_bytes();
        let zst_tmp = state.blobs.root().join(".tmp").join(format!("{}.zstin", uuid::Uuid::new_v4()));
        let mut f = tokio::fs::File::create(&zst_tmp).await?;
        let mut comp_written = 0u64;
        let mut in_stream = body.into_data_stream();
        let write_res: AppResult<()> = async {
            use tokio::io::AsyncWriteExt;
            while let Some(item) = in_stream.next().await {
                let chunk = item.map_err(|e| AppError::bad_request(format!("upload stream interrupted: {e}")))?;
                comp_written = comp_written.saturating_add(chunk.len() as u64);
                if comp_written > max_bytes.saturating_add(1024 * 1024) {
                    return Err(AppError::payload_too_large(format!(
                        "compressed upload exceeds maximum size of {max_bytes} bytes"
                    )));
                }
                f.write_all(&chunk).await?;
            }
            f.flush().await?;
            Ok(())
        }
        .await;
        drop(f);
        if let Err(e) = write_res {
            let _ = tokio::fs::remove_file(&zst_tmp).await;
            return Err(e);
        }

        let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(4);
        let zst_path = zst_tmp.clone();
        let decode_handle = tokio::task::spawn_blocking(move || -> AppResult<()> {
            use std::io::Read;
            let file = std::fs::File::open(&zst_path)?;
            let mut dec = zstd::stream::read::Decoder::new(file)
                .map_err(|e| AppError::bad_request(format!("invalid zstd upload body: {e}")))?;
            let mut buf = vec![0u8; 64 * 1024];
            let mut total = 0u64;
            loop {
                match dec.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total = total.saturating_add(n as u64);
                        if total > max_bytes {
                            let _ = tx.blocking_send(Err(std::io::Error::new(
                                std::io::ErrorKind::FileTooLarge,
                                "decompressed blob exceeds max_blob_bytes",
                            )));
                            return Err(AppError::payload_too_large(format!(
                                "blob exceeds maximum size of {max_bytes} bytes"
                            )));
                        }
                        if tx.blocking_send(Ok(bytes::Bytes::copy_from_slice(&buf[..n]))).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.blocking_send(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid zstd upload body: {e}"),
                        )));
                        return Err(AppError::bad_request(format!("invalid zstd upload body: {e}")));
                    }
                }
            }
            Ok(())
        });

        let out_stream =
            Box::pin(futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) }));
        let put_res = state.blobs.put_stream_with_pending_quota(&hash, out_stream, pending_quota).await;
        let dec_res = decode_handle.await;
        let _ = tokio::fs::remove_file(&zst_tmp).await;
        match (dec_res, put_res) {
            (Ok(Err(e)), _) => return Err(e),
            (_, Err(e)) => return Err(e),
            (Err(e), _) => return Err(AppError::internal_source("zstd decode join error", e)),
            (Ok(Ok(())), Ok(s)) => s,
        }
    } else {
        state.blobs.put_stream_with_pending_quota(&hash, body.into_data_stream(), pending_quota).await?
    };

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

    maybe_replicate_to_s3(&state, stored.hash.clone(), stored.raw_size);

    Ok(Json(BlobUploadResponse {
        hash: stored.hash,
        raw_size: stored.raw_size,
        stored_size: stored.stored_size,
        deduplicated: stored.deduplicated,
    }))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RangeReq {
    Full,
    Part { start: u64, end: u64 },
    Unsatisfiable,
}

pub(crate) fn parse_range(value: &str, size: u64) -> RangeReq {
    let Some(spec) = value.trim().strip_prefix("bytes=") else { return RangeReq::Full };
    if spec.contains(',') {
        return RangeReq::Full;
    }
    let Some((a, b)) = spec.trim().split_once('-') else { return RangeReq::Full };
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() {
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

#[derive(Debug, Deserialize, Default)]
pub struct DownloadBlobQuery {
    /// Pass `?redirect=presigned` when S3/R2 cold tiering is configured and the object is
    /// synced (`s3_synced = 1`) to receive a 307 redirect to a SigV4 presigned GET URL.
    pub redirect: Option<String>,
}

/// `GET /v1/vaults/{id}/blobs/{hash}` — stream original blob bytes with immutable ETag caching.
pub async fn download_blob(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path((vault_id, hash)): Path<(String, String)>,
    Query(dq): Query<DownloadBlobQuery>,
    headers: HeaderMap,
) -> AppResult<Response> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    let hash = hash.trim().to_lowercase();
    if !is_valid_sha256(&hash) {
        return Err(AppError::bad_request("invalid sha256 hash"));
    }
    let v_id = vault_id.clone();
    let u_id = auth.user_id.clone();
    let h_check = hash.clone();
    let scope_prefix = auth.path_prefix_restriction().map(str::to_string);
    let meta_row: Option<(i64, String, bool, Option<Vec<u8>>)> = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Viewer)?;
            if let Some(ref sp) = scope_prefix {
                if !blob_in_prefix(conn, &v_id, &h_check, sp)? {
                    return Err(AppError::forbidden(format!(
                        "API token is restricted to blobs referenced under '{sp}'"
                    )));
                }
            }
            let row: Option<(i64, String, i64)> = conn
                .query_row(
                    "SELECT b.raw_size, b.storage, b.s3_synced FROM vault_blobs vb JOIN blobs b ON b.hash = vb.hash
                     WHERE vb.vault_id = ?1 AND vb.hash = ?2",
                    params![v_id, &h_check],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((raw_size, storage, s3_synced)) = row else {
                return Ok(None);
            };
            let inline = if storage == "inline" {
                conn.query_row("SELECT data FROM blob_inline WHERE hash = ?1", [&h_check], |r| r.get::<_, Vec<u8>>(0))
                    .optional()?
            } else {
                None
            };
            Ok(Some((raw_size, storage, s3_synced != 0, inline)))
        })
        .await?;
    let Some((raw_size, storage, s3_synced, inline_data)) = meta_row else {
        return Err(AppError::not_found(format!("blob {hash} not found")));
    };
    let size = raw_size.max(0) as u64;

    // Only redirect to S3 presigned URL when the object is confirmed synced in S3 (`s3_synced = 1`).
    if dq.redirect.as_deref() == Some("presigned") && s3_synced {
        if let Some(ref s3) = state.s3 {
            let key = s3.object_key(&hash);
            let url = s3.presign_get(&key, 300);
            let mut resp = StatusCode::TEMPORARY_REDIRECT.into_response();
            if let Ok(v) = HeaderValue::from_str(&url) {
                resp.headers_mut().insert(LOCATION, v);
            }
            resp.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return Ok(resp);
        }
    }

    let etag = format!("\"{hash}\"");
    if let Some(inm) = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        if inm.trim() == etag || inm.trim() == hash {
            return Ok(StatusCode::NOT_MODIFIED.into_response());
        }
    }

    let if_range_ok =
        headers.get(IF_RANGE).and_then(|v| v.to_str().ok()).is_none_or(|v| v.trim() == etag || v.trim() == hash);
    let range = match headers.get(RANGE).and_then(|v| v.to_str().ok()) {
        Some(v) if if_range_ok => parse_range(v, size),
        _ => RangeReq::Full,
    };

    // Hydrate from S3 if local disk file was evicted while `s3_synced == true`.
    if inline_data.is_none() && !state.blobs.exists(&hash) && s3_synced {
        if let Some(ref s3) = state.s3 {
            s3.hydrate_to_store(&hash, &state.blobs).await?;
        }
    }

    if range == RangeReq::Full && storage == "file" && client_accepts_zstd(&headers) {
        if let Some((zst_stream, zst_len)) = state.blobs.open_raw_zstd_passthrough(&hash).await? {
            let mut resp = Response::new(Body::from_stream(zst_stream));
            *resp.status_mut() = StatusCode::OK;
            let h = resp.headers_mut();
            h.insert(CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
            h.insert(CONTENT_ENCODING, HeaderValue::from_static("zstd"));
            h.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
            h.insert(CONTENT_LENGTH, HeaderValue::from(zst_len));
            h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Ok(val) = HeaderValue::from_str(&etag) {
                h.insert(ETAG, val);
            }
            h.insert(CACHE_CONTROL, HeaderValue::from_static("private, max-age=31536000, immutable"));
            return Ok(resp);
        }
    }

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

    let body = if let Some(raw) = inline_data {
        let slice = raw.get(start as usize..(start + len) as usize).unwrap_or(&[]).to_vec();
        Body::from(slice)
    } else {
        let stream = state.blobs.open_range_stream(&hash, start, Some(len)).await?;
        Body::from_stream(stream)
    };
    let mut resp = Response::new(body);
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

#[derive(Debug, Deserialize)]
pub struct BatchBlobItem {
    pub hash: String,
    pub data_b64: String,
}

#[derive(Debug, Deserialize)]
pub struct BatchPutBlobsRequest {
    pub blobs: Vec<BatchBlobItem>,
}

#[derive(Debug, Serialize)]
pub struct BatchPutBlobsResponse {
    pub uploaded: Vec<BlobUploadResponse>,
}

/// `POST /v1/vaults/{id}/blobs/batch-put` — upload up to 256 small blobs in one request.
pub async fn batch_upload_blobs(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Json(req): Json<BatchPutBlobsRequest>,
) -> AppResult<Json<BatchPutBlobsResponse>> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
    if req.blobs.is_empty() {
        return Err(AppError::bad_request("blobs list cannot be empty"));
    }
    if req.blobs.len() > MAX_BATCH_BLOBS {
        return Err(AppError::bad_request(format!("too many blobs in one batch (max {MAX_BATCH_BLOBS})")));
    }

    let mut decoded = Vec::with_capacity(req.blobs.len());
    let mut total_bytes: i64 = 0;
    for item in req.blobs {
        let hash = item.hash.trim().to_lowercase();
        if !is_valid_sha256(&hash) {
            return Err(AppError::bad_request(format!("invalid sha256 hash: {hash}")));
        }
        let raw = base64::engine::general_purpose::STANDARD
            .decode(item.data_b64.trim())
            .map_err(|_| AppError::bad_request(format!("invalid base64 for blob {hash}")))?;
        if sha256_hex(&raw) != hash {
            return Err(AppError::bad_request(format!("sha256 mismatch for blob {hash}")));
        }
        total_bytes = total_bytes.saturating_add(raw.len() as i64);
        decoded.push((hash, raw));
    }

    let v_id = vault_id.clone();
    let u_id = auth.user_id.clone();
    let pending_limit = state.config.max_pending_blob_bytes;
    state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Editor)?;
            check_pending_upload_quota(conn, &v_id, total_bytes, pending_limit)?;
            Ok(())
        })
        .await?;

    let inline_limit = state.config.inline_blob_max_bytes;
    let mut disk_stored = Vec::new();
    let mut inline_items = Vec::new();
    for (hash, raw) in decoded {
        if inline_limit > 0 && (raw.len() as u64) <= inline_limit {
            inline_items.push((hash, raw));
        } else {
            let stored = state.blobs.put_bytes(&hash, bytes::Bytes::from(raw)).await?;
            disk_stored.push(stored);
        }
    }

    let now = now_ms();
    let store = state.blobs.clone();
    let s3_targets: Vec<(String, i64)> = disk_stored.iter().map(|b| (b.hash.clone(), b.raw_size)).collect();
    let uploaded = state
        .db
        .run(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut out = Vec::with_capacity(disk_stored.len() + inline_items.len());
            for rec in &disk_stored {
                record_blob(&tx, &store, &vault_id, rec, now)?;
                out.push(BlobUploadResponse {
                    hash: rec.hash.clone(),
                    raw_size: rec.raw_size,
                    stored_size: rec.stored_size,
                    deduplicated: rec.deduplicated,
                });
            }
            for (h, raw) in &inline_items {
                let existed = record_inline_blob(&tx, &vault_id, h, raw, now)?;
                let sz = raw.len() as i64;
                out.push(BlobUploadResponse { hash: h.clone(), raw_size: sz, stored_size: sz, deduplicated: existed });
            }
            tx.commit()?;
            Ok(out)
        })
        .await?;

    for (h, sz) in s3_targets {
        maybe_replicate_to_s3(&state, h, sz);
    }

    Ok(Json(BatchPutBlobsResponse { uploaded }))
}

#[derive(Debug, Deserialize)]
pub struct BatchGetBlobsRequest {
    pub hashes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct BatchBlobOut {
    pub hash: String,
    pub size: i64,
    pub data_b64: String,
}

#[derive(Debug, Serialize)]
pub struct BatchGetBlobsResponse {
    pub blobs: Vec<BatchBlobOut>,
    pub missing: Vec<String>,
}

/// `POST /v1/vaults/{id}/blobs/batch-get` — download up to 256 small blobs (diskless inline
/// or CAS disk, capped at 8 MiB total) in a single HTTP round-trip.
pub async fn batch_download_blobs(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Json(req): Json<BatchGetBlobsRequest>,
) -> AppResult<Json<BatchGetBlobsResponse>> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    if req.hashes.len() > MAX_BATCH_BLOBS {
        return Err(AppError::bad_request(format!("too many hashes in one batch (max {MAX_BATCH_BLOBS})")));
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
    let hashes_json = serde_json::to_string(&unique)?;
    let v_id = vault_id.clone();
    let u_id = auth.user_id.clone();
    let scope_prefix = auth.path_prefix_restriction().map(str::to_string);
    let visible: std::collections::HashMap<String, i64> = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Viewer)?;
            let mut stmt = conn.prepare_cached(
                "SELECT vb.hash, b.raw_size
                 FROM json_each(?1) je
                 JOIN vault_blobs vb ON vb.vault_id = ?2 AND vb.hash = je.value
                 JOIN blobs b ON b.hash = vb.hash",
            )?;
            let mut map = std::collections::HashMap::new();
            for row in stmt.query_map(params![hashes_json, &v_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
                let (h, sz) = row?;
                if let Some(ref sp) = scope_prefix {
                    if !blob_in_prefix(conn, &v_id, &h, sp)? {
                        continue;
                    }
                }
                map.insert(h, sz);
            }
            Ok(map)
        })
        .await?;

    const MAX_TOTAL_BATCH_GET: i64 = 8 * 1024 * 1024;
    let mut out = Vec::new();
    let mut missing = Vec::new();
    let mut acc = 0i64;
    for h in unique {
        let Some(&raw_size) = visible.get(&h) else {
            missing.push(h);
            continue;
        };
        if acc + raw_size > MAX_TOTAL_BATCH_GET {
            return Err(AppError::payload_too_large(
                "batch-get total payload exceeds 8 MiB; fetch large blobs individually",
            ));
        }
        match load_blob_bytes(&state, &h).await {
            Ok(bytes) => {
                acc += bytes.len() as i64;
                out.push(BatchBlobOut {
                    hash: h,
                    size: bytes.len() as i64,
                    data_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
                });
            }
            Err(_) => missing.push(h),
        }
    }
    Ok(Json(BatchGetBlobsResponse { blobs: out, missing }))
}

#[cfg(test)]
mod tests {
    use super::{blob_available, parse_range, record_blob, RangeReq};
    use crate::blobs::BlobStore;
    use crate::db::Db;
    use crate::error::ErrorCode;
    use baper_sync_proto::sha256_hex;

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
        db.with_conn(|c| record_blob(c, &store, "v", &first, 0)).unwrap();

        let again = store.put_bytes(&h, bytes::Bytes::from(data)).await.unwrap();
        assert!(again.deduplicated);
        let rep = crate::gc::run_gc(&db, &store, 0, false).unwrap();
        assert_eq!(rep.pruned_blobs, 1);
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
        assert_eq!(parse_range("bytes=0-1,5-6", 1000), RangeReq::Full);
        assert_eq!(parse_range("items=0-1", 1000), RangeReq::Full);
        assert_eq!(parse_range("bytes=abc", 1000), RangeReq::Full);
        assert_eq!(parse_range("bytes=50-10", 1000), RangeReq::Full);
    }
}
