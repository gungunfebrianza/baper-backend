//! Resumable blob uploads (protocol 2 feature `resumable_uploads`).
//!
//! - `POST /v1/vaults/{id}/uploads` `{hash, size}` -> 201 `{upload_id, offset: 0}`, or 200
//!   `{upload_id: null, offset: size, complete: true}` when the blob is already visible.
//! - `HEAD /v1/vaults/{id}/uploads/{upload_id}` -> `Upload-Offset` header.
//! - `PATCH /v1/vaults/{id}/uploads/{upload_id}` with `Upload-Offset` -> `{offset}`.
//! - `POST /v1/vaults/{id}/uploads/{upload_id}/complete` -> verify size + SHA-256, store, make visible.
//!
//! Partial bytes live in `<blobs>/.uploads/<id>.part` (the data volume); the `uploads`
//! table holds the authoritative offset. Uploads idle for 24 h are removed by GC.

use crate::auth::{verify_vault_role, AuthContext, ScopedAuth};
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ErrorCode, LogErr, ResultExt};
use crate::idempotency;
use crate::routes::blobs::{blob_available, check_pending_upload_quota, maybe_replicate_to_s3, record_blob};
use crate::routes::coded;
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baper_sync_proto::{
    is_valid_sha256, CompleteUploadResponse, CreateUploadRequest, CreateUploadResponse, UploadOffsetResponse, VaultRole,
};
use futures_util::StreamExt;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

/// Header carrying the byte offset of an upload.
pub const UPLOAD_OFFSET: &str = "upload-offset";
/// Largest body accepted by one PATCH (clients send <= 8 MiB).
pub const MAX_PATCH_BYTES: u64 = 16 * 1024 * 1024;
/// In-progress uploads kept per user; starting another evicts the least recently used.
const MAX_ACTIVE_UPLOADS_PER_USER: i64 = 16;
/// Uploads untouched for this long are deleted by GC.
pub const UPLOAD_IDLE_MS: i64 = 24 * 3600 * 1000;

#[derive(Debug, Clone)]
struct UploadRow {
    hash: String,
    size: i64,
    received: i64,
}

fn upload_file(state: &AppState, upload_id: &str) -> PathBuf {
    state.blobs.uploads_dir().join(format!("{upload_id}.part"))
}

fn valid_upload_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Uploads with a request in flight; a second concurrent request on one upload is refused.
fn busy_uploads() -> &'static Mutex<HashSet<String>> {
    static BUSY: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    BUSY.get_or_init(Default::default)
}

/// Snapshot of upload IDs with an active PATCH/complete request in flight.
pub(crate) fn busy_upload_ids() -> HashSet<String> {
    busy_uploads().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Exclusive claim on one upload for the duration of a request.
struct UploadGuard(String);

impl UploadGuard {
    fn claim(upload_id: &str) -> Option<Self> {
        let mut set = busy_uploads().lock().unwrap_or_else(|e| e.into_inner());
        set.insert(upload_id.to_string()).then(|| Self(upload_id.to_string()))
    }
}

impl Drop for UploadGuard {
    fn drop(&mut self) {
        busy_uploads().lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
    }
}

fn fetch_upload(conn: &Connection, vault_id: &str, upload_id: &str) -> AppResult<Option<UploadRow>> {
    Ok(conn
        .query_row(
            "SELECT hash, size, received FROM uploads WHERE id = ?1 AND vault_id = ?2",
            params![upload_id, vault_id],
            |r| Ok(UploadRow { hash: r.get(0)?, size: r.get(1)?, received: r.get(2)? }),
        )
        .optional()?)
}

/// Role check + the upload row (404 when unknown, expired, or of another vault).
async fn load_upload(state: &AppState, auth: &AuthContext, vault_id: &str, upload_id: &str) -> AppResult<UploadRow> {
    if !valid_upload_id(upload_id) {
        return Err(AppError::not_found("upload not found"));
    }
    let v_id = vault_id.to_string();
    let u_id = auth.user_id.clone();
    let up_id = upload_id.to_string();
    let row = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Editor)?;
            fetch_upload(conn, &v_id, &up_id)
        })
        .await?;
    let row = row.ok_or_else(|| AppError::not_found("upload not found or expired"))?;
    if !upload_file(state, upload_id).is_file() {
        return Err(AppError::not_found("upload data not found or expired"));
    }
    Ok(row)
}

async fn remove_upload_file(path: &std::path::Path) {
    if let Err(e) = tokio::fs::remove_file(path).await {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(path = %path.display(), error = %e, "failed to remove upload temp file");
        }
    }
}

async fn discard_upload(state: &AppState, upload_id: &str) {
    let id = upload_id.to_string();
    state
        .db
        .run(move |conn| {
            conn.execute("DELETE FROM uploads WHERE id = ?1", [&id])?;
            Ok(())
        })
        .await
        .log_warn("failed to delete discarded upload row");
    remove_upload_file(&upload_file(state, upload_id)).await;
}

fn offset_response(status: StatusCode, offset: i64, size: i64) -> Response {
    let mut resp = status.into_response();
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&offset.to_string()) {
        h.insert(HeaderName::from_static(UPLOAD_OFFSET), v);
    }
    if let Ok(v) = HeaderValue::from_str(&size.to_string()) {
        h.insert(HeaderName::from_static("upload-length"), v);
    }
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `POST /v1/vaults/{id}/uploads` — start a resumable upload.
pub async fn create_upload(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<CreateUploadRequest>,
) -> AppResult<Response> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
    let hash = req.hash.trim().to_lowercase();
    if !is_valid_sha256(&hash) {
        return Err(AppError::bad_request("invalid sha256 hash"));
    }
    if req.size < 0 {
        return Err(AppError::bad_request("invalid upload size"));
    }
    let max = state.blobs.max_blob_bytes();
    if req.size as u64 > max {
        return Err(AppError::payload_too_large(format!("blob exceeds maximum size of {max} bytes")));
    }

    let idem_scope = format!("upload:{vault_id}");
    let idem = idempotency::prepare(&headers, &req)?;
    if let Some(check) = &idem {
        if let Some(replayed) = idempotency::lookup(&state.db, &auth.user_id, &idem_scope, check).await? {
            return Ok(replayed);
        }
    }

    let upload_id = uuid::Uuid::new_v4().simple().to_string();
    let path = upload_file(&state, &upload_id);
    // Create the `.part` file *before* committing the DB/idempotency row so a concurrent
    // idempotency replay never hands out an `upload_id` whose file does not exist yet.
    tokio::fs::File::create(&path).await.context("create_upload: create partial file")?;

    let now = now_ms();
    let blobs_store = state.blobs.clone();
    let size = req.size;
    let pending_limit = state.config.max_pending_blob_bytes;
    let (id, u_id, v_id) = (upload_id.clone(), auth.user_id.clone(), vault_id.clone());
    let idem_c = idem.clone();
    let scope_c = idem_scope.clone();

    enum UploadCreateOutcome {
        Replayed(Response),
        Deduplicated(CreateUploadResponse),
        Created { evicted: Vec<String>, body: CreateUploadResponse },
    }

    let db_res = state
        .db
        .run(move |conn| -> AppResult<UploadCreateOutcome> {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if let Some(check) = &idem_c {
                if let Some(replayed) = idempotency::lookup_in_tx(&tx, &u_id, &scope_c, check, now)? {
                    return Ok(UploadCreateOutcome::Replayed(replayed));
                }
            }
            verify_vault_role(&tx, &v_id, &u_id, VaultRole::Editor)?;
            if blob_available(&tx, &blobs_store, &v_id, &hash)? {
                let body = CreateUploadResponse { upload_id: None, offset: size, complete: true };
                if let Some(check) = &idem_c {
                    idempotency::save_in_tx(&tx, &u_id, &scope_c, check, StatusCode::OK, &body, now)?;
                }
                tx.commit()?;
                return Ok(UploadCreateOutcome::Deduplicated(body));
            }
            check_pending_upload_quota(&tx, &v_id, size, pending_limit)?;
            // Bound the partial files one user can leave around, skipping any upload with
            // an active PATCH/complete request currently in flight so we never unlink an active transfer.
            let active_busy = busy_upload_ids();
            let evicted: Vec<String> = {
                let mut s = tx
                    .prepare("SELECT id FROM uploads WHERE user_id = ?1 ORDER BY updated_at DESC LIMIT -1 OFFSET ?2")?;
                let rows = s
                    .query_map(params![&u_id, MAX_ACTIVE_UPLOADS_PER_USER - 1], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<String>, _>>()?;
                rows.into_iter().filter(|id| !active_busy.contains(id)).collect()
            };
            let current_count: i64 =
                tx.query_row("SELECT COUNT(*) FROM uploads WHERE user_id = ?1", [&u_id], |r| r.get(0))?;
            if current_count - (evicted.len() as i64) >= MAX_ACTIVE_UPLOADS_PER_USER {
                return Err(AppError::rate_limited("too many concurrent active uploads; retry shortly", 5));
            }
            for old in &evicted {
                tx.execute("DELETE FROM uploads WHERE id = ?1", [old])?;
            }
            tx.execute(
                "INSERT INTO uploads (id, vault_id, user_id, hash, size, received, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?6)",
                params![&id, &v_id, &u_id, &hash, size, now],
            )?;
            let body = CreateUploadResponse { upload_id: Some(id.clone()), offset: 0, complete: false };
            if let Some(check) = &idem_c {
                idempotency::save_in_tx(&tx, &u_id, &scope_c, check, StatusCode::CREATED, &body, now)?;
            }
            tx.commit()?;
            Ok(UploadCreateOutcome::Created { evicted, body })
        })
        .await
        .context("create_upload: register upload");

    let outcome = match db_res {
        Ok(o) => o,
        Err(e) => {
            remove_upload_file(&path).await;
            return Err(e);
        }
    };

    match outcome {
        UploadCreateOutcome::Replayed(replayed) => {
            remove_upload_file(&path).await;
            Ok(replayed)
        }
        UploadCreateOutcome::Deduplicated(body) => {
            remove_upload_file(&path).await;
            Ok((StatusCode::OK, Json(body)).into_response())
        }
        UploadCreateOutcome::Created { evicted, body } => {
            for old in evicted {
                remove_upload_file(&upload_file(&state, &old)).await;
            }
            Ok((StatusCode::CREATED, Json(body)).into_response())
        }
    }
}

/// `HEAD /v1/vaults/{id}/uploads/{upload_id}` — current offset in `Upload-Offset`.
pub async fn head_upload(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path((vault_id, upload_id)): Path<(String, String)>,
) -> AppResult<Response> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
    let row = load_upload(&state, &auth, &vault_id, &upload_id).await?;
    Ok(offset_response(StatusCode::OK, row.received, row.size))
}

/// `PATCH /v1/vaults/{id}/uploads/{upload_id}` — append bytes at `Upload-Offset`.
pub async fn patch_upload(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path((vault_id, upload_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AppResult<Json<UploadOffsetResponse>> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
    let claimed: i64 = headers
        .get(UPLOAD_OFFSET)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
        .filter(|n: &i64| *n >= 0)
        .ok_or_else(|| AppError::bad_request("missing or invalid Upload-Offset header"))?;

    let row = load_upload(&state, &auth, &vault_id, &upload_id).await?;
    let Some(_guard) = UploadGuard::claim(&upload_id) else {
        return Err(coded::offset_mismatch(row.received).with("busy", true));
    };
    // Re-read under the claim: another request may have just advanced the offset.
    let row = load_upload(&state, &auth, &vault_id, &upload_id).await?;
    if claimed != row.received {
        return Err(coded::offset_mismatch(row.received));
    }

    let path = upload_file(&state, &upload_id);
    let mut file = tokio::fs::OpenOptions::new().write(true).create(row.received == 0).open(&path).await?;
    // Drop any bytes past the recorded offset (an earlier request died mid-write).
    file.set_len(row.received as u64).await?;
    file.seek(std::io::SeekFrom::Start(row.received as u64)).await?;

    let remaining = (row.size - row.received).max(0) as u64;
    let mut written: u64 = 0;
    let mut failure: Option<AppError> = None;
    let mut stream = body.into_data_stream();
    while let Some(item) = stream.next().await {
        let chunk = match item {
            Ok(c) => c,
            Err(e) => {
                failure = Some(AppError::bad_request(format!("upload stream interrupted: {e}")));
                break;
            }
        };
        let next = written + chunk.len() as u64;
        if next > remaining {
            failure =
                Some(AppError::payload_too_large(format!("upload exceeds its declared size of {} bytes", row.size)));
            break;
        }
        if next > MAX_PATCH_BYTES {
            failure = Some(AppError::payload_too_large(format!("one PATCH may carry at most {MAX_PATCH_BYTES} bytes")));
            break;
        }
        if let Err(e) = file.write_all(&chunk).await {
            failure = Some(AppError::from(e));
            break;
        }
        written = next;
    }
    file.flush().await?;
    if failure.is_some() {
        // Keep only whole, recorded progress; a too-large chunk is not partially applied.
        file.set_len(row.received as u64 + written).await?;
    }
    file.sync_data().await?;
    drop(file);

    // Record whatever was written, even when the stream failed, so the client resumes from it.
    let new_offset = row.received + written as i64;
    let now = now_ms();
    let id = upload_id.clone();
    state
        .db
        .run(move |conn| {
            conn.execute(
                "UPDATE uploads SET received = ?1, updated_at = ?2 WHERE id = ?3",
                params![new_offset, now, &id],
            )?;
            Ok(())
        })
        .await?;

    match failure {
        Some(e) => Err(e),
        None => Ok(Json(UploadOffsetResponse { offset: new_offset })),
    }
}

/// `POST /v1/vaults/{id}/uploads/{upload_id}/complete` — verify and store the blob.
pub async fn complete_upload(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path((vault_id, upload_id)): Path<(String, String)>,
) -> AppResult<Json<CompleteUploadResponse>> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
    let row = load_upload(&state, &auth, &vault_id, &upload_id).await?;
    let Some(_guard) = UploadGuard::claim(&upload_id) else {
        return Err(coded::offset_mismatch(row.received).with("busy", true));
    };
    let row = load_upload(&state, &auth, &vault_id, &upload_id).await?;
    if row.received != row.size {
        // Incomplete: keep the upload so the client can resume from the reported offset.
        return Err(coded::offset_mismatch(row.received).with("size", row.size));
    }

    let path = upload_file(&state, &upload_id);
    let stored = match state.blobs.put_file(&row.hash, &path).await {
        Ok(s) => s,
        Err(e) if e.is(ErrorCode::BadRequest) || e.is(ErrorCode::PayloadTooLarge) => {
            discard_upload(&state, &upload_id).await;
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    if stored.raw_size != row.size {
        discard_upload(&state, &upload_id).await;
        return Err(AppError::bad_request("upload size does not match the declared size"));
    }

    let now = now_ms();
    let rec = stored.clone();
    let (v_id, id) = (vault_id.clone(), upload_id.clone());
    let store = state.blobs.clone();
    state
        .db
        .run(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            record_blob(&tx, &store, &v_id, &rec, now)?;
            tx.execute("DELETE FROM uploads WHERE id = ?1", [&id])?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    remove_upload_file(&path).await;
    maybe_replicate_to_s3(&state, stored.hash.clone(), stored.raw_size);

    Ok(Json(CompleteUploadResponse {
        hash: stored.hash,
        raw_size: stored.raw_size,
        stored_size: stored.stored_size,
        deduplicated: stored.deduplicated,
    }))
}
