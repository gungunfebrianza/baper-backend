//! Chunked uploads (feature `chunked_blobs`).
//!
//! The client splits a large file into content-defined chunks, uploads the chunks the vault
//! lacks as ordinary blobs (`POST .../blobs/missing`, `PUT .../blobs/{hash}`), then asks the
//! server to compose them into the whole-file blob:
//!
//! - `POST /v1/vaults/{id}/blobs/compose` `{hash, size, chunks: [{hash, size}]}` ->
//!   [`BlobUploadResponse`] (`deduplicated: true` when `hash` is already visible). The
//!   chunks are streamed in order into the normal blob store, so the result is a regular
//!   blob: commits, history, restore, GC and `GET .../blobs/{hash}` treat it like any
//!   other. 409 `missing_chunks` (with `missing`) when chunks are not visible to the vault.
//! - `GET /v1/vaults/{id}/blobs/{hash}/chunks` -> [`BlobChunksResponse`], the recipe the
//!   vault composed `hash` from (404 when it was not composed in this vault).
//!
//! Recipes live in `blob_chunks` (per vault). GC keeps the chunks of a recipe alive while
//! the vault references the composed blob and drops the recipe once the vault cannot see
//! that blob any more. Quota counts committed file sizes only, so a composed file counts
//! once when committed and chunk blobs (never committed) do not count.

use crate::auth::{verify_vault_role, ScopedAuth};
use crate::blobs::BlobStore;
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ErrorCode, ResultExt};
use crate::routes::blobs::{blob_available, blob_in_prefix, blob_visible, maybe_replicate_to_s3, record_blob};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::Json;
use baper_sync_proto::{
    is_valid_sha256, BlobChunksResponse, BlobUploadResponse, ChunkRef, ComposeBlobRequest, VaultRole, MAX_CHUNK_BYTES,
    MAX_COMPOSE_CHUNKS,
};
use futures_util::{Stream, StreamExt};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashSet;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

type ByteStream = Pin<Box<dyn Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send>>;

/// Validate a compose request: normalized `(hash, chunks)` or a 400/413 error.
fn validate(req: ComposeBlobRequest, max_blob_bytes: u64) -> AppResult<(String, Vec<ChunkRef>)> {
    let hash = req.hash.trim().to_lowercase();
    if !is_valid_sha256(&hash) {
        return Err(AppError::bad_request("invalid sha256 hash"));
    }
    if req.size < 0 {
        return Err(AppError::bad_request("invalid blob size"));
    }
    if req.size as u64 > max_blob_bytes {
        return Err(AppError::payload_too_large(format!("blob exceeds maximum size of {max_blob_bytes} bytes")));
    }
    if req.chunks.is_empty() {
        return Err(AppError::bad_request("chunk list is empty"));
    }
    if req.chunks.len() > MAX_COMPOSE_CHUNKS {
        return Err(AppError::bad_request(format!("too many chunks (max {MAX_COMPOSE_CHUNKS})")));
    }
    let mut total: i64 = 0;
    let mut chunks = Vec::with_capacity(req.chunks.len());
    for (i, c) in req.chunks.into_iter().enumerate() {
        let ch = c.hash.trim().to_lowercase();
        if !is_valid_sha256(&ch) {
            return Err(AppError::bad_request(format!("chunk {i}: invalid sha256 hash")));
        }
        if !(0..=MAX_CHUNK_BYTES).contains(&c.size) {
            return Err(AppError::bad_request(format!("chunk {i}: size must be 0..={MAX_CHUNK_BYTES} bytes")));
        }
        total += c.size;
        chunks.push(ChunkRef { hash: ch, size: c.size });
    }
    if total != req.size {
        return Err(AppError::bad_request(format!(
            "chunk sizes add up to {total} bytes, not the declared {}",
            req.size
        )));
    }
    Ok((hash, chunks))
}

/// Distinct chunk hashes in first-occurrence order.
fn unique_hashes(chunks: &[ChunkRef]) -> Vec<String> {
    let mut seen = HashSet::new();
    chunks.iter().filter(|c| seen.insert(c.hash.as_str())).map(|c| c.hash.clone()).collect()
}

/// Outcome of the pre-compose checks.
enum Precheck {
    /// `hash` is already visible: `(raw_size, stored_size)`.
    Visible(i64, i64),
    /// These chunks are not visible to the vault (or missing on disk).
    Missing(Vec<String>),
    Ready,
}

fn precheck(
    conn: &Connection,
    store: &BlobStore,
    vault_id: &str,
    hash: &str,
    unique: &[String],
) -> AppResult<Precheck> {
    if blob_available(conn, store, vault_id, hash)? {
        let (raw, stored): (i64, i64) =
            conn.query_row("SELECT raw_size, stored_size FROM blobs WHERE hash = ?1", [hash], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        return Ok(Precheck::Visible(raw, stored));
    }
    let mut missing = Vec::new();
    for h in unique {
        if !blob_available(conn, store, vault_id, h)? {
            missing.push(h.clone());
        }
    }
    Ok(if missing.is_empty() { Precheck::Ready } else { Precheck::Missing(missing) })
}

/// State of [`concat_stream`]: the chunk being read and how many of its bytes were seen.
struct Cursor {
    store: BlobStore,
    chunks: Vec<ChunkRef>,
    idx: usize,
    current: Option<ByteStream>,
    got: i64,
    failure: Arc<Mutex<Option<AppError>>>,
}

impl Cursor {
    fn fail(&self, e: impl Into<AppError>) -> std::io::Error {
        *self.failure.lock().unwrap_or_else(|p| p.into_inner()) = Some(e.into());
        std::io::Error::other("composing chunks failed")
    }
}

/// 409 `missing_chunks` listing `missing`.
fn missing_chunks(missing: Vec<String>) -> AppError {
    AppError::new(ErrorCode::MissingChunks, format!("{} chunk(s) must be uploaded to this vault first", missing.len()))
        .with("missing", missing)
}

/// The original bytes of `chunks`, read one after another from the blob store, checking
/// that each chunk has exactly its declared size. The first error is also left in `failure`
/// so the caller can report it instead of a generic "stream interrupted".
fn concat_stream(
    store: BlobStore,
    chunks: Vec<ChunkRef>,
    failure: Arc<Mutex<Option<AppError>>>,
) -> impl Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + Unpin {
    let cursor = Cursor { store, chunks, idx: 0, current: None, got: 0, failure };
    Box::pin(futures_util::stream::try_unfold(cursor, |mut c| async move {
        loop {
            if c.current.is_none() {
                let Some(chunk) = c.chunks.get(c.idx) else { return Ok(None) };
                let hash = chunk.hash.clone();
                match c.store.open_decompressed_stream(&hash).await {
                    Ok(s) => c.current = Some(Box::pin(s)),
                    // Collected since the precheck: the client uploads it again and retries.
                    Err(e) if e.is(ErrorCode::NotFound) => return Err(c.fail(missing_chunks(vec![hash]))),
                    Err(e) => return Err(c.fail(e)),
                }
                c.got = 0;
            }
            let declared = c.chunks[c.idx].size;
            let next = c.current.as_mut().map(|s| s.next());
            let item = match next {
                Some(fut) => fut.await,
                None => None,
            };
            match item {
                Some(Ok(bytes)) => {
                    c.got += bytes.len() as i64;
                    if c.got > declared {
                        let idx = c.idx;
                        return Err(c.fail(AppError::bad_request(format!(
                            "chunk {idx} is larger than its declared {declared} bytes"
                        ))));
                    }
                    if bytes.is_empty() {
                        continue;
                    }
                    return Ok(Some((bytes, c)));
                }
                Some(Err(e)) => return Err(c.fail(AppError::from(e))),
                None => {
                    if c.got != declared {
                        let (idx, got) = (c.idx, c.got);
                        return Err(c.fail(AppError::bad_request(format!(
                            "chunk {idx} is {got} bytes, not its declared {declared}"
                        ))));
                    }
                    c.current = None;
                    c.idx += 1;
                }
            }
        }
    }))
}

/// `POST /v1/vaults/{id}/blobs/compose` — store blob `hash` as the concatenation of
/// already-uploaded chunk blobs and record the recipe.
pub async fn compose_blob(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Json(req): Json<ComposeBlobRequest>,
) -> AppResult<Json<BlobUploadResponse>> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
    let (hash, chunks) = validate(req, state.blobs.max_blob_bytes())?;
    let unique = unique_hashes(&chunks);

    let store = state.blobs.clone();
    let (v_id, u_id, h, uq) = (vault_id.clone(), auth.user_id.clone(), hash.clone(), unique.clone());
    let pre = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Editor)?;
            precheck(conn, &store, &v_id, &h, &uq)
        })
        .await
        .context("compose_blob: precheck chunks")?;
    match pre {
        Precheck::Visible(raw_size, stored_size) => {
            // Same as a deduplicated upload: restart the vault's GC grace window for the blob.
            let (v_id, h) = (vault_id.clone(), hash.clone());
            let now = now_ms();
            state
                .db
                .run(move |conn| {
                    conn.execute(
                        "UPDATE vault_blobs SET created_at = MAX(created_at, ?3) WHERE vault_id = ?1 AND hash = ?2",
                        params![v_id, h, now],
                    )?;
                    Ok(())
                })
                .await
                .context("compose_blob: save deduplicated recipe")?;
            return Ok(Json(BlobUploadResponse { hash, raw_size, stored_size, deduplicated: true }));
        }
        Precheck::Missing(missing) => {
            return Err(missing_chunks(missing));
        }
        Precheck::Ready => {}
    }

    let stored = if state.config.virtual_compose {
        state.blobs.put_virtual(&hash, &chunks).await?
    } else {
        let failure = Arc::new(Mutex::new(None));
        let stream = concat_stream(state.blobs.clone(), chunks.clone(), failure.clone());
        match state.blobs.put_stream(&hash, stream).await {
            Ok(s) => s,
            Err(e) => {
                let inner = failure.lock().unwrap_or_else(|p| p.into_inner()).take();
                return Err(inner.unwrap_or(e));
            }
        }
    };

    let now = now_ms();
    let rec = stored.clone();
    let store = state.blobs.clone();
    let is_virtual = state.config.virtual_compose;
    state
        .db
        .run(move |conn| {
            // IMMEDIATE, as for any recorded blob: GC deletes files only under the write lock.
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            record_blob(&tx, &store, &vault_id, &rec, now)?;
            if is_virtual {
                tx.execute("UPDATE blobs SET storage = 'virtual' WHERE hash = ?1", params![&rec.hash])?;
                // Record global virtual recipe so GC never deletes chunks while ANY vault references `rec.hash`.
                tx.execute("DELETE FROM virtual_blob_chunks WHERE hash = ?1", [&rec.hash])?;
                let mut vins = tx.prepare_cached(
                    "INSERT INTO virtual_blob_chunks (hash, idx, chunk_hash, chunk_size) VALUES (?1, ?2, ?3, ?4)",
                )?;
                for (i, c) in chunks.iter().enumerate() {
                    vins.execute(params![&rec.hash, i as i64, &c.hash, c.size])?;
                }
            }
            // Restart the chunks' GC grace windows: until the composed blob is committed,
            // nothing else may reference them.
            let mut touched = 0;
            for h in &unique {
                tx.execute("UPDATE blobs SET created_at = MAX(created_at, ?2) WHERE hash = ?1", params![h, now])?;
                touched += tx.execute(
                    "UPDATE vault_blobs SET created_at = MAX(created_at, ?3) WHERE vault_id = ?1 AND hash = ?2",
                    params![&vault_id, h, now],
                )?;
            }
            // A chunk collected while composing leaves a recipe the client could not use;
            // the composed blob itself is complete either way.
            if touched == unique.len() {
                tx.execute("DELETE FROM blob_chunks WHERE vault_id = ?1 AND hash = ?2", params![&vault_id, &rec.hash])?;
                let mut ins = tx.prepare(
                    "INSERT INTO blob_chunks (vault_id, hash, idx, chunk_hash, chunk_size) VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                for (i, c) in chunks.iter().enumerate() {
                    ins.execute(params![&vault_id, &rec.hash, i as i64, &c.hash, c.size])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
        .context("compose_blob: record composed blob")?;

    if !is_virtual {
        maybe_replicate_to_s3(&state, stored.hash.clone(), stored.raw_size);
    }

    Ok(Json(BlobUploadResponse {
        hash: stored.hash,
        raw_size: stored.raw_size,
        stored_size: stored.stored_size,
        deduplicated: stored.deduplicated,
    }))
}

/// `GET /v1/vaults/{id}/blobs/{hash}/chunks` — the chunks this vault composed `hash` from.
/// 404 when the blob is not visible to the vault or was not composed in it.
pub async fn blob_chunks(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path((vault_id, hash)): Path<(String, String)>,
) -> AppResult<Json<BlobChunksResponse>> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    let hash = hash.trim().to_lowercase();
    if !is_valid_sha256(&hash) {
        return Err(AppError::bad_request("invalid sha256 hash"));
    }
    let h = hash.clone();
    let scope_prefix = auth.path_prefix_restriction().map(str::to_string);
    let found = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            if let Some(ref sp) = scope_prefix {
                if !blob_in_prefix(conn, &vault_id, &h, sp)? {
                    return Err(AppError::forbidden(format!(
                        "API token is restricted to blobs referenced under '{sp}'"
                    )));
                }
            }
            if !blob_visible(conn, &vault_id, &h)? {
                return Ok(None);
            }
            let size: Option<i64> =
                conn.query_row("SELECT raw_size FROM blobs WHERE hash = ?1", [&h], |r| r.get(0)).optional()?;
            let mut s = conn.prepare(
                "SELECT chunk_hash, chunk_size FROM blob_chunks WHERE vault_id = ?1 AND hash = ?2 ORDER BY idx",
            )?;
            let chunks = s
                .query_map(params![&vault_id, &h], |r| Ok(ChunkRef { hash: r.get(0)?, size: r.get(1)? }))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(size.filter(|_| !chunks.is_empty()).map(|size| (size, chunks)))
        })
        .await
        .context("blob_chunks: load recipe")?;
    let Some((size, chunks)) = found else {
        return Err(AppError::not_found(format!("blob {hash} has no chunk list in this vault")));
    };
    Ok(Json(BlobChunksResponse { hash, size, chunks }))
}
