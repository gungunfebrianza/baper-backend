use crate::error::{AppError, AppResult, ErrorCode, QuotaInfo};
use baper_sync_proto::is_valid_sha256;
use futures_util::Stream;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tokio::io::AsyncRead;
use tokio_util::io::ReaderStream;

/// Header of blob files stored uncompressed (zstd would not shrink them). zstd files
/// start with the zstd frame magic `28 B5 2F FD` instead.
pub const RAW_MAGIC: &[u8; 4] = b"BRAW";
/// Header of virtual composed blob recipes (`BVIR` + JSON `Vec<ChunkRef>`). Eliminates
/// 2x storage duplication for chunked files and enables O(log K) instant Range seeks.
pub const VIRTUAL_MAGIC: &[u8; 4] = b"BVIR";
/// Bytes of the upload sampled to decide between zstd and raw storage.
const SAMPLE_BYTES: usize = 64 * 1024;
/// Store raw when zstd output of the sample is larger than this fraction of its input.
const RAW_RATIO: f64 = 0.97;

/// RAII guard that removes a temporary file on drop (even if an async task is cancelled
/// mid-transfer due to client disconnect or timeout).
pub(crate) struct TempFileGuard(pub PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Stored blob metadata returned after writing a CAS object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlob {
    pub hash: String,
    pub raw_size: i64,
    pub stored_size: i64,
    pub deduplicated: bool,
    /// Whether the file on disk is zstd-compressed (false = `BRAW` raw file).
    pub compressed: bool,
}

/// Content-Addressed Storage (CAS) blob store on local VPS disk with zstd compression.
///
/// Layout: `<root>/<hash[0..2]>/<hash>.zst`. The file is either a zstd stream or, when
/// compression would not help, [`RAW_MAGIC`] followed by the raw bytes (the file name
/// keeps the `.zst` suffix so existing tooling, GC and backups see every blob).
/// In-progress resumable uploads live in `<root>/.uploads/`.
#[derive(Clone)]
pub struct BlobStore {
    root: PathBuf,
    max_blob_bytes: u64,
    zstd_level: i32,
    /// Time and result of the last write test, shared by all clones.
    write_probe: std::sync::Arc<std::sync::Mutex<Option<(std::time::Instant, bool)>>>,
}

const WRITE_PROBE_TTL: std::time::Duration = std::time::Duration::from_secs(15);
const WRITE_PROBE_FILE: &str = ".write-probe";

/// Where the bytes of an upload in progress go while streaming.
enum Sink {
    /// Collecting the first [`SAMPLE_BYTES`] to decide the storage format.
    Pending(Vec<u8>),
    Zstd(zstd::stream::write::Encoder<'static, std::fs::File>),
    Raw(std::io::BufWriter<std::fs::File>),
    /// The blob is already stored: only hash the upload to prove possession.
    Discard,
}

impl Sink {
    fn write(&mut self, chunk: &[u8], tmp: &Path, level: i32) -> AppResult<()> {
        match self {
            Sink::Pending(buf) => {
                buf.extend_from_slice(chunk);
                if buf.len() >= SAMPLE_BYTES {
                    let sample = std::mem::take(buf);
                    *self = Sink::decide(&sample, tmp, level)?;
                }
            }
            Sink::Zstd(enc) => enc.write_all(chunk)?,
            Sink::Raw(w) => w.write_all(chunk)?,
            Sink::Discard => {}
        }
        Ok(())
    }

    /// Pick zstd or raw from `sample` (the first bytes of the blob) and write it out.
    fn decide(sample: &[u8], tmp: &Path, level: i32) -> AppResult<Sink> {
        let probe = &sample[..sample.len().min(SAMPLE_BYTES)];
        let compressed_len =
            zstd::bulk::compress(probe, level).map_err(|e| AppError::internal_source("zstd sample", e))?.len();
        let file = std::fs::File::create(tmp)?;
        if compressed_len as f64 > probe.len() as f64 * RAW_RATIO {
            let mut w = std::io::BufWriter::with_capacity(256 * 1024, file);
            w.write_all(RAW_MAGIC)?;
            w.write_all(sample)?;
            Ok(Sink::Raw(w))
        } else {
            let mut enc = zstd::stream::write::Encoder::new(file, level)
                .map_err(|e| AppError::internal_source("zstd init", e))?;
            enc.write_all(sample)?;
            Ok(Sink::Zstd(enc))
        }
    }

    /// Finish writing; returns `(stored_size, compressed)` (`None` for [`Sink::Discard`]).
    fn finish(self, tmp: &Path, level: i32) -> AppResult<Option<(u64, bool)>> {
        let sink = match self {
            Sink::Pending(buf) => Sink::decide(&buf, tmp, level)?,
            other => other,
        };
        match sink {
            // `sync_all` before the caller renames the file into the store: with SQLite at
            // `synchronous=NORMAL`, a power cut must never leave a committed file row
            // pointing at a blob whose bytes were still only in the page cache.
            Sink::Zstd(enc) => {
                let mut file = enc.finish()?;
                file.flush()?;
                file.sync_all()?;
                Ok(Some((file.metadata()?.len(), true)))
            }
            Sink::Raw(w) => {
                let file =
                    w.into_inner().map_err(|e| AppError::internal_source("blob buffer flush", e.into_error()))?;
                file.sync_all()?;
                Ok(Some((file.metadata()?.len(), false)))
            }
            Sink::Discard => Ok(None),
            Sink::Pending(_) => unreachable!("decided above"),
        }
    }
}

fn read_up_to(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Flush a directory entry (a rename or a new file) to disk. No-op where directories
/// cannot be opened as files (Windows).
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Bytes collected from the network before one blocking hash/compress/write burst.
const UPLOAD_BATCH_BYTES: usize = 1024 * 1024;
/// Bytes decoded per blocking burst while streaming a download.
const DOWNLOAD_CHUNK_BYTES: usize = 256 * 1024;
/// Bytes of a zstd range prefix decoded and discarded per blocking burst.
const SKIP_BURST_BYTES: u64 = 8 * 1024 * 1024;

/// Hash + sink of an upload in progress. Moved into a short `spawn_blocking` burst for
/// each batch and handed back, so no blocking thread waits on a slow network peer.
struct UploadState {
    sink: Sink,
    hasher: Sha256,
    tmp: PathBuf,
    level: i32,
}

impl UploadState {
    fn absorb(mut self, chunks: Vec<bytes::Bytes>) -> AppResult<Self> {
        for chunk in &chunks {
            self.hasher.update(chunk);
            self.sink.write(chunk, &self.tmp, self.level)?;
        }
        Ok(self)
    }

    /// `(sha256 hex, Some((stored size, compressed)) unless verify-only)`; fsyncs the file.
    fn finish(self) -> AppResult<(String, Option<(u64, bool)>)> {
        let stored = self.sink.finish(&self.tmp, self.level)?;
        Ok((hex::encode(self.hasher.finalize()), stored))
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> AppResult<T> + Send + 'static) -> AppResult<T> {
    tokio::task::spawn_blocking(f).await?
}

/// Reader over a virtual composed blob (`BVIR`) that streams its underlying chunks in order,
/// supporting O(log K) range seeks directly to the chunk containing `start_offset`.
struct VirtualReader {
    root: PathBuf,
    chunks: Vec<baper_sync_proto::ChunkRef>,
    idx: usize,
    current: Option<Box<dyn Read + Send>>,
    skip_in_first: u64,
}

impl VirtualReader {
    fn open_at(root: PathBuf, chunks: Vec<baper_sync_proto::ChunkRef>, start: u64) -> std::io::Result<Self> {
        let mut offsets = Vec::with_capacity(chunks.len());
        let mut acc = 0u64;
        for c in &chunks {
            offsets.push(acc);
            acc = acc.saturating_add(c.size.max(0) as u64);
        }
        if start > acc {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "range start beyond end of blob"));
        }
        if start == acc {
            return Ok(Self { root, idx: chunks.len(), chunks, current: None, skip_in_first: 0 });
        }
        // Binary search: largest `idx` with `offsets[idx] <= start`.
        let idx = match offsets.binary_search(&start) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let skip_in_first = start - offsets[idx];
        Ok(Self { root, chunks, idx, current: None, skip_in_first })
    }

    fn open_chunk(&mut self) -> std::io::Result<bool> {
        if self.idx < self.chunks.len() {
            let chunk = &self.chunks[self.idx];
            let chunk_path = self.root.join(&chunk.hash[..2]).join(format!("{}.zst", chunk.hash));
            let (mut reader, intra_skip) = open_blob_reader_at(&chunk_path, self.skip_in_first)?;
            self.skip_in_first = 0;
            if intra_skip > 0 {
                let skipped = std::io::copy(&mut (&mut reader).take(intra_skip), &mut std::io::sink())?;
                if skipped < intra_skip {
                    return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "chunk shorter than recipe"));
                }
            }
            self.current = Some(reader);
            return Ok(true);
        }
        Ok(false)
    }
}

impl Read for VirtualReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.current.is_none() && !self.open_chunk()? {
                return Ok(0);
            }
            let r = self.current.as_mut().unwrap();
            match r.read(buf) {
                Ok(0) => {
                    self.current = None;
                    self.idx += 1;
                }
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

/// Open a stored blob file at byte offset `start`, returning `(reader, remaining_bytes_to_skip)`.
/// Raw (`BRAW`) and virtual (`BVIR`) blobs jump directly to `start` (skip = 0); zstd blobs
/// return `skip = start` so callers can discard the prefix in bounded bursts.
fn open_blob_reader_at(path: &Path, start: u64) -> std::io::Result<(Box<dyn Read + Send>, u64)> {
    let mut file = std::fs::File::open(path)?;
    let mut magic = [0u8; 4];
    let n = read_up_to(&mut file, &mut magic)?;
    if n == RAW_MAGIC.len() && &magic == RAW_MAGIC {
        file.seek(SeekFrom::Start(RAW_MAGIC.len() as u64 + start))?;
        return Ok((Box::new(std::io::BufReader::with_capacity(64 * 1024, file)), 0));
    }
    if n == VIRTUAL_MAGIC.len() && &magic == VIRTUAL_MAGIC {
        let mut raw = Vec::new();
        file.read_to_end(&mut raw)?;
        let chunks: Vec<baper_sync_proto::ChunkRef> = serde_json::from_slice(&raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("invalid BVIR recipe: {e}")))?;
        let root = path
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid blob path"))?
            .to_path_buf();
        return Ok((Box::new(VirtualReader::open_at(root, chunks, start)?), 0));
    }
    file.seek(SeekFrom::Start(0))?;
    Ok((Box::new(zstd::stream::read::Decoder::new(file)?), start))
}

/// Open a stored blob file for reading its original bytes (zstd, `BRAW` raw, or `BVIR` virtual).
fn open_blob_reader(path: &Path) -> std::io::Result<Box<dyn Read + Send>> {
    Ok(open_blob_reader_at(path, 0)?.0)
}

/// Whether a stored blob file is plain zstd-compressed (neither `BRAW` nor `BVIR`).
fn file_is_compressed(path: &Path) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else { return true };
    let mut magic = [0u8; 4];
    !matches!(read_up_to(&mut file, &mut magic), Ok(4) if &magic == RAW_MAGIC || &magic == VIRTUAL_MAGIC)
}

/// Whether the blob file at `path` is a `BRAW` raw file (which servers before protocol 2
/// cannot read). Errors when the file cannot be read.
pub fn blob_file_is_raw(path: &Path) -> std::io::Result<bool> {
    let mut file = std::fs::File::open(path)?;
    let mut magic = [0u8; 4];
    Ok(read_up_to(&mut file, &mut magic)? == RAW_MAGIC.len() && &magic == RAW_MAGIC)
}

/// Whether the blob file at `path` is a `BVIR` virtual composed recipe file.
pub fn blob_file_is_virtual(path: &Path) -> std::io::Result<bool> {
    let mut file = std::fs::File::open(path)?;
    let mut magic = [0u8; 4];
    Ok(read_up_to(&mut file, &mut magic)? == VIRTUAL_MAGIC.len() && &magic == VIRTUAL_MAGIC)
}

/// SHA-256 (lowercase hex) and length of the original bytes stored in blob file `path`
/// (zstd or `BRAW`), streamed. Used to verify backups and restored stores.
pub fn hash_blob_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut reader = open_blob_reader(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

impl BlobStore {
    pub fn open(root: &Path, max_blob_bytes: u64, zstd_level: i32) -> AppResult<Self> {
        std::fs::create_dir_all(root)?;
        std::fs::create_dir_all(root.join(".tmp"))?;
        std::fs::create_dir_all(root.join(".uploads"))?;
        Ok(Self {
            root: root.to_path_buf(),
            max_blob_bytes,
            zstd_level: zstd_level.clamp(1, 19),
            write_probe: Default::default(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn max_blob_bytes(&self) -> u64 {
        self.max_blob_bytes
    }

    /// Directory holding the partial files of resumable uploads (on the data volume).
    pub fn uploads_dir(&self) -> PathBuf {
        self.root.join(".uploads")
    }

    /// Whether uploads can be stored: writes and removes a small file, so a full or read-only
    /// volume is noticed. The result is reused for [`WRITE_PROBE_TTL`] because health endpoints
    /// are public. Blocking.
    pub fn is_writable(&self) -> bool {
        let mut last = self.write_probe.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, ok)) = *last {
            if at.elapsed() < WRITE_PROBE_TTL {
                return ok;
            }
        }
        let path = self.root.join(".tmp").join(WRITE_PROBE_FILE);
        let res = std::fs::write(&path, [0u8; 4096]);
        let _ = std::fs::remove_file(&path);
        if let Err(e) = &res {
            tracing::error!(error = %e, "blob storage is not writable");
        }
        *last = Some((std::time::Instant::now(), res.is_ok()));
        res.is_ok()
    }

    pub fn blob_path(&self, hash: &str) -> AppResult<PathBuf> {
        if !is_valid_sha256(hash) {
            return Err(AppError::bad_request("invalid sha256 hash"));
        }
        Ok(self.root.join(&hash[..2]).join(format!("{hash}.zst")))
    }

    pub fn exists(&self, hash: &str) -> bool {
        self.blob_path(hash).is_ok_and(|p| p.is_file())
    }

    /// Last-modified time of the stored blob file in Unix ms (used by GC grace checks).
    pub fn modified_ms(&self, hash: &str) -> Option<i64> {
        let meta = std::fs::metadata(self.blob_path(hash).ok()?).ok()?;
        let since = meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(since.as_millis() as i64)
    }

    /// Stream an incoming upload into a temporary file, computing SHA-256 on the fly,
    /// enforcing `max_blob_bytes`, verifying `expected_hash`, and atomically renaming
    /// into the CAS directory. The first 64 KiB decide the format: zstd, or raw (with a
    /// `BRAW` header) when zstd would not shrink the data. When the blob is already
    /// stored the upload is only hashed (proof of possession), not written again.
    ///
    /// Network bytes are collected on the async side in [`UPLOAD_BATCH_BYTES`] batches and
    /// each batch is hashed/compressed/written in one short blocking burst: a slow client
    /// never pins a thread of the (capped) blocking pool for the length of its transfer.
    /// The file is fsynced before the rename and the directory after it.
    pub async fn put_stream<S, E>(&self, expected_hash: &str, stream: S) -> AppResult<StoredBlob>
    where
        S: Stream<Item = Result<bytes::Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        self.put_stream_with_pending_quota(expected_hash, stream, None).await
    }

    /// Stream upload into CAS while also enforcing an optional `(used_bytes, quota_bytes)`
    /// pending-upload ceiling as chunks arrive (catches chunked streams without `Content-Length`).
    pub async fn put_stream_with_pending_quota<S, E>(
        &self,
        expected_hash: &str,
        mut stream: S,
        pending_quota: Option<(i64, i64)>,
    ) -> AppResult<StoredBlob>
    where
        S: Stream<Item = Result<bytes::Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        use futures_util::StreamExt;

        let target = self.blob_path(expected_hash)?;
        let expected_owned = expected_hash.to_string();
        let verify_only = tokio::fs::try_exists(&target).await.unwrap_or(false);

        let tmp_path = self.root.join(".tmp").join(format!("{}.tmp", uuid::Uuid::new_v4()));
        let max_bytes = self.max_blob_bytes;

        let mut state = Some(UploadState {
            sink: if verify_only { Sink::Discard } else { Sink::Pending(Vec::new()) },
            hasher: Sha256::new(),
            tmp: tmp_path.clone(),
            level: self.zstd_level,
        });
        let mut raw_total: u64 = 0;
        let pumped: AppResult<(String, Option<(u64, bool)>)> = async {
            let mut batch: Vec<bytes::Bytes> = Vec::new();
            let mut batch_len = 0usize;
            while let Some(item) = stream.next().await {
                let chunk = item.map_err(|e| AppError::bad_request(format!("upload stream interrupted: {e}")))?;
                if chunk.is_empty() {
                    continue;
                }
                raw_total = raw_total.saturating_add(chunk.len() as u64);
                if raw_total > max_bytes {
                    return Err(AppError::payload_too_large(format!("blob exceeds maximum size of {max_bytes} bytes")));
                }
                if let Some((used, limit)) = pending_quota {
                    if used.saturating_add(raw_total as i64) > limit {
                        return Err(AppError::quota(QuotaInfo {
                            scope: "pending_uploads".into(),
                            quota_bytes: limit,
                            used_bytes: used,
                            needed_bytes: raw_total as i64,
                        }));
                    }
                }
                batch_len += chunk.len();
                batch.push(chunk);
                if batch_len >= UPLOAD_BATCH_BYTES {
                    let st = state.take().ok_or_else(|| AppError::internal("upload state lost"))?;
                    let chunks = std::mem::take(&mut batch);
                    batch_len = 0;
                    state = Some(blocking(move || st.absorb(chunks)).await?);
                }
            }
            let st = state.take().ok_or_else(|| AppError::internal("upload state lost"))?;
            blocking(move || st.absorb(batch)?.finish()).await
        }
        .await;

        let (actual_hash, written) = match pumped {
            Ok(v) => v,
            Err(e) => {
                drop(state); // closes the temp file (if a batch was still pending) before removal
                if let Err(rm) = tokio::fs::remove_file(&tmp_path).await {
                    if rm.kind() != std::io::ErrorKind::NotFound {
                        tracing::warn!(path = %tmp_path.display(), error = %rm, "failed to remove aborted blob temp file");
                    }
                }
                return Err(e);
            }
        };
        let raw_size = raw_total;
        if actual_hash != expected_owned {
            if let Err(rm) = tokio::fs::remove_file(&tmp_path).await {
                if rm.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(path = %tmp_path.display(), error = %rm, "failed to remove mismatched blob temp file");
                }
            }
            return Err(AppError::bad_request(format!(
                "sha256 mismatch: expected {expected_owned}, got {actual_hash}"
            )));
        }

        let Some((written_size, written_compressed)) = written else {
            // Verify-only upload of an already-stored blob (off the async worker thread).
            let target_c = target.clone();
            let hash_c = actual_hash.clone();
            let (stored_size, compressed) = blocking(move || -> AppResult<(i64, bool)> {
                let meta = std::fs::metadata(&target_c).map_err(|e| {
                    AppError::new(
                        ErrorCode::RetryUpload,
                        format!("blob {hash_c} disappeared during a deduplicated upload; retry"),
                    )
                    .retry_after(1)
                    .with_source(e)
                })?;
                Ok((meta.len() as i64, file_is_compressed(&target_c)))
            })
            .await?;
            return Ok(StoredBlob {
                compressed,
                hash: actual_hash,
                raw_size: raw_size as i64,
                stored_size,
                deduplicated: true,
            });
        };

        let root = self.root.clone();
        let (deduplicated, stored_size, compressed) = blocking(move || -> AppResult<(bool, u64, bool)> {
            if target.is_file() {
                let _ = std::fs::remove_file(&tmp_path);
                return Ok(match std::fs::metadata(&target) {
                    Ok(meta) => (true, meta.len(), file_is_compressed(&target)),
                    Err(_) => (true, written_size, written_compressed),
                });
            }
            let parent = target.parent().ok_or_else(|| AppError::internal("blob path has no parent"))?;
            let new_shard = !parent.is_dir();
            if new_shard {
                std::fs::create_dir_all(parent)?;
            }
            // On Windows, rename fails if target raced into existence — tolerate AlreadyExists.
            if let Err(e) = std::fs::rename(&tmp_path, &target) {
                let _ = std::fs::remove_file(&tmp_path);
                if !target.is_file() {
                    return Err(e.into());
                }
                return Ok((true, written_size, written_compressed));
            }
            // Make the rename (and a newly created shard directory) durable.
            sync_dir(parent)?;
            if new_shard {
                sync_dir(&root)?;
            }
            Ok((false, written_size, written_compressed))
        })
        .await?;

        Ok(StoredBlob {
            hash: actual_hash,
            raw_size: raw_size as i64,
            stored_size: stored_size as i64,
            deduplicated,
            compressed,
        })
    }

    /// Store raw bytes directly (convenience wrapper used in tests / internal helpers).
    pub async fn put_bytes(&self, expected_hash: &str, data: bytes::Bytes) -> AppResult<StoredBlob> {
        let stream = futures_util::stream::iter(std::iter::once(Ok::<bytes::Bytes, std::io::Error>(data)));
        self.put_stream(expected_hash, stream).await
    }

    /// Store the contents of local file `path` (a finished resumable upload) as blob
    /// `expected_hash`, verifying its SHA-256 while streaming it through [`Self::put_stream`].
    pub async fn put_file(&self, expected_hash: &str, path: &Path) -> AppResult<StoredBlob> {
        let file = tokio::fs::File::open(path).await?;
        let stream = ReaderStream::with_capacity(file, 256 * 1024);
        self.put_stream(expected_hash, stream).await
    }

    /// Store a virtual composed blob (`BVIR` recipe) without duplicating chunk bytes on disk.
    /// Streams every chunk once to verify exact declared sizes and whole-file SHA-256, then
    /// writes a tiny `BVIR` recipe file atomically into the CAS directory.
    pub async fn put_virtual(
        &self,
        expected_hash: &str,
        chunks: &[baper_sync_proto::ChunkRef],
    ) -> AppResult<StoredBlob> {
        let target = self.blob_path(expected_hash)?;
        let expected_owned = expected_hash.to_string();
        let chunks_owned = chunks.to_vec();
        let root = self.root.clone();
        let tmp_path = self.root.join(".tmp").join(format!("{}.bvir", uuid::Uuid::new_v4()));
        let max_bytes = self.max_blob_bytes;

        blocking(move || -> AppResult<StoredBlob> {
            let mut hasher = Sha256::new();
            let mut total_raw = 0u64;
            let mut buf = vec![0u8; 256 * 1024];
            for (idx, chunk) in chunks_owned.iter().enumerate() {
                let cpath = root.join(&chunk.hash[..2]).join(format!("{}.zst", chunk.hash));
                let mut reader = open_blob_reader(&cpath).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        AppError::new(ErrorCode::MissingChunks, "1 chunk(s) must be uploaded to this vault first")
                            .with("missing", vec![chunk.hash.clone()])
                    } else {
                        AppError::from(e)
                    }
                })?;
                let mut got = 0i64;
                loop {
                    let n = match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e.into()),
                    };
                    got += n as i64;
                    if got > chunk.size {
                        return Err(AppError::bad_request(format!(
                            "chunk {idx} is larger than its declared {} bytes",
                            chunk.size
                        )));
                    }
                    total_raw = total_raw.saturating_add(n as u64);
                    if total_raw > max_bytes {
                        return Err(AppError::payload_too_large(format!(
                            "blob exceeds maximum size of {max_bytes} bytes"
                        )));
                    }
                    hasher.update(&buf[..n]);
                }
                if got != chunk.size {
                    return Err(AppError::bad_request(format!(
                        "chunk {idx} is {got} bytes, not its declared {}",
                        chunk.size
                    )));
                }
            }
            let actual = hex::encode(hasher.finalize());
            if actual != expected_owned {
                return Err(AppError::bad_request(format!("sha256 mismatch: expected {expected_owned}, got {actual}")));
            }
            if target.is_file() {
                let meta = std::fs::metadata(&target)?;
                return Ok(StoredBlob {
                    hash: actual,
                    raw_size: total_raw as i64,
                    stored_size: meta.len() as i64,
                    deduplicated: true,
                    compressed: file_is_compressed(&target),
                });
            }
            let recipe_json = serde_json::to_vec(&chunks_owned)?;
            let mut file = std::fs::File::create(&tmp_path)?;
            file.write_all(VIRTUAL_MAGIC)?;
            file.write_all(&recipe_json)?;
            file.sync_all()?;
            let stored_size = file.metadata()?.len();
            drop(file);

            let parent = target.parent().ok_or_else(|| AppError::internal("blob path has no parent"))?;
            let new_shard = !parent.is_dir();
            if new_shard {
                std::fs::create_dir_all(parent)?;
            }
            if let Err(e) = std::fs::rename(&tmp_path, &target) {
                let _ = std::fs::remove_file(&tmp_path);
                if !target.is_file() {
                    return Err(e.into());
                }
                return Ok(StoredBlob {
                    hash: actual,
                    raw_size: total_raw as i64,
                    stored_size: stored_size as i64,
                    deduplicated: true,
                    compressed: false,
                });
            }
            sync_dir(parent)?;
            if new_shard {
                sync_dir(&root)?;
            }
            Ok(StoredBlob {
                hash: actual,
                raw_size: total_raw as i64,
                stored_size: stored_size as i64,
                deduplicated: false,
                compressed: false,
            })
        })
        .await
    }

    /// Zero-copy raw zstd passthrough: if blob `hash` is stored as a plain zstd stream on
    /// disk (neither `BRAW` nor `BVIR`), returns `(ReaderStream<tokio::fs::File>, on_disk_len)`
    /// so `GET /blobs/{hash}` can serve it with `Content-Encoding: zstd` and zero CPU decode.
    pub async fn open_raw_zstd_passthrough(
        &self,
        hash: &str,
    ) -> AppResult<Option<(impl Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static, u64)>> {
        let path = self.blob_path(hash)?;
        let path_c = path.clone();
        let meta_opt = blocking(move || -> AppResult<Option<u64>> {
            let meta = match std::fs::metadata(&path_c) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            if !file_is_compressed(&path_c) {
                return Ok(None);
            }
            Ok(Some(meta.len()))
        })
        .await?;
        let Some(disk_len) = meta_opt else {
            return Ok(None);
        };
        let file = tokio::fs::File::open(&path).await?;
        Ok(Some((ReaderStream::with_capacity(file, DOWNLOAD_CHUNK_BYTES), disk_len)))
    }

    /// Stream decompressed raw bytes of blob `hash` without loading the entire file into RAM.
    pub async fn open_decompressed_stream(
        &self,
        hash: &str,
    ) -> AppResult<impl Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static> {
        self.open_range_stream(hash, 0, None).await
    }

    /// Stream `len` original bytes of blob `hash` starting at byte `start` (`None` = to the
    /// end). Raw (`BRAW`) blobs seek straight to the offset; zstd blobs decode and discard
    /// the prefix. Each chunk is decoded in a short blocking burst, so a slow downloader
    /// never pins a blocking thread. A read error ends the stream with an error (instead of
    /// a silent EOF), so a response with `Content-Length` is aborted, never truncated.
    pub async fn open_range_stream(
        &self,
        hash: &str,
        start: u64,
        len: Option<u64>,
    ) -> AppResult<impl Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static> {
        let path = self.blob_path(hash)?;
        let hash_owned = hash.to_string();
        // `(reader, bytes still to discard)`: raw blobs seek, zstd blobs skip while streaming.
        let (reader, skip) = blocking(move || -> AppResult<(Box<dyn Read + Send>, u64)> {
            open_blob_reader_at(&path, start).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    AppError::not_found(format!("blob {hash_owned} not found"))
                } else {
                    e.into()
                }
            })
        })
        .await?;

        struct DlState {
            reader: Option<Box<dyn Read + Send>>,
            remaining: Option<u64>,
            skip: u64,
        }
        let init = DlState { reader: Some(reader), remaining: len, skip };
        Ok(futures_util::stream::unfold(init, |mut st| async move {
            let mut reader = st.reader.take()?;
            // Discard a zstd range prefix in bounded bursts, so `Range: bytes=-1` on a large
            // compressible blob never holds a blocking thread for the whole decode.
            while st.skip > 0 {
                let n = st.skip.min(SKIP_BURST_BYTES);
                let res = tokio::task::spawn_blocking(move || {
                    let skipped = std::io::copy(&mut (&mut reader).take(n), &mut std::io::sink())?;
                    Ok::<_, std::io::Error>((reader, skipped))
                })
                .await;
                match res {
                    Ok(Ok((r, skipped))) if skipped == n => {
                        reader = r;
                        st.skip -= n;
                    }
                    Ok(Ok(_)) => {
                        let e =
                            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "range start beyond end of blob");
                        return Some((Err(e), st));
                    }
                    Ok(Err(e)) => return Some((Err(e), st)),
                    Err(e) => return Some((Err(std::io::Error::other(e.to_string())), st)),
                }
            }
            let want = st.remaining.map_or(DOWNLOAD_CHUNK_BYTES, |r| r.min(DOWNLOAD_CHUNK_BYTES as u64) as usize);
            if want == 0 {
                return None;
            }
            let res = tokio::task::spawn_blocking(move || {
                let mut buf = vec![0u8; want];
                let n = read_up_to(&mut reader, &mut buf)?;
                buf.truncate(n);
                Ok::<_, std::io::Error>((reader, buf))
            })
            .await;
            match res {
                Ok(Ok((reader, buf))) if buf.is_empty() => {
                    drop(reader);
                    match st.remaining {
                        Some(r) if r > 0 => Some((
                            Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "blob shorter than expected")),
                            st,
                        )),
                        _ => None,
                    }
                }
                Ok(Ok((reader, buf))) => {
                    st.remaining = st.remaining.map(|r| r - buf.len() as u64);
                    st.reader = Some(reader);
                    Some((Ok(bytes::Bytes::from(buf)), st))
                }
                Ok(Err(e)) => Some((Err(e), st)),
                Err(e) => Some((Err(std::io::Error::other(e.to_string())), st)),
            }
        }))
    }

    /// Read full decompressed bytes (convenience helper for tests).
    pub async fn get_bytes(&self, hash: &str) -> AppResult<Vec<u8>> {
        let path = self.blob_path(hash)?;
        if !path.is_file() {
            return Err(AppError::not_found(format!("blob {hash} not found")));
        }
        tokio::task::spawn_blocking(move || -> AppResult<Vec<u8>> {
            let mut decoder = open_blob_reader(&path)?;
            let mut out = Vec::new();
            std::io::Read::read_to_end(&mut decoder, &mut out)?;
            Ok(out)
        })
        .await?
    }

    /// Delete an unreferenced blob file from disk (used by garbage collection).
    pub fn delete(&self, hash: &str) -> AppResult<bool> {
        let path = self.blob_path(hash)?;
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Atomically write verified plaintext `data` to the CAS store as a plain zstd file
    /// (used when materializing `blob_inline` rows to disk before a rollback).
    pub fn write_zstd_bytes(&self, expected_hash: &str, data: &[u8]) -> AppResult<u64> {
        let actual = baper_sync_proto::sha256_hex(data);
        if actual != expected_hash {
            return Err(AppError::internal(format!(
                "inline blob hash mismatch: expected {expected_hash}, got {actual}"
            )));
        }
        let target = self.blob_path(expected_hash)?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = self.root.join(".tmp").join(format!("{}.materialize", uuid::Uuid::new_v4()));
        let guard = TempFileGuard(tmp.clone());
        let file = std::fs::File::create(&tmp)?;
        let mut enc = zstd::stream::write::Encoder::new(file, self.zstd_level)
            .map_err(|e| AppError::internal_source("zstd init", e))?;
        enc.write_all(data)?;
        let mut file = enc.finish()?;
        file.flush()?;
        file.sync_all()?;
        let stored_size = file.metadata()?.len();
        drop(file);
        std::fs::rename(&tmp, &target)?;
        std::mem::forget(guard);
        if let Some(parent) = target.parent() {
            let _ = sync_dir(parent);
        }
        Ok(stored_size)
    }

    /// Rewrite blob `hash` from the `BRAW` raw or `BVIR` virtual format to a plain zstd stream
    /// (the only format servers before protocol 2 read), for a rollback to such a binary.
    pub fn rewrite_raw_as_zstd(&self, hash: &str) -> AppResult<Option<u64>> {
        let path = self.blob_path(hash)?;
        if !blob_file_is_raw(&path)? && !blob_file_is_virtual(&path)? {
            return Ok(None);
        }
        let tmp = self.root.join(".tmp").join(format!("{}.downgrade", uuid::Uuid::new_v4()));
        let result = (|| -> AppResult<u64> {
            let mut reader = open_blob_reader(&path)?;
            let file = std::fs::File::create(&tmp)?;
            let mut enc = zstd::stream::write::Encoder::new(file, self.zstd_level)
                .map_err(|e| AppError::internal_source("zstd init", e))?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                };
                hasher.update(&buf[..n]);
                enc.write_all(&buf[..n])?;
            }
            let actual = hex::encode(hasher.finalize());
            if actual != hash {
                return Err(AppError::internal(format!("blob {hash} is corrupt on disk (content hashes to {actual})")));
            }
            let file = enc.finish()?;
            file.sync_all()?;
            let size = file.metadata()?.len();
            drop(file);
            std::fs::rename(&tmp, &path)?;
            if let Some(parent) = path.parent() {
                sync_dir(parent)?;
            }
            Ok(size)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result.map(Some)
    }

    /// Names of the two-hex-digit shard directories that hold blob files.
    pub fn shard_names(&self) -> AppResult<Vec<String>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit()) && entry.file_type()?.is_dir() {
                out.push(name);
            }
        }
        out.sort();
        Ok(out)
    }

    /// Blob hashes stored in one shard directory (see [`Self::shard_names`]).
    pub fn list_shard(&self, shard: &str) -> AppResult<Vec<String>> {
        let mut out = Vec::new();
        let dir = self.root.join(shard);
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        for sub in entries {
            let sub = sub?;
            if let Some(hash) = sub.file_name().to_str().and_then(|f| f.strip_suffix(".zst")) {
                if is_valid_sha256(hash) && hash.starts_with(shard) {
                    out.push(hash.to_string());
                }
            }
        }
        Ok(out)
    }

    /// List all blob hashes present on disk (backups; GC walks shard by shard instead).
    pub fn list_hashes(&self) -> AppResult<Vec<String>> {
        let mut out = Vec::new();
        for shard in self.shard_names()? {
            out.extend(self.list_shard(&shard)?);
        }
        Ok(out)
    }

    /// Delete files in `.tmp/` (uploads and downgrades a crash or kill left behind) whose
    /// last write is older than `min_age`. Returns `(files removed, bytes freed)`; with
    /// `dry_run` only counts them.
    pub fn sweep_tmp(&self, min_age: std::time::Duration, dry_run: bool) -> (usize, u64) {
        let Ok(entries) = std::fs::read_dir(self.root.join(".tmp")) else { return (0, 0) };
        let now = std::time::SystemTime::now();
        let (mut n, mut bytes) = (0usize, 0u64);
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.is_file() {
                continue;
            }
            let old = meta.modified().ok().and_then(|m| now.duration_since(m).ok()).is_some_and(|age| age >= min_age);
            if old && (dry_run || std::fs::remove_file(entry.path()).is_ok()) {
                n += 1;
                bytes += meta.len();
            }
        }
        (n, bytes)
    }

    /// Move a corrupt blob file out of the store into `.quarantine/` (kept for inspection).
    /// The blob then counts as missing, so `blobs/missing` asks clients to upload it again
    /// and the next upload of the same content heals the store.
    pub fn quarantine(&self, hash: &str) -> AppResult<PathBuf> {
        let src = self.blob_path(hash)?;
        let dir = self.root.join(".quarantine");
        std::fs::create_dir_all(&dir)?;
        let dest = dir.join(format!("{hash}.{}.zst", chrono::Utc::now().format("%Y%m%dT%H%M%S")));
        std::fs::rename(&src, &dest)?;
        if let Some(parent) = src.parent() {
            let _ = sync_dir(parent);
        }
        Ok(dest)
    }
}

/// If `path` is a `BVIR` virtual-composed blob recipe, parse and return its constituent chunks.
/// Returns `Ok(None)` for standard zstd or `BRAW` files.
pub fn read_virtual_chunks(path: &Path) -> std::io::Result<Option<Vec<baper_sync_proto::ChunkRef>>> {
    let mut f = std::fs::File::open(path)?;
    let mut magic = [0u8; 4];
    if f.read(&mut magic)? != 4 || &magic != VIRTUAL_MAGIC {
        return Ok(None);
    }
    let mut raw = Vec::new();
    f.read_to_end(&mut raw)?;
    let chunks: Vec<baper_sync_proto::ChunkRef> =
        serde_json::from_slice(&raw).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(chunks))
}

/// Unified lookup result across all 5 blob representations (`BZST`, `BRAW`, `BVIR`,
/// SQLite `blob_inline`, and S3 cold tier).
pub enum ResolvedBlob {
    /// Micro-blob stored inline in SQLite `blob_inline`.
    Inline(Vec<u8>),
    /// Ready to read from local CAS file (`BZST`, `BRAW`, or `BVIR` with all chunks hydrated).
    LocalFile,
}

/// Ensure `hash` (and, if it is a `BVIR` virtual recipe, every constituent chunk) is present
/// on local CAS disk, hydrating missing objects from `s3` on demand.
pub async fn hydrate_local_or_virtual_chunks(
    blobs: &BlobStore,
    s3: &crate::s3::S3Config,
    hash: &str,
    s3_synced: bool,
) -> AppResult<()> {
    if !blobs.exists(hash) && s3_synced {
        s3.hydrate_to_store(hash, blobs).await?;
    }
    if blobs.exists(hash) {
        let path = blobs.blob_path(hash)?;
        if let Ok(Some(chunks)) = read_virtual_chunks(&path) {
            for chunk in chunks {
                if !blobs.exists(&chunk.hash) {
                    let _ = s3.hydrate_to_store(&chunk.hash, blobs).await;
                }
            }
        }
    }
    Ok(())
}

/// Unified async blob resolver: checks `blob_inline`, hydrates missing local blobs from S3
/// when `s3_synced`, and hydrates any missing constituent chunks of a `BVIR` recipe from S3.
pub async fn resolve_blob_for_read(
    db: &crate::db::Db,
    blobs: &BlobStore,
    s3: Option<&crate::s3::S3Config>,
    hash: &str,
) -> AppResult<ResolvedBlob> {
    let h = hash.to_string();
    let (inline, s3_synced): (Option<Vec<u8>>, bool) = db
        .run_read(move |c| {
            use rusqlite::OptionalExtension;
            let s3_flag: bool = c
                .query_row("SELECT s3_synced != 0 FROM blobs WHERE hash = ?1", [&h], |r| r.get(0))
                .optional()?
                .unwrap_or(false);
            let inline = c.query_row("SELECT data FROM blob_inline WHERE hash = ?1", [&h], |r| r.get(0)).optional()?;
            Ok((inline, s3_flag))
        })
        .await?;
    if let Some(data) = inline {
        return Ok(ResolvedBlob::Inline(data));
    }
    if let Some(s3_cfg) = s3 {
        let _ = hydrate_local_or_virtual_chunks(blobs, s3_cfg, hash, s3_synced).await;
    }
    Ok(ResolvedBlob::LocalFile)
}

/// Blocking-thread variant of [`resolve_blob_for_read`] for synchronous streaming writers
/// (such as `.tar.zst` export or CLI maintenance).
pub fn resolve_blob_for_read_blocking(
    db: &crate::db::Db,
    blobs: &BlobStore,
    s3: Option<&crate::s3::S3Config>,
    hash: &str,
) -> AppResult<ResolvedBlob> {
    let (inline, s3_synced): (Option<Vec<u8>>, bool) = db.with_read_conn(|c| {
        use rusqlite::OptionalExtension;
        let s3_flag: bool = c
            .query_row("SELECT s3_synced != 0 FROM blobs WHERE hash = ?1", [hash], |r| r.get(0))
            .optional()?
            .unwrap_or(false);
        let inline = c.query_row("SELECT data FROM blob_inline WHERE hash = ?1", [hash], |r| r.get(0)).optional()?;
        Ok((inline, s3_flag))
    })?;
    if let Some(data) = inline {
        return Ok(ResolvedBlob::Inline(data));
    }
    if !blobs.exists(hash) && s3_synced {
        if let Some(s3_cfg) = s3 {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let _ = handle.block_on(s3_cfg.hydrate_to_store(hash, blobs));
            }
        }
    }
    if blobs.exists(hash) {
        if let Some(s3_cfg) = s3 {
            let path = blobs.blob_path(hash)?;
            if let Ok(Some(chunks)) = read_virtual_chunks(&path) {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    for chunk in chunks {
                        if !blobs.exists(&chunk.hash) {
                            let _ = handle.block_on(s3_cfg.hydrate_to_store(&chunk.hash, blobs));
                        }
                    }
                }
            }
        }
    }
    Ok(ResolvedBlob::LocalFile)
}

/// Helper trait bound assertion so `open_decompressed_stream` stays usable with `AsyncRead`.
#[allow(dead_code)]
fn _assert_async_read<T: AsyncRead>() {}

#[cfg(test)]
mod tests {
    use super::*;
    use baper_sync_proto::sha256_hex;
    use futures_util::TryStreamExt;

    #[tokio::test]
    async fn stores_verifies_deduplicates_and_streams_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path(), 1024 * 1024, 3).unwrap();

        let payload = b"# Baper Sync\n\n".repeat(200);
        let hash = sha256_hex(&payload);

        let first = store.put_bytes(&hash, bytes::Bytes::from(payload.clone())).await.unwrap();
        assert!(!first.deduplicated);
        assert_eq!(first.raw_size, payload.len() as i64);
        assert!(first.stored_size < first.raw_size); // zstd compressed!

        let second = store.put_bytes(&hash, bytes::Bytes::from(payload.clone())).await.unwrap();
        assert!(second.deduplicated);

        // Streamed download matches original bytes exactly.
        let stream = store.open_decompressed_stream(&hash).await.unwrap();
        let chunks: Vec<bytes::Bytes> = stream.try_collect().await.unwrap();
        let got: Vec<u8> = chunks.into_iter().flat_map(|c| c.to_vec()).collect();
        assert_eq!(got, payload);
    }

    fn pseudo_random(len: usize) -> Vec<u8> {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    async fn read_all(store: &BlobStore, hash: &str) -> Vec<u8> {
        let stream = store.open_decompressed_stream(hash).await.unwrap();
        let chunks: Vec<bytes::Bytes> = stream.try_collect().await.unwrap();
        chunks.into_iter().flat_map(|c| c.to_vec()).collect()
    }

    #[tokio::test]
    async fn incompressible_and_tiny_blobs_are_stored_raw() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path(), 64 * 1024 * 1024, 3).unwrap();

        // 3 MiB of random bytes streamed in 100 KiB chunks: stored raw, only the 4-byte header added.
        let random = pseudo_random(3 * 1024 * 1024);
        let hash = sha256_hex(&random);
        let chunks: Vec<Result<bytes::Bytes, std::io::Error>> =
            random.chunks(100 * 1024).map(|c| Ok(bytes::Bytes::copy_from_slice(c))).collect();
        let stored = store.put_stream(&hash, futures_util::stream::iter(chunks)).await.unwrap();
        assert!(!stored.compressed);
        assert_eq!(stored.raw_size, random.len() as i64);
        assert_eq!(stored.stored_size, random.len() as i64 + RAW_MAGIC.len() as i64);
        assert_eq!(read_all(&store, &hash).await, random);
        assert_eq!(store.get_bytes(&hash).await.unwrap(), random);

        // A 50-byte note does not grow by the zstd frame overhead.
        let note = b"# tiny note\nhello there, this is fifty bytes ok!\n".to_vec();
        let nh = sha256_hex(&note);
        let stored = store.put_bytes(&nh, bytes::Bytes::from(note.clone())).await.unwrap();
        assert!(!stored.compressed);
        assert_eq!(stored.stored_size, note.len() as i64 + 4);
        assert_eq!(read_all(&store, &nh).await, note);

        // Empty blob round-trips.
        let eh = sha256_hex(b"");
        let stored = store.put_bytes(&eh, bytes::Bytes::new()).await.unwrap();
        assert_eq!(stored.raw_size, 0);
        assert!(store.get_bytes(&eh).await.unwrap().is_empty());

        // Re-upload of a stored blob is verified but not rewritten.
        let again = store.put_bytes(&nh, bytes::Bytes::from(note.clone())).await.unwrap();
        assert!(again.deduplicated && !again.compressed);
        let err = store.put_bytes(&nh, bytes::Bytes::from_static(b"forged")).await.unwrap_err();
        assert!(err.is(ErrorCode::BadRequest), "{err}");
    }

    #[tokio::test]
    async fn compressible_large_blobs_use_zstd_and_legacy_zstd_files_still_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path(), 64 * 1024 * 1024, 3).unwrap();

        let text = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit.\n".repeat(20_000);
        let hash = sha256_hex(&text);
        let stored = store.put_bytes(&hash, bytes::Bytes::from(text.clone())).await.unwrap();
        assert!(stored.compressed);
        assert!(stored.stored_size * 10 < stored.raw_size);
        assert_eq!(read_all(&store, &hash).await, text);

        // A file written by the pre-protocol-2 server: plain zstd stream, no header.
        let legacy = b"legacy blob written before raw storage existed".to_vec();
        let lh = sha256_hex(&legacy);
        let path = store.blob_path(&lh).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, zstd::encode_all(legacy.as_slice(), 3).unwrap()).unwrap();
        assert_eq!(read_all(&store, &lh).await, legacy);
        assert_eq!(store.get_bytes(&lh).await.unwrap(), legacy);
        let again = store.put_bytes(&lh, bytes::Bytes::from(legacy.clone())).await.unwrap();
        assert!(again.deduplicated && again.compressed);
    }

    /// A client that stops sending mid-upload must not hold a thread of the blocking pool
    /// (capped at 16 in production; 1 here).
    #[test]
    fn stalled_upload_does_not_pin_a_blocking_thread() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let store = BlobStore::open(dir.path(), 64 * 1024 * 1024, 3).unwrap();
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<bytes::Bytes, std::io::Error>>();
            // More than one batch arrives, then the peer goes quiet.
            tx.send(Ok(bytes::Bytes::from(pseudo_random(UPLOAD_BATCH_BYTES + 4096)))).unwrap();
            let stream =
                Box::pin(futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|v| (v, rx)) }));
            let s = store.clone();
            let upload = tokio::spawn(async move { s.put_stream(&"a".repeat(64), stream).await });
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;

            let other =
                tokio::time::timeout(std::time::Duration::from_secs(5), tokio::task::spawn_blocking(|| 42)).await;
            assert_eq!(other.expect("blocking pool starved by a stalled upload").unwrap(), 42);

            drop(tx);
            assert!(upload.await.unwrap().is_err_and(|e| e.is(ErrorCode::BadRequest))); // hash mismatch
            assert_eq!(std::fs::read_dir(dir.path().join(".tmp")).unwrap().count(), 0);
        });
    }

    #[tokio::test]
    async fn range_streams_match_slices_for_raw_and_zstd_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path(), 64 * 1024 * 1024, 3).unwrap();
        let raw = pseudo_random(600 * 1024);
        let text = b"zstd friendly line of text\n".repeat(30_000);
        // Larger than one skip burst, so a range near the end skips in several bursts.
        let big = b"0123456789abcdef".repeat(SKIP_BURST_BYTES as usize / 16 * 2 + 1000);
        let n = big.len() as u64;
        let h = sha256_hex(&big);
        store.put_bytes(&h, bytes::Bytes::from(big.clone())).await.unwrap();
        let s = store.open_range_stream(&h, n - 20, Some(20)).await.unwrap();
        let chunks: Vec<bytes::Bytes> = s.try_collect().await.unwrap();
        assert_eq!(chunks.concat(), &big[(n - 20) as usize..]);
        for data in [raw, text] {
            let h = sha256_hex(&data);
            store.put_bytes(&h, bytes::Bytes::from(data.clone())).await.unwrap();
            for (start, len) in [(0u64, 10u64), (1, 300_000), (299_999, 2), (data.len() as u64 - 1, 1)] {
                let s = store.open_range_stream(&h, start, Some(len)).await.unwrap();
                let chunks: Vec<bytes::Bytes> = s.try_collect().await.unwrap();
                let got: Vec<u8> = chunks.into_iter().flat_map(|c| c.to_vec()).collect();
                assert_eq!(got, &data[start as usize..(start + len) as usize]);
            }
        }
    }

    #[test]
    fn sweep_tmp_removes_only_old_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path(), 1024, 3).unwrap();
        let old = dir.path().join(".tmp").join("old.tmp");
        std::fs::write(&old, b"abc").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(7200))
            .unwrap();
        std::fs::write(dir.path().join(".tmp").join("new.tmp"), b"x").unwrap();
        assert_eq!(store.sweep_tmp(std::time::Duration::from_secs(3600), true), (1, 3));
        assert!(old.exists());
        assert_eq!(store.sweep_tmp(std::time::Duration::from_secs(3600), false), (1, 3));
        assert!(!old.exists());
        assert_eq!(std::fs::read_dir(dir.path().join(".tmp")).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn rejects_hash_mismatch_and_oversized_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path(), 64, 3).unwrap();

        let wrong_hash = sha256_hex(b"expected");
        let err = store.put_bytes(&wrong_hash, bytes::Bytes::from_static(b"actual")).await.unwrap_err();
        assert!(err.is(ErrorCode::BadRequest), "{err}");

        let big = vec![b'a'; 128];
        let big_hash = sha256_hex(&big);
        let err = store.put_bytes(&big_hash, bytes::Bytes::from(big)).await.unwrap_err();
        assert!(err.is(ErrorCode::PayloadTooLarge), "{err}");
        // No temp files are left behind.
        assert_eq!(std::fs::read_dir(dir.path().join(".tmp")).unwrap().count(), 0);
    }
}
