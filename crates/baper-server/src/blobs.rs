use crate::error::{AppError, AppResult};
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
/// Bytes of the upload sampled to decide between zstd and raw storage.
const SAMPLE_BYTES: usize = 64 * 1024;
/// Store raw when zstd output of the sample is larger than this fraction of its input.
const RAW_RATIO: f64 = 0.97;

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
}

/// `(sha256 hex, raw bytes received, Some((stored size, compressed)) unless verify-only)`.
type WriteOutcome = (String, u64, Option<(u64, bool)>);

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
            zstd::bulk::compress(probe, level).map_err(|e| AppError::Internal(format!("zstd sample: {e}")))?.len();
        let file = std::fs::File::create(tmp)?;
        if compressed_len as f64 > probe.len() as f64 * RAW_RATIO {
            let mut w = std::io::BufWriter::with_capacity(256 * 1024, file);
            w.write_all(RAW_MAGIC)?;
            w.write_all(sample)?;
            Ok(Sink::Raw(w))
        } else {
            let mut enc = zstd::stream::write::Encoder::new(file, level)
                .map_err(|e| AppError::Internal(format!("zstd init: {e}")))?;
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
            Sink::Zstd(enc) => {
                let mut file = enc.finish()?;
                file.flush()?;
                Ok(Some((file.metadata()?.len(), true)))
            }
            Sink::Raw(w) => {
                let file = w.into_inner().map_err(|e| AppError::Internal(e.to_string()))?;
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

/// Open a stored blob file for reading its original bytes (zstd or `BRAW` raw).
fn open_blob_reader(path: &Path) -> std::io::Result<Box<dyn Read + Send>> {
    let mut file = std::fs::File::open(path)?;
    let mut magic = [0u8; 4];
    let n = read_up_to(&mut file, &mut magic)?;
    if n == RAW_MAGIC.len() && &magic == RAW_MAGIC {
        return Ok(Box::new(std::io::BufReader::with_capacity(64 * 1024, file)));
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(Box::new(zstd::stream::read::Decoder::new(file)?))
}

/// Whether a stored blob file is zstd-compressed (anything but a `BRAW` file).
fn file_is_compressed(path: &Path) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else { return true };
    let mut magic = [0u8; 4];
    !matches!(read_up_to(&mut file, &mut magic), Ok(4) if &magic == RAW_MAGIC)
}

/// Whether the blob file at `path` is a `BRAW` raw file (which servers before protocol 2
/// cannot read). Errors when the file cannot be read.
pub fn blob_file_is_raw(path: &Path) -> std::io::Result<bool> {
    let mut file = std::fs::File::open(path)?;
    let mut magic = [0u8; 4];
    Ok(read_up_to(&mut file, &mut magic)? == RAW_MAGIC.len() && &magic == RAW_MAGIC)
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
        Ok(Self { root: root.to_path_buf(), max_blob_bytes, zstd_level: zstd_level.clamp(1, 19) })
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

    pub fn is_writable(&self) -> bool {
        self.root.is_dir() && self.root.join(".tmp").is_dir()
    }

    pub fn blob_path(&self, hash: &str) -> AppResult<PathBuf> {
        if !is_valid_sha256(hash) {
            return Err(AppError::BadRequest("invalid sha256 hash".into()));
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
    pub async fn put_stream<S, E>(&self, expected_hash: &str, mut stream: S) -> AppResult<StoredBlob>
    where
        S: Stream<Item = Result<bytes::Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        use futures_util::StreamExt;

        let target = self.blob_path(expected_hash)?;
        let expected_owned = expected_hash.to_string();
        let verify_only = target.is_file();

        let tmp_path = self.root.join(".tmp").join(format!("{}.tmp", uuid::Uuid::new_v4()));
        let max_bytes = self.max_blob_bytes;
        let level = self.zstd_level;

        // Channel chunks to a dedicated blocking encoder task so zstd compression
        // and disk writes never block the Tokio executor.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(8);
        let tmp_for_task = tmp_path.clone();

        let writer_handle = tokio::task::spawn_blocking(move || -> AppResult<WriteOutcome> {
            let mut sink = if verify_only { Sink::Discard } else { Sink::Pending(Vec::new()) };
            let mut hasher = Sha256::new();
            let mut raw_total: u64 = 0;

            let mut pump = || -> AppResult<()> {
                while let Some(chunk) = rx.blocking_recv() {
                    raw_total = raw_total.saturating_add(chunk.len() as u64);
                    if raw_total > max_bytes {
                        return Err(AppError::PayloadTooLarge(format!(
                            "blob exceeds maximum size of {max_bytes} bytes"
                        )));
                    }
                    hasher.update(&chunk);
                    sink.write(&chunk, &tmp_for_task, level)?;
                }
                Ok(())
            };
            let pumped = pump();
            let finished = pumped.and_then(|()| sink.finish(&tmp_for_task, level));
            match finished {
                Ok(stored) => Ok((hex::encode(hasher.finalize()), raw_total, stored)),
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp_for_task);
                    Err(e)
                }
            }
        });

        let mut stream_err: Option<String> = None;
        while let Some(item) = stream.next().await {
            match item {
                Ok(chunk) => {
                    if !chunk.is_empty() && tx.send(chunk).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    stream_err = Some(e.to_string());
                    break;
                }
            }
        }
        drop(tx);

        let write_res = writer_handle.await.map_err(AppError::internal)?;
        if let Some(err) = stream_err {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(AppError::BadRequest(format!("upload stream interrupted: {err}")));
        }

        let (actual_hash, raw_size, written) = write_res?;
        if actual_hash != expected_owned {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(AppError::BadRequest(format!("sha256 mismatch: expected {expected_owned}, got {actual_hash}")));
        }

        let Some((written_size, written_compressed)) = written else {
            // Verify-only upload of an already-stored blob.
            let meta = std::fs::metadata(&target).map_err(|_| {
                AppError::Internal(format!("blob {actual_hash} disappeared during a deduplicated upload; retry"))
            })?;
            return Ok(StoredBlob {
                compressed: file_is_compressed(&target),
                hash: actual_hash,
                raw_size: raw_size as i64,
                stored_size: meta.len() as i64,
                deduplicated: true,
            });
        };
        let mut stored_size = written_size;
        let mut compressed = written_compressed;

        let deduplicated = if target.is_file() {
            let _ = std::fs::remove_file(&tmp_path);
            if let Ok(meta) = std::fs::metadata(&target) {
                stored_size = meta.len();
                compressed = file_is_compressed(&target);
            }
            true
        } else {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // On Windows, rename fails if target raced into existence — tolerate AlreadyExists.
            if let Err(e) = std::fs::rename(&tmp_path, &target) {
                if target.is_file() {
                    let _ = std::fs::remove_file(&tmp_path);
                } else {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e.into());
                }
            }
            false
        };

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

    /// Stream decompressed raw bytes of blob `hash` without loading the entire file into RAM.
    pub async fn open_decompressed_stream(
        &self,
        hash: &str,
    ) -> AppResult<impl Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static> {
        let path = self.blob_path(hash)?;
        if !path.is_file() {
            return Err(AppError::NotFound(format!("blob {hash} not found")));
        }

        // Pipe zstd streaming decompression on a blocking thread into an async DuplexStream.
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        tokio::task::spawn_blocking(move || {
            let Ok(mut decoder) = open_blob_reader(&path) else { return };
            let mut buf = [0u8; 32 * 1024];
            let rt = tokio::runtime::Handle::current();
            loop {
                match std::io::Read::read(&mut decoder, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let slice = &buf[..n];
                        if rt.block_on(tokio::io::AsyncWriteExt::write_all(&mut writer, slice)).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = rt.block_on(tokio::io::AsyncWriteExt::shutdown(&mut writer));
        });

        Ok(ReaderStream::new(reader as tokio::io::DuplexStream))
    }

    /// Read full decompressed bytes (convenience helper for tests).
    pub async fn get_bytes(&self, hash: &str) -> AppResult<Vec<u8>> {
        let path = self.blob_path(hash)?;
        if !path.is_file() {
            return Err(AppError::NotFound(format!("blob {hash} not found")));
        }
        tokio::task::spawn_blocking(move || -> AppResult<Vec<u8>> {
            let mut decoder = open_blob_reader(&path)?;
            let mut out = Vec::new();
            std::io::Read::read_to_end(&mut decoder, &mut out)?;
            Ok(out)
        })
        .await
        .map_err(AppError::internal)?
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

    /// Rewrite blob `hash` from the `BRAW` raw format to a plain zstd stream (the only
    /// format servers before protocol 2 read), for a rollback to such a binary. The content
    /// is verified against `hash` while compressing and the file replaced atomically.
    /// Returns the new stored size, or `None` when the blob was not raw (nothing written).
    pub fn rewrite_raw_as_zstd(&self, hash: &str) -> AppResult<Option<u64>> {
        let path = self.blob_path(hash)?;
        if !blob_file_is_raw(&path)? {
            return Ok(None);
        }
        let tmp = self.root.join(".tmp").join(format!("{}.downgrade", uuid::Uuid::new_v4()));
        let result = (|| -> AppResult<u64> {
            let mut reader = open_blob_reader(&path)?;
            let file = std::fs::File::create(&tmp)?;
            let mut enc = zstd::stream::write::Encoder::new(file, self.zstd_level)
                .map_err(|e| AppError::Internal(format!("zstd init: {e}")))?;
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
                return Err(AppError::Internal(format!("blob {hash} is corrupt on disk (content hashes to {actual})")));
            }
            let file = enc.finish()?;
            file.sync_all()?;
            let size = file.metadata()?.len();
            drop(file);
            std::fs::rename(&tmp, &path)?;
            Ok(size)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result.map(Some)
    }

    /// List all blob hashes present on disk (used by GC).
    pub fn list_hashes(&self) -> AppResult<Vec<String>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !entry.file_type()?.is_dir() {
                continue;
            }
            for sub in std::fs::read_dir(entry.path())? {
                let sub = sub?;
                if let Some(fname) = sub.file_name().to_str() {
                    if let Some(hash) = fname.strip_suffix(".zst") {
                        if is_valid_sha256(hash) {
                            out.push(hash.to_string());
                        }
                    }
                }
            }
        }
        Ok(out)
    }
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
        assert!(matches!(err, AppError::BadRequest(_)));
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

    #[tokio::test]
    async fn rejects_hash_mismatch_and_oversized_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path(), 64, 3).unwrap();

        let wrong_hash = sha256_hex(b"expected");
        let err = store.put_bytes(&wrong_hash, bytes::Bytes::from_static(b"actual")).await.unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));

        let big = vec![b'a'; 128];
        let big_hash = sha256_hex(&big);
        let err = store.put_bytes(&big_hash, bytes::Bytes::from(big)).await.unwrap_err();
        assert!(matches!(err, AppError::PayloadTooLarge(_)));
        // No temp files are left behind.
        assert_eq!(std::fs::read_dir(dir.path().join(".tmp")).unwrap().count(), 0);
    }
}
