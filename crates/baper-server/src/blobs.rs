use crate::error::{AppError, AppResult};
use baper_sync_proto::is_valid_sha256;
use futures_util::Stream;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::io::AsyncRead;
use tokio_util::io::ReaderStream;

/// Stored blob metadata returned after writing a CAS object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlob {
    pub hash: String,
    pub raw_size: i64,
    pub stored_size: i64,
    pub deduplicated: bool,
}

/// Content-Addressed Storage (CAS) blob store on local VPS disk with zstd compression.
///
/// Layout: `<root>/<hash[0..2]>/<hash>.zst`
#[derive(Clone)]
pub struct BlobStore {
    root: PathBuf,
    max_blob_bytes: u64,
    zstd_level: i32,
}

impl BlobStore {
    pub fn open(root: &Path, max_blob_bytes: u64, zstd_level: i32) -> AppResult<Self> {
        std::fs::create_dir_all(root)?;
        std::fs::create_dir_all(root.join(".tmp"))?;
        Ok(Self { root: root.to_path_buf(), max_blob_bytes, zstd_level: zstd_level.clamp(1, 19) })
    }

    pub fn root(&self) -> &Path {
        &self.root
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

    /// Stream an incoming upload into a temporary zstd-compressed file, computing
    /// SHA-256 on the fly, enforcing `max_blob_bytes`, verifying `expected_hash`,
    /// and atomically renaming into the CAS directory.
    pub async fn put_stream<S, E>(&self, expected_hash: &str, mut stream: S) -> AppResult<StoredBlob>
    where
        S: Stream<Item = Result<bytes::Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        use futures_util::StreamExt;

        let target = self.blob_path(expected_hash)?;
        let expected_owned = expected_hash.to_string();

        // Fast-path: already stored on disk — still drain/verify upload size & hash
        // or return deduplicated after verifying caller actually sent matching bytes?
        // Checking SHA-256 prevents spoofing while avoiding re-writing disk.
        let tmp_path = self.root.join(".tmp").join(format!("{}.tmp", uuid::Uuid::new_v4()));
        let max_bytes = self.max_blob_bytes;
        let level = self.zstd_level;

        // Channel chunks to a dedicated blocking encoder task so zstd compression
        // and disk writes never block the Tokio executor.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(8);
        let tmp_for_task = tmp_path.clone();

        let writer_handle = tokio::task::spawn_blocking(move || -> AppResult<(String, u64, u64)> {
            let file = std::fs::File::create(&tmp_for_task)?;
            let mut encoder = zstd::stream::write::Encoder::new(file, level)
                .map_err(|e| AppError::Internal(format!("zstd init: {e}")))?;
            let mut hasher = Sha256::new();
            let mut raw_total: u64 = 0;

            while let Some(chunk) = rx.blocking_recv() {
                raw_total = raw_total.saturating_add(chunk.len() as u64);
                if raw_total > max_bytes {
                    drop(encoder);
                    let _ = std::fs::remove_file(&tmp_for_task);
                    return Err(AppError::PayloadTooLarge(format!("blob exceeds maximum size of {max_bytes} bytes")));
                }
                hasher.update(&chunk);
                encoder.write_all(&chunk)?;
            }

            let mut file = encoder.finish()?;
            file.flush()?;
            let stored_size = file.metadata()?.len();
            let digest = hex::encode(hasher.finalize());
            Ok((digest, raw_total, stored_size))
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

        let (actual_hash, raw_size, stored_size) = write_res?;
        if actual_hash != expected_owned {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(AppError::BadRequest(format!("sha256 mismatch: expected {expected_owned}, got {actual_hash}")));
        }

        let deduplicated = if target.is_file() {
            let _ = std::fs::remove_file(&tmp_path);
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

        Ok(StoredBlob { hash: actual_hash, raw_size: raw_size as i64, stored_size: stored_size as i64, deduplicated })
    }

    /// Store raw bytes directly (convenience wrapper used in tests / internal helpers).
    pub async fn put_bytes(&self, expected_hash: &str, data: bytes::Bytes) -> AppResult<StoredBlob> {
        let stream = futures_util::stream::iter(std::iter::once(Ok::<bytes::Bytes, std::io::Error>(data)));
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
            let Ok(file) = std::fs::File::open(&path) else { return };
            let Ok(mut decoder) = zstd::stream::read::Decoder::new(file) else { return };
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
            let file = std::fs::File::open(&path)?;
            let mut decoder = zstd::stream::read::Decoder::new(file)?;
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
    }
}
