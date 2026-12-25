//! Pluggable S3 / Cloudflare R2 / Backblaze B2 / MinIO cold-tier object storage with
//! pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signing and presigned URLs.
//!
//! Works as a hybrid hot-local / cold-S3 tier: small hot blobs stay on local NVMe, while
//! blobs above `s3_cold_threshold_bytes` can be replicated/tiered to S3-compatible object
//! storage and served directly via short-lived presigned GET URLs (`?redirect=presigned`).

use crate::config::ServerConfig;
use crate::error::{AppError, AppResult};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub cold_threshold_bytes: u64,
}

impl S3Config {
    pub fn from_server(cfg: &ServerConfig) -> Option<Self> {
        fn non_empty(opt: &Option<String>) -> Option<&str> {
            opt.as_deref().map(str::trim).filter(|s| !s.is_empty())
        }
        Some(Self {
            endpoint: non_empty(&cfg.s3_endpoint)?.trim_end_matches('/').to_string(),
            bucket: non_empty(&cfg.s3_bucket)?.trim_matches('/').to_string(),
            region: cfg.s3_region.trim().to_string(),
            access_key: non_empty(&cfg.s3_access_key)?.to_string(),
            secret_key: non_empty(&cfg.s3_secret_key)?.to_string(),
            cold_threshold_bytes: cfg.s3_cold_threshold_bytes,
        })
    }

    /// Object key in the bucket for raw (original) blob bytes (no `BRAW` header, so
    /// direct presigned GET URLs hand clients exact file bytes).
    pub fn object_key(&self, hash: &str) -> String {
        format!("blobs-raw/{}/{hash}", &hash[..2])
    }

    fn host_header(&self) -> String {
        self.endpoint
            .strip_prefix("https://")
            .or_else(|| self.endpoint.strip_prefix("http://"))
            .unwrap_or(&self.endpoint)
            .split('/')
            .next()
            .unwrap_or("")
            .to_string()
    }

    fn canonical_uri(&self, key: &str) -> String {
        format!("/{}/{}", uri_encode_path(&self.bucket), uri_encode_path(key))
    }

    /// Generate a short-lived SigV4 presigned `GET` URL (`expires_secs`, 1..=3600) so
    /// clients can download large blobs directly from R2/S3/B2 without consuming VPS bandwidth.
    pub fn presign_get(&self, key: &str, expires_secs: u64) -> String {
        self.presign_at("GET", key, expires_secs.clamp(1, 3600), Utc::now())
    }

    /// Deterministic SigV4 presigner (injectable timestamp for unit testing).
    pub fn presign_at(&self, method: &str, key: &str, expires_secs: u64, now: DateTime<Utc>) -> String {
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let credential = format!("{}/{scope}", self.access_key);
        let host = self.host_header();
        let uri = self.canonical_uri(key);

        let query = [
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_string()),
            ("X-Amz-Credential", uri_encode_component(&credential)),
            ("X-Amz-Date", amz_date.clone()),
            ("X-Amz-Expires", expires_secs.to_string()),
            ("X-Amz-SignedHeaders", "host".to_string()),
        ]
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

        let canonical_request = format!("{method}\n{uri}\n{query}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let sig = hex::encode(sign_v4(&self.secret_key, &date_stamp, &self.region, &string_to_sign));
        format!("{}{uri}?{query}&X-Amz-Signature={sig}", self.endpoint)
    }

    /// Run `curl` passing the presigned URL on stdin via `--config -` so SigV4 credentials
    /// and signatures never appear in process `argv` (`/proc/<pid>/cmdline`).
    async fn run_curl_with_url(url: &str, args: &[&std::ffi::OsStr], timeout: Duration, op: &str) -> AppResult<()> {
        use tokio::io::AsyncWriteExt;
        let escaped = url.replace('\\', "\\\\").replace('"', "\\\"");
        let cfg_line = format!("url = \"{escaped}\"\n");
        let mut cmd = tokio::process::Command::new("curl");
        cmd.args(["-fsS", "--config", "-"])
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| AppError::internal_source(format!("{op} spawn failed"), e))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cfg_line.as_bytes()).await;
        }
        let out = tokio::time::timeout(timeout, child.wait_with_output())
            .await
            .map_err(|_| AppError::internal(format!("{op} timed out")))?
            .map_err(|e| AppError::internal_source(format!("{op} failed"), e))?;
        if !out.status.success() {
            return Err(AppError::internal(format!(
                "{op} failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    /// Upload local file `local_path` to S3/R2 under `key` using a short-lived presigned PUT.
    pub async fn put_file(&self, key: &str, local_path: &Path) -> AppResult<()> {
        use std::ffi::OsStr;
        let url = self.presign_at("PUT", key, 300, Utc::now());
        Self::run_curl_with_url(
            &url,
            &[
                OsStr::new("-m"),
                OsStr::new("300"),
                OsStr::new("-X"),
                OsStr::new("PUT"),
                OsStr::new("-T"),
                local_path.as_os_str(),
            ],
            Duration::from_secs(310),
            "S3 PUT",
        )
        .await
    }

    /// Download `key` from S3/R2 to `dest_path` (hydrating local hot cache).
    pub async fn get_file(&self, key: &str, dest_path: &Path) -> AppResult<()> {
        use std::ffi::OsStr;
        let url = self.presign_get(key, 300);
        Self::run_curl_with_url(
            &url,
            &[OsStr::new("-m"), OsStr::new("300"), OsStr::new("-o"), dest_path.as_os_str()],
            Duration::from_secs(310),
            "S3 GET",
        )
        .await
    }

    /// Decompress blob `hash` from local `BlobStore` into a temp file (stripping any
    /// `BRAW`/zstd framing) and upload the clean original bytes to S3/R2.
    pub async fn put_blob_from_store(&self, hash: &str, store: &crate::blobs::BlobStore) -> AppResult<()> {
        let tmp = store.root().join(".tmp").join(format!("{}.s3put", uuid::Uuid::new_v4()));
        let _guard = crate::blobs::TempFileGuard(tmp.clone());
        let stream = store.open_decompressed_stream(hash).await?;
        tokio::pin!(stream);
        let mut file = tokio::fs::File::create(&tmp).await?;
        use futures_util::StreamExt;
        use tokio::io::AsyncWriteExt;
        while let Some(chunk) = stream.next().await {
            let bytes = chunk?;
            file.write_all(&bytes).await?;
        }
        file.flush().await?;
        drop(file);
        let key = self.object_key(hash);
        self.put_file(&key, &tmp).await
    }

    /// Hydrate blob `hash` from S3/R2 back into the local `BlobStore`, verifying SHA-256.
    pub async fn hydrate_to_store(
        &self,
        hash: &str,
        store: &crate::blobs::BlobStore,
    ) -> AppResult<crate::blobs::StoredBlob> {
        let tmp = store.root().join(".tmp").join(format!("{}.s3get", uuid::Uuid::new_v4()));
        let _guard = crate::blobs::TempFileGuard(tmp.clone());
        let key = self.object_key(hash);
        self.get_file(&key, &tmp).await?;
        store.put_file(hash, &tmp).await
    }

    /// Delete `key` from S3/R2 during garbage collection.
    pub async fn delete_object(&self, key: &str) -> AppResult<()> {
        use std::ffi::OsStr;
        let url = self.presign_at("DELETE", key, 120, Utc::now());
        Self::run_curl_with_url(
            &url,
            &[OsStr::new("-m"), OsStr::new("30"), OsStr::new("-X"), OsStr::new("DELETE")],
            Duration::from_secs(35),
            "S3 DELETE",
        )
        .await
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn sign_v4(secret_key: &str, date_stamp: &str, region: &str, string_to_sign: &str) -> [u8; 32] {
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    hmac_sha256(&k_signing, string_to_sign.as_bytes())
}

fn uri_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn uri_encode_path(s: &str) -> String {
    s.split('/').map(uri_encode_component).collect::<Vec<_>>().join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_presigned_url_format_and_determinism() {
        let cfg = S3Config {
            endpoint: "https://account.r2.cloudflarestorage.com".into(),
            bucket: "baper-blobs".into(),
            region: "auto".into(),
            access_key: "AKIAEXAMPLE".into(),
            secret_key: "SECRETEXAMPLE".into(),
            cold_threshold_bytes: 1024 * 1024,
        };
        let ts = DateTime::parse_from_rfc3339("2026-12-26T00:00:00Z").unwrap().with_timezone(&Utc);
        let url1 = cfg.presign_at("GET", "blobs/ab/abcd.zst", 300, ts);
        let url2 = cfg.presign_at("GET", "blobs/ab/abcd.zst", 300, ts);
        assert_eq!(url1, url2);
        assert!(url1.starts_with("https://account.r2.cloudflarestorage.com/baper-blobs/blobs/ab/abcd.zst?"));
        assert!(url1.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(url1.contains("X-Amz-Credential=AKIAEXAMPLE%2F20261226%2Fauto%2Fs3%2Faws4_request"));
        assert!(url1.contains("X-Amz-Expires=300"));
        assert!(url1.contains("X-Amz-Signature="));
    }
}
