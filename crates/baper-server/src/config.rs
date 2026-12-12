use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Socket address to bind (`0.0.0.0:8787` or `127.0.0.1:8787`).
    pub bind: String,
    /// Root directory for SQLite database and CAS blob storage.
    pub data_dir: PathBuf,
    /// Number of read-only SQLite WAL reader connections (concurrent with 1 writer).
    pub db_read_conns: usize,
    /// Maximum single blob upload size in bytes (default: 100 MiB).
    pub max_blob_bytes: u64,
    /// Maximum per-vault total storage in bytes (None = unlimited).
    pub default_vault_quota_bytes: Option<i64>,
    /// Days to retain file history revisions and soft-deleted tombstones before GC.
    pub retention_days: u64,
    /// Optional automatic background GC interval in hours (0 = disabled, default: 24).
    pub auto_gc_hours: u64,
    /// Optional automatic background online SQLite backup interval in hours (0 = disabled).
    pub auto_backup_hours: u64,
    /// Output folder for automatic backups (defaults to `<data_dir>/backups`).
    pub backup_dir: Option<PathBuf>,
    /// zstd compression level for stored blobs (1..=19, default: 3).
    pub zstd_level: i32,
    /// Access token TTL in seconds (default: 7 days).
    pub access_ttl_secs: i64,
    /// Refresh token TTL in seconds (default: 90 days).
    pub refresh_ttl_secs: i64,
    /// Per-key sustained requests/sec rate limit.
    pub rate_limit_per_sec: f64,
    /// Burst size for token-bucket rate limiter.
    pub rate_limit_burst: f64,
    /// Emit JSON-formatted tracing logs (recommended on VPS/systemd/Docker).
    pub log_json: bool,
    /// Comma-separated CORS allowed origins (`*` allows all).
    pub cors_origins: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8787".into(),
            data_dir: PathBuf::from("./data"),
            db_read_conns: 4,
            max_blob_bytes: 100 * 1024 * 1024,
            default_vault_quota_bytes: None,
            retention_days: 30,
            auto_gc_hours: 24,
            auto_backup_hours: 0,
            backup_dir: None,
            zstd_level: 3,
            access_ttl_secs: 7 * 24 * 3600,
            refresh_ttl_secs: 90 * 24 * 3600,
            rate_limit_per_sec: 30.0,
            rate_limit_burst: 120.0,
            log_json: false,
            cors_origins: "*".into(),
        }
    }
}

impl ServerConfig {
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("baper.db")
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.data_dir.join("blobs")
    }

    pub fn resolved_backup_dir(&self) -> PathBuf {
        self.backup_dir.clone().unwrap_or_else(|| self.data_dir.join("backups"))
    }

    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let mut cfg = match path {
            Some(p) if p.exists() => {
                let raw = std::fs::read_to_string(p).map_err(|e| format!("read config {}: {e}", p.display()))?;
                toml::from_str::<Self>(&raw).map_err(|e| format!("parse config {}: {e}", p.display()))?
            }
            Some(p) => return Err(format!("config file not found: {}", p.display())),
            None => Self::default(),
        };

        if let Ok(v) = std::env::var("BAPER_BIND") {
            cfg.bind = v;
        }
        if let Ok(v) = std::env::var("BAPER_DATA_DIR") {
            cfg.data_dir = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("BAPER_MAX_BLOB_BYTES") {
            if let Ok(n) = v.parse() {
                cfg.max_blob_bytes = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_RETENTION_DAYS") {
            if let Ok(n) = v.parse() {
                cfg.retention_days = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_AUTO_GC_HOURS") {
            if let Ok(n) = v.parse() {
                cfg.auto_gc_hours = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_AUTO_BACKUP_HOURS") {
            if let Ok(n) = v.parse() {
                cfg.auto_backup_hours = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_CORS_ORIGINS") {
            cfg.cors_origins = v;
        }
        if let Ok(v) = std::env::var("BAPER_LOG_JSON") {
            cfg.log_json = matches!(v.as_str(), "1" | "true" | "TRUE" | "yes");
        }
        Ok(cfg)
    }
}
