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
    /// Comma-separated CORS allowed browser origins (`*` allows all). Default: none; the
    /// desktop app does not need CORS.
    pub cors_origins: String,
    /// Number of newest automatic backups to keep in `backup_dir` (0 = keep all, default: 7).
    pub backup_keep: usize,
    /// Optional shell command run after each automatic backup (e.g. an rclone upload for an
    /// offsite copy). Receives the backup DB path as `$1` and the manifest path as `$2`.
    pub backup_command: Option<String>,
    /// Bearer token protecting `GET /metrics` (Prometheus). Endpoint is disabled when unset.
    pub metrics_token: Option<String>,
    /// Copy blob files into `<backup_dir>/blobs/` with each backup (incremental: only blobs
    /// not already there). Default: true.
    pub backup_blobs: bool,
    /// Optional URL that receives a JSON POST when a backup or its integrity check fails.
    pub alert_webhook: Option<String>,
    /// Upper bound for Tokio blocking threads (SQLite, Argon2, zstd). Default: 16.
    pub max_blocking_threads: usize,
    /// Failed sign-ins per (email, client IP) within `login_window_secs` before a lockout.
    pub login_max_failures: u32,
    /// Failed sign-ins per client IP (any email) within the window before that IP is locked out.
    pub login_ip_max_failures: u32,
    /// Failed sign-ins per email from all IPs within the window before the email is locked
    /// globally (devices that signed in successfully from the same IP are exempt).
    pub login_email_max_failures: u32,
    /// Sliding window for counting failed sign-ins (seconds, default: 900).
    pub login_window_secs: u64,
    /// First lockout duration (seconds, default: 300); doubles on each repeated lockout.
    pub login_lockout_secs: u64,
    /// Maximum lockout duration (seconds, default: 3600).
    pub login_max_lockout_secs: u64,
    // --- account security (n2-sec) ---
    /// Comma-separated CIDRs (or single IPs) whose direct, non-proxied requests may read
    /// `GET /metrics` without the token. Loopback is always allowed.
    pub metrics_allow: String,
    /// Optional command (run via `/bin/sh -c`) that delivers one email: the full RFC 5322
    /// message arrives on stdin, e.g. `sendmail -t` or `msmtp -t`. Unset = no email.
    pub mail_command: Option<String>,
    /// `From:` header of emails sent through `mail_command`.
    pub mail_from: String,
    /// Blobs re-hashed per hour by the background scrubber (0 = off, default: 360).
    /// Corrupt blobs are quarantined so clients re-upload them.
    pub scrub_blobs_per_hour: u64,
    /// Per-request timeout on JSON API routes in seconds (0 = disabled, default: 30).
    pub request_timeout_secs: u64,
    /// Maximum concurrent in-flight HTTP requests before shedding load with 503 (0 = unlimited, default: 256).
    pub max_concurrent_requests: usize,
    /// Comma-separated proxy CIDRs allowed to supply `X-Forwarded-For` for client IP extraction.
    /// Untrusted direct peers cannot spoof `X-Forwarded-For` to bypass rate limits or lockouts.
    pub trusted_proxies: String,
    /// Maximum total bytes of uncommitted/pending uploads and unreferenced vault blobs per vault
    /// before new uploads are rejected with 507 `quota_exceeded` (0 = unlimited, default: 512 MiB).
    pub max_pending_blob_bytes: u64,
    /// Maximum concurrent WebSocket connections per user (0 = unlimited, default: 32).
    pub max_ws_per_user: usize,
    /// Maximum concurrent WebSocket connections across the whole server (0 = unlimited, default: 2048).
    pub max_ws_total: usize,
    /// Maximum concurrent Argon2 password hash/verify operations so login bursts cannot starve
    /// SQLite/blob blocking threads or spike container RAM (default: 4).
    pub max_argon2_concurrent: usize,
    /// Optional 32-byte hex/passphrase master key used to envelope-encrypt TOTP and webhook
    /// secrets at rest (`BAPER_SECRET_KEY`).
    pub secret_key: Option<String>,
    /// Optional comma-separated list of previous `BAPER_SECRET_KEY` values kept during
    /// zero-downtime key rotation (`BAPER_PREVIOUS_SECRET_KEYS`).
    pub previous_secret_keys: String,
    /// Optional bearer token enabling the `/v1/admin/*` HTTP management API.
    pub admin_token: Option<String>,
    /// Optional comma-separated CIDRs/IPs permitted to call `/v1/admin/*` (empty = any IP with valid token).
    pub admin_allow: String,
    /// Store composed blobs virtually as tiny `BVIR` recipe files (zero duplication + O(log K)
    /// range seeks). Default: true.
    pub virtual_compose: bool,
    /// Maximum byte size for optional inline micro-blobs stored inside SQLite (0 = disabled).
    pub inline_blob_max_bytes: u64,
    /// WebAuthn Relying Party ID for Passkeys (default: `"localhost"`).
    pub rp_id: String,
    /// Optional S3/R2/B2 object storage endpoint for hybrid cold blob tiering.
    pub s3_endpoint: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_region: String,
    pub s3_access_key: Option<String>,
    pub s3_secret_key: Option<String>,
    /// Blobs larger than this (bytes) are tiered to S3 when configured (default: 1 MiB).
    pub s3_cold_threshold_bytes: u64,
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
            cors_origins: String::new(),
            backup_keep: 7,
            backup_command: None,
            metrics_token: None,
            backup_blobs: true,
            alert_webhook: None,
            max_blocking_threads: 16,
            login_max_failures: 5,
            login_ip_max_failures: 20,
            login_email_max_failures: 50,
            login_window_secs: 15 * 60,
            login_lockout_secs: 5 * 60,
            login_max_lockout_secs: 3600,
            metrics_allow: String::new(),
            mail_command: None,
            mail_from: "Baper <baper@localhost>".into(),
            scrub_blobs_per_hour: 360,
            request_timeout_secs: 30,
            max_concurrent_requests: 256,
            trusted_proxies: "127.0.0.1/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16".into(),
            max_pending_blob_bytes: 512 * 1024 * 1024,
            max_ws_per_user: 32,
            max_ws_total: 2048,
            max_argon2_concurrent: 4,
            secret_key: None,
            previous_secret_keys: String::new(),
            admin_token: None,
            admin_allow: String::new(),
            virtual_compose: true,
            inline_blob_max_bytes: 0,
            rp_id: "localhost".into(),
            s3_endpoint: None,
            s3_bucket: None,
            s3_region: "auto".into(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_cold_threshold_bytes: 1024 * 1024,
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
        if let Ok(v) = std::env::var("BAPER_SCRUB_BLOBS_PER_HOUR") {
            if let Ok(n) = v.trim().parse() {
                cfg.scrub_blobs_per_hour = n;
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
        if let Ok(v) = std::env::var("BAPER_BACKUP_DIR") {
            if !v.trim().is_empty() {
                cfg.backup_dir = Some(PathBuf::from(v.trim()));
            }
        }
        if let Ok(v) = std::env::var("BAPER_BACKUP_KEEP") {
            if let Ok(n) = v.trim().parse() {
                cfg.backup_keep = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_BACKUP_COMMAND") {
            cfg.backup_command = Some(v);
        }
        if let Ok(v) = std::env::var("BAPER_METRICS_TOKEN") {
            cfg.metrics_token = Some(v);
        }
        if let Ok(v) = std::env::var("BAPER_BACKUP_BLOBS") {
            cfg.backup_blobs = !matches!(v.trim(), "0" | "false" | "FALSE" | "no" | "off");
        }
        if let Ok(v) = std::env::var("BAPER_ALERT_WEBHOOK") {
            cfg.alert_webhook = Some(v);
        }
        if let Ok(v) = std::env::var("BAPER_MAX_BLOCKING_THREADS") {
            if let Ok(n) = v.trim().parse() {
                cfg.max_blocking_threads = n;
            }
        }
        // --- account security (n2-sec) ---
        if let Ok(v) = std::env::var("BAPER_METRICS_ALLOW") {
            cfg.metrics_allow = v;
        }
        if let Ok(v) = std::env::var("BAPER_MAIL_COMMAND") {
            cfg.mail_command = Some(v);
        }
        if let Ok(v) = std::env::var("BAPER_MAIL_FROM") {
            if !v.trim().is_empty() {
                cfg.mail_from = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("BAPER_REQUEST_TIMEOUT_SECS") {
            if let Ok(n) = v.trim().parse() {
                cfg.request_timeout_secs = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_MAX_CONCURRENT_REQUESTS") {
            if let Ok(n) = v.trim().parse() {
                cfg.max_concurrent_requests = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_TRUSTED_PROXIES") {
            cfg.trusted_proxies = v;
        }
        if let Ok(v) = std::env::var("BAPER_MAX_PENDING_BLOB_BYTES") {
            if let Ok(n) = v.trim().parse() {
                cfg.max_pending_blob_bytes = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_MAX_WS_PER_USER") {
            if let Ok(n) = v.trim().parse() {
                cfg.max_ws_per_user = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_MAX_WS_TOTAL") {
            if let Ok(n) = v.trim().parse() {
                cfg.max_ws_total = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_MAX_ARGON2_CONCURRENT") {
            if let Ok(n) = v.trim().parse() {
                cfg.max_argon2_concurrent = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_SECRET_KEY") {
            cfg.secret_key = Some(v);
        }
        if let Ok(v) = std::env::var("BAPER_PREVIOUS_SECRET_KEYS") {
            cfg.previous_secret_keys = v;
        }
        if let Ok(v) = std::env::var("BAPER_ADMIN_TOKEN") {
            cfg.admin_token = Some(v);
        }
        if let Ok(v) = std::env::var("BAPER_ADMIN_ALLOW") {
            cfg.admin_allow = v;
        }
        if let Ok(v) = std::env::var("BAPER_VIRTUAL_COMPOSE") {
            cfg.virtual_compose = !matches!(v.trim(), "0" | "false" | "FALSE" | "no" | "off");
        }
        if let Ok(v) = std::env::var("BAPER_INLINE_BLOB_MAX_BYTES") {
            if let Ok(n) = v.trim().parse() {
                cfg.inline_blob_max_bytes = n;
            }
        }
        if let Ok(v) = std::env::var("BAPER_RP_ID") {
            if !v.trim().is_empty() {
                cfg.rp_id = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("BAPER_S3_ENDPOINT") {
            cfg.s3_endpoint = Some(v);
        }
        if let Ok(v) = std::env::var("BAPER_S3_BUCKET") {
            cfg.s3_bucket = Some(v);
        }
        if let Ok(v) = std::env::var("BAPER_S3_REGION") {
            if !v.trim().is_empty() {
                cfg.s3_region = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("BAPER_S3_ACCESS_KEY") {
            cfg.s3_access_key = Some(v);
        }
        if let Ok(v) = std::env::var("BAPER_S3_SECRET_KEY") {
            cfg.s3_secret_key = Some(v);
        }
        if let Ok(v) = std::env::var("BAPER_S3_COLD_THRESHOLD_BYTES") {
            if let Ok(n) = v.trim().parse() {
                cfg.s3_cold_threshold_bytes = n;
            }
        }
        cfg.normalize();
        Ok(cfg)
    }

    /// Treat blank optional strings as unset and clamp values that must be positive.
    fn normalize(&mut self) {
        let blank = |o: &mut Option<String>| {
            if o.as_deref().is_some_and(|s| s.trim().is_empty()) {
                *o = None;
            }
        };
        blank(&mut self.backup_command);
        blank(&mut self.metrics_token);
        blank(&mut self.mail_command);
        blank(&mut self.alert_webhook);
        blank(&mut self.secret_key);
        blank(&mut self.admin_token);
        blank(&mut self.s3_endpoint);
        blank(&mut self.s3_bucket);
        blank(&mut self.s3_access_key);
        blank(&mut self.s3_secret_key);
        if let Some(t) = self.admin_token.as_mut() {
            *t = t.trim().to_string();
        }
        if let Some(t) = self.metrics_token.as_mut() {
            *t = t.trim().to_string();
        }
        self.max_blocking_threads = self.max_blocking_threads.clamp(2, 512);
        self.max_argon2_concurrent = self.max_argon2_concurrent.clamp(1, self.max_blocking_threads);
        self.login_max_failures = self.login_max_failures.max(1);
        self.login_ip_max_failures = self.login_ip_max_failures.max(self.login_max_failures);
        self.login_email_max_failures = self.login_email_max_failures.max(self.login_max_failures);
        self.login_window_secs = self.login_window_secs.max(1);
        self.login_lockout_secs = self.login_lockout_secs.max(1);
        self.login_max_lockout_secs = self.login_max_lockout_secs.max(self.login_lockout_secs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_blanks_and_clamps() {
        let mut cfg = ServerConfig {
            backup_command: Some("  ".into()),
            metrics_token: Some(" tok ".into()),
            max_blocking_threads: 0,
            login_max_failures: 0,
            login_ip_max_failures: 0,
            ..Default::default()
        };
        cfg.normalize();
        assert!(cfg.backup_command.is_none());
        assert_eq!(cfg.metrics_token.as_deref(), Some("tok"));
        assert_eq!(cfg.max_blocking_threads, 2);
        assert_eq!(cfg.login_max_failures, 1);
        assert_eq!(cfg.login_ip_max_failures, 1);
    }

    #[test]
    fn example_config_parses() {
        let cfg: ServerConfig = toml::from_str(include_str!("../../../config.example.toml")).unwrap();
        assert_eq!(cfg.backup_keep, 7);
        assert_eq!(cfg.login_max_failures, 5);
    }

    #[test]
    fn toml_defaults_fill_new_fields() {
        let cfg: ServerConfig = toml::from_str("bind = \"0.0.0.0:1\"\nbackup_keep = 3").unwrap();
        assert_eq!(cfg.backup_keep, 3);
        assert_eq!(cfg.login_max_failures, 5);
        assert_eq!(cfg.max_blocking_threads, 16);
    }
}
