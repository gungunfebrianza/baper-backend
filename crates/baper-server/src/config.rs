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

        let invalid = cfg.apply_env(|name| std::env::var_os(name));
        if !invalid.is_empty() {
            return Err(format!("invalid environment variable(s): {}", invalid.join("; ")));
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

/// A setting that can be read from an environment variable.
trait EnvValue: Sized {
    fn parse_env(raw: &str) -> Result<Self, &'static str>;
}

macro_rules! env_numbers {
    ($($ty:ty),*) => {$(
        impl EnvValue for $ty {
            fn parse_env(raw: &str) -> Result<Self, &'static str> {
                raw.parse().map_err(|_| "expected a whole number in range")
            }
        }
    )*};
}
env_numbers!(i32, i64, u32, u64, usize);

impl EnvValue for f64 {
    fn parse_env(raw: &str) -> Result<Self, &'static str> {
        raw.parse().ok().filter(|n: &f64| n.is_finite() && *n >= 0.0).ok_or("expected a number, 0 or more")
    }
}

impl EnvValue for bool {
    fn parse_env(raw: &str) -> Result<Self, &'static str> {
        match raw.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err("expected true or false"),
        }
    }
}

impl EnvValue for String {
    fn parse_env(raw: &str) -> Result<Self, &'static str> {
        Ok(raw.to_string())
    }
}

impl EnvValue for PathBuf {
    fn parse_env(raw: &str) -> Result<Self, &'static str> {
        Ok(raw.into())
    }
}

impl<T: EnvValue> EnvValue for Option<T> {
    fn parse_env(raw: &str) -> Result<Self, &'static str> {
        T::parse_env(raw).map(Some)
    }
}

/// Generates `apply_env`: field `foo_bar` is overridden by `BAPER_FOO_BAR`. The struct pattern
/// has no `..`, so a field missing from the list below does not compile.
///
/// A blank variable keeps the current value, because compose passes unset variables as empty
/// strings. Fields marked `list` are the exception: there, blank means an empty list.
macro_rules! env_settings {
    (@skip_blank) => { true };
    (@skip_blank list) => { false };
    ($($field:ident $(: $kind:ident)?,)*) => {
        impl ServerConfig {
            /// Override settings from the environment. Returns one message per invalid
            /// variable; messages never contain the value, which may be a secret.
            fn apply_env(&mut self, get: impl Fn(&str) -> Option<std::ffi::OsString>) -> Vec<String> {
                let mut invalid = Vec::new();
                let ServerConfig { $($field),* } = self;
                $(
                    let name = concat!("BAPER_", stringify!($field)).to_ascii_uppercase();
                    if let Some(raw) = get(&name) {
                        match raw.to_str().map(str::trim) {
                            None => invalid.push(format!("{name}: not valid UTF-8")),
                            Some("") if env_settings!(@skip_blank $($kind)?) => {}
                            Some(raw) => match EnvValue::parse_env(raw) {
                                Ok(v) => *$field = v,
                                Err(e) => invalid.push(format!("{name}: {e}")),
                            },
                        }
                    }
                )*
                invalid
            }

            /// Names of all environment variables read by `apply_env`.
            #[cfg(test)]
            fn env_names() -> Vec<String> {
                vec![$(concat!("BAPER_", stringify!($field)).to_ascii_uppercase()),*]
            }
        }
    };
}

env_settings! {
    bind,
    data_dir,
    db_read_conns,
    max_blob_bytes,
    default_vault_quota_bytes,
    retention_days,
    auto_gc_hours,
    auto_backup_hours,
    backup_dir,
    zstd_level,
    access_ttl_secs,
    refresh_ttl_secs,
    rate_limit_per_sec,
    rate_limit_burst,
    log_json,
    cors_origins: list,
    backup_keep,
    backup_command,
    metrics_token,
    backup_blobs,
    alert_webhook,
    max_blocking_threads,
    login_max_failures,
    login_ip_max_failures,
    login_email_max_failures,
    login_window_secs,
    login_lockout_secs,
    login_max_lockout_secs,
    metrics_allow: list,
    mail_command,
    mail_from,
    scrub_blobs_per_hour,
    request_timeout_secs,
    max_concurrent_requests,
    trusted_proxies: list,
    max_pending_blob_bytes,
    max_ws_per_user,
    max_ws_total,
    max_argon2_concurrent,
    secret_key,
    previous_secret_keys: list,
    admin_token,
    admin_allow: list,
    virtual_compose,
    inline_blob_max_bytes,
    rp_id,
    s3_endpoint,
    s3_bucket,
    s3_region,
    s3_access_key,
    s3_secret_key,
    s3_cold_threshold_bytes,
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

    #[test]
    fn environment_overrides_every_kind_of_setting() {
        let env = |name: &str| {
            let v = match name {
                "BAPER_LOGIN_MAX_FAILURES" => " 9 ",
                "BAPER_RATE_LIMIT_PER_SEC" => "2.5",
                "BAPER_DEFAULT_VAULT_QUOTA_BYTES" => "1000",
                "BAPER_LOG_JSON" => "On",
                "BAPER_BACKUP_BLOBS" => "no",
                "BAPER_BACKUP_DIR" => "/b",
                "BAPER_TRUSTED_PROXIES" | "BAPER_RP_ID" | "BAPER_RETENTION_DAYS" => "",
                _ => return None,
            };
            Some(v.into())
        };
        let mut cfg = ServerConfig::default();
        assert_eq!(cfg.apply_env(env), Vec::<String>::new());
        assert_eq!((cfg.login_max_failures, cfg.rate_limit_per_sec), (9, 2.5));
        assert_eq!(cfg.default_vault_quota_bytes, Some(1000));
        assert!(cfg.log_json && !cfg.backup_blobs);
        assert_eq!(cfg.backup_dir, Some(PathBuf::from("/b")));
        // Blank: trust no proxy, but keep other defaults.
        assert_eq!(cfg.trusted_proxies, "");
        assert_eq!((cfg.rp_id.as_str(), cfg.retention_days), ("localhost", 30));
    }

    #[test]
    fn invalid_environment_values_are_reported_without_the_value() {
        let mut cfg = ServerConfig::default();
        let invalid = cfg.apply_env(|name| match name {
            "BAPER_RETENTION_DAYS" => Some("-7".into()),
            "BAPER_RATE_LIMIT_BURST" => Some("NaN".into()),
            "BAPER_VIRTUAL_COMPOSE" => Some("s3cret".into()),
            _ => None,
        });
        assert_eq!(invalid.len(), 3, "{invalid:?}");
        assert!(!invalid.join(" ").contains("s3cret"));
        assert_eq!(cfg.retention_days, 30);
    }

    fn repo_file(path: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(path);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    #[test]
    fn every_setting_is_in_the_readme_and_the_example_file() {
        let (readme, example) = (repo_file("README.md"), repo_file("config.example.toml"));
        let mut missing = Vec::new();
        for name in ServerConfig::env_names() {
            if !readme.contains(&format!("`{name}`")) {
                missing.push(format!("README.md: {name}"));
            }
            let key = format!("{} = ", name.trim_start_matches("BAPER_").to_ascii_lowercase());
            if !example.lines().any(|l| l.trim_start_matches("# ").starts_with(&key)) {
                missing.push(format!("config.example.toml: {key}"));
            }
        }
        assert!(missing.is_empty(), "{missing:#?}");
        // The example must also load, so it cannot give a setting the wrong type.
        toml::from_str::<ServerConfig>(&example).unwrap();
    }

    /// EXT-016: a value in the env file was ignored unless the template listed the variable.
    #[test]
    fn compose_templates_pass_every_setting() {
        // Fixed by the template itself: they belong to its ports and volumes.
        let fixed = ["BAPER_BIND", "BAPER_DATA_DIR", "BAPER_BACKUP_DIR"];
        // The mail relay is part of the network set up in this template.
        let mail = ["BAPER_MAIL_COMMAND", "BAPER_MAIL_FROM"];
        for (file, env_file, also_fixed) in [
            ("deploy/docker-compose.yml", ".env", &[][..]),
            ("deploy/vps-nginx.compose.yml", ".env", &mail[..]),
            ("deploy/staging.compose.yml", ".env.staging", &[][..]),
        ] {
            let text = repo_file(file);
            let lines: Vec<&str> = text.lines().map(str::trim).collect();
            let passes_file =
                lines.windows(3).any(|w| w == ["env_file:", &format!("- path: {env_file}"), "required: false"]);
            assert!(passes_file, "{file} must pass {env_file} to the container");
            // `environment:` wins over `env_file:`, so each entry must read the variable too.
            for line in lines.iter().filter(|l| l.starts_with("BAPER_")) {
                let (name, value) = line.split_once(": ").unwrap();
                let known = ServerConfig::env_names().iter().any(|n| n == name);
                assert!(known, "{file}: {name} is not a setting");
                let reads_variable = value.contains(&format!("${{{name}:-"));
                assert!(
                    fixed.contains(&name) || also_fixed.contains(&name) || reads_variable,
                    "{file}: {name} ignores the env file"
                );
            }
        }
    }
}
