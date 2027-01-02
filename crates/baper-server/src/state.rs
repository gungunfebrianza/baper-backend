use crate::blobs::BlobStore;
use crate::config::ServerConfig;
use crate::db::Db;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::metrics::{parse_cidr, Metrics};
use crate::rate_limit::{LoginGuard, LoginGuardConfig};
use crate::ws_hub::WsHub;
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

/// Maximum time an auth endpoint waits for an Argon2 concurrency slot before shedding load.
const ARGON2_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub db: Db,
    pub blobs: BlobStore,
    pub ws: WsHub,
    /// Failed sign-in limiter for `/v1/auth/login`, `/register`, `/password`.
    pub login_guard: LoginGuard,
    pub metrics: Arc<Metrics>,
    /// Limits password-reset requests per (email, ip), ip and email.
    pub reset_guard: LoginGuard,
    /// Parsed `config.trusted_proxies` CIDRs permitted to supply `X-Forwarded-For`.
    pub trusted_proxies: Arc<Vec<(IpAddr, u8)>>,
    /// Bounds concurrent Argon2id hashes so auth bursts cannot starve SQLite/blob blocking threads.
    pub argon2_sem: Arc<Semaphore>,
    /// Set to `true` as soon as `SIGINT`/`SIGTERM` arrives so `/readyz` flips to 503 during drain.
    pub shutting_down: Arc<AtomicBool>,
    /// Versioned keyring for encrypting TOTP & webhook secrets at rest
    /// (`BAPER_SECRET_KEY` + optional `BAPER_PREVIOUS_SECRET_KEYS`).
    pub secret_keys: Arc<crate::security::SecretKeyRing>,
    /// Optional S3/R2/B2 object storage config for hybrid hot-local / cold-S3 tiering.
    pub s3: Option<Arc<crate::s3::S3Config>>,
}

impl AppState {
    pub fn open(config: ServerConfig) -> AppResult<Self> {
        std::fs::create_dir_all(&config.data_dir)?;
        let db = Db::open_with_readers(&config.db_path(), config.db_read_conns)?;
        db.with_conn(crate::state_hash::backfill_missing_state_hashes)?;
        let blobs = BlobStore::open(&config.blobs_dir(), config.max_blob_bytes, config.zstd_level)?;
        let login_guard = LoginGuard::new(LoginGuardConfig::from_server(&config));
        let _ = login_guard.load_from_db(&db);
        let trusted_proxies: Vec<(IpAddr, u8)> = config.trusted_proxies.split(',').filter_map(parse_cidr).collect();
        let argon2_slots = config.max_argon2_concurrent.max(1);
        let secret_keys = Arc::new(crate::security::SecretKeyRing::from_config(
            config.secret_key.as_deref(),
            &config.previous_secret_keys,
        ));
        let s3 = crate::s3::S3Config::from_server(&config).map(Arc::new);
        Ok(Self {
            config: Arc::new(config),
            db,
            blobs,
            ws: WsHub::default(),
            login_guard,
            metrics: Arc::new(Metrics::default()),
            reset_guard: crate::rate_limit::password_reset_guard(),
            trusted_proxies: Arc::new(trusted_proxies),
            argon2_sem: Arc::new(Semaphore::new(argon2_slots)),
            shutting_down: Arc::new(AtomicBool::new(false)),
            secret_keys,
            s3,
        })
    }

    /// Run a CPU/memory-heavy Argon2 operation on the blocking pool under the dedicated
    /// `argon2_sem` cap, answering `503 service_unavailable` if all slots stay busy.
    pub async fn run_argon2<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce() -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let permit = match tokio::time::timeout(ARGON2_ACQUIRE_TIMEOUT, self.argon2_sem.clone().acquire_owned()).await {
            Ok(Ok(p)) => p,
            _ => {
                return Err(AppError::new(
                    ErrorCode::ServiceUnavailable,
                    "authentication service is busy; retry shortly",
                )
                .retry_after(1));
            }
        };
        let res = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await?;
        res
    }
}
