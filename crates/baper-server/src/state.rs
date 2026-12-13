use crate::blobs::BlobStore;
use crate::config::ServerConfig;
use crate::db::Db;
use crate::error::AppResult;
use crate::metrics::Metrics;
use crate::rate_limit::{LoginGuard, LoginGuardConfig};
use crate::ws_hub::WsHub;
use std::sync::Arc;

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
}

impl AppState {
    pub fn open(config: ServerConfig) -> AppResult<Self> {
        std::fs::create_dir_all(&config.data_dir)?;
        let db = Db::open_with_readers(&config.db_path(), config.db_read_conns)?;
        let blobs = BlobStore::open(&config.blobs_dir(), config.max_blob_bytes, config.zstd_level)?;
        let login_guard = LoginGuard::new(LoginGuardConfig::from_server(&config));
        Ok(Self {
            config: Arc::new(config),
            db,
            blobs,
            ws: WsHub::default(),
            login_guard,
            metrics: Arc::new(Metrics::default()),
            reset_guard: crate::rate_limit::password_reset_guard(),
        })
    }
}
