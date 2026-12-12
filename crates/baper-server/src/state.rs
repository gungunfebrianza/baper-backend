use crate::blobs::BlobStore;
use crate::config::ServerConfig;
use crate::db::Db;
use crate::error::AppResult;
use crate::ws_hub::WsHub;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub db: Db,
    pub blobs: BlobStore,
    pub ws: WsHub,
}

impl AppState {
    pub fn open(config: ServerConfig) -> AppResult<Self> {
        std::fs::create_dir_all(&config.data_dir)?;
        let db = Db::open_with_readers(&config.db_path(), config.db_read_conns)?;
        let blobs = BlobStore::open(&config.blobs_dir(), config.max_blob_bytes, config.zstd_level)?;
        Ok(Self { config: Arc::new(config), db, blobs, ws: WsHub::default() })
    }
}
