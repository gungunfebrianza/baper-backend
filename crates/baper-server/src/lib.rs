pub mod blobs;
pub mod config;
pub mod db;
pub mod error;
pub mod state;

use crate::state::AppState;
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use baper_sync_proto::HealthResponse;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new().allow_origin(Any).allow_methods(Any).allow_headers(Any);
    Router::new().route("/healthz", get(healthz)).layer(TraceLayer::new_for_http()).layer(cors).with_state(state)
}

async fn healthz(State(state): State<AppState>) -> Json<HealthResponse> {
    let db_ok = state.db.ping().await;
    let blobs_ok = state.blobs.is_writable();
    Json(HealthResponse {
        status: if db_ok && blobs_ok { "ok".into() } else { "degraded".into() },
        version: env!("CARGO_PKG_VERSION").into(),
        db_ok,
        blobs_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_reports_ok() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
        let app = build_router(AppState::open(cfg).unwrap());

        let resp = app.oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let health: HealthResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(health.status, "ok");
        assert!(health.db_ok && health.blobs_ok);
    }
}
