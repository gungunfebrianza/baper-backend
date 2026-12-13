//! `GET /v1/sync-rules` (no auth): the paths no client may sync and the server refuses on
//! non-E2EE vaults, as data. Clients compare it with their own filter.

use axum::http::header::CACHE_CONTROL;
use axum::response::IntoResponse;
use axum::Json;
use baper_sync_proto::rules::SyncRulesDocument;

pub async fn get_sync_rules() -> impl IntoResponse {
    ([(CACHE_CONTROL, "public, max-age=3600")], Json(SyncRulesDocument::current()))
}

#[cfg(test)]
mod tests {
    use crate::config::ServerConfig;
    use crate::state::AppState;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use baper_sync_proto::rules::SyncRulesDocument;
    use baper_sync_proto::HealthResponse;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn serves_rules_without_auth_and_advertises_the_feature() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
        let router = crate::build_router(AppState::open(cfg).unwrap());

        let resp = router
            .clone()
            .oneshot(Request::builder().uri("/v1/sync-rules").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["version"], 1);
        assert_eq!(json["temp_prefixes"], serde_json::json!([".tmp", ".baper-rename-"]));
        assert_eq!(json["baper_excluded"], serde_json::json!(["cache", "legacy-*"]));
        let doc: SyncRulesDocument = serde_json::from_value(json).unwrap();
        assert_eq!(doc, SyncRulesDocument::current());

        let resp = router.oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap()).await.unwrap();
        let health: HealthResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert!(health.features.iter().any(|f| f == "sync_rules"), "{:?}", health.features);
    }
}
