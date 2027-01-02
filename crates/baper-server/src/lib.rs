pub mod auth;
pub mod backup;
pub mod blobs;
pub mod config;
pub mod db;
pub mod error;
pub mod gc;
pub mod http_errors;
pub mod idempotency;
pub mod metrics;
pub mod ops;
pub mod rate_limit;
pub mod request_id;
pub mod routes;
pub mod s3;
pub mod scrub;
pub mod security;
pub mod state;
pub mod state_hash;
pub mod totp;
pub mod webhooks;
pub mod ws_hub;

use crate::rate_limit::{rate_limit_middleware, RateLimiter};
use crate::state::AppState;
use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, Method};
use axum::middleware;
use axum::routing::{delete, get, head, patch, post, put};
use axum::{Json, Router};
use baper_sync_proto::HealthResponse;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::{DefaultOnFailure, TraceLayer};
use tracing::Level;

const JSON_BODY_LIMIT: usize = 4 * 1024 * 1024;

/// CORS for browser clients only (the desktop app needs none): the methods and request
/// headers the API actually uses, origins from `cors_origins` (`BAPER_CORS_ORIGINS`, comma
/// list; `*` = any origin; empty = no browser origin is allowed).
pub fn build_cors(origins: &str) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::HEAD,
            Method::OPTIONS,
        ])
        .allow_headers([
            HeaderName::from_static("authorization"),
            HeaderName::from_static("content-type"),
            HeaderName::from_static("upload-offset"),
            HeaderName::from_static("if-none-match"),
            HeaderName::from_static("x-baper-device"),
            HeaderName::from_static("x-share-password"),
            HeaderName::from_static(request_id::REQUEST_ID_HEADER),
            HeaderName::from_static(baper_sync_proto::IDEMPOTENCY_KEY_HEADER),
        ])
        .expose_headers([
            HeaderName::from_static("retry-after"),
            HeaderName::from_static("upload-offset"),
            HeaderName::from_static("etag"),
            HeaderName::from_static("x-vault-seq"),
            HeaderName::from_static("x-vault-state-hash"),
            HeaderName::from_static(request_id::REQUEST_ID_HEADER),
            HeaderName::from_static(baper_sync_proto::IDEMPOTENCY_REPLAYED_HEADER),
        ]);
    let trimmed = origins.trim();
    if trimmed == "*" {
        return base.allow_origin(AllowOrigin::any());
    }
    let parsed: Vec<HeaderValue> = trimmed
        .split(',')
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty() && *s != "*")
        .filter_map(|s| HeaderValue::from_str(s).ok())
        .collect();
    base.allow_origin(AllowOrigin::list(parsed))
}

pub fn build_router(state: AppState) -> Router {
    let cors = build_cors(&state.config.cors_origins);
    let limiter = RateLimiter::with_trusted_proxies(
        state.config.rate_limit_per_sec,
        state.config.rate_limit_burst,
        state.trusted_proxies.clone(),
    );

    let blob_routes = Router::new()
        .route("/v1/vaults/{id}/blobs/{hash}", put(routes::blobs::upload_blob).get(routes::blobs::download_blob))
        .route("/v1/vaults/{id}/export", get(routes::export::export_vault))
        .route("/v1/shares/{token}/blobs/{hash}", get(routes::shares::download_shared_blob))
        .route("/v1/vaults/{id}/uploads", post(routes::uploads::create_upload))
        .route(
            "/v1/vaults/{id}/uploads/{upload_id}",
            head(routes::uploads::head_upload).patch(routes::uploads::patch_upload),
        )
        .route("/v1/vaults/{id}/uploads/{upload_id}/complete", post(routes::uploads::complete_upload));

    let json_routes = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics::metrics_handler))
        .route("/v1/sync-rules", get(routes::sync_rules::get_sync_rules))
        .route("/v1/usage", get(routes::usage::get_usage))
        .route("/v1/auth/login", post(routes::auth::login))
        .route("/v1/auth/register", post(routes::auth::register_invite))
        .route("/v1/auth/password", post(routes::auth::change_password))
        .route("/v1/auth/refresh", post(routes::auth::refresh))
        .route("/v1/auth/logout", post(routes::auth::logout))
        .route("/v1/auth/devices", get(routes::auth::list_devices))
        .route("/v1/auth/devices/sync-state", post(routes::auth::report_sync_state))
        .route("/v1/auth/devices/{id}", delete(routes::auth::revoke_device).patch(routes::auth::rename_device))
        .route("/v1/auth/tokens", get(routes::tokens::list_tokens).post(routes::tokens::create_token))
        .route("/v1/auth/tokens/{id}", delete(routes::tokens::revoke_token))
        .route("/v1/auth/pair/start", post(routes::pairing::start_pairing))
        .route("/v1/auth/pair/lookup", get(routes::pairing::lookup_pairing))
        .route("/v1/auth/pair/approve", post(routes::pairing::approve_pairing))
        .route("/v1/auth/pair/{id}", get(routes::pairing::poll_pairing))
        .route("/v1/auth/passkeys", get(routes::webauthn::list_passkeys))
        .route("/v1/auth/passkeys/{id}", delete(routes::webauthn::delete_passkey))
        .route("/v1/auth/passkeys/register/start", post(routes::webauthn::register_start))
        .route("/v1/auth/passkeys/register/finish", post(routes::webauthn::register_finish))
        .route("/v1/auth/passkeys/login/start", post(routes::webauthn::login_start))
        .route("/v1/auth/passkeys/login/finish", post(routes::webauthn::login_finish))
        .route("/v1/auth/me", get(routes::account::me))
        .route("/v1/auth/2fa/setup", post(routes::account::totp_setup))
        .route("/v1/auth/2fa/enable", post(routes::account::totp_enable))
        .route("/v1/auth/2fa/disable", post(routes::account::totp_disable))
        .route("/v1/auth/password-reset/request", post(routes::account::password_reset_request))
        .route("/v1/auth/password-reset/confirm", post(routes::account::password_reset_confirm))
        .route("/v1/auth/security-events", get(routes::account::security_events))
        .route("/v1/ws", get(routes::ws::ws_handler))
        .route("/v1/shares/{token}", get(routes::shares::get_public_share))
        .route("/v1/vaults", get(routes::vaults::list_vaults).post(routes::vaults::create_vault))
        .route(
            "/v1/vaults/{id}",
            get(routes::vaults::get_vault).patch(routes::vaults::update_vault).delete(routes::vaults::delete_vault),
        )
        .route("/v1/vaults/{id}/seq", head(routes::changes::head_seq))
        .route("/v1/vaults/{id}/manifest", get(routes::sync::get_manifest))
        .route("/v1/vaults/{id}/changes", get(routes::changes::list_changes))
        .route("/v1/vaults/{id}/blobs/missing", post(routes::blobs::check_missing_blobs))
        .route("/v1/vaults/{id}/blobs/batch-put", post(routes::blobs::batch_upload_blobs))
        .route("/v1/vaults/{id}/blobs/batch-get", post(routes::blobs::batch_download_blobs))
        .route("/v1/vaults/{id}/blobs/compose", post(routes::chunked::compose_blob))
        .route("/v1/vaults/{id}/blobs/{hash}/chunks", get(routes::chunked::blob_chunks))
        .route("/v1/vaults/{id}/commit", post(routes::sync::commit_changes))
        .route("/v1/vaults/{id}/inbox", post(routes::tokens::capture_inbox))
        .route("/v1/vaults/{id}/history", get(routes::history::list_history))
        .route("/v1/vaults/{id}/diff", get(routes::history::diff_revisions))
        .route("/v1/vaults/{id}/trash", get(routes::history::list_trash).delete(routes::history::purge_trash))
        .route("/v1/vaults/{id}/restore", post(routes::history::restore_revision))
        .route("/v1/vaults/{id}/restore-batch", post(routes::history::batch_restore))
        .route("/v1/vaults/{id}/usage/breakdown", get(routes::usage::get_vault_breakdown))
        .route("/v1/vaults/{id}/shares", get(routes::shares::list_shares).post(routes::shares::create_share))
        .route("/v1/vaults/{id}/shares/{share_id}", delete(routes::shares::revoke_share))
        .route("/v1/vaults/{id}/webhooks", get(routes::webhooks::list_webhooks).post(routes::webhooks::create_webhook))
        .route("/v1/vaults/{id}/webhooks/{webhook_id}", delete(routes::webhooks::delete_webhook))
        .route("/v1/vaults/{id}/members", get(routes::members::list_members).post(routes::members::add_member))
        .route(
            "/v1/vaults/{id}/members/{uid}",
            patch(routes::members::update_member).delete(routes::members::remove_member),
        )
        .route("/v1/vaults/{id}/activity", get(routes::members::vault_activity))
        .route("/v1/vaults/{id}/handoff", get(routes::handoff::get_handoff).put(routes::handoff::put_handoff))
        .route("/v1/vaults/{id}/handoff/devices", get(routes::handoff::list_handoff_devices))
        .route(
            "/v1/vaults/{id}/snapshots/{kind}",
            get(routes::snapshots::get_snapshot).put(routes::snapshots::put_snapshot),
        )
        .route(
            "/v1/profile/settings",
            get(routes::profile::get_profile_settings).put(routes::profile::put_profile_settings),
        )
        .route("/v1/admin/status", get(routes::admin::admin_status))
        .route("/v1/admin/doctor", get(routes::admin::admin_doctor))
        .route("/v1/admin/audit", get(routes::admin::admin_audit_log))
        .route("/v1/admin/users", get(routes::admin::admin_list_users))
        .route("/v1/admin/users/{id}", patch(routes::admin::admin_update_user))
        .route("/v1/admin/vaults/{id}/quota", patch(routes::admin::admin_update_vault_quota))
        .route("/v1/admin/invites", post(routes::admin::admin_create_invite))
        .route("/v1/admin/gc", post(routes::admin::admin_run_gc))
        .route("/v1/admin/scrub", post(routes::admin::admin_run_scrub))
        .route("/v1/admin/maintenance/prune-expired", post(routes::admin::admin_prune_expired))
        .layer(middleware::from_fn(http_errors::zstd_response_middleware))
        .layer(RequestBodyLimitLayer::new(JSON_BODY_LIMIT));
    let json_routes = if state.config.request_timeout_secs > 0 {
        let timeout = std::time::Duration::from_secs(state.config.request_timeout_secs);
        json_routes.layer(middleware::from_fn_with_state(timeout, http_errors::timeout_middleware))
    } else {
        json_routes
    };

    // Layers run outermost (last added) first: CORS -> request id -> trace span -> metrics ->
    // JSON error normalizer -> panic catcher -> concurrency limit -> rate limiter -> route.
    let mut app = Router::new()
        .merge(blob_routes)
        .merge(json_routes)
        .route_layer(middleware::from_fn(http_errors::record_matched_route))
        .fallback(http_errors::not_found_fallback)
        .layer(middleware::from_fn_with_state(limiter, rate_limit_middleware));
    if state.config.max_concurrent_requests > 0 {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(state.config.max_concurrent_requests));
        app = app.layer(middleware::from_fn_with_state(sem, http_errors::concurrency_limit_middleware));
    }
    app.layer(CatchPanicLayer::custom(http_errors::handle_panic))
        .layer(middleware::from_fn(http_errors::json_errors_middleware))
        .layer(middleware::from_fn_with_state(state.metrics.clone(), metrics::metrics_middleware))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(request_span)
                // Failed requests are logged by `AppError` with their cause; keep this quiet.
                .on_failure(DefaultOnFailure::new().level(Level::DEBUG)),
        )
        .layer(middleware::from_fn(request_id::request_id_middleware))
        .layer(cors)
        .with_state(state)
}

/// Span of one HTTP request. `route` is filled in by `record_matched_route` and
/// `user_id` / `device_id` by `AuthContext` once authenticated, so every log line of the
/// request carries route + caller + correlation id. Only the path is recorded: query strings
/// may carry tokens.
fn request_span(req: &axum::http::Request<axum::body::Body>) -> tracing::Span {
    let request_id = req.extensions().get::<request_id::RequestId>().map(|r| r.as_str()).unwrap_or("");
    tracing::info_span!(
        "request",
        method = %req.method(),
        route = tracing::field::Empty,
        path = %req.uri().path(),
        request_id,
        user_id = tracing::field::Empty,
        device_id = tracing::field::Empty,
    )
}

async fn build_health(state: &AppState) -> HealthResponse {
    let db_ok = state.db.ping().await;
    let blobs = state.blobs.clone();
    let blobs_ok = tokio::task::spawn_blocking(move || blobs.is_writable()).await.unwrap_or(false);
    HealthResponse {
        status: if db_ok && blobs_ok { "ok".into() } else { "degraded".into() },
        version: env!("CARGO_PKG_VERSION").into(),
        db_ok,
        blobs_ok,
        protocol: baper_sync_proto::SYNC_PROTOCOL_VERSION,
        max_blob_bytes: state.config.max_blob_bytes,
        features: server_features(state),
    }
}

async fn healthz(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(build_health(&state).await)
}

/// Readiness probe for Docker/orchestrators: 200 when DB and blob storage are healthy and
/// the server is not draining; 503 `service_unavailable` when degraded or shutting down.
async fn readyz(State(state): State<AppState>) -> error::AppResult<Json<HealthResponse>> {
    if state.shutting_down.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(error::AppError::new(error::ErrorCode::ServiceUnavailable, "server is shutting down")
            .retry_after(5)
            .with("shutting_down", true));
    }
    let health = build_health(&state).await;
    if health.db_ok && health.blobs_ok {
        Ok(Json(health))
    } else {
        Err(error::AppError::new(error::ErrorCode::ServiceUnavailable, "server is degraded")
            .with("db_ok", health.db_ok)
            .with("blobs_ok", health.blobs_ok))
    }
}

/// Static protocol features plus deployment-dependent ones (`password_reset_email` when a
/// mail transport is configured, so clients can tell users a reset code will be emailed).
fn server_features(state: &AppState) -> Vec<String> {
    let mut f: Vec<String> = baper_sync_proto::SERVER_FEATURES.iter().map(|f| f.to_string()).collect();
    if security::mail_configured(&state.config) {
        f.push("password_reset_email".into());
    }
    f
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::config::ServerConfig;

    #[allow(dead_code)]
    pub struct TestApp {
        pub _dir: tempfile::TempDir,
        pub state: AppState,
        pub router: Router,
        pub user_id: String,
        pub device_id: String,
        pub token: String,
    }

    impl TestApp {
        pub fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let cfg = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
            let state = AppState::open(cfg).unwrap();
            let user_id = auth::create_user_sync(&state.db, "tester@baper.app", "correct horse battery", None).unwrap();
            let issued = auth::issue_device_sync(&state.db, &user_id, "Test-PC", "windows", 3600, 7200).unwrap();
            let router = build_router(state.clone());
            Self { _dir: dir, state, router, user_id, device_id: issued.device_id, token: issued.access_token }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::TestApp;
    use super::*;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Method, Request, StatusCode};
    use baper_sync_proto::{
        ChangesResponse, CreateVaultRequest, ProfileSettings, UpdateProfileSettingsRequest, UpdateVaultRequest,
        VaultInfo,
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_reports_ok() {
        let t = TestApp::new();
        let resp =
            t.router.clone().oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let health: HealthResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(health.status, "ok");
        assert!(health.db_ok && health.blobs_ok);
        assert_eq!(health.protocol, 2);
        assert_eq!(health.max_blob_bytes, t.state.config.max_blob_bytes);
        for f in [
            "resumable_uploads",
            "vault_scoped_blobs",
            "raw_blobs",
            "restore_tombstone",
            "recreate_deleted",
            "device_rename",
            "totp",
            "password_reset",
            "security_events",
            "client_meta",
            "chunked_blobs",
        ] {
            assert!(health.features.iter().any(|x| x == f), "missing feature {f}");
        }
    }

    #[tokio::test]
    async fn vault_crud_and_changes_cursor() {
        let t = TestApp::new();
        let auth_hdr = format!("Bearer {}", t.token);

        // Create vault
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/vaults")
            .header(AUTHORIZATION, &auth_hdr)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&CreateVaultRequest {
                    name: "Research Notes".into(),
                    e2ee: false,
                    e2ee_salt: None,
                    e2ee_check: None,
                    e2ee_wrapped_key: None,
                })
                .unwrap(),
            ))
            .unwrap();
        let resp = t.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let vault: VaultInfo = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(vault.name, "Research Notes");
        assert_eq!(vault.latest_seq, 0);

        // Rename & archive
        let req = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/v1/vaults/{}", vault.id))
            .header(AUTHORIZATION, &auth_hdr)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&UpdateVaultRequest {
                    name: Some("PhD Notes".into()),
                    archived: Some(true),
                    e2ee_salt: None,
                    e2ee_check: None,
                    e2ee_wrapped_key: None,
                })
                .unwrap(),
            ))
            .unwrap();
        let resp = t.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let updated: VaultInfo = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(updated.name, "PhD Notes");
        assert!(updated.archived);

        // List active vaults excludes archived
        let req = Request::builder().uri("/v1/vaults").header(AUTHORIZATION, &auth_hdr).body(Body::empty()).unwrap();
        let list: Vec<VaultInfo> = serde_json::from_slice(
            &t.router.clone().oneshot(req).await.unwrap().into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert!(list.is_empty());

        // Changes cursor starts empty at seq 0
        let req = Request::builder()
            .uri(format!("/v1/vaults/{}/changes?since=0", vault.id))
            .header(AUTHORIZATION, &auth_hdr)
            .body(Body::empty())
            .unwrap();
        let ch: ChangesResponse = serde_json::from_slice(
            &t.router.clone().oneshot(req).await.unwrap().into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(ch.latest_seq, 0);
        assert!(ch.changes.is_empty() && !ch.has_more);

        // Delete vault
        let req = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/v1/vaults/{}", vault.id))
            .header(AUTHORIZATION, &auth_hdr)
            .body(Body::empty())
            .unwrap();
        assert_eq!(t.router.clone().oneshot(req).await.unwrap().status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn profile_settings_cas_prevents_stale_overwrite() {
        let t = TestApp::new();
        let auth_hdr = format!("Bearer {}", t.token);

        let put = |base_rev: i64, theme: &str| {
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/profile/settings")
                .header(AUTHORIZATION, &auth_hdr)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&UpdateProfileSettingsRequest {
                        base_rev,
                        settings: serde_json::json!({ "theme": theme }),
                    })
                    .unwrap(),
                ))
                .unwrap()
        };

        let r1 = t.router.clone().oneshot(put(0, "dark")).await.unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let p1: ProfileSettings = serde_json::from_slice(&r1.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(p1.rev, 1);

        // Stale base_rev=0 returns 409 Conflict
        let r_conflict = t.router.clone().oneshot(put(0, "light")).await.unwrap();
        assert_eq!(r_conflict.status(), StatusCode::CONFLICT);

        // Fresh base_rev=1 succeeds
        let r2 = t.router.clone().oneshot(put(1, "light")).await.unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let p2: ProfileSettings = serde_json::from_slice(&r2.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(p2.rev, 2);
        assert_eq!(p2.settings["theme"], "light");
    }

    #[tokio::test]
    async fn full_sync_flow_dedup_commit_conflict_and_manifest() {
        use axum::http::header::{ETAG, IF_NONE_MATCH};
        use baper_sync_proto::{
            sha256_hex, BlobUploadResponse, CommitOp, CommitRequest, CommitResponse, ConflictResponse,
            ManifestResponse, MissingBlobsRequest, MissingBlobsResponse,
        };

        let t = TestApp::new();
        let auth_hdr = format!("Bearer {}", t.token);

        // 1. Create vault
        let resp = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/vaults")
                    .header(AUTHORIZATION, &auth_hdr)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&CreateVaultRequest {
                            name: "Notes".into(),
                            e2ee: false,
                            e2ee_salt: None,
                            e2ee_check: None,
                            e2ee_wrapped_key: None,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let vault: VaultInfo = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();

        let content1 = b"# Hello from Mac\n".to_vec();
        let hash1 = sha256_hex(&content1);

        // 2. Check missing blobs -> reports hash1 missing
        let resp = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/vaults/{}/blobs/missing", vault.id))
                    .header(AUTHORIZATION, &auth_hdr)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&MissingBlobsRequest { hashes: vec![hash1.clone()] }).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let miss: MissingBlobsResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(miss.missing, vec![hash1.clone()]);

        // 3. Upload blob
        let resp = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/v1/vaults/{}/blobs/{hash1}", vault.id))
                    .header(AUTHORIZATION, &auth_hdr)
                    .body(Body::from(content1.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let up: BlobUploadResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert!(!up.deduplicated);

        // Re-checking missing now returns empty
        let resp = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/vaults/{}/blobs/missing", vault.id))
                    .header(AUTHORIZATION, &auth_hdr)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&MissingBlobsRequest { hashes: vec![hash1.clone()] }).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let miss2: MissingBlobsResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert!(miss2.missing.is_empty());

        // Download blob + ETag 304 check
        let resp = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/vaults/{}/blobs/{hash1}", vault.id))
                    .header(AUTHORIZATION, &auth_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let etag = resp.headers().get(ETAG).unwrap().to_str().unwrap().to_string();
        let downloaded = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(downloaded.as_ref(), content1.as_slice());

        let resp304 = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/vaults/{}/blobs/{hash1}", vault.id))
                    .header(AUTHORIZATION, &auth_hdr)
                    .header(IF_NONE_MATCH, etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp304.status(), StatusCode::NOT_MODIFIED);

        // 4. Commit Put
        let resp = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/vaults/{}/commit", vault.id))
                    .header(AUTHORIZATION, &auth_hdr)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&CommitRequest {
                            ops: vec![CommitOp::Put {
                                path: "inbox/note.md".into(),
                                base_rev: 0,
                                hash: hash1.clone(),
                                size: content1.len() as i64,
                                mtime_ms: 1_700_000_000_000,
                                meta: None,
                            }],
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let c1: CommitResponse = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(c1.latest_seq, 1);
        assert_eq!(c1.committed[0].rev, 1);

        // 5. Conflicting commit with stale base_rev=0 rolls back and returns 409
        let resp = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/vaults/{}/commit", vault.id))
                    .header(AUTHORIZATION, &auth_hdr)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&CommitRequest {
                            ops: vec![CommitOp::Put {
                                path: "inbox/note.md".into(),
                                base_rev: 0,
                                hash: hash1.clone(),
                                size: content1.len() as i64,
                                mtime_ms: 1_700_000_001_000,
                                meta: None,
                            }],
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let conflict: ConflictResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(conflict.conflicts.len(), 1);
        assert_eq!(conflict.conflicts[0].current_rev, 1);

        // 6. Manifest shows the committed file
        let resp = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/vaults/{}/manifest", vault.id))
                    .header(AUTHORIZATION, &auth_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let man: ManifestResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(man.seq, 1);
        assert_eq!(man.files.len(), 1);
        assert_eq!(man.files[0].path, "inbox/note.md");
    }

    #[tokio::test]
    async fn auth_login_refresh_and_history_restore_work() {
        use baper_sync_proto::{
            sha256_hex, AuthTokensResponse, CommitOp, CommitRequest, CommittedFile, FileEntry, HistoryResponse,
            LoginRequest, RefreshRequest, RestoreRevisionRequest,
        };

        let t = TestApp::new();

        // Login with valid credentials
        let resp = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&LoginRequest {
                            email: "tester@baper.app".into(),
                            password: "correct horse battery".into(),
                            device_name: "MacBook-Pro".into(),
                            platform: "macos".into(),
                            totp: None,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let tokens: AuthTokensResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(tokens.device_name, "MacBook-Pro");

        // Refresh rotates both tokens
        let resp = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/refresh")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&RefreshRequest { refresh_token: tokens.refresh_token.clone() }).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let refreshed: AuthTokensResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_ne!(refreshed.access_token, tokens.access_token);

        let auth_hdr = format!("Bearer {}", refreshed.access_token);

        // Old access token is rejected
        let old_req = Request::builder()
            .uri("/v1/vaults")
            .header(AUTHORIZATION, format!("Bearer {}", tokens.access_token))
            .body(Body::empty())
            .unwrap();
        assert_eq!(t.router.clone().oneshot(old_req).await.unwrap().status(), StatusCode::UNAUTHORIZED);

        // Create vault, upload & commit v1, delete v2, check trash, restore v1 -> v3
        let vault: VaultInfo = serde_json::from_slice(
            &t.router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/vaults")
                        .header(AUTHORIZATION, &auth_hdr)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&CreateVaultRequest {
                                name: "Hist".into(),
                                e2ee: false,
                                e2ee_salt: None,
                                e2ee_check: None,
                                e2ee_wrapped_key: None,
                            })
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap();

        let bytes = b"version one".to_vec();
        let h = sha256_hex(&bytes);
        t.router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/v1/vaults/{}/blobs/{h}", vault.id))
                    .header(AUTHORIZATION, &auth_hdr)
                    .body(Body::from(bytes.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();

        t.router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/vaults/{}/commit", vault.id))
                    .header(AUTHORIZATION, &auth_hdr)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&CommitRequest {
                            ops: vec![CommitOp::Put {
                                path: "doc.md".into(),
                                base_rev: 0,
                                hash: h.clone(),
                                size: bytes.len() as i64,
                                mtime_ms: 1000,
                                meta: None,
                            }],
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        // Delete doc.md -> rev 2 tombstone
        t.router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/vaults/{}/commit", vault.id))
                    .header(AUTHORIZATION, &auth_hdr)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&CommitRequest {
                            ops: vec![CommitOp::Delete { path: "doc.md".into(), base_rev: 1 }],
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        // Trash lists doc.md
        let trash: Vec<FileEntry> = serde_json::from_slice(
            &t.router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/v1/vaults/{}/trash", vault.id))
                        .header(AUTHORIZATION, &auth_hdr)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap();
        assert_eq!(trash.len(), 1);
        assert_eq!(trash[0].path, "doc.md");

        // Restore rev 1 -> creates rev 3
        let restored: CommittedFile = serde_json::from_slice(
            &t.router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/v1/vaults/{}/restore", vault.id))
                        .header(AUTHORIZATION, &auth_hdr)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&RestoreRevisionRequest {
                                path: "doc.md".into(),
                                rev: 1,
                                base_rev: None,
                            })
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap();
        assert_eq!(restored.rev, 3);
        assert!(!restored.deleted);

        // History shows 3 revisions
        let hist: HistoryResponse = serde_json::from_slice(
            &t.router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/v1/vaults/{}/history?path=doc.md", vault.id))
                        .header(AUTHORIZATION, &auth_hdr)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap();
        assert_eq!(hist.revisions.len(), 3);
    }

    #[tokio::test]
    async fn devices_list_and_remote_revoke_invalidate_tokens() {
        use baper_sync_proto::{AuthTokensResponse, DeviceInfo, LoginRequest};

        let t = TestApp::new();
        let auth_a = format!("Bearer {}", t.token);

        let resp = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&LoginRequest {
                            email: "tester@baper.app".into(),
                            password: "correct horse battery".into(),
                            device_name: "Linux-Laptop".into(),
                            platform: "linux".into(),
                            totp: None,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let dev_b: AuthTokensResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();

        let devices: Vec<DeviceInfo> = serde_json::from_slice(
            &t.router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/v1/auth/devices")
                        .header(AUTHORIZATION, &auth_a)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap();
        assert_eq!(devices.len(), 2);

        let rev = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/v1/auth/devices/{}", dev_b.device_id))
                    .header(AUTHORIZATION, &auth_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rev.status(), StatusCode::NO_CONTENT);

        let rejected = t
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/vaults")
                    .header(AUTHORIZATION, format!("Bearer {}", dev_b.access_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    }
}
