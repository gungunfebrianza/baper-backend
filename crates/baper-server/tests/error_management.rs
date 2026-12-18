//! Integration tests for unified error management:
//! - Axum extractor rejections (invalid JSON, schema mismatch, missing Content-Type, bad query, body limit)
//!   and routing fallbacks (404, 405) all answer JSON `ErrorBody` with `request_id`.
//! - Request IDs are generated, echoed when valid, and replaced when malformed.
//! - Handler panics are caught by `CatchPanicLayer`, answer sanitized JSON 500, and bump metrics.
//! - Error metrics (`baper_http_errors_total`, `baper_http_internal_errors_total`, `baper_http_panics_total`).
//! - Poisoned DB locks mark `/healthz` degraded.
//! - CLI exit codes (config=2, runtime=1, integrity=3) and contextual error chains.

use axum::body::Body;
use axum::http::header::{ALLOW, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{Method, Request, StatusCode};
use axum::routing::get;
use axum::{middleware, Router};
use baper_server::auth::{create_user_sync, issue_device_sync};
use baper_server::config::ServerConfig;
use baper_server::error::ErrorCode;
use baper_server::state::AppState;
use baper_server::{http_errors, metrics, request_id};
use baper_sync_proto::{
    sha256_hex, CommitResponse, CreateUploadResponse, ErrorBody, HealthResponse, VaultInfo, IDEMPOTENCY_KEY_HEADER,
    IDEMPOTENCY_REPLAYED_HEADER, REQUEST_ID_HEADER,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tower::ServiceExt;
use tower_http::catch_panic::CatchPanicLayer;

struct Ctx {
    _dir: tempfile::TempDir,
    state: AppState,
    app: Router,
    token: String,
}

fn setup() -> Ctx {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ServerConfig {
        data_dir: dir.path().to_path_buf(),
        metrics_token: Some("secret-metrics-token".into()),
        ..Default::default()
    };
    let state = AppState::open(cfg).unwrap();
    let uid = create_user_sync(&state.db, "errtest@baper.app", "strongpass123", None).unwrap();
    let dev = issue_device_sync(&state.db, &uid, "Dev", "linux", 3600, 7200).unwrap();
    let app = baper_server::build_router(state.clone());
    Ctx { _dir: dir, state, app, token: dev.access_token }
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, headers, bytes)
}

fn parse_error(headers: &axum::http::HeaderMap, bytes: &[u8]) -> ErrorBody {
    let ct = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    assert!(
        ct.starts_with("application/json"),
        "expected JSON content-type, got '{ct}'; body={:?}",
        String::from_utf8_lossy(bytes)
    );
    let body: ErrorBody = serde_json::from_slice(bytes)
        .unwrap_or_else(|e| panic!("not a valid ErrorBody ({e}): {}", String::from_utf8_lossy(bytes)));
    assert!(!body.error.is_empty(), "empty error message");
    assert_eq!(
        body.request_id.as_deref(),
        headers.get(REQUEST_ID_HEADER).and_then(|v| v.to_str().ok()),
        "body.request_id must match X-Request-Id header"
    );
    assert!(body.request_id.as_deref().is_some_and(|s| !s.is_empty()));
    body
}

#[tokio::test]
async fn extractor_rejections_and_fallbacks_return_json_error_bodies() {
    let ctx = setup();

    // 1. Malformed JSON syntax -> 400 invalid_body
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{not valid json"))
        .unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.error_code(), ErrorCode::InvalidBody);

    // 2. Valid JSON with missing required fields -> 422 invalid_body
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.error_code(), ErrorCode::InvalidBody);

    // 3. Missing / wrong Content-Type -> 415 unsupported_media_type
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from("hello"))
        .unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.error_code(), ErrorCode::UnsupportedMediaType);

    // 4. Bad query parameter -> 400 bad_request
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/vaults/nonexistent/changes?since=not_a_number")
        .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.error_code(), ErrorCode::BadRequest);

    // 5. Unknown route -> 404 not_found
    let req = Request::builder().method(Method::GET).uri("/v1/does/not/exist").body(Body::empty()).unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.error_code(), ErrorCode::NotFound);

    // 6. Method not allowed -> 405 method_not_allowed with Allow header preserved
    let req = Request::builder().method(Method::DELETE).uri("/healthz").body(Body::empty()).unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
    assert!(hdrs.contains_key(ALLOW), "405 must preserve Allow header");
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.error_code(), ErrorCode::MethodNotAllowed);

    // 7. JSON body exceeding 4 MiB limit -> 413 payload_too_large
    let huge = vec![b' '; 4 * 1024 * 1024 + 64];
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(huge))
        .unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.error_code(), ErrorCode::PayloadTooLarge);
}

#[tokio::test]
async fn request_id_echoing_generation_and_sanitization() {
    let ctx = setup();

    // Generated on success
    let req = Request::builder().method(Method::GET).uri("/healthz").body(Body::empty()).unwrap();
    let (st, hdrs, _) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::OK);
    let generated = hdrs.get(REQUEST_ID_HEADER).unwrap().to_str().unwrap();
    assert_eq!(generated.len(), 32);

    // Client-supplied valid ID echoed in header and error body
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/no-such-route")
        .header(REQUEST_ID_HEADER, "client-trace_42.a")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.request_id.as_deref(), Some("client-trace_42.a"));

    // Invalid client ID (spaces / too long) is replaced
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/no-such-route")
        .header(REQUEST_ID_HEADER, "bad id with spaces")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let err = parse_error(&hdrs, &bytes);
    assert_ne!(err.request_id.as_deref(), Some("bad id with spaces"));
    assert_eq!(err.request_id.as_deref().unwrap().len(), 32);
}

#[tokio::test]
async fn panic_layer_returns_sanitized_json_and_updates_metrics() {
    let ctx = setup();
    let m = ctx.state.metrics.clone();
    let app = Router::new()
        .route(
            "/boom",
            get(|| async {
                panic!("super secret internal panic detail");
                #[allow(unreachable_code)]
                ""
            }),
        )
        .layer(CatchPanicLayer::custom(http_errors::handle_panic))
        .layer(middleware::from_fn(http_errors::json_errors_middleware))
        .layer(middleware::from_fn_with_state(m.clone(), metrics::metrics_middleware))
        .layer(middleware::from_fn(request_id::request_id_middleware));

    let req = Request::builder()
        .method(Method::GET)
        .uri("/boom")
        .header(REQUEST_ID_HEADER, "panic-req-1")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, bytes) = send(&app, req).await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.error_code(), ErrorCode::Internal);
    assert_eq!(err.error, "internal server error");
    assert_eq!(err.request_id.as_deref(), Some("panic-req-1"));
    assert!(!String::from_utf8_lossy(&bytes).contains("super secret"));

    let rendered = m.render(0);
    assert!(rendered.contains("baper_http_errors_total{code=\"internal\"} 1"), "{rendered}");
    assert!(rendered.contains("baper_http_internal_errors_total 1"), "{rendered}");
    assert!(rendered.contains("baper_http_panics_total "), "{rendered}");
}

#[tokio::test]
async fn metrics_endpoint_exposes_error_code_counters() {
    let ctx = setup();

    // Generate one 404, one 401, one 400 invalid_body
    let _ = send(&ctx.app, Request::builder().uri("/nope").body(Body::empty()).unwrap()).await;
    let _ = send(&ctx.app, Request::builder().uri("/v1/auth/me").body(Body::empty()).unwrap()).await;
    let _ = send(
        &ctx.app,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/login")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from("{bad"))
            .unwrap(),
    )
    .await;

    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .header(AUTHORIZATION, "Bearer secret-metrics-token")
        .body(Body::empty())
        .unwrap();
    let (st, _, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::OK);
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("baper_http_errors_total{code=\"not_found\"} 1"), "{text}");
    assert!(text.contains("baper_http_errors_total{code=\"unauthorized\"} 1"), "{text}");
    assert!(text.contains("baper_http_errors_total{code=\"invalid_body\"} 1"), "{text}");
    assert!(text.contains("baper_http_internal_errors_total 0"), "{text}");
    assert!(text.contains("baper_http_request_duration_seconds_bucket{class=\"api\",le=\"+Inf\"}"), "{text}");
    assert!(text.contains("baper_db_writer_wait_seconds_bucket{le=\"+Inf\"}"), "{text}");
    assert!(text.contains("baper_db_lock_poisoned 0"), "{text}");
    assert!(text.contains("baper_db_busy_total "), "{text}");
    assert!(text.contains("baper_ws_lagged_total "), "{text}");
}

#[tokio::test]
async fn poisoned_db_lock_marks_healthz_degraded_and_readyz_503() {
    let ctx = setup();

    // Healthy: /readyz returns 200 OK
    let (st, _, _) =
        send(&ctx.app, Request::builder().method(Method::GET).uri("/readyz").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::OK);

    let db = ctx.state.db.clone();
    let _ = std::thread::spawn(move || {
        let _ = db.with_conn(|_| -> baper_server::error::AppResult<()> { panic!("poison writer") });
    })
    .join();
    assert!(ctx.state.db.is_poisoned());
    assert!(!ctx.state.db.ping().await);

    let req = Request::builder().method(Method::GET).uri("/healthz").body(Body::empty()).unwrap();
    let (st, _, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::OK);
    let health: HealthResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(health.status, "degraded");
    assert!(!health.db_ok);

    // Degraded: /readyz returns 503 service_unavailable with db_ok=false
    let (st, hdrs, bytes) =
        send(&ctx.app, Request::builder().method(Method::GET).uri("/readyz").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.error_code(), ErrorCode::ServiceUnavailable);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["db_ok"], false);
}

#[tokio::test]
async fn auth_reads_do_not_block_on_sqlite_writer_lock() {
    let ctx = setup();
    let db = ctx.state.db.clone();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        db.with_conn(|_| {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            Ok(())
        })
        .unwrap();
    });
    entered_rx.recv().unwrap();

    // Writer mutex is held; an authenticated read must still complete immediately via WAL readers.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/vaults")
        .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
        .body(Body::empty())
        .unwrap();
    let (st, _, _) = tokio::time::timeout(Duration::from_secs(2), send(&ctx.app, req))
        .await
        .expect("authenticated read stalled behind SQLite writer lock");
    assert_eq!(st, StatusCode::OK);

    release_tx.send(()).unwrap();
    holder.join().unwrap();
}

#[tokio::test]
async fn timeout_and_concurrency_limit_return_retryable_json_errors() {
    let slow_app = Router::new()
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                "ok"
            }),
        )
        .layer(middleware::from_fn_with_state(Duration::from_millis(30), http_errors::timeout_middleware))
        .layer(middleware::from_fn(request_id::request_id_middleware));

    let (st, hdrs, bytes) = send(&slow_app, Request::builder().uri("/slow").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(hdrs[RETRY_AFTER], "1");
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.error_code(), ErrorCode::RequestTimeout);

    // Exhaust a 1-permit concurrency semaphore and assert immediate 503 load shedding.
    let sem = Arc::new(Semaphore::new(1));
    let _held = sem.clone().try_acquire_owned().unwrap();
    let busy_app = Router::new()
        .route("/ok", get(|| async { "ok" }))
        .layer(middleware::from_fn_with_state(sem, http_errors::concurrency_limit_middleware))
        .layer(middleware::from_fn(request_id::request_id_middleware));

    let (st, hdrs, bytes) = send(&busy_app, Request::builder().uri("/ok").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hdrs[RETRY_AFTER], "1");
    let err = parse_error(&hdrs, &bytes);
    assert_eq!(err.error_code(), ErrorCode::ServiceUnavailable);
}

#[tokio::test]
async fn idempotency_keys_replay_mutations_and_reject_mismatched_payloads() {
    let ctx = setup();

    // 1. POST /v1/vaults with Idempotency-Key
    let mk_vault_req = |name: &str, key: &str| {
        Request::builder()
            .method(Method::POST)
            .uri("/v1/vaults")
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .header(CONTENT_TYPE, "application/json")
            .header(IDEMPOTENCY_KEY_HEADER, key)
            .body(Body::from(json!({ "name": name, "e2ee": false }).to_string()))
            .unwrap()
    };
    let (st1, h1, b1) = send(&ctx.app, mk_vault_req("Alpha", "vault-key-1")).await;
    assert_eq!(st1, StatusCode::CREATED);
    assert!(!h1.contains_key(IDEMPOTENCY_REPLAYED_HEADER));
    let v1: VaultInfo = serde_json::from_slice(&b1).unwrap();

    // Replay returns the exact same vault and Idempotency-Replayed: true
    let (st2, h2, b2) = send(&ctx.app, mk_vault_req("Alpha", "vault-key-1")).await;
    assert_eq!(st2, StatusCode::CREATED);
    assert_eq!(h2.get(IDEMPOTENCY_REPLAYED_HEADER).and_then(|v| v.to_str().ok()), Some("true"));
    let v2: VaultInfo = serde_json::from_slice(&b2).unwrap();
    assert_eq!(v1.id, v2.id);

    // Same key with different payload -> 409 idempotency_conflict
    let (st3, h3, b3) = send(&ctx.app, mk_vault_req("Beta", "vault-key-1")).await;
    assert_eq!(st3, StatusCode::CONFLICT);
    assert_eq!(parse_error(&h3, &b3).error_code(), ErrorCode::IdempotencyConflict);

    // 2. POST /v1/vaults/{id}/uploads with Idempotency-Key
    let data = b"idempotent content".to_vec();
    let hash = sha256_hex(&data);
    let mk_upload_req = || {
        Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/vaults/{}/uploads", v1.id))
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .header(CONTENT_TYPE, "application/json")
            .header(IDEMPOTENCY_KEY_HEADER, "upload-key-1")
            .body(Body::from(json!({ "hash": hash, "size": data.len() }).to_string()))
            .unwrap()
    };
    let (su1, _, ub1) = send(&ctx.app, mk_upload_req()).await;
    assert_eq!(su1, StatusCode::CREATED);
    let u1: CreateUploadResponse = serde_json::from_slice(&ub1).unwrap();
    let (su2, uh2, ub2) = send(&ctx.app, mk_upload_req()).await;
    assert_eq!(su2, StatusCode::CREATED);
    assert_eq!(uh2.get(IDEMPOTENCY_REPLAYED_HEADER).and_then(|v| v.to_str().ok()), Some("true"));
    let u2: CreateUploadResponse = serde_json::from_slice(&ub2).unwrap();
    assert_eq!(u1.upload_id, u2.upload_id);

    // 3. Upload blob directly, then POST /v1/vaults/{id}/commit twice with same Idempotency-Key
    let put_blob = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/vaults/{}/blobs/{hash}", v1.id))
        .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
        .body(Body::from(data.clone()))
        .unwrap();
    assert_eq!(send(&ctx.app, put_blob).await.0, StatusCode::OK);

    let mk_commit = || {
        Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/vaults/{}/commit", v1.id))
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .header(CONTENT_TYPE, "application/json")
            .header(IDEMPOTENCY_KEY_HEADER, "commit-key-1")
            .body(Body::from(
                json!({ "ops": [{
                    "op": "put",
                    "path": "note.md",
                    "base_rev": 0,
                    "hash": hash,
                    "size": data.len(),
                    "mtime_ms": 1_700_000_000_000i64
                }] })
                .to_string(),
            ))
            .unwrap()
    };
    let (sc1, _, cb1) = send(&ctx.app, mk_commit()).await;
    assert_eq!(sc1, StatusCode::OK);
    let c1: CommitResponse = serde_json::from_slice(&cb1).unwrap();
    // Without idempotency this retry with base_rev=0 would 409 conflict; with it, it replays cleanly!
    let (sc2, ch2, cb2) = send(&ctx.app, mk_commit()).await;
    assert_eq!(sc2, StatusCode::OK);
    assert_eq!(ch2.get(IDEMPOTENCY_REPLAYED_HEADER).and_then(|v| v.to_str().ok()), Some("true"));
    let c2: CommitResponse = serde_json::from_slice(&cb2).unwrap();
    assert_eq!(c1, c2);
}

#[tokio::test]
async fn fine_grained_error_codes_are_returned_for_validation_failures() {
    let ctx = setup();

    // invalid_email
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/password-reset/request")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "email": "not-an-email" }).to_string()))
        .unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(parse_error(&hdrs, &bytes).error_code(), ErrorCode::InvalidEmail);

    // totp_not_enabled
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/2fa/disable")
        .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "password": "strongpass123", "code": "000000" }).to_string()))
        .unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(parse_error(&hdrs, &bytes).error_code(), ErrorCode::TotpNotEnabled);

    // invalid_device_name
    let req = Request::builder()
        .method(Method::PATCH)
        .uri("/v1/auth/devices/any")
        .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "name": "   " }).to_string()))
        .unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, req).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(parse_error(&hdrs, &bytes).error_code(), ErrorCode::InvalidDeviceName);

    // blob_not_uploaded
    let create_v = Request::builder()
        .method(Method::POST)
        .uri("/v1/vaults")
        .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "name": "V", "e2ee": false }).to_string()))
        .unwrap();
    let (_, _, vb) = send(&ctx.app, create_v).await;
    let vid = serde_json::from_slice::<VaultInfo>(&vb).unwrap().id;
    let missing_hash = sha256_hex(b"not uploaded");
    let commit = Request::builder()
        .method(Method::POST)
        .uri(format!("/v1/vaults/{vid}/commit"))
        .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "ops": [{
                "op": "put",
                "path": "a.md",
                "base_rev": 0,
                "hash": missing_hash,
                "size": 12,
                "mtime_ms": 1
            }] })
            .to_string(),
        ))
        .unwrap();
    let (st, hdrs, bytes) = send(&ctx.app, commit).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(parse_error(&hdrs, &bytes).error_code(), ErrorCode::BlobNotUploaded);
}

#[test]
fn cli_exits_with_distinct_codes_and_contextual_messages() {
    let bin = env!("CARGO_BIN_EXE_baper-backend");
    let dir = tempfile::tempdir().unwrap();

    // 1. Bad config file -> exit code 2 (Config)
    let bad_cfg = dir.path().join("bad.toml");
    std::fs::write(&bad_cfg, "bind = [not valid toml").unwrap();
    let out = Command::new(bin).args(["--config", bad_cfg.to_str().unwrap(), "user", "list"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid server configuration"), "stderr={stderr}");

    // 2. Restore drill against missing path -> exit code 1 (Runtime)
    let missing = dir.path().join("does-not-exist");
    let out = Command::new(bin).args(["restore-drill", "--from", missing.to_str().unwrap()]).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("restore drill"), "stderr={stderr}");

    // 3. Blobs scrub detecting a corrupt blob -> exit code 3 (Integrity)
    let data_dir = dir.path().join("data");
    let cfg_path = dir.path().join("ok.toml");
    std::fs::write(&cfg_path, format!("data_dir = {:?}\n", data_dir.to_string_lossy())).unwrap();
    let state = AppState::open(ServerConfig { data_dir: data_dir.clone(), ..Default::default() }).unwrap();
    let payload = b"integrity check blob payload".to_vec();
    let hash = sha256_hex(&payload);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let stored = rt.block_on(state.blobs.put_bytes(&hash, bytes::Bytes::from(payload))).unwrap();
    state
        .db
        .with_conn(|c| {
            c.execute(
                "INSERT INTO blobs (hash, raw_size, stored_size, compressed, created_at) VALUES (?1, ?2, ?3, 0, 0)",
                rusqlite::params![hash, stored.raw_size, stored.stored_size],
            )?;
            Ok(())
        })
        .unwrap();
    let bpath = state.blobs.blob_path(&hash).unwrap();
    let mut raw = std::fs::read(&bpath).unwrap();
    *raw.last_mut().unwrap() ^= 0xff;
    std::fs::write(&bpath, raw).unwrap();
    drop(state);

    let out = Command::new(bin)
        .args(["--config", cfg_path.to_str().unwrap(), "blobs", "scrub", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("CORRUPT"), "stdout={stdout}");
    assert!(stderr.contains("1 corrupt"), "stderr={stderr}");

    // 4. `baper-backend doctor --json` on a healthy store -> exit 0 with ok=true
    let out = Command::new(bin).args(["--config", cfg_path.to_str().unwrap(), "doctor", "--json"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], true, "{doc}");
    assert_eq!(doc["quick_check"], "ok");
    assert_eq!(doc["foreign_key_violations"], 0);
    assert_eq!(doc["blobs_writable"], true);

    // 5. `baper-backend status --json` -> exit 0 with operational summary
    let out = Command::new(bin).args(["--config", cfg_path.to_str().unwrap(), "status", "--json"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let st: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(st["blobs_count"], 1, "{st}");
    assert_eq!(st["orphan_blobs"], 1, "{st}");
    assert!(st["db_bytes"].as_u64().is_some_and(|n| n > 0));
}

#[tokio::test]
async fn concurrent_idempotency_requests_are_atomic() {
    let ctx = setup();

    // 8 concurrent identical POST /v1/vaults with the same Idempotency-Key -> 1 vault, 7 replays.
    let futs = (0..8).map(|_| {
        let app = ctx.app.clone();
        let token = ctx.token.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/v1/vaults")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .header(CONTENT_TYPE, "application/json")
                .header(IDEMPOTENCY_KEY_HEADER, "race-vault-key")
                .body(Body::from(json!({ "name": "NoDup", "e2ee": false }).to_string()))
                .unwrap();
            send(&app, req).await
        }
    });
    let results = futures_util::future::join_all(futs).await;
    let mut ids = std::collections::HashSet::new();
    let mut replayed = 0usize;
    for (st, hdrs, bytes) in results {
        assert_eq!(st, StatusCode::CREATED);
        if hdrs.get(IDEMPOTENCY_REPLAYED_HEADER).and_then(|v| v.to_str().ok()) == Some("true") {
            replayed += 1;
        }
        let v: VaultInfo = serde_json::from_slice(&bytes).unwrap();
        ids.insert(v.id);
    }
    assert_eq!(ids.len(), 1, "concurrent idempotent create_vault created duplicate vaults");
    assert_eq!(replayed, 7);
    let vault_id = ids.into_iter().next().unwrap();

    // List vaults confirms only 1 row exists in SQLite.
    let (st, _, list_bytes) = send(
        &ctx.app,
        Request::builder()
            .method(Method::GET)
            .uri("/v1/vaults")
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let vaults: Vec<VaultInfo> = serde_json::from_slice(&list_bytes).unwrap();
    assert_eq!(vaults.len(), 1);

    // Upload a blob, then send 8 concurrent identical commits with the same Idempotency-Key.
    let data = b"atomic commit body".to_vec();
    let hash = sha256_hex(&data);
    let put = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/vaults/{vault_id}/blobs/{hash}"))
        .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
        .body(Body::from(data.clone()))
        .unwrap();
    assert_eq!(send(&ctx.app, put).await.0, StatusCode::OK);

    let commit_futs = (0..8).map(|_| {
        let app = ctx.app.clone();
        let token = ctx.token.clone();
        let vid = vault_id.clone();
        let h = hash.clone();
        let len = data.len();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vaults/{vid}/commit"))
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .header(CONTENT_TYPE, "application/json")
                .header(IDEMPOTENCY_KEY_HEADER, "race-commit-key")
                .body(Body::from(
                    json!({ "ops": [{ "op": "put", "path": "doc.md", "base_rev": 0, "hash": h, "size": len, "mtime_ms": 1 }] })
                        .to_string(),
                ))
                .unwrap();
            send(&app, req).await
        }
    });
    let commit_results = futures_util::future::join_all(commit_futs).await;
    let mut seqs = std::collections::HashSet::new();
    let mut commit_replays = 0usize;
    for (st, hdrs, bytes) in commit_results {
        assert_eq!(st, StatusCode::OK, "unexpected failure: {}", String::from_utf8_lossy(&bytes));
        if hdrs.get(IDEMPOTENCY_REPLAYED_HEADER).and_then(|v| v.to_str().ok()) == Some("true") {
            commit_replays += 1;
        }
        let c: CommitResponse = serde_json::from_slice(&bytes).unwrap();
        seqs.insert(c.latest_seq);
    }
    assert_eq!(seqs, std::collections::HashSet::from([1]));
    assert_eq!(commit_replays, 7);
}

#[test]
fn trusted_proxy_blocks_xff_spoofing_and_ws_disconnect_all_sends_going_away() {
    use baper_server::metrics::parse_cidr;
    use baper_server::rate_limit::client_ip_from_trusted;
    use baper_server::ws_hub::{HubMessage, WsHub};
    use baper_sync_proto::WS_CLOSE_GOING_AWAY;
    use std::net::SocketAddr;

    let trusted: Vec<_> = "127.0.0.1/8,::1,172.16.0.0/12".split(',').filter_map(parse_cidr).collect();

    // 1. Direct untrusted peer cannot spoof X-Forwarded-For.
    let mut h = axum::http::HeaderMap::new();
    h.insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
    let untrusted_peer: SocketAddr = "203.0.113.55:40000".parse().unwrap();
    assert_eq!(client_ip_from_trusted(&h, Some(untrusted_peer), &trusted).as_deref(), Some("203.0.113.55"));

    // 2. Trusted Caddy proxy appends real client IP to the right of attacker-spoofed entry.
    let mut h2 = axum::http::HeaderMap::new();
    h2.insert("x-forwarded-for", "1.2.3.4, 198.51.100.77, 172.18.0.2".parse().unwrap());
    let caddy_peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    assert_eq!(client_ip_from_trusted(&h2, Some(caddy_peer), &trusted).as_deref(), Some("198.51.100.77"));

    // 3. WsHub::disconnect_all broadcasts 1001 Going Away to every open subscription.
    let hub = WsHub::default();
    let mut s1 = hub.subscribe("u1");
    let mut s2 = hub.subscribe("u2");
    assert_eq!(hub.disconnect_all(WS_CLOSE_GOING_AWAY, "server_restarting"), 2);
    assert_eq!(
        s1.try_recv().unwrap(),
        HubMessage::Disconnect { device_id: None, code: WS_CLOSE_GOING_AWAY, reason: "server_restarting" }
    );
    assert_eq!(
        s2.try_recv().unwrap(),
        HubMessage::Disconnect { device_id: None, code: WS_CLOSE_GOING_AWAY, reason: "server_restarting" }
    );
}

#[tokio::test]
async fn pending_upload_quota_blocks_uncommitted_blob_flood() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ServerConfig { data_dir: dir.path().to_path_buf(), max_pending_blob_bytes: 64, ..Default::default() };
    let state = AppState::open(cfg).unwrap();
    let uid = create_user_sync(&state.db, "flood@baper.app", "strongpass123", None).unwrap();
    let dev = issue_device_sync(&state.db, &uid, "Dev", "linux", 3600, 7200).unwrap();
    let app = baper_server::build_router(state);

    let (st, _, vb) = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/vaults")
            .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "name": "Guard", "e2ee": false }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let vid = serde_json::from_slice::<VaultInfo>(&vb).unwrap().id;

    // First 40-byte uncommitted blob succeeds (40 <= 64).
    let b1 = vec![b'a'; 40];
    let h1 = sha256_hex(&b1);
    let (st, _, _) = send(
        &app,
        Request::builder()
            .method(Method::PUT)
            .uri(format!("/v1/vaults/{vid}/blobs/{h1}"))
            .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
            .header(axum::http::header::CONTENT_LENGTH, b1.len().to_string())
            .body(Body::from(b1.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Second 40-byte blob would push pending bytes to 80 > 64 -> rejected with 507 quota_exceeded.
    let b2 = vec![b'b'; 40];
    let h2 = sha256_hex(&b2);
    let (st, hdrs, bytes) = send(
        &app,
        Request::builder()
            .method(Method::PUT)
            .uri(format!("/v1/vaults/{vid}/blobs/{h2}"))
            .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
            .header(axum::http::header::CONTENT_LENGTH, b2.len().to_string())
            .body(Body::from(b2.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(parse_error(&hdrs, &bytes).error_code(), ErrorCode::QuotaExceeded);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["scope"], "pending_uploads");

    // Resumable POST /uploads is also blocked before creating a partial file.
    let (st, hdrs, bytes) = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/vaults/{vid}/uploads"))
            .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "hash": h2, "size": b2.len() }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(parse_error(&hdrs, &bytes).error_code(), ErrorCode::QuotaExceeded);

    // Committing the first blob moves it from uncommitted to live, freeing the pending budget.
    let (st, _, _) = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/vaults/{vid}/commit"))
            .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "ops": [{ "op": "put", "path": "f1.bin", "base_rev": 0, "hash": h1, "size": b1.len(), "mtime_ms": 1 }] })
                    .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Now the second 40-byte upload succeeds.
    let (st, _, _) = send(
        &app,
        Request::builder()
            .method(Method::PUT)
            .uri(format!("/v1/vaults/{vid}/blobs/{h2}"))
            .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
            .header(axum::http::header::CONTENT_LENGTH, b2.len().to_string())
            .body(Body::from(b2))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Chunked stream WITHOUT Content-Length exceeding remaining pending quota (24 bytes left) -> 507!
    let b3 = vec![b'c'; 32];
    let h3 = sha256_hex(&b3);
    let chunked_body = Body::from_stream(futures_util::stream::iter(vec![
        Ok::<_, std::io::Error>(bytes::Bytes::from(b3[..16].to_vec())),
        Ok::<_, std::io::Error>(bytes::Bytes::from(b3[16..].to_vec())),
    ]));
    let (st, hdrs, bytes) = send(
        &app,
        Request::builder()
            .method(Method::PUT)
            .uri(format!("/v1/vaults/{vid}/blobs/{h3}"))
            .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
            .body(chunked_body)
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(parse_error(&hdrs, &bytes).error_code(), ErrorCode::QuotaExceeded);
}

#[tokio::test]
async fn manifest_etag_304_and_cursor_pagination() {
    use axum::http::header::{ETAG, IF_NONE_MATCH};
    use baper_sync_proto::ManifestResponse;

    let ctx = setup();
    let (_, _, vb) = send(
        &ctx.app,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/vaults")
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "name": "Paged", "e2ee": false }).to_string()))
            .unwrap(),
    )
    .await;
    let vid = serde_json::from_slice::<VaultInfo>(&vb).unwrap().id;

    let blob = b"same content".to_vec();
    let hash = sha256_hex(&blob);
    let (st, _, _) = send(
        &ctx.app,
        Request::builder()
            .method(Method::PUT)
            .uri(format!("/v1/vaults/{vid}/blobs/{hash}"))
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .body(Body::from(blob.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send(
        &ctx.app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/vaults/{vid}/commit"))
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "ops": [
                    { "op": "put", "path": "a.md", "base_rev": 0, "hash": hash, "size": blob.len(), "mtime_ms": 1 },
                    { "op": "put", "path": "b.md", "base_rev": 0, "hash": hash, "size": blob.len(), "mtime_ms": 1 },
                    { "op": "put", "path": "c.md", "base_rev": 0, "hash": hash, "size": blob.len(), "mtime_ms": 1 },
                ] })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Full manifest carries ETag; conditional request returns 304 Not Modified.
    let (st, hdrs, bytes) = send(
        &ctx.app,
        Request::builder()
            .uri(format!("/v1/vaults/{vid}/manifest"))
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let etag = hdrs.get(ETAG).unwrap().to_str().unwrap().to_string();
    let full: ManifestResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(full.files.len(), 3);
    assert!(full.has_more.is_none());

    let (st, hdrs304, body304) = send(
        &ctx.app,
        Request::builder()
            .uri(format!("/v1/vaults/{vid}/manifest"))
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .header(IF_NONE_MATCH, &etag)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_MODIFIED);
    assert_eq!(hdrs304.get(ETAG).unwrap().to_str().unwrap(), etag);
    assert!(body304.is_empty());

    // Paginated manifest: limit=2 -> page 1 (a.md, b.md, has_more=true), page 2 (c.md, has_more=false).
    let (st, _, p1_bytes) = send(
        &ctx.app,
        Request::builder()
            .uri(format!("/v1/vaults/{vid}/manifest?limit=2"))
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let p1: ManifestResponse = serde_json::from_slice(&p1_bytes).unwrap();
    assert_eq!(p1.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), vec!["a.md", "b.md"]);
    assert_eq!(p1.has_more, Some(true));
    assert_eq!(p1.next_cursor.as_deref(), Some("b.md"));

    let (st, _, p2_bytes) = send(
        &ctx.app,
        Request::builder()
            .uri(format!("/v1/vaults/{vid}/manifest?after=b.md&limit=2"))
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let p2: ManifestResponse = serde_json::from_slice(&p2_bytes).unwrap();
    assert_eq!(p2.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), vec!["c.md"]);
    assert_eq!(p2.has_more, Some(false));
    assert!(p2.next_cursor.is_none());
}

#[tokio::test]
async fn ws_connection_cap_and_shutdown_readiness_flip() {
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Error as WsErr;

    let dir = tempfile::tempdir().unwrap();
    let cfg = ServerConfig {
        data_dir: dir.path().to_path_buf(),
        max_ws_per_user: 1,
        max_argon2_concurrent: 1,
        ..Default::default()
    };
    let state = AppState::open(cfg).unwrap();
    let uid = create_user_sync(&state.db, "cap@baper.app", "strongpass123", None).unwrap();
    let dev = issue_device_sync(&state.db, &uid, "CapDev", "linux", 3600, 7200).unwrap();
    let app = baper_server::build_router(state.clone());

    // 1. Occupy the user's 1 WS slot -> real WS upgrade returns 429 rate_limited + Retry-After: 5.
    let _sub = state.ws.subscribe(&uid);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app_serve = app.clone();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app_serve.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    let ws_url = format!("ws://{addr}/v1/ws?token={}", dev.access_token);
    let err = tokio_tungstenite::connect_async(&ws_url).await.unwrap_err();
    match err {
        WsErr::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(resp.headers()[RETRY_AFTER], "5");
            let body: ErrorBody = serde_json::from_slice(resp.body().as_deref().unwrap()).unwrap();
            assert_eq!(body.error_code(), ErrorCode::RateLimited);
        }
        other => panic!("expected HTTP 429 from ws cap, got {other:?}"),
    }
    server.abort();

    // 2. Flipping shutting_down makes /readyz return 503 with Retry-After while /healthz stays 200.
    state.shutting_down.store(true, Ordering::Relaxed);
    let (st, hdrs, bytes) = send(&app, Request::builder().uri("/readyz").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hdrs[RETRY_AFTER], "5");
    assert_eq!(parse_error(&hdrs, &bytes).error_code(), ErrorCode::ServiceUnavailable);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["shutting_down"], true);
}
