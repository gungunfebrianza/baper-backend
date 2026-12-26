//! End-to-end resilience test driving the full proto + server contract over a real TCP socket:
//! - Real WebSocket client receives `Hello`, handles server-initiated `1001 Going Away`
//!   (`WsHub::disconnect_all`), computes jittered reconnect delay via `ws_reconnect_delay`,
//!   and reconnects cleanly.
//! - Real client retry loop using `baper_sync_proto::retry::RetryPolicy` + `parse_retry_after`
//!   + `Idempotency-Key` converges cleanly across `429 rate_limited` and duplicate retries.

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, ETAG, IF_NONE_MATCH, RETRY_AFTER};
use axum::http::{Method, Request, StatusCode};
use baper_server::auth::{create_user_sync, issue_device_sync};
use baper_server::config::ServerConfig;
use baper_server::state::AppState;
use baper_sync_proto::retry::{parse_retry_after, ws_reconnect_delay, RetryDecision, RetryPolicy};
use baper_sync_proto::{
    sha256_hex, CommitResponse, ErrorBody, ManifestResponse, VaultInfo, WsEvent, IDEMPOTENCY_KEY_HEADER,
    IDEMPOTENCY_REPLAYED_HEADER, WS_CLOSE_GOING_AWAY,
};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use serde_json::json;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tower::ServiceExt;

#[tokio::test]
async fn real_ws_client_handles_going_away_and_reconnects_via_proto_policy() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
    let state = AppState::open(cfg).unwrap();
    let uid = create_user_sync(&state.db, "resil@baper.app", "strongpass123", None).unwrap();
    let dev = issue_device_sync(&state.db, &uid, "ResilDev", "linux", 3600, 7200).unwrap();

    let app = baper_server::build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    let ws_url = format!("ws://{addr}/v1/ws?token={}", dev.access_token);
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    // Expect initial `Hello` frame.
    let first = tokio::time::timeout(Duration::from_secs(3), ws.next()).await.unwrap().unwrap().unwrap();
    let Message::Text(txt) = first else { panic!("expected Hello text frame, got {first:?}") };
    let ev: WsEvent = serde_json::from_str(&txt).unwrap();
    assert!(matches!(ev, WsEvent::Hello { .. }), "unexpected first event: {ev:?}");

    // Server initiates graceful shutdown broadcast -> client receives 1001 Going Away.
    assert_eq!(state.ws.disconnect_all(WS_CLOSE_GOING_AWAY, "server_restarting"), 1);
    let close_msg = tokio::time::timeout(Duration::from_secs(3), ws.next()).await.unwrap().unwrap().unwrap();
    let Message::Close(Some(frame)) = close_msg else {
        panic!("expected Close(1001), got {close_msg:?}");
    };
    assert_eq!(u16::from(frame.code), WS_CLOSE_GOING_AWAY);

    // Client consults shared proto reconnect policy -> non-zero jittered delay, then reconnects.
    let delay = ws_reconnect_delay(u16::from(frame.code), 0, 0.25).expect("1001 must be reconnectable");
    assert!(delay >= Duration::from_millis(250) && delay <= Duration::from_millis(750));

    let (mut ws2, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    let hello2 = tokio::time::timeout(Duration::from_secs(3), ws2.next()).await.unwrap().unwrap().unwrap();
    assert!(matches!(hello2, Message::Text(_)));

    drop(ws2);
    server.abort();
}

#[allow(clippy::too_many_arguments)]
async fn send_with_retry(
    app: &axum::Router,
    policy: RetryPolicy,
    token: &str,
    method: Method,
    uri: &str,
    idem_key: Option<&str>,
    body: Option<&str>,
    saw_429: &mut bool,
) -> (StatusCode, axum::http::HeaderMap, bytes::Bytes) {
    for attempt in 0..=policy.max_retries {
        let mut b = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header("x-forwarded-for", "198.51.100.42");
        if let Some(k) = idem_key {
            b = b.header(IDEMPOTENCY_KEY_HEADER, k);
        }
        let req = match body {
            Some(s) => b.header(CONTENT_TYPE, "application/json").body(Body::from(s.to_string())).unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        let hdrs = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        if st.is_success() || st == StatusCode::NOT_MODIFIED {
            return (st, hdrs, bytes);
        }
        if st == StatusCode::TOO_MANY_REQUESTS {
            *saw_429 = true;
        }
        let err: ErrorBody = serde_json::from_slice(&bytes).unwrap();
        let ra = hdrs.get(RETRY_AFTER).and_then(|v| v.to_str().ok()).and_then(parse_retry_after);
        match policy.decide(err.error_code(), ra, attempt, 0.5) {
            RetryDecision::RetryAfter(d) => {
                // Cap sleep in test to keep suite snappy while still exercising refill.
                tokio::time::sleep(d.min(Duration::from_millis(120))).await;
            }
            RetryDecision::GiveUp => panic!("unexpected permanent error {st}: {err:?}"),
        }
    }
    panic!("exhausted retries");
}

#[tokio::test]
async fn client_retry_policy_with_idempotency_and_manifest_etag_converges() {
    let dir = tempfile::tempdir().unwrap();
    // Tight rate limit (burst 3, refill 5/s = 200 ms/token) so 3 quick writes reliably exhaust
    // the burst and the immediate 4th request always hits a real 429 before recovering.
    let cfg = ServerConfig {
        data_dir: dir.path().to_path_buf(),
        rate_limit_burst: 3.0,
        rate_limit_per_sec: 5.0,
        ..Default::default()
    };
    let state = AppState::open(cfg).unwrap();
    let uid = create_user_sync(&state.db, "retry@baper.app", "strongpass123", None).unwrap();
    let dev = issue_device_sync(&state.db, &uid, "RetryDev", "linux", 3600, 7200).unwrap();
    let app = baper_server::build_router(state);

    let policy = RetryPolicy {
        max_retries: 4,
        base_delay: Duration::from_millis(50),
        max_delay: Duration::from_secs(2),
        jitter_fraction: 0.0,
    };

    let mut saw_429 = false;
    let vault_body = json!({ "name": "ResilVault", "e2ee": false }).to_string();
    let (st, _, b) = send_with_retry(
        &app,
        policy,
        &dev.access_token,
        Method::POST,
        "/v1/vaults",
        Some("e2e-vault-1"),
        Some(&vault_body),
        &mut saw_429,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let vault: VaultInfo = serde_json::from_slice(&b).unwrap();

    let payload = b"hello resilient sync".to_vec();
    let hash = sha256_hex(&payload);
    // Upload blob directly (consumes token #2).
    let put = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/vaults/{}/blobs/{hash}", vault.id))
        .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
        .header("x-forwarded-for", "198.51.100.42")
        .body(Body::from(payload.clone()))
        .unwrap();
    assert_eq!(app.clone().oneshot(put).await.unwrap().status(), StatusCode::OK);

    // Commit with Idempotency-Key (consumes token #3).
    let commit_uri = format!("/v1/vaults/{}/commit", vault.id);
    let commit_body = json!({ "ops": [{
        "op": "put", "path": "a.md", "base_rev": 0, "hash": hash, "size": payload.len(), "mtime_ms": 1
    }] })
    .to_string();
    let (st, _, cb1) = send_with_retry(
        &app,
        policy,
        &dev.access_token,
        Method::POST,
        &commit_uri,
        Some("e2e-commit-1"),
        Some(&commit_body),
        &mut saw_429,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let c1: CommitResponse = serde_json::from_slice(&cb1).unwrap();

    // Immediately retry the exact same commit (burst is now empty -> hits 429, retries via RetryPolicy,
    // and gets an idempotent replay instead of a 409 conflict!).
    let (st, hdrs, cb2) = send_with_retry(
        &app,
        policy,
        &dev.access_token,
        Method::POST,
        &commit_uri,
        Some("e2e-commit-1"),
        Some(&commit_body),
        &mut saw_429,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(saw_429, "expected burst to trigger a real 429 and recover via RetryPolicy");
    assert_eq!(hdrs.get(IDEMPOTENCY_REPLAYED_HEADER).and_then(|v| v.to_str().ok()), Some("true"));
    assert_eq!(serde_json::from_slice::<CommitResponse>(&cb2).unwrap(), c1);

    // Fetch manifest -> receives ETag, then re-fetch with If-None-Match -> 304 Not Modified.
    let manifest_uri = format!("/v1/vaults/{}/manifest", vault.id);
    let (st, hdrs, mb) =
        send_with_retry(&app, policy, &dev.access_token, Method::GET, &manifest_uri, None, None, &mut saw_429).await;
    assert_eq!(st, StatusCode::OK);
    let manifest: ManifestResponse = serde_json::from_slice(&mb).unwrap();
    assert_eq!(manifest.files.len(), 1);
    let etag = hdrs.get(ETAG).unwrap().to_str().unwrap().to_string();

    tokio::time::sleep(Duration::from_millis(250)).await;
    let req_304 = Request::builder()
        .method(Method::GET)
        .uri(format!("/v1/vaults/{}/manifest", vault.id))
        .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
        .header("x-forwarded-for", "198.51.100.42")
        .header(IF_NONE_MATCH, &etag)
        .body(Body::empty())
        .unwrap();
    let resp_304 = app.clone().oneshot(req_304).await.unwrap();
    assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(resp_304.headers()[ETAG].to_str().unwrap(), etag);
}
