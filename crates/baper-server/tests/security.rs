//! Account security: login lockout body, device rename, TOTP 2FA, password reset, security
//! events (+ WebSocket push), CORS, `/metrics` access rules and `meta` on commits.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use baper_server::auth::{create_user_sync, issue_device_sync};
use baper_server::config::ServerConfig;
use baper_server::state::AppState;
use baper_server::{security, totp};
use baper_sync_proto::{sha256_hex, WsEvent};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::net::SocketAddr;
use tower::ServiceExt;

const EMAIL: &str = "sec@baper.app";
const PASSWORD: &str = "correct horse battery";

struct Ctx {
    _dir: tempfile::TempDir,
    state: AppState,
    app: Router,
    user_id: String,
    device_id: String,
    token: String,
}

fn setup_with(cfg: impl FnOnce(&mut ServerConfig)) -> Ctx {
    let dir = tempfile::tempdir().unwrap();
    let mut c = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
    cfg(&mut c);
    let state = AppState::open(c).unwrap();
    let user_id = create_user_sync(&state.db, EMAIL, PASSWORD, None).unwrap();
    let dev = issue_device_sync(&state.db, &user_id, "Home-PC", "windows", 3600, 7200).unwrap();
    let app = baper_server::build_router(state.clone());
    Ctx { _dir: dir, state, app, user_id, device_id: dev.device_id, token: dev.access_token }
}

fn setup() -> Ctx {
    setup_with(|_| {})
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    text: String,
}

async fn send(app: &Router, req: Request<Body>) -> Resp {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).to_string();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Resp { status, headers, body, text }
}

fn req(method: Method, uri: &str, token: Option<&str>, ip: &str, body: Option<Value>) -> Request<Body> {
    let mut b =
        Request::builder().method(method).uri(uri).header("x-forwarded-for", ip).header("user-agent", "test-ua");
    if let Some(t) = token {
        b = b.header(AUTHORIZATION, format!("Bearer {t}"));
    }
    match body {
        Some(v) => b.header(CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

async fn call(ctx: &Ctx, method: Method, uri: &str, body: Option<Value>) -> Resp {
    send(&ctx.app, req(method, uri, Some(&ctx.token), "192.0.2.1", body)).await
}

async fn login(ctx: &Ctx, password: &str, device: &str, totp: Option<&str>, ip: &str) -> Resp {
    let mut body = json!({ "email": EMAIL, "password": password, "device_name": device, "platform": "linux" });
    if let Some(t) = totp {
        body["totp"] = t.into();
    }
    send(&ctx.app, req(Method::POST, "/v1/auth/login", None, ip, Some(body))).await
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn code_at(secret_b32: &str, t: u64) -> String {
    totp::totp_at(&totp::base32_decode(secret_b32).unwrap(), t, 6)
}

/// Set up + enable 2FA; returns (secret, recovery codes).
async fn enable_2fa(ctx: &Ctx) -> (String, Vec<String>) {
    let r = call(ctx, Method::POST, "/v1/auth/2fa/setup", None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let secret = r.body["secret"].as_str().unwrap().to_string();
    let url = r.body["otpauth_url"].as_str().unwrap();
    assert_eq!(url, format!("otpauth://totp/Baper:{EMAIL}?secret={secret}&issuer=Baper"));

    let r = call(ctx, Method::POST, "/v1/auth/2fa/enable", Some(json!({ "code": "000000" }))).await;
    // (1 in a million chance that 000000 is the right code.)
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["code"], "totp_invalid");

    let code = code_at(&secret, now_secs() - 30);
    let r = call(ctx, Method::POST, "/v1/auth/2fa/enable", Some(json!({ "code": code }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let codes: Vec<String> = serde_json::from_value(r.body["recovery_codes"].clone()).unwrap();
    assert_eq!(codes.len(), 10);
    (secret, codes)
}

async fn events(ctx: &Ctx) -> Vec<Value> {
    let r = call(ctx, Method::GET, "/v1/auth/security-events", None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.body.as_array().unwrap().clone()
}

fn kinds(ev: &[Value]) -> Vec<String> {
    ev.iter().map(|e| e["kind"].as_str().unwrap().to_string()).collect()
}

#[tokio::test]
async fn login_lockout_body_has_code_and_retry_after() {
    let ctx = setup();
    for _ in 0..5 {
        assert_eq!(login(&ctx, "wrong password!", "PC", None, "198.51.100.1").await.status, StatusCode::UNAUTHORIZED);
    }
    let r = login(&ctx, PASSWORD, "PC", None, "198.51.100.1").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.body["code"], "login_locked");
    let retry = r.body["retry_after"].as_u64().unwrap();
    assert!((1..=300).contains(&retry));
    assert_eq!(r.headers[RETRY_AFTER].to_str().unwrap(), retry.to_string());
    assert!(r.body["error"].as_str().unwrap().contains("try again"));
    // The lockout start is in the user's security log.
    assert!(kinds(&events(&ctx).await).contains(&"login_locked".to_string()));
}

#[tokio::test]
async fn device_rename_own_devices_only() {
    let ctx = setup();
    let uri = format!("/v1/auth/devices/{}", ctx.device_id);
    let r = call(&ctx, Method::PATCH, &uri, Some(json!({ "name": "  Work laptop  " }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["name"], "Work laptop");
    assert_eq!(r.body["current"], true);
    assert_eq!(r.body["id"], ctx.device_id.as_str());
    for k in ["platform", "created_at", "last_seen_at"] {
        assert!(r.body.get(k).is_some(), "missing {k}");
    }
    let list = call(&ctx, Method::GET, "/v1/auth/devices", None).await;
    assert_eq!(list.body[0]["name"], "Work laptop");

    for bad in ["", "   ", &"x".repeat(65), "a\nb"] {
        let r = call(&ctx, Method::PATCH, &uri, Some(json!({ "name": bad }))).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad:?}");
    }
    let r = call(&ctx, Method::PATCH, &uri, Some(json!({ "name": "é".repeat(64) }))).await;
    assert_eq!(r.status, StatusCode::OK);

    // Another user's device -> 404; unknown id -> 404.
    let other = create_user_sync(&ctx.state.db, "other@baper.app", "other password!", None).unwrap();
    let od = issue_device_sync(&ctx.state.db, &other, "Other", "linux", 3600, 7200).unwrap();
    let r =
        call(&ctx, Method::PATCH, &format!("/v1/auth/devices/{}", od.device_id), Some(json!({ "name": "Mine" }))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = call(&ctx, Method::PATCH, "/v1/auth/devices/nope", Some(json!({ "name": "Mine" }))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn totp_setup_enable_login_recovery_and_disable() {
    let ctx = setup();
    let me = call(&ctx, Method::GET, "/v1/auth/me", None).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["totp_enabled"], false);
    assert_eq!(me.body["email"], EMAIL);
    assert_eq!(me.body["device_id"], ctx.device_id.as_str());

    let (secret, codes) = enable_2fa(&ctx).await;
    assert_eq!(call(&ctx, Method::GET, "/v1/auth/me", None).await.body["totp_enabled"], true);
    // Setup again while enabled -> 409.
    assert_eq!(call(&ctx, Method::POST, "/v1/auth/2fa/setup", None).await.status, StatusCode::CONFLICT);

    // Password OK but no code -> totp_required (not a failed attempt).
    let r = login(&ctx, PASSWORD, "Laptop", None, "203.0.113.5").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["code"], "totp_required");
    // Wrong password with 2FA on is still a plain password failure.
    let r = login(&ctx, "wrong password!", "Laptop", Some("123456"), "203.0.113.5").await;
    assert_eq!(r.body["code"], "unauthorized");
    // Wrong code -> totp_invalid.
    let wrong = format!("{:06}", (code_at(&secret, now_secs()).parse::<u32>().unwrap() + 1) % 1_000_000);
    let r = login(&ctx, PASSWORD, "Laptop", Some(&wrong), "203.0.113.5").await;
    assert_eq!(r.body["code"], "totp_invalid");
    // The code of the step used by /enable is spent (replay protection); the next one works once.
    let r = login(&ctx, PASSWORD, "Laptop", Some(&code_at(&secret, now_secs() - 30)), "203.0.113.5").await;
    assert_eq!(r.body["code"], "totp_invalid", "replayed step must be refused");
    let next = code_at(&secret, now_secs() + 30);
    let r = login(&ctx, PASSWORD, "Laptop", Some(&next), "203.0.113.5").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = login(&ctx, PASSWORD, "Laptop", Some(&next), "203.0.113.5").await;
    assert_eq!(r.body["code"], "totp_invalid");

    // Recovery code works once (any case / spacing).
    let rc = codes[0].to_uppercase().replace('-', " ");
    let r = login(&ctx, PASSWORD, "Phone", Some(&rc), "203.0.113.6").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = login(&ctx, PASSWORD, "Phone", Some(&codes[0]), "203.0.113.6").await;
    assert_eq!(r.body["code"], "totp_invalid");

    // Disable: wrong password -> 401, wrong code -> totp_invalid, recovery code -> 204.
    let r =
        call(&ctx, Method::POST, "/v1/auth/2fa/disable", Some(json!({ "password": "nope nope", "code": codes[1] })))
            .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["code"], "unauthorized");
    let r =
        call(&ctx, Method::POST, "/v1/auth/2fa/disable", Some(json!({ "password": PASSWORD, "code": "abcd-efgh" })))
            .await;
    assert_eq!(r.body["code"], "totp_invalid");
    let r =
        call(&ctx, Method::POST, "/v1/auth/2fa/disable", Some(json!({ "password": PASSWORD, "code": codes[1] }))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    assert_eq!(call(&ctx, Method::GET, "/v1/auth/me", None).await.body["totp_enabled"], false);
    assert_eq!(login(&ctx, PASSWORD, "Laptop", None, "203.0.113.5").await.status, StatusCode::OK);

    let k = kinds(&events(&ctx).await);
    assert!(k.contains(&"totp_enabled".into()) && k.contains(&"totp_disabled".into()), "{k:?}");
}

#[tokio::test]
async fn wrong_totp_codes_count_toward_lockout() {
    let ctx = setup();
    let (secret, _) = enable_2fa(&ctx).await;
    // totp_required does not count …
    for _ in 0..6 {
        let r = login(&ctx, PASSWORD, "PC", None, "198.51.100.9").await;
        assert_eq!(r.body["code"], "totp_required");
    }
    // … but wrong codes do.
    for _ in 0..5 {
        let r = login(&ctx, PASSWORD, "PC", Some("abcd-abcd"), "198.51.100.9").await;
        assert_eq!(r.body["code"], "totp_invalid");
    }
    let r = login(&ctx, PASSWORD, "PC", Some(&code_at(&secret, now_secs() + 30)), "198.51.100.9").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.body["code"], "login_locked");
    assert!(r.body["retry_after"].as_u64().unwrap() > 0);
    let text = ctx.state.metrics.render(0);
    assert!(text.contains("baper_login_failures_total{reason=\"totp\"} 5"), "{text}");
    assert!(text.contains("baper_login_locked_total 1"), "{text}");
}

#[tokio::test]
async fn password_reset_with_cli_token_revokes_sessions() {
    let ctx = setup();
    // Request: always 202, known or unknown account (no mail transport configured here).
    for email in [EMAIL, "nobody@baper.app"] {
        let r = send(
            &ctx.app,
            req(Method::POST, "/v1/auth/password-reset/request", None, "192.0.2.50", Some(json!({ "email": email }))),
        )
        .await;
        assert_eq!(r.status, StatusCode::ACCEPTED);
    }
    let (token, exp) = ctx.state.db.with_conn(|c| security::create_reset_token_for_email(c, EMAIL)).unwrap();
    assert_eq!(token.len(), 32);
    assert!(exp > 0);

    let confirm = |email: &str, token: &str, pw: &str| {
        req(
            Method::POST,
            "/v1/auth/password-reset/confirm",
            None,
            "192.0.2.60",
            Some(json!({ "email": email, "token": token, "new_password": pw })),
        )
    };
    let r = send(&ctx.app, confirm(EMAIL, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "brand new password")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = send(&ctx.app, confirm("other@baper.app", &token, "brand new password")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "token is bound to its account");
    let r = send(&ctx.app, confirm(EMAIL, &token, "short")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = send(&ctx.app, confirm(EMAIL, &token.to_uppercase(), "brand new password")).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);

    // All sessions are revoked; the token is single use; the new password works.
    assert_eq!(call(&ctx, Method::GET, "/v1/vaults", None).await.status, StatusCode::UNAUTHORIZED);
    let r = send(&ctx.app, confirm(EMAIL, &token, "another new password")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&ctx, PASSWORD, "PC", None, "192.0.2.70").await.status, StatusCode::UNAUTHORIZED);
    let r = login(&ctx, "brand new password", "PC", None, "192.0.2.70").await;
    assert_eq!(r.status, StatusCode::OK);
    let token2 = r.body["access_token"].as_str().unwrap().to_string();
    let r = send(&ctx.app, req(Method::GET, "/v1/auth/security-events", Some(&token2), "192.0.2.70", None)).await;
    assert!(kinds(r.body.as_array().unwrap()).contains(&"password_reset".into()));

    // Expired tokens are refused.
    let (t3, _) = ctx.state.db.with_conn(|c| security::create_reset_token_for_email(c, EMAIL)).unwrap();
    ctx.state
        .db
        .with_conn(|c| {
            c.execute("UPDATE password_resets SET expires_at = 1", [])?;
            Ok(())
        })
        .unwrap();
    assert_eq!(send(&ctx.app, confirm(EMAIL, &t3, "third new password")).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn password_reset_request_is_rate_limited() {
    let ctx = setup();
    let r = |email: &str| {
        req(Method::POST, "/v1/auth/password-reset/request", None, "192.0.2.80", Some(json!({ "email": email })))
    };
    for _ in 0..3 {
        assert_eq!(send(&ctx.app, r("nobody@baper.app")).await.status, StatusCode::ACCEPTED);
    }
    let resp = send(&ctx.app, r("nobody@baper.app")).await;
    assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers.contains_key(RETRY_AFTER));
    assert_eq!(send(&ctx.app, r("not-an-email")).await.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn password_reset_request_emails_token_through_mail_command() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("mail.txt");
    #[cfg(unix)]
    let cmd = format!("cat > '{}'", out.display());
    #[cfg(not(unix))]
    let cmd = format!("more > \"{}\"", out.display());
    let ctx = setup_with(|c| c.mail_command = Some(cmd));
    let health = send(&ctx.app, req(Method::GET, "/healthz", None, "192.0.2.1", None)).await;
    assert!(health.body["features"].as_array().unwrap().iter().any(|f| f == "password_reset_email"));

    let r = send(
        &ctx.app,
        req(Method::POST, "/v1/auth/password-reset/request", None, "192.0.2.90", Some(json!({ "email": EMAIL }))),
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let mut text = String::new();
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        text = std::fs::read_to_string(&out).unwrap_or_default();
        if text.contains("Reset code:") && text.contains("signed out") {
            break;
        }
    }
    assert!(text.contains(&format!("To: {EMAIL}")), "{text}");
    let token = text.split("Reset code: ").nth(1).unwrap().split_whitespace().next().unwrap().to_string();
    let r = send(
        &ctx.app,
        req(
            Method::POST,
            "/v1/auth/password-reset/confirm",
            None,
            "192.0.2.90",
            Some(json!({ "email": EMAIL, "token": token, "new_password": "mailed new password" })),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
}

#[tokio::test]
async fn security_events_new_device_login_revoke_and_ws_push() {
    let ctx = setup();
    let mut rx = ctx.state.ws.subscribe(&ctx.user_id);

    let r = login(&ctx, PASSWORD, "Travel laptop", None, "203.0.113.20").await;
    assert_eq!(r.status, StatusCode::OK);
    let new_dev = r.body["device_id"].as_str().unwrap().to_string();
    match rx.recv().await.unwrap() {
        baper_server::ws_hub::HubMessage::Event(WsEvent::SecurityEvent {
            kind,
            device_name,
            created_at,
            origin_device_id,
        }) => {
            assert_eq!(kind, "login_new_device");
            assert_eq!(device_name.as_deref(), Some("Travel laptop"));
            assert!(created_at > 0);
            assert_eq!(origin_device_id.as_deref(), Some(new_dev.as_str()));
        }
        other => panic!("unexpected {other:?}"),
    }
    let json = serde_json::to_value(WsEvent::SecurityEvent {
        kind: "login".into(),
        device_name: None,
        created_at: 1,
        origin_device_id: None,
    })
    .unwrap();
    assert_eq!(json["type"], "security_event");

    // Same device name + platform again -> plain `login`.
    assert_eq!(login(&ctx, PASSWORD, "travel LAPTOP", None, "203.0.113.20").await.status, StatusCode::OK);
    // Revoke the new device.
    let r = call(&ctx, Method::DELETE, &format!("/v1/auth/devices/{new_dev}"), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);

    let ev = events(&ctx).await;
    assert_eq!(kinds(&ev), vec!["device_revoked", "login", "login_new_device"]);
    assert_eq!(ev[0]["device_name"], "Travel laptop");
    assert_eq!(ev[2]["ip"], "203.0.113.20");
    for e in &ev {
        let keys: Vec<&String> = e.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 5, "{e}");
        assert!(e["id"].is_i64() && e["created_at"].is_i64());
    }
    assert!(ev[0]["id"].as_i64() > ev[1]["id"].as_i64());

    let r = call(&ctx, Method::GET, "/v1/auth/security-events?limit=1", None).await;
    assert_eq!(r.body.as_array().unwrap().len(), 1);
    // Other users do not see these events.
    let other = create_user_sync(&ctx.state.db, "other@baper.app", "other password!", None).unwrap();
    let od = issue_device_sync(&ctx.state.db, &other, "Other", "linux", 3600, 7200).unwrap();
    let r =
        send(&ctx.app, req(Method::GET, "/v1/auth/security-events", Some(&od.access_token), "192.0.2.1", None)).await;
    assert_eq!(r.body, json!([]));
    // Unauthenticated -> 401.
    let r = send(&ctx.app, req(Method::GET, "/v1/auth/security-events", None, "192.0.2.1", None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn password_change_records_event() {
    let ctx = setup();
    let r = call(
        &ctx,
        Method::POST,
        "/v1/auth/password",
        Some(json!({ "current_password": PASSWORD, "new_password": "changed password!" })),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let ev = events(&ctx).await;
    assert_eq!(kinds(&ev), vec!["password_changed"]);
    assert_eq!(ev[0]["device_name"], "Home-PC");
}

fn preflight(origin: &str, method: &str, headers: &str) -> Request<Body> {
    Request::builder()
        .method(Method::OPTIONS)
        .uri("/v1/vaults")
        .header("origin", origin)
        .header("access-control-request-method", method)
        .header("access-control-request-headers", headers)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn cors_defaults_to_no_browser_origins() {
    let ctx = setup();
    let r = send(&ctx.app, preflight("https://evil.example", "GET", "authorization")).await;
    assert!(!r.headers.contains_key("access-control-allow-origin"), "{:?}", r.headers);
}

#[tokio::test]
async fn cors_allows_configured_origins_methods_and_headers_only() {
    let ctx = setup_with(|c| c.cors_origins = "https://app.example, https://other.example/".into());
    let r = send(&ctx.app, preflight("https://app.example", "PATCH", "authorization,upload-offset")).await;
    assert!(r.status.is_success(), "{}", r.status);
    assert_eq!(r.headers["access-control-allow-origin"], "https://app.example");
    let methods = r.headers["access-control-allow-methods"].to_str().unwrap().to_uppercase();
    for m in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
        assert!(methods.contains(m), "{methods}");
    }
    assert!(!methods.contains("TRACE") && !methods.contains("CONNECT"));
    let allowed = r.headers["access-control-allow-headers"].to_str().unwrap().to_lowercase();
    for h in ["authorization", "content-type", "upload-offset", "if-none-match", "x-baper-device"] {
        assert!(allowed.contains(h), "{allowed}");
    }
    assert!(!allowed.contains('*') && !allowed.contains("cookie"));
    // Trailing slash in config is tolerated.
    let r = send(&ctx.app, preflight("https://other.example", "GET", "authorization")).await;
    assert_eq!(r.headers["access-control-allow-origin"], "https://other.example");
    // Unlisted origin gets no allow-origin.
    let r = send(&ctx.app, preflight("https://evil.example", "GET", "authorization")).await;
    assert!(!r.headers.contains_key("access-control-allow-origin"));

    // Actual request exposes Retry-After / Upload-Offset / ETag.
    let r = send(
        &ctx.app,
        Request::builder().uri("/healthz").header("origin", "https://app.example").body(Body::empty()).unwrap(),
    )
    .await;
    let exposed = r.headers["access-control-expose-headers"].to_str().unwrap().to_lowercase();
    for h in ["retry-after", "upload-offset", "etag"] {
        assert!(exposed.contains(h), "{exposed}");
    }
}

fn metrics_req(peer: Option<&str>, auth: Option<&str>, forwarded: bool) -> Request<Body> {
    let mut b = Request::builder().uri("/metrics");
    if let Some(a) = auth {
        b = b.header(AUTHORIZATION, a);
    }
    if forwarded {
        b = b.header("x-forwarded-for", "127.0.0.1");
    }
    let mut r = b.body(Body::empty()).unwrap();
    if let Some(p) = peer {
        r.extensions_mut().insert(ConnectInfo(SocketAddr::new(p.parse().unwrap(), 40000)));
    }
    r
}

#[tokio::test]
async fn metrics_access_token_loopback_or_allowed_cidr() {
    // No token configured: loopback only (direct, not proxied).
    let ctx = setup();
    assert_eq!(send(&ctx.app, metrics_req(None, None, false)).await.status, StatusCode::NOT_FOUND);
    assert_eq!(send(&ctx.app, metrics_req(Some("8.8.8.8"), None, false)).await.status, StatusCode::NOT_FOUND);
    assert_eq!(send(&ctx.app, metrics_req(Some("127.0.0.1"), None, true)).await.status, StatusCode::NOT_FOUND);
    assert_eq!(send(&ctx.app, metrics_req(Some("172.18.0.5"), None, false)).await.status, StatusCode::NOT_FOUND);
    let r = send(&ctx.app, metrics_req(Some("127.0.0.1"), None, false)).await;
    assert_eq!(r.status, StatusCode::OK);
    for name in [
        "baper_login_failures_total{reason=\"password\"}",
        "baper_login_locked_total",
        "baper_login_email_global_limited_total",
        "baper_backup_last_success_timestamp",
    ] {
        assert!(r.text.contains(name), "missing {name}");
    }

    // Allowed CIDR.
    let ctx = setup_with(|c| c.metrics_allow = "172.16.0.0/12".into());
    assert_eq!(send(&ctx.app, metrics_req(Some("172.18.0.5"), None, false)).await.status, StatusCode::OK);
    assert_eq!(send(&ctx.app, metrics_req(Some("172.18.0.5"), None, true)).await.status, StatusCode::NOT_FOUND);
    assert_eq!(send(&ctx.app, metrics_req(Some("10.0.0.1"), None, false)).await.status, StatusCode::NOT_FOUND);

    // Token configured: remote needs the token; loopback still allowed.
    let ctx = setup_with(|c| c.metrics_token = Some("s3cret".into()));
    assert_eq!(send(&ctx.app, metrics_req(Some("8.8.8.8"), None, false)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(&ctx.app, metrics_req(Some("8.8.8.8"), Some("Bearer nope"), true)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(send(&ctx.app, metrics_req(Some("8.8.8.8"), Some("Bearer s3cret"), true)).await.status, StatusCode::OK);
    assert_eq!(send(&ctx.app, metrics_req(Some("::1"), None, false)).await.status, StatusCode::OK);
}

async fn create_vault(ctx: &Ctx) -> String {
    let r = call(ctx, Method::POST, "/v1/vaults", Some(json!({ "name": "Meta", "e2ee": false }))).await;
    assert_eq!(r.status, StatusCode::CREATED);
    r.body["id"].as_str().unwrap().to_string()
}

async fn upload(ctx: &Ctx, vault: &str, data: &[u8]) -> String {
    let h = sha256_hex(data);
    let r = send(
        &ctx.app,
        Request::builder()
            .method(Method::PUT)
            .uri(format!("/v1/vaults/{vault}/blobs/{h}"))
            .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
            .body(Body::from(data.to_vec()))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    h
}

#[tokio::test]
async fn commit_meta_round_trips_on_manifest_changes_and_history() {
    let ctx = setup();
    let v = create_vault(&ctx).await;
    let a = upload(&ctx, &v, b"alpha").await;
    let b = upload(&ctx, &v, b"bravo").await;
    let meta = format!("ph1:{}", "ab".repeat(32));

    let commit_uri = format!("/v1/vaults/{v}/commit");
    let commit = |ops: Value| call(&ctx, Method::POST, &commit_uri, Some(json!({ "ops": ops })));
    let r = commit(json!([
        { "op": "put", "path": "a.md", "base_rev": 0, "hash": a, "size": 5, "mtime_ms": 1, "meta": meta },
        { "op": "put", "path": "b.md", "base_rev": 0, "hash": b, "size": 5, "mtime_ms": 1 },
    ]))
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // Too long meta -> 400 and nothing committed.
    let r = commit(json!([{ "op": "put", "path": "c.md", "base_rev": 0, "hash": a, "size": 5, "mtime_ms": 1, "meta": "x".repeat(513) }])).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = commit(json!([{ "op": "put", "path": "c.md", "base_rev": 0, "hash": a, "size": 5, "mtime_ms": 1, "meta": "x".repeat(512) }])).await;
    assert_eq!(r.status, StatusCode::OK);

    let man = call(&ctx, Method::GET, &format!("/v1/vaults/{v}/manifest"), None).await;
    let files = man.body["files"].as_array().unwrap();
    assert_eq!(files[0]["path"], "a.md");
    assert_eq!(files[0]["meta"], meta.as_str());
    assert!(files[1].get("meta").is_none(), "meta omitted when none: {}", files[1]);

    let ch = call(&ctx, Method::GET, &format!("/v1/vaults/{v}/changes?since=0"), None).await;
    let changes = ch.body["changes"].as_array().unwrap();
    assert_eq!(changes[0]["meta"], meta.as_str());
    assert!(changes[1].get("meta").is_none());

    // Update a.md without meta clears it; history keeps both revisions' meta.
    let r = commit(json!([{ "op": "put", "path": "a.md", "base_rev": 1, "hash": b, "size": 5, "mtime_ms": 2 }])).await;
    assert_eq!(r.status, StatusCode::OK);
    let h = call(&ctx, Method::GET, &format!("/v1/vaults/{v}/history?path=a.md"), None).await;
    let revs = h.body["revisions"].as_array().unwrap();
    assert_eq!(revs[0]["rev"], 2);
    assert!(revs[0].get("meta").is_none());
    assert_eq!(revs[1]["meta"], meta.as_str());

    // Restoring rev 1 brings its meta back.
    let r =
        call(&ctx, Method::POST, &format!("/v1/vaults/{v}/restore"), Some(json!({ "path": "a.md", "rev": 1 }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let man = call(&ctx, Method::GET, &format!("/v1/vaults/{v}/manifest"), None).await;
    assert_eq!(man.body["files"][0]["meta"], meta.as_str());

    // Rename carries meta to the new path; delete leaves no meta on the tombstone.
    let r =
        commit(json!([{ "op": "rename", "from_path": "b.md", "from_base_rev": 1, "to_path": "d.md", "to_base_rev": 0,
                            "hash": b, "size": 5, "mtime_ms": 3, "meta": "m2" }]))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let man = call(&ctx, Method::GET, &format!("/v1/vaults/{v}/manifest?include_deleted=true"), None).await;
    let files = man.body["files"].as_array().unwrap();
    let get = |p: &str| files.iter().find(|f| f["path"] == p).unwrap().clone();
    assert_eq!(get("d.md")["meta"], "m2");
    assert_eq!(get("b.md")["deleted"], true);
    assert!(get("b.md").get("meta").is_none());
}
