//! Wire fixtures: real JSON responses of the server, kept in
//! `crates/baper-sync-proto/fixtures/wire/*.json` for client deserialization tests.
//!
//! The test drives a real flow and checks that every response has the same shape (keys and
//! value types) as its fixture. Regenerate the files after an intended wire change with
//! `BAPER_WRITE_WIRE_FIXTURES=1 cargo test -p baper-server --test wire_fixtures`.

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use baper_server::auth::{create_user_sync, issue_device_sync};
use baper_server::config::ServerConfig;
use baper_server::state::AppState;
use baper_server::totp;
use baper_sync_proto::sha256_hex;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::path::PathBuf;
use tower::ServiceExt;

const EMAIL: &str = "wire@baper.app";
const PASSWORD: &str = "correct horse battery";

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../baper-sync-proto/fixtures/wire")
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri).header("x-forwarded-for", "203.0.113.10");
    if let Some(t) = token {
        b = b.header(AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = match body {
        Some(v) => b.header(CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// Replace secrets that would otherwise land in the repository (and trip secret scanners).
fn scrub(mut v: Value) -> Value {
    fn walk(v: &mut Value) {
        match v {
            Value::Object(m) => {
                for (k, val) in m.iter_mut() {
                    match k.as_str() {
                        "access_token" => *val = format!("bpa_{}", "0".repeat(64)).into(),
                        "refresh_token" => *val = format!("bpr_{}", "1".repeat(64)).into(),
                        "request_id" => *val = "00000000000000000000000000000000".into(),
                        "secret" => *val = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP".into(),
                        "otpauth_url" => {
                            *val = format!(
                                "otpauth://totp/Baper:{EMAIL}?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Baper"
                            )
                            .into()
                        }
                        "recovery_codes" => {
                            const SAMPLE: [&str; 10] = [
                                "abcd-efgh",
                                "jkmn-pqrs",
                                "tuvw-xyz2",
                                "3456-789a",
                                "bcde-fghj",
                                "kmnp-qrst",
                                "uvwx-yz23",
                                "4567-89ab",
                                "cdef-ghjk",
                                "mnpq-rstu",
                            ];
                            if let Value::Array(a) = val {
                                for (i, c) in a.iter_mut().enumerate() {
                                    *c = SAMPLE[i % SAMPLE.len()].into();
                                }
                            }
                        }
                        _ => walk(val),
                    }
                }
            }
            Value::Array(a) => a.iter_mut().for_each(walk),
            _ => {}
        }
    }
    walk(&mut v);
    v
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Same keys and value types; `null` matches anything (optional values); array elements
/// are compared index by index (falling back to the fixture's last element).
fn same_shape(path: &str, fixture: &Value, actual: &Value) -> Result<(), String> {
    match (fixture, actual) {
        (Value::Null, _) | (_, Value::Null) => Ok(()),
        (Value::Object(f), Value::Object(a)) => {
            let fk: Vec<&String> = f.keys().collect();
            let ak: Vec<&String> = a.keys().collect();
            if fk != ak {
                return Err(format!("{path}: keys differ: fixture {fk:?} vs actual {ak:?}"));
            }
            for (k, fv) in f {
                same_shape(&format!("{path}.{k}"), fv, &a[k])?;
            }
            Ok(())
        }
        (Value::Array(f), Value::Array(a)) => {
            if f.is_empty() || a.is_empty() {
                return Ok(());
            }
            for (i, av) in a.iter().enumerate() {
                same_shape(&format!("{path}[{i}]"), &f[i.min(f.len() - 1)], av)?;
            }
            Ok(())
        }
        (f, a) if type_name(f) == type_name(a) => Ok(()),
        (f, a) => Err(format!("{path}: type {} in fixture vs {} in response", type_name(f), type_name(a))),
    }
}

#[tokio::test]
async fn server_responses_match_wire_fixtures() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() }).unwrap();
    let uid = create_user_sync(&state.db, EMAIL, PASSWORD, None).unwrap();
    let dev = issue_device_sync(&state.db, &uid, "Desk-PC", "windows", 3600, 7200).unwrap();
    let app = baper_server::build_router(state.clone());
    let t = Some(dev.access_token.as_str());
    let mut out: Vec<(&str, Value)> = Vec::new();

    let (st, health) = send(&app, Method::GET, "/healthz", None, None).await;
    assert_eq!(st, StatusCode::OK);
    out.push(("healthz", health));

    // Sign in from a second device -> tokens + `login_new_device` event.
    let login_body = json!({ "email": EMAIL, "password": PASSWORD, "device_name": "Laptop", "platform": "linux" });
    let (st, tokens) = send(&app, Method::POST, "/v1/auth/login", None, Some(login_body)).await;
    assert_eq!(st, StatusCode::OK);
    out.push(("login_tokens", tokens.clone()));

    let (_, me) = send(&app, Method::GET, "/v1/auth/me", t, None).await;
    out.push(("me", me));

    let laptop = tokens["device_id"].as_str().unwrap();
    let (st, renamed) =
        send(&app, Method::PATCH, &format!("/v1/auth/devices/{laptop}"), t, Some(json!({ "name": "Work laptop" })))
            .await;
    assert_eq!(st, StatusCode::OK);
    out.push(("device_rename", renamed));
    let (_, devices) = send(&app, Method::GET, "/v1/auth/devices", t, None).await;
    out.push(("devices", devices));

    // Vault, upload, commit with and without meta.
    let (_, vault) = send(&app, Method::POST, "/v1/vaults", t, Some(json!({ "name": "Notes", "e2ee": false }))).await;
    let v = vault["id"].as_str().unwrap().to_string();
    let a = b"# Hello\n".to_vec();
    let b = b"second file".to_vec();
    let (ha, hb) = (sha256_hex(&a), sha256_hex(&b));
    let (st, upload) =
        send(&app, Method::POST, &format!("/v1/vaults/{v}/uploads"), t, Some(json!({ "hash": ha, "size": a.len() })))
            .await;
    assert_eq!(st, StatusCode::CREATED, "{upload}");
    let upload_id = upload["upload_id"].as_str().unwrap().to_string();
    out.push(("upload_create", upload));

    // Offset mismatch error on resumable upload.
    let mismatch_req = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/v1/vaults/{v}/uploads/{upload_id}"))
        .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
        .header("upload-offset", "999")
        .body(Body::from(b"x".to_vec()))
        .unwrap();
    let resp = app.clone().oneshot(mismatch_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let e: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(e["code"], "offset_mismatch", "{e}");
    out.push(("error_offset_mismatch", e));
    for data in [&a, &b] {
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/v1/vaults/{v}/blobs/{}", sha256_hex(data)))
            .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
            .body(Body::from(data.clone()))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);
    }
    let meta = format!("ph1:{}", "5e".repeat(32));
    let (st, commit) = send(
        &app,
        Method::POST,
        &format!("/v1/vaults/{v}/commit"),
        t,
        Some(json!({ "ops": [
            { "op": "put", "path": "notes/hello.md", "base_rev": 0, "hash": ha, "size": a.len(), "mtime_ms": 1_700_000_000_000i64, "meta": meta },
            { "op": "put", "path": "notes/plain.md", "base_rev": 0, "hash": hb, "size": b.len(), "mtime_ms": 1_700_000_000_000i64 },
        ] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{commit}");
    out.push(("commit_response", commit));

    // Sync commit conflict error (stale base_rev) and excluded path error.
    let (st, e) = send(
        &app,
        Method::POST,
        &format!("/v1/vaults/{v}/commit"),
        t,
        Some(json!({ "ops": [
            { "op": "put", "path": "notes/hello.md", "base_rev": 0, "hash": hb, "size": b.len(), "mtime_ms": 1_700_000_000_001i64 },
        ] })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{e}");
    assert_eq!(e["code"], "conflict");
    out.push(("error_conflict", e));

    let (st, e) = send(
        &app,
        Method::POST,
        &format!("/v1/vaults/{v}/commit"),
        t,
        Some(json!({ "ops": [
            { "op": "put", "path": ".git/config", "base_rev": 0, "hash": hb, "size": b.len(), "mtime_ms": 1_700_000_000_001i64 },
        ] })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    assert_eq!(e["code"], "path_excluded");
    out.push(("error_path_excluded", e));
    let (_, manifest) = send(&app, Method::GET, &format!("/v1/vaults/{v}/manifest"), t, None).await;
    out.push(("manifest", manifest));
    let (_, changes) = send(&app, Method::GET, &format!("/v1/vaults/{v}/changes?since=0"), t, None).await;
    out.push(("changes", changes));
    let (_, history) = send(&app, Method::GET, &format!("/v1/vaults/{v}/history"), t, None).await;
    out.push(("history", history));

    // Chunked uploads: compose two uploaded blobs, list the recipe, and the missing-chunks error.
    let whole = [&a[..], &b].concat();
    let compose_body = json!({
        "hash": sha256_hex(&whole),
        "size": whole.len(),
        "chunks": [{ "hash": ha, "size": a.len() }, { "hash": hb, "size": b.len() }],
    });
    let (st, composed) =
        send(&app, Method::POST, &format!("/v1/vaults/{v}/blobs/compose"), t, Some(compose_body)).await;
    assert_eq!(st, StatusCode::OK, "{composed}");
    out.push(("blob_compose", composed));
    let (st, chunks) =
        send(&app, Method::GET, &format!("/v1/vaults/{v}/blobs/{}/chunks", sha256_hex(&whole)), t, None).await;
    assert_eq!(st, StatusCode::OK, "{chunks}");
    out.push(("blob_chunks", chunks));
    let absent = sha256_hex(b"never uploaded");
    let missing_body = json!({
        "hash": sha256_hex(&[&a[..], b"never uploaded"].concat()),
        "size": a.len() + 14,
        "chunks": [{ "hash": ha, "size": a.len() }, { "hash": absent, "size": 14 }],
    });
    let (st, e) = send(&app, Method::POST, &format!("/v1/vaults/{v}/blobs/compose"), t, Some(missing_body)).await;
    assert_eq!(st, StatusCode::CONFLICT, "{e}");
    out.push(("error_missing_chunks", e));

    // 2FA setup / enable.
    let (_, setup) = send(&app, Method::POST, "/v1/auth/2fa/setup", t, None).await;
    out.push(("totp_setup", setup.clone()));
    let secret = totp::base32_decode(setup["secret"].as_str().unwrap()).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let (st, enabled) =
        send(&app, Method::POST, "/v1/auth/2fa/enable", t, Some(json!({ "code": totp::totp_at(&secret, now, 6) })))
            .await;
    assert_eq!(st, StatusCode::OK);
    out.push(("totp_enable", enabled));

    // Login error bodies.
    let no_code = json!({ "email": EMAIL, "password": PASSWORD, "device_name": "Laptop", "platform": "linux" });
    let (st, e) = send(&app, Method::POST, "/v1/auth/login", None, Some(no_code)).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    out.push(("error_totp_required", e));
    let bad_code = json!({ "email": EMAIL, "password": PASSWORD, "device_name": "Laptop", "platform": "linux", "totp": "zzzz-zzzz" });
    let (st, e) = send(&app, Method::POST, "/v1/auth/login", None, Some(bad_code.clone())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    out.push(("error_totp_invalid", e));
    let wrong_pw =
        json!({ "email": EMAIL, "password": "wrong password", "device_name": "Laptop", "platform": "linux" });
    let (_, e) = send(&app, Method::POST, "/v1/auth/login", None, Some(wrong_pw)).await;
    out.push(("error_unauthorized", e));
    let mut locked = Value::Null;
    for _ in 0..5 {
        let (st, e) = send(&app, Method::POST, "/v1/auth/login", None, Some(bad_code.clone())).await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            locked = e;
            break;
        }
    }
    assert_eq!(locked["code"], "login_locked", "{locked}");
    out.push(("error_login_locked", locked));

    // HTTP-layer and generic error bodies.
    let (st, e) = send(&app, Method::POST, "/v1/vaults", t, Some(json!({ "name": "", "e2ee": false }))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    assert_eq!(e["code"], "bad_request");
    out.push(("error_bad_request", e));

    let bad_json_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{not json"))
        .unwrap();
    let resp = app.clone().oneshot(bad_json_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let e: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(e["code"], "invalid_body");
    out.push(("error_invalid_body", e));

    let wrong_ct_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from("plain"))
        .unwrap();
    let resp = app.clone().oneshot(wrong_ct_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let e: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(e["code"], "unsupported_media_type");
    out.push(("error_unsupported_media_type", e));

    let (st, e) = send(&app, Method::GET, "/v1/does-not-exist", None, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{e}");
    assert_eq!(e["code"], "not_found");
    out.push(("error_not_found", e));

    let (st, e) = send(&app, Method::DELETE, "/healthz", None, None).await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED, "{e}");
    assert_eq!(e["code"], "method_not_allowed");
    out.push(("error_method_not_allowed", e));

    // Fine-grained client validation & idempotency error bodies.
    let (st, e) =
        send(&app, Method::POST, "/v1/auth/password-reset/request", None, Some(json!({ "email": "bad" }))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    assert_eq!(e["code"], "invalid_email");
    out.push(("error_invalid_email", e));

    let (st, e) =
        send(&app, Method::PATCH, &format!("/v1/auth/devices/{laptop}"), t, Some(json!({ "name": " " }))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    assert_eq!(e["code"], "invalid_device_name");
    out.push(("error_invalid_device_name", e));

    let (st, e) = send(
        &app,
        Method::POST,
        &format!("/v1/vaults/{v}/commit"),
        t,
        Some(json!({ "ops": [{ "op": "put", "path": "missing.md", "base_rev": 0, "hash": absent, "size": 14, "mtime_ms": 1 }] })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    assert_eq!(e["code"], "blob_not_uploaded");
    out.push(("error_blob_not_uploaded", e));

    let idem_req1 = Request::builder()
        .method(Method::POST)
        .uri("/v1/vaults")
        .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
        .header(CONTENT_TYPE, "application/json")
        .header("idempotency-key", "wire-fixture-key")
        .body(Body::from(json!({ "name": "IdemA", "e2ee": false }).to_string()))
        .unwrap();
    assert_eq!(app.clone().oneshot(idem_req1).await.unwrap().status(), StatusCode::CREATED);
    let idem_req2 = Request::builder()
        .method(Method::POST)
        .uri("/v1/vaults")
        .header(AUTHORIZATION, format!("Bearer {}", dev.access_token))
        .header(CONTENT_TYPE, "application/json")
        .header("idempotency-key", "wire-fixture-key")
        .body(Body::from(json!({ "name": "IdemB", "e2ee": false }).to_string()))
        .unwrap();
    let resp = app.clone().oneshot(idem_req2).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let e: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(e["code"], "idempotency_conflict");
    out.push(("error_idempotency_conflict", e));

    let (_, events) = send(&app, Method::GET, "/v1/auth/security-events", t, None).await;
    out.push(("security_events", events));

    let write = std::env::var("BAPER_WRITE_WIRE_FIXTURES").is_ok_and(|v| v == "1");
    let dir = fixtures_dir();
    if write {
        std::fs::create_dir_all(&dir).unwrap();
    }
    let mut failures = Vec::new();
    for (name, value) in out {
        let value = scrub(value);
        let file = dir.join(format!("{name}.json"));
        if write {
            std::fs::write(&file, serde_json::to_string_pretty(&value).unwrap() + "\n").unwrap();
            continue;
        }
        let raw = std::fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("{}: {e} (run with BAPER_WRITE_WIRE_FIXTURES=1)", file.display()));
        let fixture: Value = serde_json::from_str(&raw).unwrap();
        if let Err(e) = same_shape(name, &fixture, &value) {
            failures.push(e);
        }
    }
    assert!(
        failures.is_empty(),
        "wire shape drift (regenerate with BAPER_WRITE_WIRE_FIXTURES=1):\n{}",
        failures.join("\n")
    );
}

#[test]
fn shape_comparison_rules() {
    let f = json!({ "a": 1, "b": [{ "x": "s", "m": "v" }, { "x": "t" }], "c": null });
    assert!(same_shape("t", &f, &json!({ "a": 2, "b": [{ "x": "q", "m": "w" }, { "x": "r" }, { "x": "z" }], "c": 5 }))
        .is_ok());
    assert!(same_shape("t", &f, &json!({ "a": "2", "b": [], "c": null })).is_err());
    assert!(same_shape("t", &f, &json!({ "a": 2, "b": [], "c": null, "d": 1 })).is_err());
}
