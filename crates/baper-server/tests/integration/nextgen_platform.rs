//! Integration tests for the platform features, one test per behaviour; `*_setup` functions hold
//! shared state. Features by original development phase:
//! - Phase 1: authoritative blob sizes, hardened restore (quota/case/CAS), encrypted TOTP at rest,
//!   refresh token theft detection, persisted LoginGuard, lock-free dry_run preflight.
//! - Phase 2: virtual BVIR composed blobs + O(log K) range seek, zstd wire passthrough & JSON
//!   response compression, inline micro-blobs, blobs/batch-put & batch-get, window manifest_at.
//! - Phase 3: rolling X-Vault-State-Hash, WS bit-rot repair broadcast, enriched 409 conflict,
//!   rename lineage, batch restore, trash purge, unified diff, multi-device handoff, enriched
//!   activity, storage breakdown, device sync progress, scoped PATs & /inbox capture.
//! - Phase 4: S3 SigV4 presigned redirect, capability share links, encrypted E2EE snapshots +
//!   KEK/DEK key rotation, streaming ZIP & tar.zst export, SSRF-safe webhooks, QR device pairing,
//!   passkeys/WebAuthn + sign_count replay protection, delta-patch commits (json_patch & zstd_dict),
//!   and Admin HTTP API.

use axum::body::Body;
use axum::http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, ETAG, IF_NONE_MATCH, LOCATION, RANGE,
};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use baper_server::auth::{create_user_sync, issue_device_sync};
use baper_server::config::ServerConfig;
use baper_server::state::AppState;
use baper_server::totp;
use baper_sync_proto::e2ee::VaultKey;
use baper_sync_proto::{sha256_hex, CommitOp, CommitRequest, VaultInfo, WsEvent};
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

struct Ctx {
    _dir: tempfile::TempDir,
    state: AppState,
    app: Router,
    user_id: String,
    token: String,
    refresh_token: String,
}

fn setup_with(cfg_fn: impl FnOnce(&mut ServerConfig)) -> Ctx {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
    cfg_fn(&mut cfg);
    let state = AppState::open(cfg).unwrap();
    let uid = create_user_sync(&state.db, "owner@baper.app", "correct horse battery", None).unwrap();
    let dev = issue_device_sync(&state.db, &uid, "MacBook-Pro", "macos", 3600, 7200).unwrap();
    let app = baper_server::build_router(state.clone());
    Ctx { _dir: dir, state, app, user_id: uid, token: dev.access_token, refresh_token: dev.refresh_token }
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    extra: &[(&str, &str)],
    body: Body,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header(AUTHORIZATION, format!("Bearer {t}"));
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    let resp = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let st = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    (st, hdrs, bytes)
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (extra, b) = match body {
        Some(v) => (vec![(CONTENT_TYPE.as_str(), "application/json")], Body::from(v.to_string())),
        None => (vec![], Body::empty()),
    };
    let (st, _, bytes) = send(app, method, uri, token, &extra, b).await;
    let val = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) };
    (st, val)
}

async fn create_vault(ctx: &Ctx, name: &str, e2ee: bool) -> VaultInfo {
    let body = json!({
        "name": name,
        "e2ee": e2ee,
        "e2ee_salt": e2ee.then(VaultKey::generate_salt_b64),
    });
    let (st, v) = send_json(&ctx.app, Method::POST, "/v1/vaults", Some(&ctx.token), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    serde_json::from_value(v).unwrap()
}

async fn put_blob(ctx: &Ctx, vid: &str, data: &[u8]) -> String {
    let h = sha256_hex(data);
    let (st, _, b) = send(
        &ctx.app,
        Method::PUT,
        &format!("/v1/vaults/{vid}/blobs/{h}"),
        Some(&ctx.token),
        &[],
        Body::from(data.to_vec()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    h
}

async fn integrity_setup() -> (Ctx, VaultInfo) {
    let ctx = setup_with(|c| {
        c.secret_key = Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into());
        c.default_vault_quota_bytes = Some(100);
    });
    let v = create_vault(&ctx, "Integrity", false).await;
    (ctx, v)
}

#[tokio::test]
async fn commit_rejects_size_that_differs_from_stored_blob() {
    let (ctx, v) = integrity_setup().await;
    // 1. Authoritative blob size check prevents quota bypass via spoofed `size: 1`.
    let big = vec![b'A'; 120];
    let h_big = put_blob(&ctx, &v.id, &big).await;
    let (st, err) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"big.md","base_rev":0,"hash":h_big,"size":1,"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    assert!(err["error"].as_str().unwrap().contains("does not match stored blob size"));
}

#[tokio::test]
async fn restore_enforces_case_collision_and_base_rev() {
    let (ctx, v) = integrity_setup().await;
    // 2. Restore enforces case-collision, quota, and optional `base_rev` CAS.
    let small1 = b"hello world v1";
    let small2 = b"hello world v2";
    let h1 = put_blob(&ctx, &v.id, small1).await;
    let h2 = put_blob(&ctx, &v.id, small2).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(
            json!({"ops": [{"op":"put","path":"Notes/A.md","base_rev":0,"hash":h1,"size":small1.len(),"mtime_ms":1}]}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Delete Notes/A.md, create notes/a.md -> restoring Notes/A.md must fail with case collision!
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [
            {"op":"delete","path":"Notes/A.md","base_rev":1},
            {"op":"put","path":"notes/a.md","base_rev":0,"hash":h2,"size":small2.len(),"mtime_ms":2}
        ]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, err) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/restore", v.id),
        Some(&ctx.token),
        Some(json!({"path": "Notes/A.md", "rev": 1})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");

    // Stale `base_rev` on restore returns 409 instead of silently clobbering.
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(
            json!({"ops": [{"op":"put","path":"notes/a.md","base_rev":1,"hash":h1,"size":small1.len(),"mtime_ms":3}]}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, err) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/restore", v.id),
        Some(&ctx.token),
        Some(json!({"path": "notes/a.md", "rev": 1, "base_rev": 1})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
}

#[tokio::test]
async fn totp_secret_is_encrypted_at_rest_and_still_verifies() {
    let (ctx, _v) = integrity_setup().await;
    // 3. TOTP secret is stored encrypted (`enc2:<kid>:...`) in SQLite and still verifies on login!
    let (st, setup) = send_json(&ctx.app, Method::POST, "/v1/auth/2fa/setup", Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::OK);
    let pending_db: String = ctx
        .state
        .db
        .with_conn(|c| {
            Ok(c.query_row("SELECT totp_pending_secret FROM users WHERE id = ?1", [&ctx.user_id], |r| r.get(0))?)
        })
        .unwrap();
    assert!(pending_db.starts_with("enc2:"), "TOTP secret should be encrypted at rest: {pending_db}");
    let raw_secret = totp::base32_decode(setup["secret"].as_str().unwrap()).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let code = totp::totp_at(&raw_secret, now, 6);
    let (st, _) =
        send_json(&ctx.app, Method::POST, "/v1/auth/2fa/enable", Some(&ctx.token), Some(json!({"code": code}))).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn replayed_refresh_token_revokes_the_device() {
    let (ctx, _v) = integrity_setup().await;
    // 4. Refresh token theft detection: replaying an older refresh token outside the 30s grace revokes the device.
    let old_refresh = ctx.refresh_token.clone();
    let (st, r1) =
        send_json(&ctx.app, Method::POST, "/v1/auth/refresh", None, Some(json!({"refresh_token": old_refresh}))).await;
    assert_eq!(st, StatusCode::OK);
    let new_access = r1["access_token"].as_str().unwrap().to_string();
    // Expire the 30s grace window in DB and replay `old_refresh`.
    ctx.state
        .db
        .with_conn(|c| {
            c.execute("UPDATE devices SET prev_refresh_grace_until = 0", [])?;
            Ok(())
        })
        .unwrap();
    let (st, err) =
        send_json(&ctx.app, Method::POST, "/v1/auth/refresh", None, Some(json!({"refresh_token": old_refresh}))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert!(err["error"].as_str().unwrap().contains("revoked"));
    // The attacker's rotated access token is now dead too!
    let (st, _) = send_json(&ctx.app, Method::GET, "/v1/vaults", Some(&new_access), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_lockout_survives_restart() {
    let (ctx, _v) = integrity_setup().await;
    // 5. LoginGuard persists lockouts across restarts.
    for _ in 0..5 {
        ctx.state.login_guard.record_failure("lock@baper.app", "203.0.113.55");
    }
    assert!(ctx.state.login_guard.check("lock@baper.app", "203.0.113.55").is_err());
    ctx.state.login_guard.persist_to_db(&ctx.state.db).unwrap();
    let fresh_guard = baper_server::rate_limit::LoginGuard::new(Default::default());
    assert!(fresh_guard.load_from_db(&ctx.state.db).unwrap() >= 1);
    assert!(fresh_guard.check("lock@baper.app", "203.0.113.55").is_err());
}

async fn speed_setup() -> (Ctx, VaultInfo) {
    let ctx = setup_with(|c| {
        c.virtual_compose = true;
        c.inline_blob_max_bytes = 256;
    });
    let v = create_vault(&ctx, "Speed", false).await;
    (ctx, v)
}

#[tokio::test]
async fn virtual_compose_serves_ranges_without_duplicating_storage() {
    let (ctx, v) = speed_setup().await;
    // 1. Virtual BVIR compose: zero storage duplication + O(log K) multi-chunk Range seek!
    let c1 = b"chunk-one-".repeat(1000); // 10,000 bytes
    let c2 = b"chunk-two-".repeat(1000); // 10,000 bytes
    let c3 = b"chunk-end-".repeat(500); // 5,000 bytes
    let whole = [&c1[..], &c2, &c3].concat();
    let h1 = put_blob(&ctx, &v.id, &c1).await;
    let h2 = put_blob(&ctx, &v.id, &c2).await;
    let h3 = put_blob(&ctx, &v.id, &c3).await;
    let h_whole = sha256_hex(&whole);

    let (st, comp) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/blobs/compose", v.id),
        Some(&ctx.token),
        Some(json!({
            "hash": h_whole,
            "size": whole.len(),
            "chunks": [
                {"hash": h1, "size": c1.len()},
                {"hash": h2, "size": c2.len()},
                {"hash": h3, "size": c3.len()}
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{comp}");
    // Stored size of virtual BVIR file is tiny (< 512 bytes instead of 25,000 bytes)!
    assert!(comp["stored_size"].as_i64().unwrap() < 512, "expected tiny BVIR recipe, got {comp}");

    // Cross-chunk Range request spanning c1 -> c2 -> c3 returns exact bytes.
    let (st, _, slice) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/blobs/{h_whole}", v.id),
        Some(&ctx.token),
        &[(RANGE.as_str(), "bytes=9990-20010")],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(slice, whole[9990..=20010]);
}

#[tokio::test]
async fn zstd_upload_and_download_passthrough() {
    let (ctx, v) = speed_setup().await;
    // 2. Zero-copy `Accept-Encoding: zstd` download passthrough & `Content-Encoding: zstd` upload!
    let compressible = b"# Large Repetitive Markdown Note\n".repeat(400);
    let h_comp = sha256_hex(&compressible);
    let zstd_body = zstd::bulk::compress(&compressible, 3).unwrap();
    let (st, _, b) = send(
        &ctx.app,
        Method::PUT,
        &format!("/v1/vaults/{}/blobs/{h_comp}", v.id),
        Some(&ctx.token),
        &[(CONTENT_ENCODING.as_str(), "zstd")],
        Body::from(zstd_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));

    let (st, hdrs, wire_bytes) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/blobs/{h_comp}", v.id),
        Some(&ctx.token),
        &[(ACCEPT_ENCODING.as_str(), "zstd")],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()), Some("zstd"));
    assert!(wire_bytes.len() < compressible.len() / 2);
    assert_eq!(zstd::stream::decode_all(&wire_bytes[..]).unwrap(), compressible);
}

#[tokio::test]
async fn small_blobs_are_stored_inline() {
    let (ctx, v) = speed_setup().await;
    // 3. Inline micro-blob tier (<= 256 bytes) stored in `blob_inline` and served cleanly.
    let tiny = b"tiny inline note";
    let h_tiny = put_blob(&ctx, &v.id, tiny).await;
    let storage: String = ctx
        .state
        .db
        .with_conn(|c| Ok(c.query_row("SELECT storage FROM blobs WHERE hash = ?1", [&h_tiny], |r| r.get(0))?))
        .unwrap();
    assert_eq!(storage, "inline");
    let (st, _, got_tiny) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/blobs/{h_tiny}", v.id),
        Some(&ctx.token),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got_tiny, tiny);
}

#[tokio::test]
async fn batch_blob_put_and_get() {
    let (ctx, v) = speed_setup().await;
    // 4. Multiplexed `blobs/batch-put` and `blobs/batch-get` + JSON response zstd compression.
    let n1 = b"note one";
    let n2 = b"note two";
    let hn1 = sha256_hex(n1);
    let hn2 = sha256_hex(n2);
    let (st, bp) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/blobs/batch-put", v.id),
        Some(&ctx.token),
        Some(json!({
            "blobs": [
                {"hash": hn1, "data_b64": base64::engine::general_purpose::STANDARD.encode(n1)},
                {"hash": hn2, "data_b64": base64::engine::general_purpose::STANDARD.encode(n2)}
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bp}");
    assert_eq!(bp["uploaded"].as_array().unwrap().len(), 2);

    let (st, bg) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/blobs/batch-get", v.id),
        Some(&ctx.token),
        Some(json!({"hashes": [hn1, hn2, sha256_hex(b"absent")]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bg}");
    assert_eq!(bg["blobs"].as_array().unwrap().len(), 2);
    assert_eq!(bg["missing"].as_array().unwrap().len(), 1);
}

async fn doc_history_setup() -> (Ctx, VaultInfo, &'static [u8], &'static [u8], String, String) {
    let ctx = setup_with(|_| {});
    let v = create_vault(&ctx, "UXVault", false).await;

    let v1 = b"# Intro\nLine 1\nLine 2\n";
    let v2 = b"# Intro\nLine 1 edited\nLine 2\nLine 3\n";
    let h1 = put_blob(&ctx, &v.id, v1).await;
    let h2 = put_blob(&ctx, &v.id, v2).await;

    // Commit v1, update to v2, then test enriched 409 Conflict with base_hash + device name.
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"notes/doc.md","base_rev":0,"hash":h1,"size":v1.len(),"mtime_ms":1,"meta":"m1"}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"notes/doc.md","base_rev":1,"hash":h2,"size":v2.len(),"mtime_ms":2,"meta":"m2"}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    (ctx, v, v1, v2, h1, h2)
}

#[tokio::test]
async fn seq_reports_vault_state_hash() {
    let (ctx, v, _v1, _v2, _h1, _h2) = doc_history_setup().await;
    // HEAD /seq returns rolling `X-Vault-State-Hash` matching recomputed root!
    let (st, hdrs, _) =
        send(&ctx.app, Method::HEAD, &format!("/v1/vaults/{}/seq", v.id), Some(&ctx.token), &[], Body::empty()).await;
    assert_eq!(st, StatusCode::OK);
    let wire_sh = hdrs.get("x-vault-state-hash").unwrap().to_str().unwrap().to_string();
    let recomputed =
        ctx.state.db.with_read_conn(|c| baper_server::state_hash::recompute_vault_state_hash(c, &v.id)).unwrap();
    assert_eq!(wire_sh, recomputed);
}

#[tokio::test]
async fn commit_conflict_reports_current_version() {
    let (ctx, v, v1, _v2, h1, _h2) = doc_history_setup().await;
    // Conflicting commit from base_rev=1 returns enriched ConflictDetail.
    let (st, conf) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"notes/doc.md","base_rev":1,"hash":h1,"size":v1.len(),"mtime_ms":3}]})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{conf}");
    assert_eq!(conf["conflicts"][0]["base_hash"], h1);
    assert_eq!(conf["conflicts"][0]["current_device_name"], "MacBook-Pro");
    assert_eq!(conf["conflicts"][0]["current_meta"], "m2");
}

#[tokio::test]
async fn text_diff_between_revisions() {
    let (ctx, v, _v1, _v2, _h1, _h2) = doc_history_setup().await;
    // Server-side unified diff between rev 1 and rev 2.
    let (st, diff) = send_json(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/diff?path=notes/doc.md&from_rev=1&to_rev=2", v.id),
        Some(&ctx.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{diff}");
    assert_eq!(diff["added_lines"], 2);
    assert_eq!(diff["removed_lines"], 1);
    assert!(diff["unified"].as_str().unwrap().contains("+Line 1 edited"));
}

#[tokio::test]
async fn rename_history_activity_trash_usage_and_handoff_scenario() {
    let (ctx, v, _v1, v2, _h1, h2) = doc_history_setup().await;
    // Rename lineage (`follow_renames=true`) traces history across renames!
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"rename","from_path":"notes/doc.md","from_base_rev":2,"to_path":"papers/final.md","to_base_rev":0,"hash":h2,"size":v2.len(),"mtime_ms":4}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, hist) = send_json(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/history?path=papers/final.md&follow_renames=true", v.id),
        Some(&ctx.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{hist}");
    assert!(hist["revisions"].as_array().unwrap().len() >= 3);
    assert_eq!(hist["revisions"][0]["prev_path"], "notes/doc.md");

    // Enriched activity feed carries email, device_name, op, prev_path.
    let (st, act) =
        send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{}/activity", v.id), Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(act[0]["user_email"], "owner@baper.app");
    assert_eq!(act[0]["device_name"], "MacBook-Pro");
    assert_eq!(act[0]["op"], "rename");
    assert_eq!(act[0]["prev_path"], "notes/doc.md");

    // Batch restore + trash purge + storage breakdown.
    let (st, br) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/restore-batch", v.id),
        Some(&ctx.token),
        Some(json!({"items": [{"path": "notes/doc.md", "rev": 1}], "dry_run": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{br}");
    assert_eq!(br["restored"].as_array().unwrap().len(), 1);

    let (st, purged) =
        send_json(&ctx.app, Method::DELETE, &format!("/v1/vaults/{}/trash", v.id), Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::OK, "{purged}");
    assert_eq!(purged["purged_files"], 1);

    let (st, breakdown) =
        send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{}/usage/breakdown", v.id), Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::OK, "{breakdown}");
    assert_eq!(breakdown["live_files"], 1);
    assert_eq!(breakdown["largest_files"][0]["path"], "papers/final.md");

    // Multi-device handoff + sync progress reporting.
    let (st, _) = send_json(
        &ctx.app,
        Method::PUT,
        &format!("/v1/vaults/{}/handoff", v.id),
        Some(&ctx.token),
        Some(json!({"doc_path": "papers/final.md", "line": 42, "payload": {"tabs": ["a.md", "b.md"], "pdf_page": 7}})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, hdevs) =
        send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{}/handoff/devices", v.id), Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdevs[0]["payload"]["pdf_page"], 7);

    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/devices/sync-state",
        Some(&ctx.token),
        Some(json!({"vault_id": v.id, "seq": 4})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, devs) = send_json(&ctx.app, Method::GET, "/v1/auth/devices", Some(&ctx.token), None).await;
    assert_eq!(devs[0]["synced_seqs"][&v.id], 4);
}

#[tokio::test]
async fn missing_blob_repair_request_is_broadcast() {
    let (ctx, v, _v1, _v2, _h1, h2) = doc_history_setup().await;
    // Active WS RepairRequested broadcast on bit-rot detection!
    let mut sub = ctx.state.ws.subscribe(&ctx.user_id);
    let notified =
        baper_server::scrub::broadcast_repair_requests(&ctx.state.db, &ctx.state.ws, std::slice::from_ref(&h2));
    assert!(notified >= 1);
    match sub.try_recv().unwrap() {
        baper_server::ws_hub::HubMessage::Event(WsEvent::RepairRequested { vault_id, hashes }) => {
            assert_eq!(vault_id, v.id);
            assert_eq!(hashes, vec![h2.clone()]);
        }
        other => panic!("expected RepairRequested, got {other:?}"),
    }
}

#[tokio::test]
async fn inbox_token_captures_only_into_its_folder() {
    let (ctx, v, _v1, _v2, _h1, _h2) = doc_history_setup().await;
    // Scoped Personal Access Token (`inbox` role restricted to `inbox/`) + `/inbox` capture!
    let (st, pat) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/tokens",
        Some(&ctx.token),
        Some(json!({"name": "iOS Clipper", "vault_id": v.id, "role": "inbox", "path_prefix": "inbox/"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{pat}");
    let pat_token = pat["token"].as_str().unwrap().to_string();
    assert!(pat_token.starts_with("bpt_"));

    // Inbox PAT cannot call /commit or write outside `inbox/`.
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/inbox", v.id),
        Some(&pat_token),
        Some(json!({"path": "secret/hack.md", "content": "nope"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, cap) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/inbox", v.id),
        Some(&pat_token),
        Some(json!({"path": "inbox/clip.md", "title": "Paper Idea", "content": "Great quote"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{cap}");
    assert_eq!(cap["path"], "inbox/clip.md");
}

async fn platform_setup() -> (Ctx, VaultInfo) {
    let ctx = setup_with(|c| {
        c.admin_token = Some("super-secret-admin-token".into());
        c.s3_endpoint = Some("https://acct.r2.cloudflarestorage.com".into());
        c.s3_bucket = Some("baper-cold".into());
        c.s3_access_key = Some("AKIATEST".into());
        c.s3_secret_key = Some("SECRETTEST".into());
    });
    let v = create_vault(&ctx, "Platform", false).await;
    (ctx, v)
}

#[tokio::test]
async fn presigned_download_waits_for_s3_replication() {
    let (ctx, v) = platform_setup().await;
    // 1. S3/R2 SigV4 presigned redirect is gated on `s3_synced = 1`:
    // Before S3 replication finishes (`s3_synced = 0`), `?redirect=presigned` serves 200 OK locally.
    let doc_bytes = br#"{"title":"v1","count":1}"#.to_vec();
    let h_doc = put_blob(&ctx, &v.id, &doc_bytes).await;
    let (st, _, local_bytes) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/blobs/{h_doc}?redirect=presigned", v.id),
        Some(&ctx.token),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(local_bytes, doc_bytes);

    // Once marked `s3_synced = 1`, `?redirect=presigned` returns 307 to `blobs-raw/<aa>/<hash>`.
    ctx.state
        .db
        .with_conn(|c| {
            c.execute("UPDATE blobs SET s3_synced = 1 WHERE hash = ?1", [&h_doc])?;
            Ok(())
        })
        .unwrap();
    let (st, hdrs, _) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/blobs/{h_doc}?redirect=presigned", v.id),
        Some(&ctx.token),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::TEMPORARY_REDIRECT);
    let loc = hdrs.get(LOCATION).unwrap().to_str().unwrap();
    assert!(loc.contains("X-Amz-Signature=") && loc.contains("baper-cold") && loc.contains("blobs-raw/"), "{loc}");
}

#[tokio::test]
async fn delta_patch_commits() {
    let (ctx, v) = platform_setup().await;
    let doc_bytes = br#"{"title":"v1","count":1}"#.to_vec();
    let h_doc = put_blob(&ctx, &v.id, &doc_bytes).await;

    // 2. Delta-patch commits: `json_patch` AND `zstd_dict`!
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"state.json","base_rev":0,"hash":h_doc,"size":doc_bytes.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let patched_doc = serde_json::to_vec(&json!({"title":"v2","count":2})).unwrap();
    let json_patch = br#"[{"op":"replace","path":"/title","value":"v2"},{"op":"replace","path":"/count","value":2}]"#;
    let commit_patch = CommitRequest {
        ops: vec![CommitOp::Patch {
            path: "state.json".into(),
            base_rev: 1,
            base_hash: h_doc.clone(),
            hash: sha256_hex(&patched_doc),
            size: patched_doc.len() as i64,
            mtime_ms: 2,
            codec: "json_patch".into(),
            patch_b64: base64::engine::general_purpose::STANDARD.encode(json_patch),
            meta: None,
        }],
    };
    let (st, c_res) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(serde_json::to_value(commit_patch).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{c_res}");

    // Now test `zstd_dict` delta patch on a Markdown manuscript!
    let ms_v1 = b"# Thesis Chapter 1\n".repeat(100);
    let mut ms_v2 = ms_v1.clone();
    ms_v2.extend_from_slice(b"\n## Conclusion\nAll tests pass.\n");
    let h_ms1 = put_blob(&ctx, &v.id, &ms_v1).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(
            json!({"ops": [{"op":"put","path":"thesis.md","base_rev":0,"hash":h_ms1,"size":ms_v1.len(),"mtime_ms":1}]}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut dict_comp = zstd::bulk::Compressor::with_dictionary(3, &ms_v1).unwrap();
    let zpatch = dict_comp.compress(&ms_v2).unwrap();
    assert!(zpatch.len() < 120, "zstd_dict patch should be tiny: {} bytes", zpatch.len());
    let (st, zp_res) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [{
            "op": "patch",
            "path": "thesis.md",
            "base_rev": 1,
            "base_hash": h_ms1,
            "hash": sha256_hex(&ms_v2),
            "size": ms_v2.len(),
            "mtime_ms": 2,
            "codec": "zstd_dict",
            "patch_b64": base64::engine::general_purpose::STANDARD.encode(&zpatch)
        }]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{zp_res}");
}

#[tokio::test]
async fn vault_export_zip_and_tar() {
    let (ctx, v) = platform_setup().await;
    let thesis = b"thesis content";
    let h_thesis = put_blob(&ctx, &v.id, thesis).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"thesis.md","base_rev":0,"hash":h_thesis,"size":thesis.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 3. Streaming ZIP & tar.zst export!
    let (st, _, zip_bytes) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/export?format=zip", v.id),
        Some(&ctx.token),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(&zip_bytes[..4], b"PK\x03\x04");
    assert!(zip_bytes.windows(b"thesis.md".len()).any(|w| w == b"thesis.md"));

    let (st, _, tar_zst) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/export?format=tar.zst", v.id),
        Some(&ctx.token),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tar = zstd::stream::decode_all(&tar_zst[..]).unwrap();
    assert!(tar.windows(b"thesis.md".len()).any(|w| w == b"thesis.md"));
}

#[tokio::test]
async fn share_link_password_and_view_limit() {
    let (ctx, v) = platform_setup().await;
    let thesis = b"thesis content";
    let h_thesis = put_blob(&ctx, &v.id, thesis).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"thesis.md","base_rev":0,"hash":h_thesis,"size":thesis.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 4. Capability Share Links (password-protected + view limit + public blob download).
    let (st, sh) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/shares", v.id),
        Some(&ctx.token),
        Some(json!({"path": "thesis.md", "password": "secret-share-pw", "max_views": 1})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sh}");
    let share_tok = sh["token"].as_str().unwrap().to_string();
    // Without password -> 401
    let (st, _) = send_json(&ctx.app, Method::GET, &format!("/v1/shares/{share_tok}"), None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // With password -> 200 & lists thesis.md
    let (st, _, body) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/shares/{share_tok}"),
        None,
        &[("x-share-password", "secret-share-pw")],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pub_sh: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(pub_sh["files"][0]["path"], "thesis.md");
    // Second view exceeds max_views=1 -> 404!
    let (st, _, _) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/shares/{share_tok}"),
        None,
        &[("x-share-password", "secret-share-pw")],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn encrypted_snapshots_and_key_rotation() {
    let (ctx, _v) = platform_setup().await;
    // 5. Encrypted E2EE snapshots + O(1) KEK/DEK passphrase rotation!
    let ev = create_vault(&ctx, "ZeroKnowledge", true).await;
    let enc_snap = b"ciphertext-embedding-index";
    let h_es = put_blob(&ctx, &ev.id, enc_snap).await;
    // Plaintext snapshot rejected on E2EE vault:
    let (st, _) = send_json(
        &ctx.app,
        Method::PUT,
        &format!("/v1/vaults/{}/snapshots/semantic", ev.id),
        Some(&ctx.token),
        Some(json!({"seq": 1, "blob_hash": h_es, "size": enc_snap.len(), "encrypted": false})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // Encrypted snapshot accepted on E2EE vault:
    let (st, snap) = send_json(
        &ctx.app,
        Method::PUT,
        &format!("/v1/vaults/{}/snapshots/semantic", ev.id),
        Some(&ctx.token),
        Some(json!({"seq": 1, "blob_hash": h_es, "size": enc_snap.len(), "encrypted": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{snap}");
    assert_eq!(snap["encrypted"], true);
    // Rotate wrapped key in O(1):
    let (st, rot) = send_json(
        &ctx.app,
        Method::PATCH,
        &format!("/v1/vaults/{}", ev.id),
        Some(&ctx.token),
        Some(json!({"e2ee_salt": VaultKey::generate_salt_b64(), "e2ee_wrapped_key": "BPRWRAP1_NEW"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rot}");
    assert_eq!(rot["e2ee_key_version"], 2);
}

#[tokio::test]
async fn webhooks_reject_private_targets() {
    let (ctx, v) = platform_setup().await;
    // 6. SSRF-protected Vault Webhooks.
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/webhooks", v.id),
        Some(&ctx.token),
        Some(json!({"url": "http://169.254.169.254/latest/meta-data"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, wh) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/webhooks", v.id),
        Some(&ctx.token),
        Some(json!({"url": "https://hooks.example.com/baper", "events": ["commit"], "path_prefix": "publish/"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{wh}");
    assert!(wh["secret"].as_str().unwrap().starts_with("whsec_"));
}

#[tokio::test]
async fn device_pairing_claims_tokens_once() {
    let (ctx, _v) = platform_setup().await;
    // 7. Zero-knowledge QR Device Pairing (lookup + token-at-claim, no plaintext tokens in DB).
    let (st, ps) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/pair/start",
        None,
        Some(json!({"requester_pubkey": "x25519_pub_demo", "device_name": "iPad", "platform": "ios"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ps}");
    let pid = ps["pairing_id"].as_str().unwrap();
    let code = ps["code"].as_str().unwrap();
    let (st, look) =
        send_json(&ctx.app, Method::GET, &format!("/v1/auth/pair/lookup?code={code}"), Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::OK, "{look}");
    assert_eq!(look["requester_pubkey"], "x25519_pub_demo");
    assert_eq!(look["device_name"], "iPad");

    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/pair/approve",
        Some(&ctx.token),
        Some(json!({"code": code, "encrypted_bundle": "sealed-e2ee-keys"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Verify NO plaintext access/refresh tokens are persisted in SQLite before claim!
    let (at_db, rt_db): (Option<String>, Option<String>) = ctx
        .state
        .db
        .with_read_conn(|c| {
            Ok(c.query_row(
                "SELECT issued_access_token, issued_refresh_token FROM device_pairings WHERE id = ?1",
                [pid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert!(at_db.is_none() && rt_db.is_none(), "pairing row must never store plaintext tokens");

    let (st, claimed) = send_json(&ctx.app, Method::GET, &format!("/v1/auth/pair/{pid}?code={code}"), None, None).await;
    assert_eq!(st, StatusCode::OK, "{claimed}");
    assert_eq!(claimed["encrypted_bundle"], "sealed-e2ee-keys");
    assert!(claimed["tokens"]["access_token"].as_str().unwrap().starts_with("bpa_"));
    // Second claim is gone (one-time wipe)!
    let (st, _) = send_json(&ctx.app, Method::GET, &format!("/v1/auth/pair/{pid}?code={code}"), None, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn passkey_registration_login_forgery_and_replay() {
    let (ctx, _v) = platform_setup().await;
    // 8. Real Asymmetric Passkeys / WebAuthn (ES256 P-256 & EdDSA Ed25519) + replay & forgery rejection.
    let make_auth_data = |rp_id: &str, flags: u8, sign_count: u32| -> Vec<u8> {
        let mut ad = Vec::with_capacity(37);
        ad.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        ad.push(flags);
        ad.extend_from_slice(&sign_count.to_be_bytes());
        ad
    };

    // 8a. ES256 (ECDSA P-256) registration + valid assertion + forged assertion + sign_count replay.
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::EncodePublicKey as _;
    let es_sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let es_spki_b64 =
        base64::engine::general_purpose::STANDARD.encode(es_sk.verifying_key().to_public_key_der().unwrap().as_bytes());

    let (st, rs) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/start",
        Some(&ctx.token),
        Some(json!({"current_password": "correct horse battery"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/finish",
        Some(&ctx.token),
        Some(json!({
            "challenge_id": rs["challenge_id"],
            "credential_id": "cred-es256",
            "public_key_spki": es_spki_b64,
            "algorithm": "ES256",
            "name": "YubiKey 5",
            "client_data_json": format!(r#"{{"type":"webauthn.create","challenge":"{}","origin":"https://localhost"}}"#, rs["challenge"].as_str().unwrap())
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Forged signature with a different P-256 key must be rejected (401) AND burn the challenge!
    let (st, ls_bad) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/start",
        None,
        Some(json!({"email": "owner@baper.app"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ch_bad = ls_bad["challenge"].as_str().unwrap();
    let cdj_bad = format!(r#"{{"type":"webauthn.get","challenge":"{ch_bad}","origin":"https://localhost"}}"#);
    let attacker_sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let ad1 = make_auth_data("localhost", 0x01, 1);
    let mut msg_bad = ad1.clone();
    msg_bad.extend_from_slice(&Sha256::digest(cdj_bad.as_bytes()));
    let bad_sig: p256::ecdsa::DerSignature = attacker_sk.sign(&msg_bad);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/finish",
        None,
        Some(json!({
            "challenge_id": ls_bad["challenge_id"],
            "credential_id": "cred-es256",
            "client_data_json": cdj_bad,
            "authenticator_data_b64": base64::engine::general_purpose::STANDARD.encode(&ad1),
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(bad_sig.as_bytes()),
            "device_name": "Attacker",
            "platform": "linux"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Reusing the burned challenge even with a valid signature MUST fail (single-use challenge)!
    let burned_good: p256::ecdsa::DerSignature = es_sk.sign(&msg_bad);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/finish",
        None,
        Some(json!({
            "challenge_id": ls_bad["challenge_id"],
            "credential_id": "cred-es256",
            "client_data_json": cdj_bad,
            "authenticator_data_b64": base64::engine::general_purpose::STANDARD.encode(&ad1),
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(burned_good.as_bytes()),
            "device_name": "Reuse",
            "platform": "macos"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Wrong origin in clientDataJSON must be rejected (401)!
    let (_, ls_orig) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/start",
        None,
        Some(json!({"email": "owner@baper.app"})),
    )
    .await;
    let ch_orig = ls_orig["challenge"].as_str().unwrap();
    let cdj_evil = format!(r#"{{"type":"webauthn.get","challenge":"{ch_orig}","origin":"https://evil.example"}}"#);
    let mut msg_evil = ad1.clone();
    msg_evil.extend_from_slice(&Sha256::digest(cdj_evil.as_bytes()));
    let sig_evil: p256::ecdsa::DerSignature = es_sk.sign(&msg_evil);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/finish",
        None,
        Some(json!({
            "challenge_id": ls_orig["challenge_id"],
            "credential_id": "cred-es256",
            "client_data_json": cdj_evil,
            "authenticator_data_b64": base64::engine::general_purpose::STANDARD.encode(&ad1),
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(sig_evil.as_bytes()),
            "device_name": "PhishOrigin",
            "platform": "macos"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Wrong RP ID hash must be rejected (401)!
    let (_, ls_rp) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/start",
        None,
        Some(json!({"email": "owner@baper.app"})),
    )
    .await;
    let ch_rp = ls_rp["challenge"].as_str().unwrap();
    let cdj_rp = format!(r#"{{"type":"webauthn.get","challenge":"{ch_rp}","origin":"https://localhost"}}"#);
    let bad_rp_ad = make_auth_data("evil.example", 0x01, 1);
    let mut bad_rp_msg = bad_rp_ad.clone();
    bad_rp_msg.extend_from_slice(&Sha256::digest(cdj_rp.as_bytes()));
    let bad_rp_sig: p256::ecdsa::DerSignature = es_sk.sign(&bad_rp_msg);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/finish",
        None,
        Some(json!({
            "challenge_id": ls_rp["challenge_id"],
            "credential_id": "cred-es256",
            "client_data_json": cdj_rp,
            "authenticator_data_b64": base64::engine::general_purpose::STANDARD.encode(&bad_rp_ad),
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(bad_rp_sig.as_bytes()),
            "device_name": "Phish",
            "platform": "macos"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Valid ES256 signature with matching RP ID, origin & sign_count=1 succeeds!
    let (st, ls) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/start",
        None,
        Some(json!({"email": "owner@baper.app"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ch = ls["challenge"].as_str().unwrap();
    let cdj = format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://localhost"}}"#);
    let mut msg1 = ad1.clone();
    msg1.extend_from_slice(&Sha256::digest(cdj.as_bytes()));
    let good_sig: p256::ecdsa::DerSignature = es_sk.sign(&msg1);
    let (st, pk_tok) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/finish",
        None,
        Some(json!({
            "challenge_id": ls["challenge_id"],
            "credential_id": "cred-es256",
            "client_data_json": cdj,
            "authenticator_data_b64": base64::engine::general_purpose::STANDARD.encode(&ad1),
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(good_sig.as_bytes()),
            "device_name": "TouchID-Mac",
            "platform": "macos"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{pk_tok}");
    assert!(pk_tok["access_token"].as_str().unwrap().starts_with("bpa_"));

    // Replaying sign_count=1 on a new login challenge is rejected!
    let (_, ls2) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/start",
        None,
        Some(json!({"email": "owner@baper.app"})),
    )
    .await;
    let ch2 = ls2["challenge"].as_str().unwrap();
    let cdj2 = format!(r#"{{"type":"webauthn.get","challenge":"{ch2}","origin":"https://localhost"}}"#);
    let mut msg2 = ad1.clone();
    msg2.extend_from_slice(&Sha256::digest(cdj2.as_bytes()));
    let sig2: p256::ecdsa::DerSignature = es_sk.sign(&msg2);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/finish",
        None,
        Some(json!({
            "challenge_id": ls2["challenge_id"],
            "credential_id": "cred-es256",
            "client_data_json": cdj2,
            "authenticator_data_b64": base64::engine::general_purpose::STANDARD.encode(&ad1),
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(sig2.as_bytes()),
            "device_name": "Clone",
            "platform": "linux"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 8b. EdDSA (Ed25519) passkey registration + valid login!
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
    let ed_spki_b64 =
        base64::engine::general_purpose::STANDARD.encode(ed_sk.verifying_key().to_public_key_der().unwrap().as_bytes());
    let (st, rs_ed) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/start",
        Some(&ctx.token),
        Some(json!({"current_password": "correct horse battery"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/finish",
        Some(&ctx.token),
        Some(json!({
            "challenge_id": rs_ed["challenge_id"],
            "credential_id": "cred-ed25519",
            "public_key_spki": ed_spki_b64,
            "algorithm": "EdDSA",
            "name": "Ed25519 Key",
            "client_data_json": format!(r#"{{"type":"webauthn.create","challenge":"{}","origin":"https://localhost"}}"#, rs_ed["challenge"].as_str().unwrap())
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (_, ls_ed) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/start",
        None,
        Some(json!({"email": "owner@baper.app"})),
    )
    .await;
    let ch_ed = ls_ed["challenge"].as_str().unwrap();
    let cdj_ed = format!(r#"{{"type":"webauthn.get","challenge":"{ch_ed}","origin":"https://localhost"}}"#);
    let ad_ed = make_auth_data("localhost", 0x01, 5);
    let mut msg_ed = ad_ed.clone();
    msg_ed.extend_from_slice(&Sha256::digest(cdj_ed.as_bytes()));
    let sig_ed = ed_sk.sign(&msg_ed);
    let (st, ed_tok) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/finish",
        None,
        Some(json!({
            "challenge_id": ls_ed["challenge_id"],
            "credential_id": "cred-ed25519",
            "client_data_json": cdj_ed,
            "authenticator_data_b64": base64::engine::general_purpose::STANDARD.encode(&ad_ed),
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(sig_ed.to_bytes()),
            "device_name": "Ed25519-Mac",
            "platform": "macos"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ed_tok}");
    assert!(ed_tok["access_token"].as_str().unwrap().starts_with("bpa_"));
}

#[tokio::test]
async fn admin_api_status_users_invites_and_audit() {
    let (ctx, _v) = platform_setup().await;
    // 9. Admin HTTP API: status, doctor, dynamic quota update, suspend/unsuspend, invites, audit log.
    let admin = Some("super-secret-admin-token");
    let (st, _) = send_json(&ctx.app, Method::GET, "/v1/admin/status", Some("wrong"), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, st_rep) = send_json(&ctx.app, Method::GET, "/v1/admin/status", admin, None).await;
    assert_eq!(st, StatusCode::OK, "{st_rep}");
    assert_eq!(st_rep["users"], 1);
    let (st, doc) = send_json(&ctx.app, Method::GET, "/v1/admin/doctor", admin, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(doc["ok"], true);
    let (st, inv) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/admin/invites",
        admin,
        Some(json!({"email": "friend@baper.app", "expires_hours": 24})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inv}");
    assert!(inv["invite_token"].as_str().unwrap().starts_with("bpi_"));
    // Suspend user -> immediately blocks their session!
    let (st, _) = send_json(
        &ctx.app,
        Method::PATCH,
        &format!("/v1/admin/users/{}", ctx.user_id),
        admin,
        Some(json!({"suspended": true})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = send_json(&ctx.app, Method::GET, "/v1/vaults", Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Admin audit log recorded both `create_invite` and `update_user`!
    let (st, audit) = send_json(&ctx.app, Method::GET, "/v1/admin/audit", admin, None).await;
    assert_eq!(st, StatusCode::OK, "{audit}");
    let actions: Vec<&str> = audit.as_array().unwrap().iter().filter_map(|e| e["action"].as_str()).collect();
    assert!(actions.contains(&"create_invite") && actions.contains(&"update_user"), "{actions:?}");
}

async fn two_vault_setup() -> (Ctx, VaultInfo, VaultInfo) {
    let ctx = setup_with(|c| {
        c.virtual_compose = true;
        c.inline_blob_max_bytes = 256;
        c.secret_key = Some("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".into());
        c.admin_token = Some("adm-tok-123".into());
        c.admin_allow = "198.51.100.0/24".into(); // Restrict admin API to specific CIDR
    });
    let va = create_vault(&ctx, "VaultA", false).await;
    let vb = create_vault(&ctx, "VaultB", false).await;
    (ctx, va, vb)
}

#[tokio::test]
async fn gc_keeps_virtual_chunks_used_by_another_vault() {
    let (ctx, va, vb) = two_vault_setup().await;
    // --- Fix #1: Cross-vault BVIR virtual blob GC protection + downgrade_raw_blobs ---
    let c1 = b"virtual-chunk-A-".repeat(200);
    let c2 = b"virtual-chunk-B-".repeat(200);
    let whole = [&c1[..], &c2].concat();
    let h1 = put_blob(&ctx, &va.id, &c1).await;
    let h2 = put_blob(&ctx, &va.id, &c2).await;
    let hw = sha256_hex(&whole);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/blobs/compose", va.id),
        Some(&ctx.token),
        Some(json!({"hash": hw, "size": whole.len(), "chunks": [{"hash": h1, "size": c1.len()}, {"hash": h2, "size": c2.len()}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Commit in Vault A, AND upload/dedup the SAME hash into Vault B (without Vault B having blob_chunks)!
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", va.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"big.bin","base_rev":0,"hash":hw,"size":whole.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let _ = put_blob(&ctx, &vb.id, &whole).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", vb.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"copy.bin","base_rev":0,"hash":hw,"size":whole.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Delete Vault A completely & run aggressive GC (retention_days = 0)!
    let (st, _) = send_json(&ctx.app, Method::DELETE, &format!("/v1/vaults/{}", va.id), Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let gc_rep = baper_server::gc::run_gc(&ctx.state.db, &ctx.state.blobs, 0, false).unwrap();
    assert_eq!(gc_rep.delete_failures, 0);
    // Vault B MUST still download the exact full bytes (global `virtual_blob_chunks` protected c1 & c2)!
    let (st, _, got) =
        send(&ctx.app, Method::GET, &format!("/v1/vaults/{}/blobs/{hw}", vb.id), Some(&ctx.token), &[], Body::empty())
            .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got, whole);
    // `downgrade_raw_blobs` materializes BVIR virtual blobs into standalone zstd!
    let dg = baper_server::ops::downgrade_raw_blobs(&ctx.state.db, &ctx.state.blobs, true).unwrap();
    assert!(dg.rewritten >= 1, "expected BVIR blob to be rewritten: {dg:?}");
    assert!(!baper_server::blobs::blob_file_is_virtual(&ctx.state.blobs.blob_path(&hw).unwrap()).unwrap());
    assert_eq!(ctx.state.blobs.get_bytes(&hw).await.unwrap(), whole);
}

#[tokio::test]
async fn inline_blobs_pass_scrub_diff_export_and_restore_drill() {
    let (ctx, _va, vb) = two_vault_setup().await;
    // --- Fix #12: Diskless inline micro-blobs pass scrub, diff, export, batch-get, and restore_drill ---
    let tiny1 = b"inline line 1\ninline line 2\n";
    let tiny2 = b"inline line 1\ninline line 2 edited\n";
    let ht1 = put_blob(&ctx, &vb.id, tiny1).await;
    let ht2 = put_blob(&ctx, &vb.id, tiny2).await;
    assert!(!ctx.state.blobs.exists(&ht1), "inline micro-blob must NOT create a file on disk!");
    assert!(!ctx.state.blobs.exists(&ht2), "inline micro-blob must NOT create a file on disk!");
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", vb.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"notes/tiny.md","base_rev":0,"hash":ht1,"size":tiny1.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", vb.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"notes/tiny.md","base_rev":1,"hash":ht2,"size":tiny2.len(),"mtime_ms":2}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Scrub reports 0 corrupt & 0 missing for diskless inline blobs!
    let mut cur = String::new();
    let scrub = baper_server::scrub::scrub_batch(&ctx.state.db, &ctx.state.blobs, &mut cur, 100, false).unwrap();
    assert!(scrub.corrupt.is_empty() && scrub.missing.is_empty(), "{scrub:?}");
    // Diff works on diskless inline blobs!
    let (st, diff) = send_json(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/diff?path=notes/tiny.md&from_rev=1&to_rev=2", vb.id),
        Some(&ctx.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{diff}");
    assert_eq!(diff["added_lines"], 1);
    // Backup + restore_drill --verify-blobs succeeds with diskless inline blobs!
    let bak_dir = ctx._dir.path().join("bak-ok");
    let bak_rep = baper_server::backup::run_backup(
        &ctx.state.db,
        &ctx.state.blobs,
        &bak_dir,
        &baper_server::backup::BackupOptions { copy_blobs: true, dry_run: false },
    )
    .unwrap();
    let drill = baper_server::backup::restore_drill(
        bak_rep.db_file.as_ref().unwrap(),
        &baper_server::backup::DrillOptions { verify_blobs: true, ..Default::default() },
    )
    .unwrap();
    assert!(drill.ok, "restore drill failed: {:?}", drill.problems);
}

#[tokio::test]
async fn export_handles_long_paths_and_inline_blobs() {
    let (ctx, _va, vb) = two_vault_setup().await;
    let tiny2 = b"inline line 1\ninline line 2 edited\n";
    let ht2 = put_blob(&ctx, &vb.id, tiny2).await;

    // --- Fix #7: Export tar.zst with >110-byte path uses POSIX PAX header & zip streams inline blobs ---
    let long_path =
        format!("deep/{}/{}/long-note.md", "segment-alpha-1234567890".repeat(3), "segment-beta-9876543210".repeat(2));
    assert!(long_path.len() > 110);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", vb.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":long_path,"base_rev":0,"hash":ht2,"size":tiny2.len(),"mtime_ms":3}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, tz) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/export?format=tar.zst", vb.id),
        Some(&ctx.token),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tar_raw = zstd::stream::decode_all(&tz[..]).unwrap();
    assert!(tar_raw.windows(long_path.len()).any(|w| w == long_path.as_bytes()), "PAX header missing full long path");
    let (st, _, zip_raw) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/export?format=zip", vb.id),
        Some(&ctx.token),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(&zip_raw[..4], b"PK\x03\x04");
    assert!(zip_raw.windows(tiny2.len()).any(|w| w == tiny2), "ZIP export missing diskless inline blob content");
}

#[tokio::test]
async fn api_tokens_are_rejected_on_account_routes() {
    let (ctx, _va, vb) = two_vault_setup().await;
    let tiny2 = b"inline line 1\ninline line 2 edited\n";
    let ht2 = put_blob(&ctx, &vb.id, tiny2).await;

    // --- Fix #3: Centralized PAT enforcement blocks PAT on all non-data routes ---
    let (st, pat_res) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/tokens",
        Some(&ctx.token),
        Some(json!({"name": "Restricted", "vault_id": vb.id, "role": "inbox", "path_prefix": "inbox/"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let pat = pat_res["token"].as_str().unwrap().to_string();
    for (method, uri, body) in [
        (Method::GET, "/v1/vaults".to_string(), None),
        (Method::GET, "/v1/auth/devices".to_string(), None),
        (Method::GET, "/v1/profile/settings".to_string(), None),
        (Method::GET, "/v1/usage".to_string(), None),
        (Method::GET, format!("/v1/vaults/{}/members", vb.id), None),
        (Method::POST, format!("/v1/vaults/{}/uploads", vb.id), Some(json!({"hash": ht2, "size": tiny2.len()}))),
        (Method::GET, format!("/v1/vaults/{}/manifest", vb.id), None),
    ] {
        let (st, _) = send_json(&ctx.app, method, &uri, Some(&pat), body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "PAT should be forbidden on {uri}");
    }
}

#[tokio::test]
async fn json_responses_are_zstd_compressed() {
    let (ctx, _va, vb) = two_vault_setup().await;
    let data = b"any content";
    let h = put_blob(&ctx, &vb.id, data).await;
    let ops: Vec<_> = (0..10)
        .map(|i| json!({"op":"put","path":format!("{i}.md"),"base_rev":0,"hash":h,"size":data.len(),"mtime_ms":1}))
        .collect();
    let uri = format!("/v1/vaults/{}/commit", vb.id);
    let (st, _) = send_json(&ctx.app, Method::POST, &uri, Some(&ctx.token), Some(json!({ "ops": ops }))).await;
    assert_eq!(st, StatusCode::OK);

    // --- Fix #4: Zstd response compression on >= 1 KiB JSON responses ---
    let (st, hdrs, comp_body) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/changes?since=0", vb.id),
        Some(&ctx.token),
        &[(ACCEPT_ENCODING.as_str(), "zstd")],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()), Some("zstd"));
    let decoded = zstd::stream::decode_all(&comp_body[..]).unwrap();
    let parsed: Value = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(parsed["vault_id"], vb.id);
}

#[tokio::test]
async fn webhook_secret_is_encrypted_at_rest() {
    let (ctx, _va, vb) = two_vault_setup().await;
    // --- Fix #8: Webhook secret is encrypted at rest (`enc2:<kid>:...`) when secret_key is set ---
    let (st, wh) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/webhooks", vb.id),
        Some(&ctx.token),
        Some(json!({"url": "https://hooks.example.com/enc"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{wh}");
    let wh_id = wh["webhook"]["id"].as_str().unwrap();
    let stored_sec: String = ctx
        .state
        .db
        .with_read_conn(|c| Ok(c.query_row("SELECT secret FROM vault_webhooks WHERE id = ?1", [wh_id], |r| r.get(0))?))
        .unwrap();
    assert!(stored_sec.starts_with("enc2:"), "webhook secret should be encrypted at rest: {stored_sec}");
}

#[tokio::test]
async fn patch_dry_run_and_stale_patch_write_no_blob() {
    let (ctx, _va, vb) = two_vault_setup().await;
    // --- Fix #9: CommitOp::Patch dry_run validates without disk writes; stale base_rev writes no stray blob ---
    let j1 = br#"{"k":1}"#.to_vec();
    let j2 = br#"{"k":2}"#.to_vec();
    let hj1 = put_blob(&ctx, &vb.id, &j1).await;
    let hj2 = sha256_hex(&j2);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", vb.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"cfg.json","base_rev":0,"hash":hj1,"size":j1.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let patch_b64 = base64::engine::general_purpose::STANDARD.encode(br#"[{"op":"replace","path":"/k","value":2}]"#);
    let (st, dry) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit?dry_run=true", vb.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"patch","path":"cfg.json","base_rev":1,"base_hash":hj1,"hash":hj2,"size":j2.len(),"mtime_ms":2,"codec":"json_patch","patch_b64":patch_b64}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{dry}");
    assert_eq!(dry["ok"], true);
    assert!(dry["missing_blobs"].as_array().unwrap().is_empty());
    assert!(!ctx.state.blobs.exists(&hj2), "dry_run must NOT write patched blob to disk");
    // Conflicting patch (stale base_rev=0) must return 409 and NOT write patched blob to disk!
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", vb.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"patch","path":"cfg.json","base_rev":0,"base_hash":hj1,"hash":hj2,"size":j2.len(),"mtime_ms":2,"codec":"json_patch","patch_b64":patch_b64}]})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(!ctx.state.blobs.exists(&hj2), "conflicting patch must NOT write stray blob to disk");
}

#[tokio::test]
async fn shared_blob_range_etag_and_password_lockout() {
    let (ctx, _va, vb) = two_vault_setup().await;
    let tiny2 = b"inline line 1\ninline line 2 edited\n";
    let ht2 = put_blob(&ctx, &vb.id, tiny2).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", vb.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"notes/tiny.md","base_rev":0,"hash":ht2,"size":tiny2.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // --- Fix #10: Shared blob Range + If-None-Match 304 + inline support + password brute-force lockout ---
    let (st, sh) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/shares", vb.id),
        Some(&ctx.token),
        Some(json!({"path": "notes/tiny.md", "password": "share-pw-ok-123"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sh}");
    let stok = sh["token"].as_str().unwrap();
    let (st, hdrs, part) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/shares/{stok}/blobs/{ht2}"),
        None,
        &[("x-share-password", "share-pw-ok-123"), (RANGE.as_str(), "bytes=0-5")],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(part, &tiny2[..6]);
    let etag = hdrs.get(ETAG).unwrap().to_str().unwrap().to_string();
    let (st, _, _) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/shares/{stok}/blobs/{ht2}"),
        None,
        &[("x-share-password", "share-pw-ok-123"), (IF_NONE_MATCH.as_str(), &etag)],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_MODIFIED);
    // Brute-force wrong share passwords -> locked out with 429!
    for _ in 0..5 {
        let (st, _, _) = send(
            &ctx.app,
            Method::GET,
            &format!("/v1/shares/{stok}"),
            None,
            &[("x-share-password", "wrong"), ("x-forwarded-for", "203.0.113.99")],
            Body::empty(),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    let (st, _, _) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/shares/{stok}"),
        None,
        &[("x-share-password", "share-pw-ok-123"), ("x-forwarded-for", "203.0.113.99")],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn admin_api_enforces_ip_allowlist() {
    let (ctx, _va, _vb) = two_vault_setup().await;
    // --- Fix #14: Admin CIDR allowlist blocks disallowed IPs and allows configured CIDR ---
    let (st, _, _) = send(
        &ctx.app,
        Method::GET,
        "/v1/admin/status",
        Some("adm-tok-123"),
        &[("x-forwarded-for", "203.0.113.1")],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = send(
        &ctx.app,
        Method::GET,
        "/v1/admin/status",
        Some("adm-tok-123"),
        &[("x-forwarded-for", "198.51.100.42")],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn backup_fails_cleanly_on_missing_blob() {
    let (ctx, va, _vb) = two_vault_setup().await;
    let whole = b"stored on disk ".repeat(40);
    let hw = put_blob(&ctx, &va.id, &whole).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", va.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"big.bin","base_rev":0,"hash":hw,"size":whole.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // --- Fix #13 & Round-2 Fix #4: Backup fails on missing blob AND leaves NO orphaned .db ---
    ctx.state.blobs.delete(&hw).unwrap();
    let bak_fail_dir = ctx._dir.path().join("bak-fail");
    let bak_fail = baper_server::backup::run_backup(
        &ctx.state.db,
        &ctx.state.blobs,
        &bak_fail_dir,
        &baper_server::backup::BackupOptions { copy_blobs: true, dry_run: false },
    );
    assert!(bak_fail.is_err(), "backup must fail when a referenced disk blob is missing");
    let leaked_dbs: Vec<_> = std::fs::read_dir(&bak_fail_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".db"))
        .collect();
    assert!(leaked_dbs.is_empty(), "incomplete backup must NOT publish an orphaned .db file: {leaked_dbs:?}");
}

async fn scoped_folder_setup() -> (Ctx, VaultInfo, &'static [u8], String, String) {
    let ctx = setup_with(|c| {
        c.inline_blob_max_bytes = 256;
        c.admin_token = Some("adm-r2-tok".into());
        c.s3_endpoint = Some("   ".into()); // Empty whitespace must disable S3 cleanly!
        c.s3_bucket = Some("b".into());
        c.s3_access_key = Some("k".into());
        c.s3_secret_key = Some("s".into());
    });
    // Fix #6: whitespace/empty S3 config does NOT produce a broken S3Config!
    assert!(ctx.state.s3.is_none());

    let v = create_vault(&ctx, "ScopeVault", false).await;
    let b_ok = b"allowed inbox file";
    let b_sib = b"sibling folder secret!";
    let b_root = b"root secret note!";
    let h_ok = put_blob(&ctx, &v.id, b_ok).await;
    let h_sib = put_blob(&ctx, &v.id, b_sib).await;
    let h_root = put_blob(&ctx, &v.id, b_root).await;

    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [
            {"op":"put","path":"inbox/ok.md","base_rev":0,"hash":h_ok,"size":b_ok.len(),"mtime_ms":1_735_171_200_000i64},
            {"op":"put","path":"inbox-private/secret.md","base_rev":0,"hash":h_sib,"size":b_sib.len(),"mtime_ms":1_735_171_200_000i64},
            {"op":"put","path":"root.md","base_rev":0,"hash":h_root,"size":b_root.len(),"mtime_ms":1_735_171_200_000i64}
        ]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    (ctx, v, b_ok, h_ok, h_sib)
}

#[tokio::test]
async fn scoped_token_does_not_match_sibling_folder() {
    let (ctx, v, b_ok, h_ok, h_sib) = scoped_folder_setup().await;
    // --- Fix #1: Viewer PAT scoped to `path_prefix = "inbox"` (NO trailing slash) ---
    let (st, pat_res) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/tokens",
        Some(&ctx.token),
        Some(json!({"name": "InboxReader", "vault_id": v.id, "role": "viewer", "path_prefix": "inbox"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let pat = pat_res["token"].as_str().unwrap().to_string();
    let pat_id = pat_res["info"]["id"].as_str().unwrap().to_string();

    // GET /manifest WITHOUT ?prefix= returns ONLY inbox/ok.md (no inbox-private/ or root.md)!
    let (st, man) = send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{}/manifest", v.id), Some(&pat), None).await;
    assert_eq!(st, StatusCode::OK, "{man}");
    let paths: Vec<&str> = man["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap()).collect();
    assert_eq!(paths, vec!["inbox/ok.md"]);

    // GET /changes WITHOUT ?prefix= returns ONLY inbox/ok.md!
    let (st, ch) =
        send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{}/changes?since=0", v.id), Some(&pat), None).await;
    assert_eq!(st, StatusCode::OK);
    let ch_paths: Vec<&str> = ch["changes"].as_array().unwrap().iter().map(|c| c["path"].as_str().unwrap()).collect();
    assert_eq!(ch_paths, vec!["inbox/ok.md"]);

    // GET /history WITHOUT ?path= returns ONLY inbox/ok.md!
    let (st, hi) = send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{}/history", v.id), Some(&pat), None).await;
    assert_eq!(st, StatusCode::OK);
    let hi_paths: Vec<&str> = hi["revisions"].as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap()).collect();
    assert_eq!(hi_paths, vec!["inbox/ok.md"]);

    // GET /export WITHOUT ?prefix= contains ONLY inbox/ok.md, plus non-zero DOS date & RFC 5987 header!
    let (st, hdrs, zip_raw) =
        send(&ctx.app, Method::GET, &format!("/v1/vaults/{}/export?format=zip", v.id), Some(&pat), &[], Body::empty())
            .await;
    assert_eq!(st, StatusCode::OK);
    assert!(zip_raw.windows(b"inbox/ok.md".len()).any(|w| w == b"inbox/ok.md"));
    assert!(!zip_raw.windows(b"inbox-private/secret.md".len()).any(|w| w == b"inbox-private/secret.md"));
    assert!(!zip_raw.windows(b"root.md".len()).any(|w| w == b"root.md"));
    // Fix #11: non-zero DOS date in ZIP Local File Header (offset 12..14) + RFC 5987 filename*!
    let dos_date = u16::from_le_bytes([zip_raw[12], zip_raw[13]]);
    assert!(dos_date > 0, "expected real DOS date in ZIP LFH, got 0");
    let cd_hdr = hdrs.get("content-disposition").unwrap().to_str().unwrap();
    assert!(cd_hdr.contains("filename*=UTF-8''"), "{cd_hdr}");

    // GET /blobs/{h_sib} is FORBIDDEN, GET /blobs/{h_ok} is OK, batch-get hides h_sib!
    let (st, _, _) =
        send(&ctx.app, Method::GET, &format!("/v1/vaults/{}/blobs/{h_sib}", v.id), Some(&pat), &[], Body::empty())
            .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, ok_data) =
        send(&ctx.app, Method::GET, &format!("/v1/vaults/{}/blobs/{h_ok}", v.id), Some(&pat), &[], Body::empty()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ok_data, b_ok);
    let (st, bg) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/blobs/batch-get", v.id),
        Some(&pat),
        Some(json!({"hashes": [h_ok, h_sib]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bg["blobs"].as_array().unwrap().len(), 1);
    assert_eq!(bg["missing"], json!([h_sib]));

    // --- Fix #9: PAT `last_used_at` is batched via `flush_last_seen` ---
    let flushed = baper_server::auth::flush_last_seen(&ctx.state.db).await.unwrap();
    assert!(flushed >= 1);
    let last_used: Option<i64> = ctx
        .state
        .db
        .with_read_conn(|c| {
            Ok(c.query_row("SELECT last_used_at FROM api_tokens WHERE id = ?1", [&pat_id], |r| r.get(0))?)
        })
        .unwrap();
    assert!(last_used.is_some());
}

#[tokio::test]
async fn quarantined_blob_heals_on_zstd_upload() {
    let (ctx, v, b_ok, h_ok, _h_sib) = scoped_folder_setup().await;
    // --- Fix #3: Quarantined inline blob heals cleanly when re-uploaded via Content-Encoding: zstd (disk path) ---
    ctx.state
        .db
        .with_conn(|c| {
            c.execute("UPDATE blob_inline SET data = X'deadbeef' WHERE hash = ?1", [&h_ok])?;
            Ok(())
        })
        .unwrap();
    let mut cur = String::new();
    let sc = baper_server::scrub::scrub_batch(&ctx.state.db, &ctx.state.blobs, &mut cur, 100, true).unwrap();
    assert_eq!(sc.corrupt, vec![h_ok.clone()]);
    let zstd_heal = zstd::bulk::compress(b_ok, 3).unwrap();
    let (st, _, _) = send(
        &ctx.app,
        Method::PUT,
        &format!("/v1/vaults/{}/blobs/{h_ok}", v.id),
        Some(&ctx.token),
        &[(CONTENT_ENCODING.as_str(), "zstd")],
        Body::from(zstd_heal),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let storage_after: String = ctx
        .state
        .db
        .with_read_conn(|c| Ok(c.query_row("SELECT storage FROM blobs WHERE hash = ?1", [&h_ok], |r| r.get(0))?))
        .unwrap();
    assert_eq!(storage_after, "file", "healing disk upload must transition storage from inline -> file");
    let (st, _, healed) =
        send(&ctx.app, Method::GET, &format!("/v1/vaults/{}/blobs/{h_ok}", v.id), Some(&ctx.token), &[], Body::empty())
            .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(healed, b_ok);
}

#[tokio::test]
async fn scrub_skips_blobs_kept_only_in_s3() {
    let (ctx, _v, _b_ok, h_ok, _h_sib) = scoped_folder_setup().await;
    // --- Fix #6: `scrub_batch` skips locally evicted blobs that are `s3_synced = 1` ---
    ctx.state.blobs.delete(&h_ok).unwrap();
    ctx.state
        .db
        .with_conn(|c| {
            c.execute("UPDATE blobs SET s3_synced = 1 WHERE hash = ?1", [&h_ok])?;
            Ok(())
        })
        .unwrap();
    let mut cur2 = String::new();
    let sc2 = baper_server::scrub::scrub_batch(&ctx.state.db, &ctx.state.blobs, &mut cur2, 100, false).unwrap();
    assert!(!sc2.missing.contains(&h_ok), "s3_synced blob must not be flagged missing: {sc2:?}");
}

#[tokio::test]
async fn admin_lockout_is_per_ip() {
    let (ctx, _v, _b_ok, _h_ok, _h_sib) = scoped_folder_setup().await;
    // --- Fix #7: Per-IP admin lockout does NOT lock out real admin on another IP ---
    for _ in 0..5 {
        let (st, _, _) = send(
            &ctx.app,
            Method::GET,
            "/v1/admin/status",
            Some("wrong"),
            &[("x-forwarded-for", "203.0.113.10")],
            Body::empty(),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    let (st, _, _) = send(
        &ctx.app,
        Method::GET,
        "/v1/admin/status",
        Some("adm-r2-tok"),
        &[("x-forwarded-for", "203.0.113.10")],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    // Real admin IP is unaffected!
    let (st, _, _) = send(
        &ctx.app,
        Method::GET,
        "/v1/admin/status",
        Some("adm-r2-tok"),
        &[("x-forwarded-for", "198.51.100.77")],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn webhook_rejects_userinfo_in_url() {
    let (ctx, v, _b_ok, _h_ok, _h_sib) = scoped_folder_setup().await;
    // --- Fix #10: Webhook rejects embedded userinfo credentials ---
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/webhooks", v.id),
        Some(&ctx.token),
        Some(json!({"url": "https://user:pass@hooks.example.com/hook"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn passkey_registration_checks_type_and_origin() {
    let (ctx, _v, _b_ok, _h_ok, _h_sib) = scoped_folder_setup().await;
    // --- Fix #2: WebAuthn registration rejects missing `type` and mismatched `origin` ---
    use p256::pkcs8::EncodePublicKey as _;
    let sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let spki =
        base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_public_key_der().unwrap().as_bytes());
    let (_, rs1) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/start",
        Some(&ctx.token),
        Some(json!({"current_password": "correct horse battery"})),
    )
    .await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/finish",
        Some(&ctx.token),
        Some(json!({
            "challenge_id": rs1["challenge_id"],
            "credential_id": "cred-notype",
            "public_key_spki": spki,
            "name": "NoType",
            "client_data_json": format!(r#"{{"challenge":"{}","origin":"https://localhost"}}"#, rs1["challenge"].as_str().unwrap())
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/finish",
        Some(&ctx.token),
        Some(json!({
            "challenge_id": rs1["challenge_id"],
            "credential_id": "cred-badorig",
            "public_key_spki": spki,
            "name": "BadOrig",
            "client_data_json": format!(r#"{{"type":"webauthn.create","challenge":"{}","origin":"https://evil.example"}}"#, rs1["challenge"].as_str().unwrap())
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

async fn scoped_tokens_setup() -> (Ctx, VaultInfo, &'static [u8], String, String, i64, String, String) {
    let ctx = setup_with(|c| {
        c.inline_blob_max_bytes = 256;
        c.rp_id = "127.0.0.1".into();
    });
    let v = create_vault(&ctx, "R3Vault", false).await;

    let d1 = b"first inbox file";
    let d2 = b"second inbox file";
    let d3 = b"nested subfolder target!";
    let d_out = b"outside secret doc";
    let h1 = put_blob(&ctx, &v.id, d1).await;
    let h2 = put_blob(&ctx, &v.id, d2).await;
    let h3 = put_blob(&ctx, &v.id, d3).await;
    let h_out = put_blob(&ctx, &v.id, d_out).await;

    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [
            {"op":"put","path":"inbox/a1.md","base_rev":0,"hash":h1,"size":d1.len(),"mtime_ms":1},
            {"op":"put","path":"inbox/a2.md","base_rev":0,"hash":h2,"size":d2.len(),"mtime_ms":2},
            {"op":"put","path":"inbox/sub/target.md","base_rev":0,"hash":h3,"size":d3.len(),"mtime_ms":3},
            {"op":"put","path":"secret/doc.md","base_rev":0,"hash":h_out,"size":d_out.len(),"mtime_ms":4}
        ]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let ts_after_v1 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    // Modify both inbox/a1.md and secret/doc.md so `restore-batch` at `ts_after_v1` has work in both folders.
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [
            {"op":"put","path":"inbox/a1.md","base_rev":1,"hash":h2,"size":d2.len(),"mtime_ms":5},
            {"op":"put","path":"secret/doc.md","base_rev":1,"hash":h1,"size":d1.len(),"mtime_ms":6}
        ]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Create a path-scoped Editor PAT (`inbox`) and a vault-wide Viewer PAT (no prefix).
    let (_, ed_pat_res) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/tokens",
        Some(&ctx.token),
        Some(json!({"name": "InboxEditor", "vault_id": v.id, "role": "editor", "path_prefix": "inbox"})),
    )
    .await;
    let ed_pat = ed_pat_res["token"].as_str().unwrap().to_string();
    let (_, vw_pat_res) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/tokens",
        Some(&ctx.token),
        Some(json!({"name": "VaultViewer", "vault_id": v.id, "role": "viewer"})),
    )
    .await;
    let vw_pat = vw_pat_res["token"].as_str().unwrap().to_string();
    (ctx, v, d1, h1, h_out, ts_after_v1, ed_pat, vw_pat)
}

#[tokio::test]
async fn scoped_token_isolation_on_activity_usage_handoff_and_chunks() {
    let (ctx, v, d1, h1, h_out, _ts_after_v1, ed_pat, vw_pat) = scoped_tokens_setup().await;
    // --- Fix #1: PAT isolation across activity, usage breakdown, handoff, snapshots, chunks ---
    let (st, act) =
        send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{}/activity", v.id), Some(&ed_pat), None).await;
    assert_eq!(st, StatusCode::OK, "{act}");
    for item in act.as_array().unwrap() {
        assert!(item["path"].as_str().unwrap().starts_with("inbox/"), "activity leaked outside prefix: {item}");
    }
    for (m, uri, body) in [
        (Method::GET, format!("/v1/vaults/{}/usage/breakdown", v.id), None),
        (Method::GET, format!("/v1/vaults/{}/handoff", v.id), None),
        (Method::GET, format!("/v1/vaults/{}/handoff/devices", v.id), None),
        (Method::PUT, format!("/v1/vaults/{}/handoff", v.id), Some(json!({"doc_path": "inbox/a1.md", "line": 1}))),
        (Method::GET, format!("/v1/vaults/{}/snapshots/index", v.id), None),
        (
            Method::PUT,
            format!("/v1/vaults/{}/snapshots/index", v.id),
            Some(json!({"seq": 1, "blob_hash": h1, "size": d1.len()})),
        ),
        (Method::GET, format!("/v1/vaults/{}/blobs/{h_out}/chunks", v.id), None),
    ] {
        let (st, _) = send_json(&ctx.app, m, &uri, Some(&ed_pat), body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "path-scoped PAT must be forbidden on {uri}");
    }
    // Read-only viewer PAT cannot mutate handoff state!
    let (st, _) = send_json(
        &ctx.app,
        Method::PUT,
        &format!("/v1/vaults/{}/handoff", v.id),
        Some(&vw_pat),
        Some(json!({"doc_path": "inbox/a1.md", "line": 1})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn scoped_changes_paginate_with_prefix() {
    let (ctx, v, _d1, _h1, _h_out, _ts_after_v1, ed_pat, _vw_pat) = scoped_tokens_setup().await;
    // --- Fix #3: GET /changes with BOTH scope_prefix="inbox" AND ?prefix=inbox/sub/&limit=1 ---
    let (st, ch) = send_json(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/changes?since=0&limit=1&prefix=inbox/sub/", v.id),
        Some(&ed_pat),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ch}");
    assert_eq!(
        ch["changes"].as_array().unwrap().len(),
        1,
        "SQL pagination must apply both prefixes before LIMIT: {ch}"
    );
    assert_eq!(ch["changes"][0]["path"], "inbox/sub/target.md");
}

#[tokio::test]
async fn scoped_batch_restore_stays_in_its_folder() {
    let (ctx, v, _d1, _h1, _h_out, ts_after_v1, ed_pat, _vw_pat) = scoped_tokens_setup().await;
    // --- Fix #7: Point-in-time `restore-batch` without `prefix` scopes cleanly to PAT `path_prefix` ---
    let (st, br) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/restore-batch", v.id),
        Some(&ed_pat),
        Some(json!({"at": ts_after_v1, "dry_run": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{br}");
    let restored_paths: Vec<&str> =
        br["restored"].as_array().unwrap().iter().map(|c| c["path"].as_str().unwrap()).collect();
    assert_eq!(restored_paths, vec!["inbox/a1.md"]);
}

#[tokio::test]
async fn inbox_validates_meta_and_stores_inline() {
    let (ctx, v, _d1, _h1, _h_out, _ts_after_v1, ed_pat, _vw_pat) = scoped_tokens_setup().await;
    // --- Fix #2: `/inbox` validates `meta` size and stores tiny notes disklessly in inline tier ---
    let huge_meta = "x".repeat(5000);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/inbox", v.id),
        Some(&ed_pat),
        Some(json!({"path": "inbox/meta-too-big.md", "content": "hi", "meta": huge_meta})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, cap) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/inbox", v.id),
        Some(&ed_pat),
        Some(json!({"path": "inbox/inline-clip.md", "content": "short inline note"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{cap}");
    let h_clip = cap["hash"].as_str().unwrap();
    assert!(
        !ctx.state.blobs.exists(h_clip),
        "tiny inbox capture should be diskless inline when inline_blob_max_bytes > 0"
    );
}

#[tokio::test]
async fn inline_upload_heals_missing_blob_file() {
    let (ctx, v, _d1, _h1, _h_out, _ts_after_v1, _ed_pat, _vw_pat) = scoped_tokens_setup().await;
    // --- Fix #4: `record_inline_blob` heals a missing/quarantined `'file'` blob into `blob_inline` ---
    let broken_bytes = b"was on disk, then lost";
    let h_broken = sha256_hex(broken_bytes);
    // Simulate a blob previously recorded as `storage = 'file'` whose disk file is now gone.
    ctx.state
        .db
        .with_conn(|c| {
            c.execute(
                "INSERT INTO blobs (hash, raw_size, stored_size, compressed, created_at, storage)
                 VALUES (?1, ?2, ?2, 0, 1, 'file')",
                rusqlite::params![&h_broken, broken_bytes.len() as i64],
            )?;
            Ok(())
        })
        .unwrap();
    let _ = put_blob(&ctx, &v.id, broken_bytes).await;
    let (st, _, healed_bytes) = send(
        &ctx.app,
        Method::GET,
        &format!("/v1/vaults/{}/blobs/{h_broken}", v.id),
        Some(&ctx.token),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(healed_bytes, broken_bytes);
}

#[tokio::test]
async fn invalid_zstd_upload_leaves_no_temp_files() {
    let (ctx, v, _d1, _h1, _h_out, _ts_after_v1, _ed_pat, _vw_pat) = scoped_tokens_setup().await;
    // --- Fix #5: Invalid `Content-Encoding: zstd` upload returns 400 and leaves zero `.zstin` temp files ---
    let bogus_hash = sha256_hex(b"never-decoded");
    let (st, _, _) = send(
        &ctx.app,
        Method::PUT,
        &format!("/v1/vaults/{}/blobs/{bogus_hash}", v.id),
        Some(&ctx.token),
        &[(CONTENT_ENCODING.as_str(), "zstd")],
        Body::from(b"not valid zstd bytes".to_vec()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let leaked_zstin: Vec<_> = std::fs::read_dir(ctx.state.blobs.root().join(".tmp"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".zstin"))
        .collect();
    assert!(leaked_zstin.is_empty(), "TempFileGuard must clean up .zstin on error: {leaked_zstin:?}");
}

#[tokio::test]
async fn passkey_rp_id_ip_rejects_lookalike_origin() {
    let (ctx, _v, _d1, _h1, _h_out, _ts_after_v1, _ed_pat, _vw_pat) = scoped_tokens_setup().await;
    // --- Fix #6: WebAuthn IP `rp_id = 127.0.0.1` rejects `evil.127.0.0.1` & burns mismatched register challenge ---
    use p256::pkcs8::EncodePublicKey as _;
    let sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let spki =
        base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_public_key_der().unwrap().as_bytes());
    let (_, rs_ip) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/start",
        Some(&ctx.token),
        Some(json!({"current_password": "correct horse battery"})),
    )
    .await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/finish",
        Some(&ctx.token),
        Some(json!({
            "challenge_id": rs_ip["challenge_id"],
            "credential_id": "cred-evil-ip",
            "public_key_spki": spki,
            "name": "EvilIP",
            "client_data_json": format!(r#"{{"type":"webauthn.create","challenge":"{}","origin":"http://evil.127.0.0.1"}}"#, rs_ip["challenge"].as_str().unwrap())
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // Mismatched challenge burns the registration challenge row!
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/finish",
        Some(&ctx.token),
        Some(json!({
            "challenge_id": rs_ip["challenge_id"],
            "credential_id": "cred-wrong-ch",
            "public_key_spki": spki,
            "name": "WrongCh",
            "client_data_json": r#"{"type":"webauthn.create","challenge":"wrong","origin":"http://127.0.0.1:8787"}"#
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // Reusing the burned registration challenge with the right challenge now fails 401!
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/finish",
        Some(&ctx.token),
        Some(json!({
            "challenge_id": rs_ip["challenge_id"],
            "credential_id": "cred-reused",
            "public_key_spki": spki,
            "name": "Reused",
            "client_data_json": format!(r#"{{"type":"webauthn.create","challenge":"{}","origin":"http://127.0.0.1:8787"}}"#, rs_ip["challenge"].as_str().unwrap())
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

fn virtual_compose_setup() -> Ctx {
    setup_with(|c| {
        c.virtual_compose = true;
    })
}

#[tokio::test]
async fn member_reads_own_wrapped_vault_key() {
    let ctx = virtual_compose_setup();
    // --- Fix #1a: Collaborator gets their own per-member `e2ee_wrapped_key` on GET /v1/vaults/{id} ---
    let collab_uid = create_user_sync(&ctx.state.db, "collab@baper.app", "correct horse battery", None).unwrap();
    let collab_dev = issue_device_sync(&ctx.state.db, &collab_uid, "Collab-PC", "linux", 3600, 7200).unwrap();
    let (st, ev_val) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/vaults",
        Some(&ctx.token),
        Some(json!({
            "name": "SharedZK",
            "e2ee": true,
            "e2ee_salt": VaultKey::generate_salt_b64(),
            "e2ee_wrapped_key": "OWNER_WRAPPED_KEY"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ev_val}");
    let ev_id = ev_val["id"].as_str().unwrap().to_string();
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{ev_id}/members"),
        Some(&ctx.token),
        Some(json!({"email": "collab@baper.app", "role": "editor", "e2ee_wrapped_key": "COLLAB_WRAPPED_KEY"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, got_v) =
        send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{ev_id}"), Some(&collab_dev.access_token), None).await;
    assert_eq!(st, StatusCode::OK, "{got_v}");
    assert_eq!(got_v["e2ee_wrapped_key"], "COLLAB_WRAPPED_KEY");
}

#[tokio::test]
async fn vault_update_rolls_back_as_a_whole() {
    let ctx = virtual_compose_setup();
    // --- Fix #1b: PATCH /v1/vaults/{id} rolls back `name`/`archived` when `e2ee_*` fails on plain vault ---
    let pv = create_vault(&ctx, "PlainOriginal", false).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::PATCH,
        &format!("/v1/vaults/{}", pv.id),
        Some(&ctx.token),
        Some(json!({"name": "ShouldRollBack", "archived": true, "e2ee_wrapped_key": "NOPE"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, pv_after) =
        send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{}", pv.id), Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pv_after["name"], "PlainOriginal");
    assert_eq!(pv_after["archived"], false);
}

#[tokio::test]
async fn purge_excluded_keeps_state_hash_exact() {
    let ctx = virtual_compose_setup();
    let pv = create_vault(&ctx, "PlainOriginal", false).await;

    // --- Fix #2: `ops::purge_excluded` keeps `vaults.state_hash` exact ---
    let keep_b = b"keep me";
    let junk_b = b"git junk";
    let h_keep = put_blob(&ctx, &pv.id, keep_b).await;
    let h_junk = put_blob(&ctx, &pv.id, junk_b).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", pv.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"notes/keep.md","base_rev":0,"hash":h_keep,"size":keep_b.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Insert a legacy excluded file directly into DB (as if synced by an older client) and update state_hash.
    ctx.state
        .db
        .with_conn(|c| {
            c.execute(
                "INSERT INTO files (vault_id, path, path_lower, rev, hash, size, mtime_ms, deleted, updated_at)
                 VALUES (?1, '.git/HEAD', '.git/head', 1, ?2, ?3, 2, 0, 2)",
                rusqlite::params![&pv.id, &h_junk, junk_b.len() as i64],
            )?;
            let sh = baper_server::state_hash::recompute_vault_state_hash(c, &pv.id)?;
            c.execute("UPDATE vaults SET state_hash = ?1 WHERE id = ?2", rusqlite::params![sh, &pv.id])?;
            Ok(())
        })
        .unwrap();
    let pr = baper_server::ops::purge_excluded(&ctx.state.db, Some(&pv.id), false).unwrap();
    assert_eq!(pr.tombstoned, 1);
    let (stored_sh, recomputed_sh): (String, String) = ctx
        .state
        .db
        .with_read_conn(|c| {
            let s: String = c.query_row("SELECT state_hash FROM vaults WHERE id = ?1", [&pv.id], |r| r.get(0))?;
            let r = baper_server::state_hash::recompute_vault_state_hash(c, &pv.id)?;
            Ok((s, r))
        })
        .unwrap();
    assert_eq!(stored_sh, recomputed_sh, "purge_excluded must update vaults.state_hash");
}

#[tokio::test]
async fn status_does_not_count_virtual_chunks_as_orphans() {
    let ctx = virtual_compose_setup();
    // --- Fix #4: `ops::run_status` does NOT miscount cross-vault BVIR chunks as orphans ---
    let va = create_vault(&ctx, "BvirOrigin", false).await;
    let vb = create_vault(&ctx, "BvirConsumer", false).await;
    let c1 = b"chunk-status-1-".repeat(100);
    let c2 = b"chunk-status-2-".repeat(100);
    let whole = [&c1[..], &c2].concat();
    let hc1 = put_blob(&ctx, &va.id, &c1).await;
    let hc2 = put_blob(&ctx, &va.id, &c2).await;
    let hw = sha256_hex(&whole);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/blobs/compose", va.id),
        Some(&ctx.token),
        Some(json!({"hash": hw, "size": whole.len(), "chunks": [{"hash": hc1, "size": c1.len()}, {"hash": hc2, "size": c2.len()}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let _ = put_blob(&ctx, &vb.id, &whole).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", vb.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"file.bin","base_rev":0,"hash":hw,"size":whole.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Delete originating vault so only `virtual_blob_chunks` protects hc1 & hc2.
    let (st, _) = send_json(&ctx.app, Method::DELETE, &format!("/v1/vaults/{}", va.id), Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    // Prune unrelated tombstoned blob `h_junk` first via GC so only live files + BVIR chunks exist.
    let _ = baper_server::gc::run_gc(&ctx.state.db, &ctx.state.blobs, 0, false).unwrap();
    let status = baper_server::ops::run_status(&ctx.state.db, &ctx.state.blobs, None).unwrap();
    assert_eq!(
        status.orphan_blobs, 0,
        "BVIR chunks referenced by live vault must NOT be counted as orphans: {status:?}"
    );
}

#[tokio::test]
async fn export_aborts_when_a_blob_is_missing() {
    let ctx = virtual_compose_setup();
    let pv = create_vault(&ctx, "PlainOriginal", false).await;
    let keep_b = b"keep me";
    let h_keep = put_blob(&ctx, &pv.id, keep_b).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", pv.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"notes/keep.md","base_rev":0,"hash":h_keep,"size":keep_b.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // --- Fix #3: Streaming export aborts with stream error when a blob is missing instead of silently omitting ---
    ctx.state.blobs.delete(&h_keep).unwrap();
    let resp_zip = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/vaults/{}/export?format=zip", pv.id))
                .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp_zip.into_body().collect().await.is_err(),
        "ZIP export must fail stream when a referenced blob is missing"
    );

    let resp_tar = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/vaults/{}/export?format=tar.zst", pv.id))
                .header(AUTHORIZATION, format!("Bearer {}", ctx.token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp_tar.into_body().collect().await.is_err(),
        "tar.zst export must fail stream when a referenced blob is missing"
    );
}

#[tokio::test]
async fn password_reset_revokes_tokens_and_pairings() {
    let ctx = virtual_compose_setup();
    let vb = create_vault(&ctx, "VaultB", false).await;

    // --- Password reset revokes active PATs and in-flight device pairings, and rejects suspended accounts ---
    let (st, pat_r) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/tokens",
        Some(&ctx.token),
        Some(json!({"name": "PreResetPAT", "vault_id": vb.id, "role": "viewer"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let pat_tok = pat_r["token"].as_str().unwrap().to_string();
    let (_, ps) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/pair/start",
        None,
        Some(json!({"requester_pubkey": "pk-reset-test", "device_name": "Tab", "platform": "ios"})),
    )
    .await;
    let p_code = ps["code"].as_str().unwrap().to_string();
    let p_id = ps["pairing_id"].as_str().unwrap().to_string();
    let (st, _) =
        send_json(&ctx.app, Method::POST, "/v1/auth/pair/approve", Some(&ctx.token), Some(json!({"code": p_code})))
            .await;
    assert_eq!(st, StatusCode::OK);

    let (reset_tok, _) =
        ctx.state.db.with_conn(|c| baper_server::security::create_reset_token_sync(c, &ctx.user_id)).unwrap();
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/password-reset/confirm",
        None,
        Some(json!({"email": "owner@baper.app", "token": reset_tok, "new_password": "new strong passphrase 2026"})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    // Pre-reset PAT is now revoked (401) and approved pairing was wiped (404)!
    let (st, _) =
        send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{}/manifest", vb.id), Some(&pat_tok), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = send_json(&ctx.app, Method::GET, &format!("/v1/auth/pair/{p_id}?code={p_code}"), None, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Suspended account cannot confirm a password reset (403).
    let (reset_tok2, _) = ctx
        .state
        .db
        .with_conn(|c| {
            c.execute("UPDATE users SET suspended_at = 1 WHERE id = ?1", [&ctx.user_id])?;
            baper_server::security::create_reset_token_sync(c, &ctx.user_id)
        })
        .unwrap();
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/password-reset/confirm",
        None,
        Some(json!({"email": "owner@baper.app", "token": reset_tok2, "new_password": "another passphrase 2026"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn secret_key_versioning_and_rekey_rotation() {
    use baper_server::security::{rekey_secrets_at_rest, SecretKeyRing};

    let k1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let k2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    // Start with NO secret key so legacy plaintext rows exist in SQLite.
    let ctx = setup_with(|_| {});
    let v = create_vault(&ctx, "RekeyVault", false).await;

    // Seed a plaintext TOTP pending secret, a plaintext active TOTP secret (for another user), and a plaintext webhook.
    let (st, wh) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/webhooks", v.id),
        Some(&ctx.token),
        Some(json!({"url": "https://hooks.example.com/plain"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let wh_id = wh["webhook"]["id"].as_str().unwrap().to_string();
    let wh_plain = wh["secret"].as_str().unwrap().to_string();

    ctx.state
        .db
        .with_conn(|c| {
            c.execute(
                "UPDATE users SET totp_secret = ?1, totp_pending_secret = ?2 WHERE id = ?3",
                rusqlite::params!["JBSWY3DPEHPK3PXP", "KRUGS4ZANFZSAYJA", &ctx.user_id],
            )?;
            Ok(())
        })
        .unwrap();

    // Dry run under k1 reports 3 rows to re-encrypt without touching DB.
    let ring1 = SecretKeyRing::from_config(Some(k1), "");
    let dry = rekey_secrets_at_rest(&ctx.state.db, &ring1, true).unwrap();
    assert_eq!(dry.totp_rekeyed, 1);
    assert_eq!(dry.totp_pending_rekeyed, 1);
    assert_eq!(dry.webhooks_rekeyed, 1);
    assert_eq!(dry.already_current, 0);
    let still_plain: String = ctx
        .state
        .db
        .with_read_conn(|c| Ok(c.query_row("SELECT secret FROM vault_webhooks WHERE id = ?1", [&wh_id], |r| r.get(0))?))
        .unwrap();
    assert_eq!(still_plain, wh_plain);

    // Apply under k1: all 3 rows become enc2:<kid1>:...
    let apply1 = rekey_secrets_at_rest(&ctx.state.db, &ring1, false).unwrap();
    assert_eq!(apply1.totp_rekeyed, 1);
    assert_eq!(apply1.totp_pending_rekeyed, 1);
    assert_eq!(apply1.webhooks_rekeyed, 1);

    // Second run under k1 is idempotent (0 rekeyed, 3 already_current).
    let idem = rekey_secrets_at_rest(&ctx.state.db, &ring1, false).unwrap();
    assert_eq!(idem.totp_rekeyed, 0);
    assert_eq!(idem.totp_pending_rekeyed, 0);
    assert_eq!(idem.webhooks_rekeyed, 0);
    assert_eq!(idem.already_current, 3);

    // Rotate to k2 with k1 in BAPER_PREVIOUS_SECRET_KEYS.
    let ring_rot = SecretKeyRing::from_config(Some(k2), k1);
    let rot = rekey_secrets_at_rest(&ctx.state.db, &ring_rot, false).unwrap();
    assert_eq!(rot.totp_rekeyed, 1);
    assert_eq!(rot.totp_pending_rekeyed, 1);
    assert_eq!(rot.webhooks_rekeyed, 1);
    assert_ne!(rot.target_kid, apply1.target_kid);

    // After removing k1, k2 alone decrypts every rotated row cleanly.
    let ring2_only = SecretKeyRing::from_config(Some(k2), "");
    let (totp_db, pend_db): (String, String) = ctx
        .state
        .db
        .with_read_conn(|c| {
            Ok(c.query_row("SELECT totp_secret, totp_pending_secret FROM users WHERE id = ?1", [&ctx.user_id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?)
        })
        .unwrap();
    let wh_db: String = ctx
        .state
        .db
        .with_read_conn(|c| Ok(c.query_row("SELECT secret FROM vault_webhooks WHERE id = ?1", [&wh_id], |r| r.get(0))?))
        .unwrap();
    assert!(totp_db.starts_with(&format!("enc2:{}:", rot.target_kid)));
    assert!(pend_db.starts_with(&format!("enc2:{}:", rot.target_kid)));
    assert!(wh_db.starts_with(&format!("enc2:{}:", rot.target_kid)));
    assert_eq!(ring2_only.decrypt(&totp_db).unwrap(), "JBSWY3DPEHPK3PXP");
    assert_eq!(ring2_only.decrypt(&pend_db).unwrap(), "KRUGS4ZANFZSAYJA");
    assert_eq!(ring2_only.decrypt(&wh_db).unwrap(), wh_plain);
}

fn admin_virtual_setup() -> Ctx {
    setup_with(|c| {
        c.admin_token = Some("super-secret-admin-token-12345".into());
        c.virtual_compose = true;
        c.inline_blob_max_bytes = 256;
    })
}

#[tokio::test]
async fn suspending_a_user_revokes_all_credentials() {
    let ctx = admin_virtual_setup();
    // 1. AdminAuth + centralized credential revocation on suspend (revokes devices, PATs, and pairings).
    let v = create_vault(&ctx, "MatrixVault", false).await;

    // Issue a PAT and an in-flight pairing before suspending.
    let (st, pat_res) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/tokens",
        Some(&ctx.token),
        Some(json!({"name": "SuspendPat", "vault_id": v.id, "role": "editor"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let pat_tok = pat_res["token"].as_str().unwrap().to_string();

    let (st, pr) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/pair/start",
        None,
        Some(json!({"requester_pubkey": "pk-suspend-test", "device_name": "Phone", "platform": "ios"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let p_id = pr["pairing_id"].as_str().unwrap().to_string();
    let p_code = pr["code"].as_str().unwrap().to_string();
    let (st, _) =
        send_json(&ctx.app, Method::POST, "/v1/auth/pair/approve", Some(&ctx.token), Some(json!({"code": p_code})))
            .await;
    assert_eq!(st, StatusCode::OK);

    // AdminAuth rejects wrong/missing token.
    let (st, _) = send_json(&ctx.app, Method::GET, "/v1/admin/status", Some("wrong-token"), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Suspend via Admin API -> must revoke device, PAT, AND pairing atomically.
    let (st, _) = send_json(
        &ctx.app,
        Method::PATCH,
        &format!("/v1/admin/users/{}", ctx.user_id),
        Some("super-secret-admin-token-12345"),
        Some(json!({"suspended": true})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Unsuspend -> old PAT and pairing must STILL be dead (not resurrected!).
    let (st, _) = send_json(
        &ctx.app,
        Method::PATCH,
        &format!("/v1/admin/users/{}", ctx.user_id),
        Some("super-secret-admin-token-12345"),
        Some(json!({"suspended": false})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) =
        send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{}/manifest", v.id), Some(&pat_tok), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "PAT must stay revoked after suspend+unsuspend");
    let (st, _) = send_json(&ctx.app, Method::GET, &format!("/v1/auth/pair/{p_id}?code={p_code}"), None, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "pairing must be wiped on suspend");
}

#[tokio::test]
async fn other_users_cannot_reach_a_vault() {
    let ctx = admin_virtual_setup();
    let v = create_vault(&ctx, "MatrixVault", false).await;

    // 2. Cross-user IDOR matrix: User B cannot touch User A's vault on any endpoint.
    let bob_id =
        baper_server::auth::create_user_sync(&ctx.state.db, "bob-idor@baper.app", "bob password 123", None).unwrap();
    let bob_dev = baper_server::auth::issue_device_sync(&ctx.state.db, &bob_id, "BobPC", "linux", 3600, 7200).unwrap();
    for (m, uri, body) in [
        (Method::GET, format!("/v1/vaults/{}", v.id), None),
        (Method::GET, format!("/v1/vaults/{}/manifest", v.id), None),
        (Method::GET, format!("/v1/vaults/{}/changes?since=0", v.id), None),
        (Method::GET, format!("/v1/vaults/{}/export?format=zip", v.id), None),
        (Method::GET, format!("/v1/vaults/{}/webhooks", v.id), None),
        (Method::GET, format!("/v1/vaults/{}/shares", v.id), None),
        (Method::POST, format!("/v1/vaults/{}/inbox", v.id), Some(json!({"path": "inbox/x.md", "content": "hi"}))),
        (Method::DELETE, format!("/v1/vaults/{}", v.id), None),
    ] {
        let (st, _) = send_json(&ctx.app, m, &uri, Some(&bob_dev.access_token), body).await;
        assert!(
            matches!(st, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
            "cross-user IDOR expected 403/404 on {uri}, got {st}"
        );
    }
}

#[tokio::test]
async fn materialize_virtual_rewrites_virtual_and_inline_blobs() {
    let ctx = admin_virtual_setup();
    let v = create_vault(&ctx, "MatrixVault", false).await;

    // 3. `blobs materialize-virtual` rewrites both BVIR virtual blobs AND SQLite inline blobs to plain zstd.
    let fresh_owner =
        baper_server::auth::issue_device_sync(&ctx.state.db, &ctx.user_id, "Owner2", "linux", 3600, 7200).unwrap();
    let c1 = vec![b'A'; 4096];
    let c2 = vec![b'B'; 4096];
    let hc1 = sha256_hex(&c1);
    let hc2 = sha256_hex(&c2);
    for (h, bytes) in [(&hc1, &c1), (&hc2, &c2)] {
        let (st, _, b) = send(
            &ctx.app,
            Method::PUT,
            &format!("/v1/vaults/{}/blobs/{h}", v.id),
            Some(&fresh_owner.access_token),
            &[],
            Body::from(bytes.clone()),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    }
    let mut composed = Vec::with_capacity(8192);
    composed.extend_from_slice(&c1);
    composed.extend_from_slice(&c2);
    let h_vir = sha256_hex(&composed);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/blobs/compose", v.id),
        Some(&fresh_owner.access_token),
        Some(json!({
            "hash": h_vir,
            "size": composed.len(),
            "chunks": [
                {"hash": hc1, "size": c1.len()},
                {"hash": hc2, "size": c2.len()}
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Also create a tiny inline micro-blob via /inbox.
    let (st, inb) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/inbox", v.id),
        Some(&fresh_owner.access_token),
        Some(json!({"path": "inbox/tiny.md", "content": "tiny inline content"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inb}");
    let h_inline = inb["hash"].as_str().unwrap().to_string();

    let dry = baper_server::ops::materialize_virtual_blobs(&ctx.state.db, &ctx.state.blobs, None, false).unwrap();
    assert_eq!(dry.virtual_blobs, 1);
    assert_eq!(dry.inline_blobs, 1);
    assert_eq!(dry.materialized_virtual, 0);
    assert_eq!(dry.materialized_inline, 0);

    let applied = baper_server::ops::materialize_virtual_blobs(&ctx.state.db, &ctx.state.blobs, None, true).unwrap();
    assert_eq!(applied.materialized_virtual, 1);
    assert_eq!(applied.materialized_inline, 1);
    assert!(applied.failed.is_empty());

    // After apply: both files exist on disk as non-virtual zstd and download cleanly with exact bytes.
    assert!(!baper_server::blobs::blob_file_is_virtual(&ctx.state.blobs.blob_path(&h_vir).unwrap()).unwrap());
    assert!(ctx.state.blobs.exists(&h_inline));
    assert_eq!(ctx.state.blobs.get_bytes(&h_vir).await.unwrap(), composed);
    assert_eq!(ctx.state.blobs.get_bytes(&h_inline).await.unwrap(), b"tiny inline content\n");
}

#[tokio::test]
async fn wal_checkpoint_truncates() {
    let ctx = admin_virtual_setup();
    // 4. WAL checkpoint truncate succeeds cleanly.
    let (busy, _, _) = ctx.state.db.checkpoint_truncate().unwrap();
    assert_eq!(busy, 0);
}

#[tokio::test]
async fn old_database_upgrades_to_latest_schema() {
    let _ctx = admin_virtual_setup();
    // 5. Schema migration upgrade test: pre-nextgen DB (001..009) upgrades cleanly to 011 and passes `doctor`.
    let up_dir = tempfile::tempdir().unwrap();
    let up_db_path = up_dir.path().join("baper.db");
    {
        let raw = rusqlite::Connection::open(&up_db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at INTEGER NOT NULL);",
        )
        .unwrap();
        for (ver, sql) in [
            ("001_initial", include_str!("../../migrations/001_initial.sql")),
            ("002_platform", include_str!("../../migrations/002_platform.sql")),
            ("003_vault_blobs_uploads", include_str!("../../migrations/003_vault_blobs_uploads.sql")),
            ("004_account_security", include_str!("../../migrations/004_account_security.sql")),
            ("005_live_bytes", include_str!("../../migrations/005_live_bytes.sql")),
            ("006_blob_chunks", include_str!("../../migrations/006_blob_chunks.sql")),
            ("007_idempotency_keys", include_str!("../../migrations/007_idempotency_keys.sql")),
            ("008_indexes", include_str!("../../migrations/008_indexes.sql")),
            ("009_vault_blobs_committed", include_str!("../../migrations/009_vault_blobs_committed.sql")),
        ] {
            raw.execute_batch(sql).unwrap();
            raw.execute("INSERT INTO schema_migrations (version, applied_at) VALUES (?1, 1)", [ver]).unwrap();
        }
        raw.execute(
            "INSERT INTO users (id, email, password_hash, created_at, updated_at) VALUES ('u1', 'old@baper.app', 'h', 1, 1)",
            [],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO vaults (id, user_id, name, created_at, updated_at) VALUES ('v1', 'u1', 'OldVault', 1, 1)",
            [],
        )
        .unwrap();
    }
    let upgraded_db = baper_server::db::Db::open(&up_db_path).unwrap();
    let upgraded_blobs = baper_server::blobs::BlobStore::open(&up_dir.path().join("blobs"), 1024 * 1024, 3).unwrap();
    let doc = baper_server::ops::run_doctor(&upgraded_db, &upgraded_blobs, None).unwrap();
    assert!(doc.ok, "doctor failed after 009->011 upgrade: {doc:?}");
    assert_eq!(doc.foreign_key_violations, 0);
    assert!(doc.migrations.iter().any(|m| m == "011_hardening_fixes"));
}

#[tokio::test]
async fn encrypted_vault_rejects_patch_and_client_state_hash_matches() {
    let ctx = admin_virtual_setup();
    let v = create_vault(&ctx, "MatrixVault", false).await;
    let fresh_owner =
        baper_server::auth::issue_device_sync(&ctx.state.db, &ctx.user_id, "Owner2", "linux", 3600, 7200).unwrap();
    let content = b"tiny inline content\n";
    let h_inline = put_blob(&ctx, &v.id, content).await;
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", v.id),
        Some(&ctx.token),
        Some(json!({"ops": [{"op":"put","path":"inbox/tiny.md","base_rev":0,"hash":h_inline,"size":content.len(),"mtime_ms":1}]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 6. E2EE vaults reject server-side `CommitOp::Patch` upfront with 400 Bad Request, and
    //    `baper_sync_proto::state_hash` matches the server's rolling XOR root.
    let e2ee_v = send_json(
        &ctx.app,
        Method::POST,
        "/v1/vaults",
        Some(&fresh_owner.access_token),
        Some(json!({"name": "E2eeNoPatch", "e2ee": true, "e2ee_salt": VaultKey::generate_salt_b64()})),
    )
    .await;
    assert_eq!(e2ee_v.0, StatusCode::CREATED);
    let e2ee_vid = e2ee_v.1["id"].as_str().unwrap();
    let (st, err) = send_json(
        &ctx.app,
        Method::POST,
        &format!("/v1/vaults/{e2ee_vid}/commit"),
        Some(&fresh_owner.access_token),
        Some(json!({"ops": [{
            "op": "patch", "path": "enc-path", "base_rev": 1,
            "base_hash": h_inline, "hash": h_inline, "size": 10, "mtime_ms": 1,
            "codec": "json_patch", "patch_b64": "W10="
        }]})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    assert!(err["error"].as_str().unwrap().contains("E2EE"));

    let mut client_root = baper_sync_proto::state_hash::EMPTY_ROOT;
    baper_sync_proto::state_hash::apply_transition(&mut client_root, "inbox/tiny.md", None, Some((1, &h_inline)));
    let server_root =
        ctx.state.db.with_read_conn(|c| baper_server::state_hash::recompute_vault_state_hash(c, &v.id)).unwrap();
    assert_eq!(baper_sync_proto::state_hash::encode_root(&client_root), server_root);
}
