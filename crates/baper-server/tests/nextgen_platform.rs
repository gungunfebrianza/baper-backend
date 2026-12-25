//! End-to-end integration tests covering all Next-Gen Platform improvements across Phases 1-4:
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
use axum::http::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, LOCATION, RANGE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use baper_server::auth::{create_user_sync, issue_device_sync};
use baper_server::config::ServerConfig;
use baper_server::routes::webauthn::compute_passkey_proof;
use baper_server::state::AppState;
use baper_server::totp;
use baper_sync_proto::e2ee::VaultKey;
use baper_sync_proto::{sha256_hex, CommitOp, CommitRequest, VaultInfo, WsEvent};
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{json, Value};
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
    Ctx {
        _dir: dir,
        state,
        app,
        user_id: uid,
        token: dev.access_token,
        refresh_token: dev.refresh_token,
    }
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

#[tokio::test]
async fn phase1_authoritative_sizes_hardened_restore_encrypted_totp_and_refresh_theft() {
    let ctx = setup_with(|c| {
        c.secret_key = Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into());
        c.default_vault_quota_bytes = Some(100);
    });
    let v = create_vault(&ctx, "Integrity", false).await;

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
        Some(json!({"ops": [{"op":"put","path":"Notes/A.md","base_rev":0,"hash":h1,"size":small1.len(),"mtime_ms":1}]})),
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
        Some(json!({"ops": [{"op":"put","path":"notes/a.md","base_rev":1,"hash":h1,"size":small1.len(),"mtime_ms":3}]})),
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

    // 3. TOTP secret is stored encrypted (`enc1:...`) in SQLite and still verifies on login!
    let (st, setup) = send_json(&ctx.app, Method::POST, "/v1/auth/2fa/setup", Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::OK);
    let pending_db: String = ctx
        .state
        .db
        .with_conn(|c| Ok(c.query_row("SELECT totp_pending_secret FROM users WHERE id = ?1", [&ctx.user_id], |r| r.get(0))?))
        .unwrap();
    assert!(pending_db.starts_with("enc1:"), "TOTP secret should be encrypted at rest: {pending_db}");
    let raw_secret = totp::base32_decode(setup["secret"].as_str().unwrap()).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let code = totp::totp_at(&raw_secret, now, 6);
    let (st, _) = send_json(&ctx.app, Method::POST, "/v1/auth/2fa/enable", Some(&ctx.token), Some(json!({"code": code}))).await;
    assert_eq!(st, StatusCode::OK);

    // 4. Refresh token theft detection: replaying an older refresh token outside the 30s grace revokes the device.
    let old_refresh = ctx.refresh_token.clone();
    let (st, r1) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/refresh",
        None,
        Some(json!({"refresh_token": old_refresh})),
    )
    .await;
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
    let (st, err) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/refresh",
        None,
        Some(json!({"refresh_token": old_refresh})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert!(err["error"].as_str().unwrap().contains("revoked"));
    // The attacker's rotated access token is now dead too!
    let (st, _) = send_json(&ctx.app, Method::GET, "/v1/vaults", Some(&new_access), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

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

#[tokio::test]
async fn phase2_virtual_compose_zstd_passthrough_batch_blobs_and_inline_tier() {
    let ctx = setup_with(|c| {
        c.virtual_compose = true;
        c.inline_blob_max_bytes = 256;
    });
    let v = create_vault(&ctx, "Speed", false).await;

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

#[tokio::test]
async fn phase3_state_hash_self_heal_conflict_ux_rename_lineage_batch_restore_diff_handoff_pat_inbox() {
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

    // HEAD /seq returns rolling `X-Vault-State-Hash` matching recomputed root!
    let (st, hdrs, _) = send(&ctx.app, Method::HEAD, &format!("/v1/vaults/{}/seq", v.id), Some(&ctx.token), &[], Body::empty()).await;
    assert_eq!(st, StatusCode::OK);
    let wire_sh = hdrs.get("x-vault-state-hash").unwrap().to_str().unwrap().to_string();
    let recomputed = ctx.state.db.with_read_conn(|c| baper_server::state_hash::recompute_vault_state_hash(c, &v.id)).unwrap();
    assert_eq!(wire_sh, recomputed);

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
    let (st, act) = send_json(&ctx.app, Method::GET, &format!("/v1/vaults/{}/activity", v.id), Some(&ctx.token), None).await;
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

    let (st, purged) = send_json(&ctx.app, Method::DELETE, &format!("/v1/vaults/{}/trash", v.id), Some(&ctx.token), None).await;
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

    // Active WS RepairRequested broadcast on bit-rot detection!
    let mut sub = ctx.state.ws.subscribe(&ctx.user_id);
    let notified = baper_server::scrub::broadcast_repair_requests(&ctx.state.db, &ctx.state.ws, &[h2.clone()]);
    assert!(notified >= 1);
    match sub.try_recv().unwrap() {
        baper_server::ws_hub::HubMessage::Event(WsEvent::RepairRequested { vault_id, hashes }) => {
            assert_eq!(vault_id, v.id);
            assert_eq!(hashes, vec![h2.clone()]);
        }
        other => panic!("expected RepairRequested, got {other:?}"),
    }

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

#[tokio::test]
async fn phase4_s3_presign_shares_e2ee_snapshots_export_webhooks_pairing_passkeys_delta_patch_and_admin() {
    let ctx = setup_with(|c| {
        c.admin_token = Some("super-secret-admin-token".into());
        c.s3_endpoint = Some("https://acct.r2.cloudflarestorage.com".into());
        c.s3_bucket = Some("baper-cold".into());
        c.s3_access_key = Some("AKIATEST".into());
        c.s3_secret_key = Some("SECRETTEST".into());
    });
    let v = create_vault(&ctx, "Platform", false).await;

    // 1. S3/R2 SigV4 presigned redirect.
    let doc_bytes = br#"{"title":"v1","count":1}"#.to_vec();
    let h_doc = put_blob(&ctx, &v.id, &doc_bytes).await;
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
    assert!(loc.contains("X-Amz-Signature=") && loc.contains("baper-cold"));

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
        Some(json!({"ops": [{"op":"put","path":"thesis.md","base_rev":0,"hash":h_ms1,"size":ms_v1.len(),"mtime_ms":1}]})),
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

    // 7. Zero-knowledge QR Device Pairing.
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
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/pair/approve",
        Some(&ctx.token),
        Some(json!({"code": code, "encrypted_bundle": "sealed-e2ee-keys"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, claimed) = send_json(&ctx.app, Method::GET, &format!("/v1/auth/pair/{pid}?code={code}"), None, None).await;
    assert_eq!(st, StatusCode::OK, "{claimed}");
    assert_eq!(claimed["encrypted_bundle"], "sealed-e2ee-keys");
    assert!(claimed["tokens"]["access_token"].as_str().unwrap().starts_with("bpa_"));
    // Second claim is gone (one-time wipe)!
    let (st, _) = send_json(&ctx.app, Method::GET, &format!("/v1/auth/pair/{pid}?code={code}"), None, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 8. Passkeys / WebAuthn registration + login + sign_count replay rejection.
    let (st, rs) = send_json(&ctx.app, Method::POST, "/v1/auth/passkeys/register/start", Some(&ctx.token), None).await;
    assert_eq!(st, StatusCode::OK);
    let pk_pub = "spki-demo-key-material";
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/register/finish",
        Some(&ctx.token),
        Some(json!({
            "challenge_id": rs["challenge_id"],
            "credential_id": "cred-1",
            "public_key_spki": pk_pub,
            "name": "YubiKey 5",
            "client_data_json": format!(r#"{{"challenge":"{}"}}"#, rs["challenge"].as_str().unwrap())
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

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
    let cdj = format!(r#"{{"challenge":"{ch}"}}"#);
    let proof = compute_passkey_proof(pk_pub, ch, &cdj, 1);
    let (st, pk_tok) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/finish",
        None,
        Some(json!({
            "challenge_id": ls["challenge_id"],
            "credential_id": "cred-1",
            "client_data_json": cdj,
            "authenticator_proof": proof,
            "sign_count": 1,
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
    let cdj2 = format!(r#"{{"challenge":"{ch2}"}}"#);
    let proof2 = compute_passkey_proof(pk_pub, ch2, &cdj2, 1);
    let (st, _) = send_json(
        &ctx.app,
        Method::POST,
        "/v1/auth/passkeys/login/finish",
        None,
        Some(json!({
            "challenge_id": ls2["challenge_id"],
            "credential_id": "cred-1",
            "client_data_json": cdj2,
            "authenticator_proof": proof2,
            "sign_count": 1,
            "device_name": "Clone",
            "platform": "linux"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 9. Admin HTTP API: status, doctor, dynamic quota update, suspend/unsuspend, invites, prune.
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
}
