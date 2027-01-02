//! Regression tests for defects recorded in `EXTERNALITIES.md`. One test per behaviour, so a
//! failure names the defect that came back.

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use baper_server::auth::{create_user_sync, issue_device_sync};
use baper_server::config::ServerConfig;
use baper_server::state::AppState;
use baper_server::ws_hub::HubMessage;
use baper_sync_proto::sha256_hex;
use http_body_util::BodyExt;
use rusqlite::params;
use serde_json::{json, Value};
use std::collections::HashSet;
use tower::ServiceExt;

const EMAIL: &str = "owner@baper.app";
const PASSWORD: &str = "correct horse battery";

struct Ctx {
    dir: tempfile::TempDir,
    state: AppState,
    app: Router,
    user_id: String,
    device_id: String,
    token: String,
}

fn setup_with(f: impl FnOnce(&mut ServerConfig)) -> Ctx {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
    f(&mut cfg);
    let state = AppState::open(cfg).unwrap();
    let user_id = create_user_sync(&state.db, EMAIL, PASSWORD, None).unwrap();
    let dev = issue_device_sync(&state.db, &user_id, "Laptop", "linux", 3600, 7200).unwrap();
    let app = baper_server::build_router(state.clone());
    Ctx { dir, state, app, user_id, device_id: dev.device_id, token: dev.access_token }
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: &str,
    json: bool,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder().method(method).uri(uri).header(AUTHORIZATION, format!("Bearer {token}"));
    if json {
        req = req.header(CONTENT_TYPE, "application/json");
    }
    let resp = app.clone().oneshot(req.body(Body::from(body)).unwrap()).await.unwrap();
    let status = resp.status();
    (status, resp.into_body().collect().await.unwrap().to_bytes().to_vec())
}

async fn get(app: &Router, uri: &str, token: &str) -> (StatusCode, Value) {
    let (st, b) = send(app, Method::GET, uri, token, false, Vec::new()).await;
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn post(app: &Router, uri: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let (st, b) = send(app, Method::POST, uri, token, true, body.to_string().into_bytes()).await;
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn create_vault(ctx: &Ctx) -> String {
    let (st, v) = post(&ctx.app, "/v1/vaults", &ctx.token, json!({"name": "V", "e2ee": false})).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    v["id"].as_str().unwrap().to_string()
}

async fn put_blob(ctx: &Ctx, vid: &str, data: &[u8]) -> (StatusCode, String) {
    let hash = sha256_hex(data);
    let uri = format!("/v1/vaults/{vid}/blobs/{hash}");
    let (st, _) = send(&ctx.app, Method::PUT, &uri, &ctx.token, false, data.to_vec()).await;
    (st, hash)
}

async fn commit(ctx: &Ctx, vid: &str, path: &str, base_rev: i64, hash: &str, size: usize) {
    let body =
        json!({"ops": [{"op": "put", "path": path, "base_rev": base_rev, "hash": hash, "size": size, "mtime_ms": 1}]});
    let (st, v) = post(&ctx.app, &format!("/v1/vaults/{vid}/commit"), &ctx.token, body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
}

async fn add_file(ctx: &Ctx, vid: &str, path: &str, data: &[u8]) -> String {
    let (st, hash) = put_blob(ctx, vid, data).await;
    assert_eq!(st, StatusCode::OK);
    commit(ctx, vid, path, 0, &hash, data.len()).await;
    hash
}

/// EXT-001: the diff table was allocated before the size guard; this request aborted the process.
#[tokio::test]
async fn diff_of_newline_heavy_files_falls_back_instead_of_aborting() {
    let ctx = setup_with(|_| {});
    let vid = create_vault(&ctx).await;
    const LINES: usize = 1024 * 1024;
    let old = vec![b'\n'; LINES];
    let mut new = vec![b'\n'; LINES - 2];
    new.extend_from_slice(b"x\n");
    add_file(&ctx, &vid, "a.md", &old).await;
    let (_, h2) = put_blob(&ctx, &vid, &new).await;
    commit(&ctx, &vid, "a.md", 1, &h2, new.len()).await;

    let (st, d) = get(&ctx.app, &format!("/v1/vaults/{vid}/diff?path=a.md&from_rev=1&to_rev=2"), &ctx.token).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(d["removed_lines"], LINES);
    assert_eq!(d["added_lines"], LINES - 1);
}

/// EXT-002: SQL prefix filters ignored ASCII case, so a token for `Notes` could read `notes/`.
#[tokio::test]
async fn path_scoped_token_does_not_see_case_variant_folder() {
    let ctx = setup_with(|_| {});
    let vid = create_vault(&ctx).await;
    let allowed = add_file(&ctx, &vid, "Notes/a.md", b"allowed").await;
    let secret = add_file(&ctx, &vid, "notes/secret.md", b"secret").await;
    // A sibling folder sharing the prefix's characters must stay out as well.
    add_file(&ctx, &vid, "Notes2/secret.md", b"sibling").await;

    let body = json!({"name": "t", "vault_id": vid, "role": "viewer", "path_prefix": "Notes"});
    let (st, t) = post(&ctx.app, "/v1/auth/tokens", &ctx.token, body).await;
    assert_eq!(st, StatusCode::CREATED, "{t}");
    let pat = t["token"].as_str().unwrap();

    for ep in ["manifest", "manifest?include_deleted=true", "changes", "changes?prefix=Notes/", "history", "activity"] {
        let (st, v) = get(&ctx.app, &format!("/v1/vaults/{vid}/{ep}"), pat).await;
        assert_eq!(st, StatusCode::OK, "{ep}: {v}");
        assert!(!v.to_string().contains("secret.md"), "{ep} leaks: {v}");
        assert!(v.to_string().contains("Notes/a.md"), "{ep} hides the allowed file: {v}");
    }
    let blob = |h: &str| format!("/v1/vaults/{vid}/blobs/{h}");
    assert_eq!(send(&ctx.app, Method::GET, &blob(&allowed), pat, false, vec![]).await.0, StatusCode::OK);
    assert_ne!(send(&ctx.app, Method::GET, &blob(&secret), pat, false, vec![]).await.0, StatusCode::OK);
}

/// Prefix characters that are `LIKE` wildcards or multi-byte must match literally.
#[tokio::test]
async fn path_scoped_token_matches_special_characters_literally() {
    let ctx = setup_with(|_| {});
    let vid = create_vault(&ctx).await;
    add_file(&ctx, &vid, "a_b%é/in.md", b"in").await;
    add_file(&ctx, &vid, "aXbYé/out.md", b"out").await;
    let body = json!({"name": "t", "vault_id": vid, "role": "viewer", "path_prefix": "a_b%é"});
    let (_, t) = post(&ctx.app, "/v1/auth/tokens", &ctx.token, body).await;
    let (_, m) = get(&ctx.app, &format!("/v1/vaults/{vid}/manifest"), t["token"].as_str().unwrap()).await;
    let paths: Vec<_> = m["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap()).collect();
    assert_eq!(paths, ["a_b%é/in.md"]);
}

/// EXT-003: chunks of a committed file counted as pending uploads for as long as the file lived.
#[tokio::test]
async fn chunks_of_committed_files_leave_the_pending_quota() {
    for virtual_compose in [true, false] {
        let ctx = setup_with(|c| {
            c.max_pending_blob_bytes = 64;
            c.virtual_compose = virtual_compose;
        });
        let vid = create_vault(&ctx).await;
        let (a, b) = ([b'a'; 24], [b'b'; 24]);
        let (_, ha) = put_blob(&ctx, &vid, &a).await;
        let (_, hb) = put_blob(&ctx, &vid, &b).await;
        // Uncommitted chunks still count: 48 + 24 > 64.
        assert_eq!(put_blob(&ctx, &vid, &[b'c'; 24]).await.0, StatusCode::INSUFFICIENT_STORAGE);

        let whole = [a, b].concat();
        let h = sha256_hex(&whole);
        let chunks = json!([{"hash": ha, "size": 24}, {"hash": hb, "size": 24}]);
        let body = json!({"hash": h, "size": 48, "chunks": chunks});
        let (st, v) = post(&ctx.app, &format!("/v1/vaults/{vid}/blobs/compose"), &ctx.token, body).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        // Composing alone must not free the budget, or unlimited data could be parked.
        assert_eq!(put_blob(&ctx, &vid, &[b'c'; 24]).await.0, StatusCode::INSUFFICIENT_STORAGE);

        commit(&ctx, &vid, "big.bin", 0, &h, 48).await;
        let (_, u) = get(&ctx.app, &format!("/v1/vaults/{vid}/usage/breakdown"), &ctx.token).await;
        assert_eq!(u["pending_bytes"], 0, "virtual={virtual_compose}: {u}");
        assert_eq!(put_blob(&ctx, &vid, &[b'c'; 24]).await.0, StatusCode::OK, "virtual={virtual_compose}");
    }
}

fn add_passkey(ctx: &Ctx) {
    let uid = ctx.user_id.clone();
    ctx.state
        .db
        .with_conn(|c| {
            c.execute(
                "INSERT INTO webauthn_credentials
                   (id, user_id, credential_id, public_key_spki, algorithm, sign_count, name, created_at)
                 VALUES ('p', ?1, 'cred', 'k', 'ES256', 0, 'Key', 1)",
                [&uid],
            )?;
            c.execute(
                "INSERT INTO webauthn_challenges (id, user_id, kind, challenge, expires_at, created_at)
                 VALUES ('c', ?1, 'register', 'x', 99999999999, 1)",
                [&uid],
            )?;
            Ok(())
        })
        .unwrap();
}

fn count(ctx: &Ctx, sql: &str) -> i64 {
    ctx.state.db.with_read_conn(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
}

/// Unused password reset token issued before the change.
fn add_reset_token(ctx: &Ctx) {
    let uid = ctx.user_id.clone();
    ctx.state
        .db
        .with_conn(|c| {
            c.execute(
                "INSERT INTO password_resets (token_hash, user_id, expires_at, created_at) VALUES ('h', ?1, 99999999999, 1)",
                params![uid],
            )?;
            Ok(())
        })
        .unwrap();
}

/// EXT-004: changing the password left every other device signed in.
#[tokio::test]
async fn password_change_signs_out_other_devices_only() {
    let ctx = setup_with(|_| {});
    let other = issue_device_sync(&ctx.state.db, &ctx.user_id, "Old phone", "android", 3600, 7200).unwrap();
    let body = json!({"name": "ci", "role": "viewer"});
    let (st, t) = post(&ctx.app, "/v1/auth/tokens", &ctx.token, body).await;
    assert_eq!(st, StatusCode::CREATED, "{t}");
    let (st, pairing) = post(
        &ctx.app,
        "/v1/auth/pair/start",
        "",
        json!({"requester_pubkey": "pk", "device_name": "Tablet", "platform": "ios"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{pairing}");
    let (st, _) = post(&ctx.app, "/v1/auth/pair/approve", &ctx.token, json!({"code": pairing["code"]})).await;
    assert_eq!(st, StatusCode::OK);
    add_reset_token(&ctx);
    let mut sub = ctx.state.ws.subscribe(&ctx.user_id);

    let wrong = json!({"current_password": "nope nope nope", "new_password": "another long password"});
    assert_eq!(post(&ctx.app, "/v1/auth/password", &ctx.token, wrong).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(get(&ctx.app, "/v1/auth/me", &other.access_token).await.0, StatusCode::OK);

    let body = json!({"current_password": PASSWORD, "new_password": "another long password"});
    assert_eq!(post(&ctx.app, "/v1/auth/password", &ctx.token, body).await.0, StatusCode::NO_CONTENT);

    assert_eq!(get(&ctx.app, "/v1/auth/me", &ctx.token).await.0, StatusCode::OK, "current device stays signed in");
    assert_eq!(get(&ctx.app, "/v1/auth/me", &other.access_token).await.0, StatusCode::UNAUTHORIZED);
    let refresh = json!({"refresh_token": other.refresh_token});
    assert_eq!(post(&ctx.app, "/v1/auth/refresh", "", refresh).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM device_pairings"), 0, "an approved pairing would sign back in");
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM password_resets"), 0, "older reset tokens must die");
    // API tokens are separate integrations and keep working.
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL"), 1);

    let mut closed = HashSet::new();
    while let Ok(msg) = sub.try_recv() {
        if let HubMessage::Disconnect { device_id, .. } = msg {
            closed.insert(device_id.expect("must not close every socket of the user"));
        }
    }
    assert_eq!(closed, HashSet::from([other.device_id]));
    assert!(!closed.contains(&ctx.device_id));
}

/// EXT-004: a hijacked session could add a passkey without knowing the password.
#[tokio::test]
async fn adding_a_passkey_requires_the_current_password() {
    let ctx = setup_with(|_| {});
    let uri = "/v1/auth/passkeys/register/start";
    for body in [json!({}), json!({"current_password": "nope nope nope"})] {
        let (st, v) = post(&ctx.app, uri, &ctx.token, body).await;
        assert!(st.is_client_error(), "{st} {v}");
    }
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM webauthn_challenges"), 0);
    let (st, v) = post(&ctx.app, uri, &ctx.token, json!({"current_password": PASSWORD})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // Wrong guesses count toward the account lockout, as they do for a password change.
    let mut last = StatusCode::OK;
    for _ in 0..20 {
        last = post(&ctx.app, uri, &ctx.token, json!({"current_password": "nope nope nope"})).await.0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

/// Create a share link and return its public URI.
async fn add_share(ctx: &Ctx) -> String {
    let vid = create_vault(ctx).await;
    add_file(ctx, &vid, "a.md", b"shared").await;
    let (st, v) = post(&ctx.app, &format!("/v1/vaults/{vid}/shares"), &ctx.token, json!({"path": "a.md"})).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let uri = format!("/v1/shares/{}", v["token"].as_str().unwrap());
    assert_eq!(get(&ctx.app, &uri, "").await.0, StatusCode::OK);
    uri
}

/// EXT-004: a passkey planted by an intruder survived the owner's password reset.
#[tokio::test]
async fn password_reset_removes_passkeys_and_share_links() {
    let ctx = setup_with(|_| {});
    add_passkey(&ctx);
    let share = add_share(&ctx).await;
    let uid = ctx.user_id.clone();
    ctx.state
        .db
        .with_conn(|c| {
            let (token, _) = baper_server::security::create_reset_token_sync(c, &uid)?;
            baper_server::security::confirm_reset_sync(c, EMAIL, &token, "newhash")
        })
        .unwrap();
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM webauthn_credentials"), 0);
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM webauthn_challenges"), 0);
    assert_eq!(get(&ctx.app, &share, "").await.0, StatusCode::NOT_FOUND);
}

/// EXT-004: `user passwd` is an operator reset, so it signs out everything, as a reset does.
#[tokio::test]
async fn cli_passwd_signs_out_all_devices_and_removes_passkeys_and_share_links() {
    let ctx = setup_with(|_| {});
    add_passkey(&ctx);
    let share = add_share(&ctx).await;
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_baper-backend"))
        .env("BAPER_DATA_DIR", ctx.dir.path())
        .args(["user", "passwd", EMAIL, "--password", "another long password"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(get(&ctx.app, "/v1/auth/me", &ctx.token).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM webauthn_credentials"), 0);
    assert_eq!(get(&ctx.app, &share, "").await.0, StatusCode::NOT_FOUND);
}

/// EXT-004: creating a long-lived credential left no trace for the account owner.
#[tokio::test]
async fn credential_changes_record_security_events() {
    let ctx = setup_with(|_| {});
    let (st, t) = post(&ctx.app, "/v1/auth/tokens", &ctx.token, json!({"name": "ci", "role": "viewer"})).await;
    assert_eq!(st, StatusCode::CREATED, "{t}");
    use base64::Engine as _;
    use p256::pkcs8::EncodePublicKey as _;
    let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let spki = key.verifying_key().to_public_key_der().unwrap();
    let (_, start) =
        post(&ctx.app, "/v1/auth/passkeys/register/start", &ctx.token, json!({"current_password": PASSWORD})).await;
    let client_data =
        json!({"type": "webauthn.create", "challenge": start["challenge"], "origin": "https://localhost"}).to_string();
    let finish = json!({
        "challenge_id": start["challenge_id"],
        "credential_id": "cred",
        "public_key_spki": base64::engine::general_purpose::STANDARD.encode(spki.as_bytes()),
        "algorithm": "ES256",
        "name": "Key",
        "client_data_json": client_data,
    });
    let (st, key) = post(&ctx.app, "/v1/auth/passkeys/register/finish", &ctx.token, finish).await;
    assert_eq!(st, StatusCode::CREATED, "{key}");
    let uri = format!("/v1/auth/passkeys/{}", key["id"].as_str().unwrap());
    let (st, _) = send(&ctx.app, Method::DELETE, &uri, &ctx.token, false, vec![]).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, ev) = get(&ctx.app, "/v1/auth/security-events", &ctx.token).await;
    let kinds: Vec<_> = ev.as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["passkey_removed", "passkey_added", "api_token_created"]);
}

/// EXT-005: migration 010 left `state_hash` empty, and the next commit folded into an empty root.
#[tokio::test]
async fn state_hash_is_rebuilt_on_first_start_after_upgrade() {
    let ctx = setup_with(|_| {});
    let vid = create_vault(&ctx).await;
    add_file(&ctx, &vid, "a.md", b"one").await;
    ctx.state.db.with_conn(|c| Ok(c.execute("UPDATE vaults SET state_hash = ''", [])?)).unwrap();

    let state = AppState::open((*ctx.state.config).clone()).unwrap();
    let hashes = || {
        state
            .db
            .with_read_conn(|c| {
                let stored: String =
                    c.query_row("SELECT state_hash FROM vaults WHERE id = ?1", [&vid], |r| r.get(0))?;
                Ok((stored, baper_server::state_hash::recompute_vault_state_hash(c, &vid)?))
            })
            .unwrap()
    };
    let (stored, actual) = hashes();
    assert_eq!(stored, actual, "after reopening");
    add_file(&ctx, &vid, "b.md", b"two").await;
    let (stored, actual) = hashes();
    assert_eq!(stored, actual, "after the next commit");
}

/// EXT-006: opening a share used up its last view, so the file it listed could not be downloaded.
#[tokio::test]
async fn limited_share_allows_downloading_what_its_last_view_listed() {
    for max_views in [1, 2] {
        let ctx = setup_with(|_| {});
        let vid = create_vault(&ctx).await;
        let hash = add_file(&ctx, &vid, "a.md", b"shared").await;
        let body = json!({"path": "a.md", "max_views": max_views});
        let (st, v) = post(&ctx.app, &format!("/v1/vaults/{vid}/shares"), &ctx.token, body).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        let uri = format!("/v1/shares/{}", v["token"].as_str().unwrap());
        for _ in 0..max_views {
            assert_eq!(get(&ctx.app, &uri, "").await.0, StatusCode::OK);
            let (st, data) = send(&ctx.app, Method::GET, &format!("{uri}/blobs/{hash}"), "", false, vec![]).await;
            assert_eq!((st, data.as_slice()), (StatusCode::OK, &b"shared"[..]), "max_views={max_views}");
        }
        assert_eq!(get(&ctx.app, &uri, "").await.0, StatusCode::NOT_FOUND, "views are used up");
        // Expiry still ends downloads.
        ctx.state.db.with_conn(|c| Ok(c.execute("UPDATE vault_shares SET expires_at = 1", [])?)).unwrap();
        let (st, _) = send(&ctx.app, Method::GET, &format!("{uri}/blobs/{hash}"), "", false, vec![]).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
}

/// EXT-007: `"quota_bytes": null` answered 204 and changed nothing.
#[tokio::test]
async fn admin_can_set_keep_and_clear_a_user_quota() {
    let ctx = setup_with(|c| c.admin_token = Some("adm-token-for-tests".into()));
    let uri = format!("/v1/admin/users/{}", ctx.user_id);
    let steps = [
        (json!({"quota_bytes": 1000}), Some(1000)),
        (json!({"suspended": false}), Some(1000)),
        (json!({"quota_bytes": null}), None),
    ];
    for (body, expected) in steps {
        let bytes = body.to_string().into_bytes();
        let (st, _) = send(&ctx.app, Method::PATCH, &uri, "adm-token-for-tests", true, bytes).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let quota: Option<i64> = ctx
            .state
            .db
            .with_read_conn(|c| Ok(c.query_row("SELECT quota_bytes FROM users", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(quota, expected, "{body}");
    }
}

/// EXT-034: a failed sign-in must not tell whether the account exists or is suspended.
#[tokio::test]
async fn failed_login_does_not_reveal_account_state() {
    let ctx = setup_with(|_| {});
    create_user_sync(&ctx.state.db, "suspended@baper.app", PASSWORD, None).unwrap();
    ctx.state
        .db
        .with_conn(|c| Ok(c.execute("UPDATE users SET suspended_at = 1 WHERE email = 'suspended@baper.app'", [])?))
        .unwrap();
    let mut seen = Vec::new();
    for email in [EMAIL, "nobody@baper.app", "suspended@baper.app"] {
        let mut fastest = std::time::Duration::MAX;
        for _ in 0..3 {
            let body = json!({"email": email, "password": "wrong password", "device_name": "d", "platform": "p"});
            let start = std::time::Instant::now();
            let (st, v) = post(&ctx.app, "/v1/auth/login", "", body).await;
            fastest = fastest.min(start.elapsed());
            assert_eq!((st, &v["error"]), (StatusCode::UNAUTHORIZED, &json!("invalid email or password")), "{email}");
        }
        seen.push(fastest);
    }
    // Every case must pay for a password hash; skipping it is orders of magnitude faster.
    assert!(seen[1] * 4 > seen[0] && seen[2] * 4 > seen[0], "{seen:?}");
    // The owner of a suspended account still learns why sign-in fails.
    let body = json!({"email": "suspended@baper.app", "password": PASSWORD, "device_name": "d", "platform": "p"});
    assert_eq!(post(&ctx.app, "/v1/auth/login", "", body).await.0, StatusCode::FORBIDDEN);
}

/// EXT-037: a database error while resolving an item was reported as a skipped path.
#[tokio::test]
async fn batch_restore_skips_missing_revisions_but_fails_on_internal_errors() {
    let ctx = setup_with(|_| {});
    let vid = create_vault(&ctx).await;
    add_file(&ctx, &vid, "a.md", b"one").await;
    let uri = format!("/v1/vaults/{vid}/restore-batch");
    let (st, v) = post(&ctx.app, &uri, &ctx.token, json!({"items": [{"path": "a.md", "rev": 99}]})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["skipped"], json!(["a.md"]));

    ctx.state.db.with_conn(|c| Ok(c.execute("UPDATE revisions SET size = 'broken'", [])?)).unwrap();
    let (st, v) = post(&ctx.app, &uri, &ctx.token, json!({"items": [{"path": "a.md", "rev": 1}]})).await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
}

fn cli(data_dir: &std::path::Path, env: &[(&str, &str)], args: &[&str], stdin: &str) -> std::process::Output {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_baper-backend"))
        .env("BAPER_DATA_DIR", data_dir)
        .envs(env.iter().copied())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that rejects its arguments may exit before reading.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().unwrap()
}

/// EXT-015: a mistyped number was ignored, and the default stayed active without a trace.
#[test]
fn invalid_environment_values_stop_startup_and_name_every_variable() {
    let dir = tempfile::tempdir().unwrap();
    let env = [("BAPER_RETENTION_DAYS", "30d"), ("BAPER_VIRTUAL_COMPOSE", "maybe"), ("BAPER_MAX_WS_TOTAL", "")];
    let out = cli(dir.path(), &env, &["user", "list"], "");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("BAPER_RETENTION_DAYS") && stderr.contains("BAPER_VIRTUAL_COMPOSE"), "{stderr}");
    // Compose passes unset variables as empty strings: those keep the default.
    assert!(!stderr.contains("BAPER_MAX_WS_TOTAL"), "{stderr}");
}

/// EXT-041: `--password` shows the password in the process list, so it can come from stdin.
#[test]
fn cli_reads_passwords_from_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let out = cli(dir.path(), &[], &["user", "add", EMAIL], "first long password\n");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = cli(dir.path(), &[], &["user", "passwd", EMAIL], "second long password\r\n");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let cfg = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
    let hash: String = AppState::open(cfg)
        .unwrap()
        .db
        .with_read_conn(|c| Ok(c.query_row("SELECT password_hash FROM users", [], |r| r.get(0))?))
        .unwrap();
    assert!(baper_server::auth::verify_password("second long password", &hash));
    assert!(!cli(dir.path(), &[], &["user", "passwd", EMAIL], "").status.success(), "no password given");
}

/// EXT-041: storing second factors in plain text was silent.
#[test]
fn startup_warns_when_secrets_are_stored_unencrypted() {
    let dir = tempfile::tempdir().unwrap();
    // The unusable address makes `serve` exit after its startup checks.
    let bind = ("BAPER_BIND", "not-an-address");
    let warned = |env: &[(&str, &str)]| {
        let out = cli(dir.path(), env, &["serve"], "");
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stdout).contains("secret_key is not set")
    };
    assert!(warned(&[bind]));
    assert!(!warned(&[bind, ("BAPER_SECRET_KEY", "a passphrase for this test")]));
}

/// EXT-029: readiness only looked for the folders, so a volume without space or write access
/// passed. A folder in the place of the test file makes the write fail on every platform.
#[tokio::test]
async fn readiness_fails_when_blob_storage_cannot_be_written() {
    for broken in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
        let app = baper_server::build_router(AppState::open(cfg).unwrap());
        if broken {
            std::fs::create_dir(dir.path().join("blobs/.tmp/.write-probe")).unwrap();
            std::fs::write(dir.path().join("blobs/.tmp/.write-probe/x"), b"").unwrap();
        }
        let req = Request::builder().uri("/readyz").body(Body::empty()).unwrap();
        let status = app.oneshot(req).await.unwrap().status();
        assert_eq!(status, if broken { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::OK });
    }
}

#[cfg(unix)]
#[test]
fn read_only_blob_folder_is_not_writable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let store = baper_server::blobs::BlobStore::open(dir.path(), 1024, 3).unwrap();
    let tmp = dir.path().join(".tmp");
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o555)).unwrap();
    // Root ignores permissions: nothing to check then.
    if std::fs::write(tmp.join("x"), b"").is_err() {
        assert!(!store.is_writable());
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
}
