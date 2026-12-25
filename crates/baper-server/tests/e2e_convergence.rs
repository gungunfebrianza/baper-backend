//! End-to-end two-device convergence, shared-vault ACL, invite registration,
//! password rotation, handoff, snapshot, quota, and HEAD seq/ETag tests.

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, ETAG, IF_NONE_MATCH};
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use baper_server::auth::{create_invite_sync, create_user_sync, issue_device_sync};
use baper_server::config::ServerConfig;
use baper_server::state::AppState;
use baper_sync_proto::e2ee::VaultKey;
use baper_sync_proto::merge::merge_baper_state_json;
use baper_sync_proto::{
    sha256_hex, AddMemberRequest, AuthTokensResponse, ChangePasswordRequest, ChangesResponse, CommitOp, CommitRequest,
    CommitResponse, CreateVaultRequest, HandoffState, PutSnapshotRequest, RegisterInviteRequest, SnapshotInfo,
    UpdateHandoffRequest, VaultInfo, VaultMemberInfo, VaultRole,
};
use http_body_util::BodyExt;
use tower::ServiceExt;

async fn send_json<T: serde::de::DeserializeOwned>(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> (StatusCode, T) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(tok) = token {
        b = b.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = if let Some(json) = body {
        b.header(CONTENT_TYPE, "application/json").body(Body::from(serde_json::to_vec(&json).unwrap())).unwrap()
    } else {
        b.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("failed decoding {status} {uri}: {e} body={}", String::from_utf8_lossy(&bytes)));
    (status, parsed)
}

async fn upload_blob(app: &Router, token: &str, vault_id: &str, data: &[u8]) -> String {
    let h = sha256_hex(data);
    let req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/vaults/{vault_id}/blobs/{h}"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(data.to_vec()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    h
}

#[tokio::test]
async fn two_devices_converge_with_rename_json_merge_and_head_seq() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
    let state = AppState::open(cfg).unwrap();
    let uid = create_user_sync(&state.db, "owner@baper.app", "strongpass123", None).unwrap();
    let mac = issue_device_sync(&state.db, &uid, "MacBook", "macos", 3600, 7200).unwrap();
    let win = issue_device_sync(&state.db, &uid, "Win-PC", "windows", 3600, 7200).unwrap();
    let app = baper_server::build_router(state);

    let (st, vault): (_, VaultInfo) = send_json(
        &app,
        Method::POST,
        "/v1/vaults",
        Some(&mac.access_token),
        Some(
            serde_json::to_value(CreateVaultRequest {
                name: "Multi-OS".into(),
                e2ee: false,
                e2ee_salt: None,
                e2ee_check: None,
                e2ee_wrapped_key: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Mac uploads note + bookmarks and commits
    let note_v1 = b"# Plan\n- step 1\n";
    let bm_mac = br#"[{"path":"plan.md","line":1}]"#;
    let h_note = upload_blob(&app, &mac.access_token, &vault.id, note_v1).await;
    let h_bm_mac = upload_blob(&app, &mac.access_token, &vault.id, bm_mac).await;

    let (st, c1): (_, CommitResponse) = send_json(
        &app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", vault.id),
        Some(&mac.access_token),
        Some(
            serde_json::to_value(CommitRequest {
                ops: vec![
                    CommitOp::Put {
                        path: "plan.md".into(),
                        base_rev: 0,
                        hash: h_note.clone(),
                        size: note_v1.len() as i64,
                        mtime_ms: 100,
                        meta: None,
                    },
                    CommitOp::Put {
                        path: ".baper/state/bookmarks.json".into(),
                        base_rev: 0,
                        hash: h_bm_mac.clone(),
                        size: bm_mac.len() as i64,
                        mtime_ms: 100,
                        meta: None,
                    },
                ],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(c1.latest_seq, 2);

    // HEAD /seq returns ETag + X-Vault-Seq, and 304 when matching
    let head_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri(format!("/v1/vaults/{}/seq", vault.id))
                .header(AUTHORIZATION, format!("Bearer {}", win.access_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(head_resp.headers().get("x-vault-seq").unwrap(), "2");
    let etag = head_resp.headers().get(ETAG).unwrap().to_str().unwrap().to_string();

    let head_304 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri(format!("/v1/vaults/{}/seq", vault.id))
                .header(AUTHORIZATION, format!("Bearer {}", win.access_token))
                .header(IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head_304.status(), StatusCode::NOT_MODIFIED);

    // Windows edits bookmarks offline with stale base_rev=0 -> gets 409, pulls, merges JSON, commits rev 2
    let bm_win = br#"[{"path":"other.md","line":9}]"#;
    let h_bm_win = upload_blob(&app, &win.access_token, &vault.id, bm_win).await;
    let stale_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vaults/{}/commit", vault.id))
                .header(AUTHORIZATION, format!("Bearer {}", win.access_token))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&CommitRequest {
                        ops: vec![CommitOp::Put {
                            path: ".baper/state/bookmarks.json".into(),
                            base_rev: 0,
                            hash: h_bm_win,
                            size: bm_win.len() as i64,
                            mtime_ms: 200,
                            meta: None,
                        }],
                    })
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);

    let merged = merge_baper_state_json(".baper/state/bookmarks.json", bm_win, bm_mac).unwrap();
    let h_merged = upload_blob(&app, &win.access_token, &vault.id, &merged).await;
    let (st, c2): (_, CommitResponse) = send_json(
        &app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", vault.id),
        Some(&win.access_token),
        Some(
            serde_json::to_value(CommitRequest {
                ops: vec![
                    CommitOp::Put {
                        path: ".baper/state/bookmarks.json".into(),
                        base_rev: 1,
                        hash: h_merged,
                        size: merged.len() as i64,
                        mtime_ms: 250,
                        meta: None,
                    },
                    // Windows also atomically renames plan.md -> roadmap.md using existing blob hash!
                    CommitOp::Rename {
                        from_path: "plan.md".into(),
                        from_base_rev: 1,
                        to_path: "roadmap.md".into(),
                        to_base_rev: 0,
                        hash: h_note,
                        size: note_v1.len() as i64,
                        mtime_ms: 250,
                        meta: None,
                    },
                ],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(c2.latest_seq, 5);

    // Mac pulls delta since seq 2 and sees merged bookmarks + rename (delete plan.md + put roadmap.md)
    let (_, delta): (_, ChangesResponse) = send_json(
        &app,
        Method::GET,
        &format!("/v1/vaults/{}/changes?since=2", vault.id),
        Some(&mac.access_token),
        None,
    )
    .await;
    assert_eq!(delta.changes.len(), 3);
    assert!(delta.changes.iter().any(|c| c.path == "plan.md" && c.deleted));
    assert!(delta.changes.iter().any(|c| c.path == "roadmap.md" && !c.deleted));
}

#[tokio::test]
async fn invite_register_password_change_shared_acls_handoff_and_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
    let state = AppState::open(cfg).unwrap();
    let owner_id = create_user_sync(&state.db, "alice@baper.app", "alicepass123", Some(1024 * 1024)).unwrap();
    let alice = issue_device_sync(&state.db, &owner_id, "Alice-Mac", "macos", 3600, 7200).unwrap();
    let (invite_tok, _) = create_invite_sync(&state.db, Some("bob@baper.app"), None, 24, Some("cli")).unwrap();
    let app = baper_server::build_router(state);

    // Bob registers using invite token
    let (st, bob): (_, AuthTokensResponse) = send_json(
        &app,
        Method::POST,
        "/v1/auth/register",
        None,
        Some(
            serde_json::to_value(RegisterInviteRequest {
                invite_token: invite_tok,
                email: "bob@baper.app".into(),
                password: "bobpassword1".into(),
                device_name: "Bob-Linux".into(),
                platform: "linux".into(),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Bob rotates password
    let pw_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/auth/password")
                .header(AUTHORIZATION, format!("Bearer {}", bob.access_token))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&ChangePasswordRequest {
                        current_password: "bobpassword1".into(),
                        new_password: "bobnewpass99".into(),
                    })
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pw_resp.status(), StatusCode::NO_CONTENT);

    // Alice creates vault and invites Bob as Viewer
    let (_, vault): (_, VaultInfo) = send_json(
        &app,
        Method::POST,
        "/v1/vaults",
        Some(&alice.access_token),
        Some(
            serde_json::to_value(CreateVaultRequest {
                name: "Lab Paper".into(),
                e2ee: false,
                e2ee_salt: None,
                e2ee_check: None,
                e2ee_wrapped_key: None,
            })
            .unwrap(),
        ),
    )
    .await;

    let (st, mem): (_, VaultMemberInfo) = send_json(
        &app,
        Method::POST,
        &format!("/v1/vaults/{}/members", vault.id),
        Some(&alice.access_token),
        Some(
            serde_json::to_value(AddMemberRequest {
                email: "bob@baper.app".into(),
                role: VaultRole::Viewer,
                e2ee_wrapped_key: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(mem.role, VaultRole::Viewer);

    // Bob sees the shared vault in GET /v1/vaults with role=viewer
    let (_, bob_vaults): (_, Vec<VaultInfo>) =
        send_json(&app, Method::GET, "/v1/vaults", Some(&bob.access_token), None).await;
    assert_eq!(bob_vaults.len(), 1);
    assert_eq!(bob_vaults[0].role, VaultRole::Viewer);

    // Bob (Viewer) is forbidden from uploading blobs
    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/v1/vaults/{}/blobs/{}", vault.id, sha256_hex(b"hi")))
                .header(AUTHORIZATION, format!("Bearer {}", bob.access_token))
                .body(Body::from("hi"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Alice publishes handoff + index snapshot
    let (st, ho): (_, HandoffState) = send_json(
        &app,
        Method::PUT,
        &format!("/v1/vaults/{}/handoff", vault.id),
        Some(&alice.access_token),
        Some(
            serde_json::to_value(UpdateHandoffRequest {
                doc_path: "paper.md".into(),
                line: 42,
                col: 5,
                scroll_top: 800,
                basket_paths: vec!["refs.md".into()],
                payload: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ho.line, 42);

    let snap_bytes = b"{\"index\":true}";
    let snap_hash = upload_blob(&app, &alice.access_token, &vault.id, snap_bytes).await;
    let (st, snap): (_, SnapshotInfo) = send_json(
        &app,
        Method::PUT,
        &format!("/v1/vaults/{}/snapshots/index", vault.id),
        Some(&alice.access_token),
        Some(
            serde_json::to_value(PutSnapshotRequest {
                seq: 0,
                model_id: "".into(),
                blob_hash: snap_hash,
                size: snap_bytes.len() as i64,
                encrypted: false,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(snap.kind, "index");

    // E2EE v2 vault key check roundtrip
    let salt = VaultKey::generate_salt_b64();
    let vk = VaultKey::derive_with_params("vault-secret-pass", &salt, 1024, 1, 1).unwrap();
    let ct = vk.encrypt_blob(b"confidential", b"p").unwrap();
    assert_eq!(vk.decrypt_blob(&ct, b"p").unwrap(), b"confidential");
}
