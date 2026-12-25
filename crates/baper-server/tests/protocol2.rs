//! Protocol 2 server behaviour: recreate-after-delete, tombstone restore, vault-scoped
//! blobs, server-side sync rules, E2EE path limits, raw blob storage, resumable uploads.

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use baper_server::auth::{create_user_sync, issue_device_sync};
use baper_server::config::ServerConfig;
use baper_server::gc::run_gc;
use baper_server::state::AppState;
use baper_sync_proto::{sha256_hex, CommitOp, CommitRequest, CommitResponse, CreateVaultRequest, VaultInfo};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

struct Ctx {
    _dir: tempfile::TempDir,
    state: AppState,
    app: Router,
    token: String,
}

fn setup_with(cfg: impl FnOnce(&mut ServerConfig)) -> Ctx {
    let dir = tempfile::tempdir().unwrap();
    let mut c = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
    cfg(&mut c);
    let state = AppState::open(c).unwrap();
    let uid = create_user_sync(&state.db, "p2@baper.app", "strongpass123", None).unwrap();
    let dev = issue_device_sync(&state.db, &uid, "Dev", "linux", 3600, 7200).unwrap();
    let app = baper_server::build_router(state.clone());
    Ctx { _dir: dir, state, app, token: dev.access_token }
}

fn setup() -> Ctx {
    setup_with(|_| {})
}

async fn call(
    ctx: &Ctx,
    method: Method,
    uri: &str,
    headers: &[(&str, String)],
    body: Body,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut b = Request::builder().method(method).uri(uri).header(AUTHORIZATION, format!("Bearer {}", ctx.token));
    for (k, v) in headers {
        b = b.header(*k, v);
    }
    let resp = ctx.app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, headers, bytes)
}

async fn call_json(ctx: &Ctx, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let (headers, body) = match body {
        Some(v) => (vec![(CONTENT_TYPE.as_str(), "application/json".to_string())], Body::from(v.to_string())),
        None => (vec![], Body::empty()),
    };
    let (st, _, bytes) = call(ctx, method, uri, &headers, body).await;
    let v = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) };
    (st, v)
}

async fn create_vault(ctx: &Ctx, name: &str, e2ee: bool) -> String {
    let req = CreateVaultRequest {
        name: name.into(),
        e2ee,
        e2ee_salt: e2ee.then(|| "c2FsdHNhbHRzYWx0c2FsdA".to_string()),
        e2ee_check: None,
        e2ee_wrapped_key: None,
    };
    let (st, v) = call_json(ctx, Method::POST, "/v1/vaults", Some(serde_json::to_value(req).unwrap())).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    serde_json::from_value::<VaultInfo>(v).unwrap().id
}

async fn upload(ctx: &Ctx, vault: &str, data: &[u8]) -> (StatusCode, Value) {
    let h = sha256_hex(data);
    let (st, _, bytes) =
        call(ctx, Method::PUT, &format!("/v1/vaults/{vault}/blobs/{h}"), &[], Body::from(data.to_vec())).await;
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn commit(ctx: &Ctx, vault: &str, ops: Vec<CommitOp>) -> (StatusCode, Value) {
    call_json(
        ctx,
        Method::POST,
        &format!("/v1/vaults/{vault}/commit"),
        Some(serde_json::to_value(CommitRequest { ops }).unwrap()),
    )
    .await
}

fn put(path: &str, base_rev: i64, data: &[u8]) -> CommitOp {
    CommitOp::Put {
        path: path.into(),
        base_rev,
        hash: sha256_hex(data),
        size: data.len() as i64,
        mtime_ms: 1,
        meta: None,
    }
}

fn rename(from: &str, from_rev: i64, to: &str, to_rev: i64, data: &[u8]) -> CommitOp {
    CommitOp::Rename {
        from_path: from.into(),
        from_base_rev: from_rev,
        to_path: to.into(),
        to_base_rev: to_rev,
        hash: sha256_hex(data),
        size: data.len() as i64,
        mtime_ms: 1,
        meta: None,
    }
}

fn del(path: &str, base_rev: i64) -> CommitOp {
    CommitOp::Delete { path: path.into(), base_rev }
}

fn committed(v: Value) -> CommitResponse {
    serde_json::from_value(v).unwrap()
}

async fn manifest_entry(ctx: &Ctx, vault: &str, path: &str) -> Option<Value> {
    let (_, v) = call_json(ctx, Method::GET, &format!("/v1/vaults/{vault}/manifest?include_deleted=true"), None).await;
    v["files"].as_array().unwrap().iter().find(|f| f["path"] == path).cloned()
}

#[tokio::test]
async fn a2_recreate_after_delete_and_rename_back() {
    let ctx = setup();
    let v = create_vault(&ctx, "A2", false).await;
    let d1 = b"first";
    let d2 = b"second";
    upload(&ctx, &v, d1).await;
    upload(&ctx, &v, d2).await;

    let (st, _) = commit(&ctx, &v, vec![put("a.md", 0, d1)]).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = commit(&ctx, &v, vec![del("a.md", 1)]).await;
    assert_eq!(st, StatusCode::OK);

    // Recreate from base_rev 0 (client never saw the file): accepted, rev = tombstone + 1.
    let (st, body) = commit(&ctx, &v, vec![put("a.md", 0, d2)]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(committed(body).committed[0].rev, 3);

    // Recreate from the tombstone rev.
    let (st, _) = commit(&ctx, &v, vec![del("a.md", 3)]).await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = commit(&ctx, &v, vec![put("a.md", 4, d1)]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(committed(body).committed[0].rev, 5);

    // A live file still requires the exact rev, and a tombstone rejects other stale revs.
    let (st, _) = commit(&ctx, &v, vec![put("a.md", 0, d2)]).await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = commit(&ctx, &v, vec![del("a.md", 5)]).await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = commit(&ctx, &v, vec![put("a.md", 2, d2)]).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["conflicts"][0]["current_rev"], 6);
    assert_eq!(body["conflicts"][0]["current_deleted"], true);

    // Rename A -> B -> A: the second rename targets A's tombstone.
    let (st, _) = commit(&ctx, &v, vec![put("x.md", 0, d1)]).await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = commit(&ctx, &v, vec![rename("x.md", 1, "y.md", 0, d1)]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = commit(&ctx, &v, vec![rename("y.md", 1, "x.md", 0, d1)]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let c = committed(body);
    assert!(c.committed.iter().any(|f| f.path == "x.md" && f.rev == 3 && !f.deleted));
    assert!(c.committed.iter().any(|f| f.path == "y.md" && f.deleted));
    // ...and back again using the tombstone rev as base.
    let (st, body) = commit(&ctx, &v, vec![rename("x.md", 3, "y.md", 2, d1)]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let entry = manifest_entry(&ctx, &v, "y.md").await.unwrap();
    assert_eq!(entry["rev"], 3);
    assert_eq!(entry["deleted"], false);
}

#[tokio::test]
async fn a3_restore_tombstone_brings_back_last_content() {
    let ctx = setup();
    let v = create_vault(&ctx, "A3", false).await;
    let v1 = b"version one";
    let v2 = b"version two";
    upload(&ctx, &v, v1).await;
    upload(&ctx, &v, v2).await;
    commit(&ctx, &v, vec![put("doc.md", 0, v1)]).await;
    commit(&ctx, &v, vec![put("doc.md", 1, v2)]).await;
    let (st, _) = commit(&ctx, &v, vec![del("doc.md", 2)]).await;
    assert_eq!(st, StatusCode::OK);

    let (st, body) =
        call_json(&ctx, Method::POST, &format!("/v1/vaults/{v}/restore"), Some(json!({"path": "doc.md", "rev": 3})))
            .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["rev"], 4);
    assert_eq!(body["deleted"], false);
    let entry = manifest_entry(&ctx, &v, "doc.md").await.unwrap();
    assert_eq!(entry["hash"], sha256_hex(v2));
    assert_eq!(entry["deleted"], false);

    // A tombstone with no earlier content (delete of a never-existing path) -> 400.
    let (st, _) = commit(&ctx, &v, vec![del("ghost.md", 0)]).await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) =
        call_json(&ctx, Method::POST, &format!("/v1/vaults/{v}/restore"), Some(json!({"path": "ghost.md", "rev": 1})))
            .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn b1_blobs_are_vault_scoped_and_gc_keeps_referenced_storage() {
    let ctx = setup();
    let va = create_vault(&ctx, "VA", false).await;
    let vb = create_vault(&ctx, "VB", false).await;
    let data = b"shared secret content";
    let h = sha256_hex(data);

    let (st, up) = upload(&ctx, &va, data).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(up["deduplicated"], false);
    let (st, _) = commit(&ctx, &va, vec![put("s.md", 0, data)]).await;
    assert_eq!(st, StatusCode::OK);

    // Vault B cannot see the blob by hash alone.
    let (_, miss) =
        call_json(&ctx, Method::POST, &format!("/v1/vaults/{vb}/blobs/missing"), Some(json!({"hashes": [h]}))).await;
    assert_eq!(miss["missing"], json!([h]));
    let (st, _, _) = call(&ctx, Method::GET, &format!("/v1/vaults/{vb}/blobs/{h}"), &[], Body::empty()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, body) = commit(&ctx, &vb, vec![put("steal.md", 0, data)]).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    let (st, body) = call_json(
        &ctx,
        Method::PUT,
        &format!("/v1/vaults/{vb}/snapshots/index"),
        Some(json!({"seq": 0, "blob_hash": h, "size": data.len()})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    // A forged upload does not grant visibility.
    let (st, _, _) =
        call(&ctx, Method::PUT, &format!("/v1/vaults/{vb}/blobs/{h}"), &[], Body::from("not the content")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (_, miss) =
        call_json(&ctx, Method::POST, &format!("/v1/vaults/{vb}/blobs/missing"), Some(json!({"hashes": [h]}))).await;
    assert_eq!(miss["missing"], json!([h]));

    // Uploading the real bytes records visibility; storage is deduplicated.
    let (st, up) = upload(&ctx, &vb, data).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(up["deduplicated"], true);
    let (_, miss) =
        call_json(&ctx, Method::POST, &format!("/v1/vaults/{vb}/blobs/missing"), Some(json!({"hashes": [h]}))).await;
    assert_eq!(miss["missing"], json!([]));
    let (st, _, got) = call(&ctx, Method::GET, &format!("/v1/vaults/{vb}/blobs/{h}"), &[], Body::empty()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got, data);
    let (st, _) = commit(&ctx, &vb, vec![put("copy.md", 0, data)]).await;
    assert_eq!(st, StatusCode::OK);

    // Deleting vault A drops its visibility rows; GC keeps the blob vault B references.
    let (st, _, _) = call(&ctx, Method::DELETE, &format!("/v1/vaults/{va}"), &[], Body::empty()).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let rows: i64 = ctx
        .state
        .db
        .with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM vault_blobs WHERE vault_id = ?1", [&va], |r| r.get(0))?))
        .unwrap();
    assert_eq!(rows, 0);

    let orphan = b"uploaded but never committed";
    upload(&ctx, &vb, orphan).await;
    let report = run_gc(&ctx.state.db, &ctx.state.blobs, 0, false).unwrap();
    assert!(ctx.state.blobs.exists(&h), "referenced blob must survive GC");
    assert!(!ctx.state.blobs.exists(&sha256_hex(orphan)), "orphan blob is collected");
    assert!(report.pruned_visibility >= 1);
    let (st, _, got) = call(&ctx, Method::GET, &format!("/v1/vaults/{vb}/blobs/{h}"), &[], Body::empty()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got, data);
}

#[tokio::test]
async fn b5_server_rejects_hard_excluded_paths_on_plain_vaults_only() {
    let ctx = setup();
    let v = create_vault(&ctx, "Rules", false).await;
    let data = b"cfg";
    upload(&ctx, &v, data).await;

    for p in [".git/config", ".baper/cache/x.bin", "node_modules/a/b.js", "notes/.DS_Store", ".baper/legacy-1/a"] {
        let (st, body) = commit(&ctx, &v, vec![put(p, 0, data)]).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{p}: {body}");
        assert_eq!(body["code"], "path_excluded", "{p}: {body}");
        assert_eq!(body["path"], p);
    }
    let (st, body) = commit(&ctx, &v, vec![put("ok.md", 0, data)]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = commit(&ctx, &v, vec![rename("ok.md", 1, ".git/hooks/x", 0, data)]).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "path_excluded");

    // Paths the client syncs when opted in stay allowed.
    let (st, body) = commit(
        &ctx,
        &v,
        vec![
            put(".baper/ai/chats/c1.json", 0, data),
            put(".baper/state/bookmarks.json", 0, data),
            put(".gitignore", 0, data),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    // Deleting an excluded path (cleanup of data uploaded by old servers) is allowed.
    let (st, body) = commit(&ctx, &v, vec![del(".git/config", 0)]).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // E2EE vault: cipher-text paths are not rule-checked and may be long.
    let e = create_vault(&ctx, "Secret", true).await;
    upload(&ctx, &e, data).await;
    let long_seg = "Q".repeat(1000);
    let long_path = vec!["Z".repeat(1000); 4].join("/");
    let (st, body) =
        commit(&ctx, &e, vec![put(".git/config", 0, data), put(&long_seg, 0, data), put(&long_path, 0, data)]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    // History on a long E2EE path works too.
    let (st, body) = call_json(&ctx, Method::GET, &format!("/v1/vaults/{e}/history?path={long_seg}"), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["revisions"].as_array().unwrap().len(), 1);
    // Plain vaults keep the old limits.
    let (st, _) = commit(&ctx, &v, vec![put(&long_seg, 0, data)]).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = commit(&ctx, &e, vec![put(&"Y".repeat(1025), 0, data)]).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn c8_incompressible_uploads_are_stored_raw() {
    let ctx = setup();
    let v = create_vault(&ctx, "Raw", false).await;
    let mut x: u32 = 12345;
    let random: Vec<u8> = (0..2 * 1024 * 1024)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect();
    let (st, up) = upload(&ctx, &v, &random).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(up["raw_size"], random.len());
    assert_eq!(up["stored_size"], random.len() + 4);
    let note = b"# short note\n";
    let (_, up) = upload(&ctx, &v, note).await;
    assert!(up["stored_size"].as_i64().unwrap() <= note.len() as i64 + 4);

    let h = sha256_hex(&random);
    let compressed: i64 = ctx
        .state
        .db
        .with_conn(|c| Ok(c.query_row("SELECT compressed FROM blobs WHERE hash = ?1", [&h], |r| r.get(0))?))
        .unwrap();
    assert_eq!(compressed, 0);
    let (st, _, got) = call(&ctx, Method::GET, &format!("/v1/vaults/{v}/blobs/{h}"), &[], Body::empty()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sha256_hex(&got), h);
}

#[tokio::test]
async fn d1_resumable_upload_roundtrip_offsets_and_gc() {
    let ctx = setup_with(|c| c.max_blob_bytes = 4 * 1024 * 1024);
    let v = create_vault(&ctx, "Resume", false).await;
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8 ^ (i >> 13) as u8).collect();
    let h = sha256_hex(&data);
    let base = format!("/v1/vaults/{v}/uploads");

    // Too large -> 413.
    let (st, _) = call_json(&ctx, Method::POST, &base, Some(json!({"hash": h, "size": 5 * 1024 * 1024}))).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    let (st, body) = call_json(&ctx, Method::POST, &base, Some(json!({"hash": h, "size": data.len()}))).await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert_eq!(body["offset"], 0);
    let id = body["upload_id"].as_str().unwrap().to_string();
    let up_uri = format!("{base}/{id}");

    let (st, hdr, _) = call(&ctx, Method::HEAD, &up_uri, &[], Body::empty()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr["upload-offset"], "0");

    let patch = |off: usize, end: usize| {
        let chunk = data[off..end].to_vec();
        let ctx = &ctx;
        let up_uri = up_uri.clone();
        async move { call(ctx, Method::PATCH, &up_uri, &[("upload-offset", off.to_string())], Body::from(chunk)).await }
    };

    let (st, _, body) = patch(0, 1_000_000).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let v1: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v1["offset"], 1_000_000);

    // Completing early keeps the upload and reports where to resume.
    let (st, body) = call_json(&ctx, Method::POST, &format!("{up_uri}/complete"), None).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "offset_mismatch");
    assert_eq!(body["offset"], 1_000_000);

    // Wrong offset -> 409 with the server's offset.
    let (st, _, body) = patch(500_000, 600_000).await;
    assert_eq!(st, StatusCode::CONFLICT);
    let err: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err["code"], "offset_mismatch");
    assert_eq!(err["offset"], 1_000_000);

    // Missing header -> 400.
    let (st, _, _) = call(&ctx, Method::PATCH, &up_uri, &[], Body::from(vec![1u8])).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Overrunning the declared size is refused and nothing is applied.
    let mut too_much = data[1_000_000..].to_vec();
    too_much.push(0);
    let (st, _, _) =
        call(&ctx, Method::PATCH, &up_uri, &[("upload-offset", "1000000".into())], Body::from(too_much)).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    let (_, hdr, _) = call(&ctx, Method::HEAD, &up_uri, &[], Body::empty()).await;
    assert_eq!(hdr["upload-offset"], "1000000");

    let (st, _, _) = patch(1_000_000, 2_000_000).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = patch(2_000_000, data.len()).await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = call_json(&ctx, Method::POST, &format!("{up_uri}/complete"), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["hash"], h);
    assert!(!ctx.state.blobs.uploads_dir().join(format!("{id}.part")).exists());

    // The blob is now visible: commit works and a new upload short-circuits.
    let (st, body) = commit(&ctx, &v, vec![put("big.bin", 0, &data)]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = call_json(&ctx, Method::POST, &base, Some(json!({"hash": h, "size": data.len()}))).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, json!({"upload_id": null, "offset": data.len(), "complete": true}));
    let (st, _, got) = call(&ctx, Method::GET, &format!("/v1/vaults/{v}/blobs/{h}"), &[], Body::empty()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sha256_hex(&got), h);

    // Wrong content -> 400 on complete and the upload is discarded.
    let other = b"some other bytes".to_vec();
    let (_, body) =
        call_json(&ctx, Method::POST, &base, Some(json!({"hash": sha256_hex(b"expected"), "size": other.len()}))).await;
    let bad_id = body["upload_id"].as_str().unwrap().to_string();
    let bad_uri = format!("{base}/{bad_id}");
    let (st, _, _) = call(&ctx, Method::PATCH, &bad_uri, &[("upload-offset", "0".into())], Body::from(other)).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call_json(&ctx, Method::POST, &format!("{bad_uri}/complete"), None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = call(&ctx, Method::HEAD, &bad_uri, &[], Body::empty()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Unknown ids -> 404.
    let (st, _, _) = call(&ctx, Method::HEAD, &format!("{base}/{}", "0".repeat(32)), &[], Body::empty()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Idle uploads are removed by GC after 24 h.
    let (_, body) = call_json(&ctx, Method::POST, &base, Some(json!({"hash": sha256_hex(b"idle"), "size": 4}))).await;
    let idle_id = body["upload_id"].as_str().unwrap().to_string();
    let part = ctx.state.blobs.uploads_dir().join(format!("{idle_id}.part"));
    assert!(part.exists());
    ctx.state
        .db
        .with_conn(|c| {
            c.execute("UPDATE uploads SET updated_at = 0 WHERE id = ?1", [&idle_id])?;
            Ok(())
        })
        .unwrap();
    let report = run_gc(&ctx.state.db, &ctx.state.blobs, 30, false).unwrap();
    assert_eq!(report.pruned_uploads, 1);
    assert!(!part.exists());
    let (st, _, _) = call(&ctx, Method::HEAD, &format!("{base}/{idle_id}"), &[], Body::empty()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn d1_viewers_cannot_start_uploads() {
    use baper_sync_proto::{AddMemberRequest, VaultRole};
    let ctx = setup();
    let v = create_vault(&ctx, "Shared", false).await;
    let viewer_id = create_user_sync(&ctx.state.db, "viewer@baper.app", "strongpass123", None).unwrap();
    let viewer = issue_device_sync(&ctx.state.db, &viewer_id, "V", "linux", 3600, 7200).unwrap();
    let (st, _) = call_json(
        &ctx,
        Method::POST,
        &format!("/v1/vaults/{v}/members"),
        Some(
            serde_json::to_value(AddMemberRequest {
                email: "viewer@baper.app".into(),
                role: VaultRole::Viewer,
                e2ee_wrapped_key: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let as_viewer = Ctx {
        _dir: tempfile::tempdir().unwrap(),
        state: ctx.state.clone(),
        app: ctx.app.clone(),
        token: viewer.access_token,
    };
    let (st, _) = call_json(
        &as_viewer,
        Method::POST,
        &format!("/v1/vaults/{v}/uploads"),
        Some(json!({"hash": sha256_hex(b"x"), "size": 1})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}
