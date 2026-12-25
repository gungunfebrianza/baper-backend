//! Chunked uploads (feature `chunked_blobs`): `POST /v1/vaults/{id}/blobs/compose` and
//! `GET /v1/vaults/{id}/blobs/{hash}/chunks`.

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use baper_server::auth::{create_user_sync, issue_device_sync};
use baper_server::config::ServerConfig;
use baper_server::gc::run_gc;
use baper_server::state::AppState;
use baper_sync_proto::{
    sha256_hex, AddMemberRequest, BlobChunksResponse, BlobUploadResponse, CommitOp, CommitRequest, CreateVaultRequest,
    MissingChunksBody, VaultInfo, VaultRole, MAX_CHUNK_BYTES, MAX_COMPOSE_CHUNKS,
};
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
    let uid = create_user_sync(&state.db, "chunks@baper.app", "strongpass123", None).unwrap();
    let dev = issue_device_sync(&state.db, &uid, "Dev", "linux", 3600, 7200).unwrap();
    let app = baper_server::build_router(state.clone());
    Ctx { _dir: dir, state, app, token: dev.access_token }
}

fn setup() -> Ctx {
    setup_with(|_| {})
}

impl Ctx {
    /// Same server, signed in as another user.
    fn as_user(&self, email: &str) -> Ctx {
        let uid = create_user_sync(&self.state.db, email, "strongpass123", None).unwrap();
        let dev = issue_device_sync(&self.state.db, &uid, "Other", "linux", 3600, 7200).unwrap();
        Ctx {
            _dir: tempfile::tempdir().unwrap(),
            state: self.state.clone(),
            app: self.app.clone(),
            token: dev.access_token,
        }
    }
}

async fn call(
    ctx: &Ctx,
    method: Method,
    uri: &str,
    json_body: Option<Value>,
    raw: Option<Vec<u8>>,
) -> (StatusCode, Vec<u8>) {
    let b = Request::builder().method(method).uri(uri).header(AUTHORIZATION, format!("Bearer {}", ctx.token));
    let req = match (json_body, raw) {
        (Some(v), _) => b.header(CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        (None, Some(bytes)) => b.body(Body::from(bytes)).unwrap(),
        (None, None) => b.body(Body::empty()).unwrap(),
    };
    let resp = ctx.app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    (status, resp.into_body().collect().await.unwrap().to_bytes().to_vec())
}

async fn call_json(ctx: &Ctx, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let (st, bytes) = call(ctx, method, uri, body, None).await;
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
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

async fn upload(ctx: &Ctx, vault: &str, data: &[u8]) {
    let h = sha256_hex(data);
    let (st, body) = call(ctx, Method::PUT, &format!("/v1/vaults/{vault}/blobs/{h}"), None, Some(data.to_vec())).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

async fn download(ctx: &Ctx, vault: &str, hash: &str) -> (StatusCode, Vec<u8>) {
    call(ctx, Method::GET, &format!("/v1/vaults/{vault}/blobs/{hash}"), None, None).await
}

async fn compose(ctx: &Ctx, vault: &str, body: Value) -> (StatusCode, Value) {
    call_json(ctx, Method::POST, &format!("/v1/vaults/{vault}/blobs/compose"), Some(body)).await
}

async fn chunks_of(ctx: &Ctx, vault: &str, hash: &str) -> (StatusCode, Value) {
    call_json(ctx, Method::GET, &format!("/v1/vaults/{vault}/blobs/{hash}/chunks"), None).await
}

/// Compose request for `parts` concatenated.
fn recipe(parts: &[&[u8]]) -> Value {
    let whole: Vec<u8> = parts.concat();
    json!({
        "hash": sha256_hex(&whole),
        "size": whole.len(),
        "chunks": parts.iter().map(|p| json!({"hash": sha256_hex(p), "size": p.len()})).collect::<Vec<_>>(),
    })
}

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

async fn commit_put(ctx: &Ctx, vault: &str, path: &str, base_rev: i64, data: &[u8]) -> (StatusCode, Value) {
    let op = CommitOp::Put {
        path: path.into(),
        base_rev,
        hash: sha256_hex(data),
        size: data.len() as i64,
        mtime_ms: 1,
        meta: None,
    };
    let body = serde_json::to_value(CommitRequest { ops: vec![op] }).unwrap();
    call_json(ctx, Method::POST, &format!("/v1/vaults/{vault}/commit"), Some(body)).await
}

fn recipe_rows(ctx: &Ctx) -> i64 {
    ctx.state.db.with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM blob_chunks", [], |r| r.get(0))?)).unwrap()
}

#[tokio::test]
async fn compose_stores_the_concatenation_and_lists_its_chunks() {
    let ctx = setup();
    let v = create_vault(&ctx, "Big", false).await;
    // Incompressible and compressible chunks, larger than one read buffer; `a` is used twice.
    let a = pseudo_random(200 * 1024, 7);
    let b = b"compressible text chunk\n".repeat(5000);
    let c = pseudo_random(70 * 1024 + 3, 11);
    let parts: [&[u8]; 4] = [&a, &b, &a, &c];
    let whole = parts.concat();
    let hash = sha256_hex(&whole);

    for p in [&a, &b, &c] {
        upload(&ctx, &v, p).await;
    }
    let (st, body) = compose(&ctx, &v, recipe(&parts)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let resp: BlobUploadResponse = serde_json::from_value(body).unwrap();
    assert_eq!(resp.hash, hash);
    assert_eq!(resp.raw_size, whole.len() as i64);
    assert!(!resp.deduplicated);

    // Whole-file download is byte-identical; the blob is no longer missing for the vault.
    let (st, got) = download(&ctx, &v, &hash).await;
    assert_eq!(st, StatusCode::OK);
    assert!(got == whole, "downloaded bytes differ from the concatenation");
    let (_, miss) =
        call_json(&ctx, Method::POST, &format!("/v1/vaults/{v}/blobs/missing"), Some(json!({"hashes": [hash]}))).await;
    assert_eq!(miss["missing"], json!([]));

    // The recipe lists the chunks in order, including the repeat.
    let (st, body) = chunks_of(&ctx, &v, &hash).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let list: BlobChunksResponse = serde_json::from_value(body).unwrap();
    assert_eq!(list.hash, hash);
    assert_eq!(list.size, whole.len() as i64);
    let expected: Vec<(String, i64)> = parts.iter().map(|p| (sha256_hex(p), p.len() as i64)).collect();
    let actual: Vec<(String, i64)> = list.chunks.iter().map(|c| (c.hash.clone(), c.size)).collect();
    assert_eq!(actual, expected);
    // ...and each chunk downloads by hash.
    let (st, got) = download(&ctx, &v, &sha256_hex(&c)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(got == c);

    // Commits reference the whole-file hash like any upload.
    let (st, body) = commit_put(&ctx, &v, "media/big.bin", 0, &whole).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // Uppercase hashes are normalized.
    let mut upper = recipe(&parts);
    upper["hash"] = hash.to_uppercase().into();
    let (st, body) = compose(&ctx, &v, upper).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["hash"], hash);
}

#[tokio::test]
async fn compose_of_a_visible_blob_is_deduplicated_without_chunks() {
    let ctx = setup();
    let v = create_vault(&ctx, "Dedupe", false).await;
    let whole = b"already uploaded whole".to_vec();
    upload(&ctx, &v, &whole).await;

    // The chunks named were never uploaded: not needed when the blob is already visible.
    let body = json!({
        "hash": sha256_hex(&whole),
        "size": whole.len(),
        "chunks": [{"hash": sha256_hex(b"already "), "size": 8}, {"hash": sha256_hex(b"uploaded whole"), "size": 14}],
    });
    let (st, resp) = compose(&ctx, &v, body).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(resp["deduplicated"], true);
    assert_eq!(resp["raw_size"], whole.len());
    assert_eq!(resp["hash"], sha256_hex(&whole));
    // No recipe was recorded for it.
    let (st, err) = chunks_of(&ctx, &v, &sha256_hex(&whole)).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(err["code"], "not_found");

    // Composing twice: the second call is deduplicated and keeps the recipe.
    let (p1, p2) = (b"first half, ".to_vec(), b"second half".to_vec());
    upload(&ctx, &v, &p1).await;
    upload(&ctx, &v, &p2).await;
    let (st, first) = compose(&ctx, &v, recipe(&[&p1, &p2])).await;
    assert_eq!((st, &first["deduplicated"]), (StatusCode::OK, &json!(false)), "{first}");
    let (st, again) = compose(&ctx, &v, recipe(&[&p1, &p2])).await;
    assert_eq!((st, &again["deduplicated"]), (StatusCode::OK, &json!(true)), "{again}");
    let (st, _) = chunks_of(&ctx, &v, &sha256_hex(&[p1, p2].concat())).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn compose_reports_missing_chunks_with_409() {
    let ctx = setup();
    let v = create_vault(&ctx, "Missing", false).await;
    let other = create_vault(&ctx, "Other", false).await;
    let a = b"chunk a".to_vec();
    let b = b"chunk b".to_vec();
    let c = b"chunk c, uploaded to another vault only".to_vec();
    upload(&ctx, &v, &a).await;
    upload(&ctx, &other, &c).await;

    let (st, body) = compose(&ctx, &v, recipe(&[&b, &a, &c, &b])).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    let err: MissingChunksBody = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(err.code, "missing_chunks");
    // Distinct, in first-occurrence order; a chunk stored for another vault is missing here.
    assert_eq!(err.missing, vec![sha256_hex(&b), sha256_hex(&c)]);
    let mut keys: Vec<&String> = body.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["code", "error", "missing", "request_id"]);

    // Nothing was stored for the whole file.
    let whole_hash = sha256_hex(&[&b[..], &a, &c, &b].concat());
    assert_eq!(download(&ctx, &v, &whole_hash).await.0, StatusCode::NOT_FOUND);

    // After uploading the missing chunks the same request succeeds.
    upload(&ctx, &v, &b).await;
    upload(&ctx, &v, &c).await;
    let (st, body) = compose(&ctx, &v, recipe(&[&b, &a, &c, &b])).await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn compose_rejects_hash_and_size_mismatches() {
    let ctx = setup();
    let v = create_vault(&ctx, "Mismatch", false).await;
    let a = pseudo_random(100_000, 3);
    let b = pseudo_random(50_000, 5);
    upload(&ctx, &v, &a).await;
    upload(&ctx, &v, &b).await;

    // Hash of something else.
    let mut wrong_hash = recipe(&[&a, &b]);
    wrong_hash["hash"] = sha256_hex(b"not this").into();
    let (st, body) = compose(&ctx, &v, wrong_hash).await;
    assert_eq!((st, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_request")), "{body}");
    assert!(body["error"].as_str().unwrap().contains("sha256 mismatch"), "{body}");
    assert_eq!(download(&ctx, &v, &sha256_hex(b"not this")).await.0, StatusCode::NOT_FOUND);

    // Right chunks in the wrong order: hash mismatch too.
    let mut swapped = recipe(&[&b, &a]);
    swapped["hash"] = sha256_hex(&[&a[..], &b].concat()).into();
    let (st, body) = compose(&ctx, &v, swapped).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    // Declared total differs from the chunk sizes.
    let mut wrong_total = recipe(&[&a, &b]);
    wrong_total["size"] = (a.len() + b.len() + 1).into();
    let (st, body) = compose(&ctx, &v, wrong_total).await;
    assert_eq!((st, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_request")), "{body}");

    // Sizes add up but one chunk's declared size is wrong.
    let mut shifted = recipe(&[&a, &b]);
    shifted["chunks"][0]["size"] = (a.len() - 1).into();
    shifted["chunks"][1]["size"] = (b.len() + 1).into();
    let (st, body) = compose(&ctx, &v, shifted).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"].as_str().unwrap().contains("chunk 0"), "{body}");
    let whole_hash = sha256_hex(&[&a[..], &b].concat());
    assert_eq!(download(&ctx, &v, &whole_hash).await.0, StatusCode::NOT_FOUND);
    assert_eq!(chunks_of(&ctx, &v, &whole_hash).await.0, StatusCode::NOT_FOUND);
    assert_eq!(recipe_rows(&ctx), 0);
    // No temp files are left behind.
    let tmp = ctx.state.blobs.root().join(".tmp");
    assert_eq!(std::fs::read_dir(tmp).unwrap().count(), 0);
}

#[tokio::test]
async fn compose_enforces_request_limits() {
    let ctx = setup_with(|c| c.max_blob_bytes = 1024);
    let v = create_vault(&ctx, "Limits", false).await;
    let h = sha256_hex(b"x");

    let cases = [
        json!({"hash": "nothex", "size": 1, "chunks": [{"hash": h, "size": 1}]}),
        json!({"hash": h, "size": 1, "chunks": [{"hash": "ABC", "size": 1}]}),
        json!({"hash": h, "size": 0, "chunks": []}),
        json!({"hash": h, "size": -1, "chunks": [{"hash": h, "size": -1}]}),
        json!({"hash": h, "size": 1000, "chunks": [{"hash": h, "size": 1001}, {"hash": h, "size": -1}]}),
    ];
    for body in cases {
        let (st, err) = compose(&ctx, &v, body.clone()).await;
        assert_eq!((st, err["code"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_request")), "{body} -> {err}");
    }

    // Total over the server's max blob size: the upload path's too-large code.
    let (st, err) = compose(&ctx, &v, json!({"hash": h, "size": 1025, "chunks": [{"hash": h, "size": 1025}]})).await;
    assert_eq!((st, err["code"].as_str()), (StatusCode::PAYLOAD_TOO_LARGE, Some("payload_too_large")), "{err}");

    // Chunk count and chunk size limits (on a server whose max blob size allows them).
    let ctx = setup();
    let v = create_vault(&ctx, "Limits", false).await;
    let n = MAX_COMPOSE_CHUNKS + 1;
    let many: Vec<Value> = (0..n).map(|_| json!({"hash": h, "size": 1})).collect();
    let (st, err) = compose(&ctx, &v, json!({"hash": h, "size": n, "chunks": many})).await;
    assert_eq!((st, err["code"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_request")), "{err}");
    let big = MAX_CHUNK_BYTES + 1;
    let (st, err) = compose(&ctx, &v, json!({"hash": h, "size": big, "chunks": [{"hash": h, "size": big}]})).await;
    assert_eq!((st, err["code"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_request")), "{err}");

    // Exactly the maximum chunk count is accepted (then reported as missing chunks).
    let max: Vec<Value> = (0..MAX_COMPOSE_CHUNKS).map(|_| json!({"hash": h, "size": 1})).collect();
    let (st, err) = compose(&ctx, &v, json!({"hash": h, "size": MAX_COMPOSE_CHUNKS, "chunks": max})).await;
    assert_eq!((st, err["code"].as_str()), (StatusCode::CONFLICT, Some("missing_chunks")), "{err}");
    assert_eq!(err["missing"], json!([h]));
}

#[tokio::test]
async fn viewers_cannot_compose_but_can_read_recipes() {
    let ctx = setup();
    let v = create_vault(&ctx, "Shared", false).await;
    let (a, b) = (b"shared part one ".to_vec(), b"shared part two".to_vec());
    upload(&ctx, &v, &a).await;
    upload(&ctx, &v, &b).await;
    let whole_hash = sha256_hex(&[&a[..], &b].concat());

    let viewer = ctx.as_user("viewer@baper.app");
    let stranger = ctx.as_user("stranger@baper.app");
    let add = AddMemberRequest { email: "viewer@baper.app".into(), role: VaultRole::Viewer, e2ee_wrapped_key: None };
    let (st, _) =
        call_json(&ctx, Method::POST, &format!("/v1/vaults/{v}/members"), Some(serde_json::to_value(add).unwrap()))
            .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, err) = compose(&viewer, &v, recipe(&[&a, &b])).await;
    assert_eq!((st, err["code"].as_str()), (StatusCode::FORBIDDEN, Some("forbidden")), "{err}");
    assert_eq!(download(&ctx, &v, &whole_hash).await.0, StatusCode::NOT_FOUND);
    let (st, _) = compose(&stranger, &v, recipe(&[&a, &b])).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, body) = compose(&ctx, &v, recipe(&[&a, &b])).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, list) = chunks_of(&viewer, &v, &whole_hash).await;
    assert_eq!(st, StatusCode::OK, "{list}");
    assert_eq!(list["chunks"].as_array().unwrap().len(), 2);
    let (st, _) = chunks_of(&stranger, &v, &whole_hash).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn recipes_are_vault_scoped_and_e2ee_vaults_are_accepted() {
    let ctx = setup();
    let va = create_vault(&ctx, "A", false).await;
    let vb = create_vault(&ctx, "B", true).await;
    let (a, b) = (pseudo_random(40_000, 21), pseudo_random(30_000, 23));
    let whole = [&a[..], &b].concat();
    let hash = sha256_hex(&whole);
    upload(&ctx, &va, &a).await;
    upload(&ctx, &va, &b).await;
    let (st, body) = compose(&ctx, &va, recipe(&[&a, &b])).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // Vault B sees neither the composed blob nor its recipe.
    assert_eq!(download(&ctx, &vb, &hash).await.0, StatusCode::NOT_FOUND);
    assert_eq!(chunks_of(&ctx, &vb, &hash).await.0, StatusCode::NOT_FOUND);
    // Uploading the whole file to B makes it visible there, still without a recipe.
    upload(&ctx, &vb, &whole).await;
    let (st, err) = chunks_of(&ctx, &vb, &hash).await;
    assert_eq!((st, err["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));
    assert_eq!(chunks_of(&ctx, &vb, "zz").await.0, StatusCode::BAD_REQUEST);

    // An E2EE vault may compose too (the content is opaque to the server either way).
    let (c, d) = (b"ciphertext chunk one".to_vec(), b"ciphertext chunk two".to_vec());
    upload(&ctx, &vb, &c).await;
    upload(&ctx, &vb, &d).await;
    let (st, body) = compose(&ctx, &vb, recipe(&[&c, &d])).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(download(&ctx, &vb, &sha256_hex(&[c, d].concat())).await.1.len(), 40);
}

#[tokio::test]
async fn gc_keeps_chunks_of_live_recipes_and_collects_them_with_the_file() {
    let ctx = setup();
    let v = create_vault(&ctx, "GC", false).await;
    let shared = pseudo_random(60_000, 31);
    let tail1 = b"version one tail".to_vec();
    let tail2 = b"version two tail, longer".to_vec();
    let v1 = [&shared[..], &tail1].concat();
    let v2 = [&shared[..], &tail2].concat();
    for p in [&shared, &tail1, &tail2] {
        upload(&ctx, &v, p).await;
    }
    let (st, _) = compose(&ctx, &v, recipe(&[&shared, &tail1])).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = compose(&ctx, &v, recipe(&[&shared, &tail2])).await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = commit_put(&ctx, &v, "big.bin", 0, &v1).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let blobs = &ctx.state.blobs;

    // v1 is committed; v2 was composed but never committed. Dry run first: nothing changes.
    let dry = run_gc(&ctx.state.db, blobs, 0, true).unwrap();
    assert_eq!(dry.pruned_recipes, 1, "{dry:?}");
    assert_eq!(recipe_rows(&ctx), 4);
    let report = run_gc(&ctx.state.db, blobs, 0, false).unwrap();
    assert_eq!(report.pruned_recipes, 1, "{report:?}");
    assert!(blobs.exists(&sha256_hex(&v1)) && blobs.exists(&sha256_hex(&shared)) && blobs.exists(&sha256_hex(&tail1)));
    assert!(!blobs.exists(&sha256_hex(&v2)), "uncommitted composed blob is collected");
    assert!(!blobs.exists(&sha256_hex(&tail2)), "chunk only its recipe named is collected");
    assert_eq!(recipe_rows(&ctx), 2);
    // Chunks of the live recipe stay visible to the vault, so clients can fetch them.
    let (st, list) = chunks_of(&ctx, &v, &sha256_hex(&v1)).await;
    assert_eq!(st, StatusCode::OK, "{list}");
    for c in list["chunks"].as_array().unwrap() {
        assert_eq!(download(&ctx, &v, c["hash"].as_str().unwrap()).await.0, StatusCode::OK);
    }
    assert_eq!(download(&ctx, &v, &sha256_hex(&v1)).await.1, v1);

    // Delete the file; once history and trash expire, the file and its chunks go.
    let del =
        serde_json::to_value(CommitRequest { ops: vec![CommitOp::Delete { path: "big.bin".into(), base_rev: 1 }] })
            .unwrap();
    let (st, body) = call_json(&ctx, Method::POST, &format!("/v1/vaults/{v}/commit"), Some(del)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let report = run_gc(&ctx.state.db, blobs, 0, false).unwrap();
    assert_eq!(report.pruned_recipes, 1, "{report:?}");
    for h in [sha256_hex(&v1), sha256_hex(&shared), sha256_hex(&tail1)] {
        assert!(!blobs.exists(&h), "{h} should be collected");
    }
    assert_eq!(recipe_rows(&ctx), 0);
}

#[tokio::test]
async fn gc_keeps_a_chunk_another_live_file_still_needs() {
    let ctx = setup();
    let v = create_vault(&ctx, "GC2", false).await;
    let (a, b) = (pseudo_random(20_000, 41), b"small tail".to_vec());
    upload(&ctx, &v, &a).await;
    upload(&ctx, &v, &b).await;
    let whole = [&a[..], &b].concat();
    let (st, _) = compose(&ctx, &v, recipe(&[&a, &b])).await;
    assert_eq!(st, StatusCode::OK);
    // The chunk `b` is also a file of its own.
    assert_eq!(commit_put(&ctx, &v, "big.bin", 0, &whole).await.0, StatusCode::OK);
    assert_eq!(commit_put(&ctx, &v, "tail.txt", 0, &b).await.0, StatusCode::OK);
    let del =
        serde_json::to_value(CommitRequest { ops: vec![CommitOp::Delete { path: "big.bin".into(), base_rev: 1 }] })
            .unwrap();
    assert_eq!(call_json(&ctx, Method::POST, &format!("/v1/vaults/{v}/commit"), Some(del)).await.0, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    run_gc(&ctx.state.db, &ctx.state.blobs, 0, false).unwrap();
    assert!(!ctx.state.blobs.exists(&sha256_hex(&whole)));
    assert!(!ctx.state.blobs.exists(&sha256_hex(&a)));
    assert_eq!(download(&ctx, &v, &sha256_hex(&b)).await, (StatusCode::OK, b.clone()));
}
