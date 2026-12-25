//! Performance, integrity and leak hardening: ranged downloads, commit preflight and
//! quota details, live-byte counters, revision continuity after tombstone GC, the vault
//! time machine, GC sweeping of strays and temp files, and WebSocket hello / revocation.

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
use std::time::{Duration, SystemTime};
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

fn pseudo_random(len: usize) -> Vec<u8> {
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

async fn get_range(
    ctx: &Ctx,
    uri: &str,
    range: Option<&str>,
    if_range: Option<&str>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut h = Vec::new();
    if let Some(r) = range {
        h.push(("range", r.to_string()));
    }
    if let Some(r) = if_range {
        h.push(("if-range", r.to_string()));
    }
    call(ctx, Method::GET, uri, &h, Body::empty()).await
}

#[tokio::test]
async fn blob_downloads_send_length_and_honour_ranges() {
    let ctx = setup();
    let v = create_vault(&ctx, "R", false).await;
    // One zstd blob (compressible) and one raw blob (random), both larger than a chunk.
    let text = b"The quick brown fox jumps over the lazy dog.\n".repeat(20_000);
    let random = pseudo_random(700 * 1024);
    for data in [&text[..], &random[..]] {
        assert_eq!(upload(&ctx, &v, data).await.0, StatusCode::OK);
        let h = sha256_hex(data);
        let uri = format!("/v1/vaults/{v}/blobs/{h}");
        let n = data.len();

        let (st, hd, body) = get_range(&ctx, &uri, None, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hd["content-length"], n.to_string());
        assert_eq!(hd["accept-ranges"], "bytes");
        assert_eq!(body, data);

        let (st, hd, body) = get_range(&ctx, &uri, Some("bytes=300000-300099"), None).await;
        assert_eq!(st, StatusCode::PARTIAL_CONTENT);
        assert_eq!(hd["content-range"], format!("bytes 300000-300099/{n}"));
        assert_eq!(hd["content-length"], "100");
        assert_eq!(body, &data[300_000..300_100]);

        let (st, _, body) = get_range(&ctx, &uri, Some("bytes=-10"), Some(&format!("\"{h}\""))).await;
        assert_eq!(st, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body, &data[n - 10..]);

        let (st, _, body) = get_range(&ctx, &uri, Some("bytes=5-"), None).await;
        assert_eq!(st, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body, &data[5..]);

        let (st, hd, _) = get_range(&ctx, &uri, Some(&format!("bytes={n}-")), None).await;
        assert_eq!(st, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(hd["content-range"], format!("bytes */{n}"));

        // A stale If-Range validator means "send everything".
        let (st, _, body) = get_range(&ctx, &uri, Some("bytes=0-9"), Some("\"something-else\"")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body.len(), n);
    }
}

#[tokio::test]
async fn commit_preflight_reports_without_writing_and_quota_errors_carry_numbers() {
    let ctx = setup_with(|c| c.default_vault_quota_bytes = Some(100));
    let v = create_vault(&ctx, "Q", false).await;
    let small = b"small note";
    let big = vec![b'x'; 150];
    upload(&ctx, &v, small).await;
    assert_eq!(commit(&ctx, &v, vec![put("keep.md", 0, small)]).await.0, StatusCode::OK);

    // Preflight: a conflict, a blob never uploaded, and a quota overrun, all reported at once.
    let (st, pf) = call_json(
        &ctx,
        Method::POST,
        &format!("/v1/vaults/{v}/commit?dry_run=true"),
        Some(
            serde_json::to_value(CommitRequest { ops: vec![put("keep.md", 0, small), put("big.bin", 0, &big)] })
                .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{pf}");
    assert_eq!(pf["ok"], false);
    assert_eq!(pf["latest_seq"], 1);
    assert_eq!(pf["would_commit"], 1);
    assert_eq!(pf["conflicts"][0]["path"], "keep.md");
    assert_eq!(pf["missing_blobs"], json!([sha256_hex(&big)]));
    assert_eq!(pf["quota"]["scope"], "vault");
    assert_eq!(pf["quota"]["quota_bytes"], 100);
    assert_eq!(pf["quota"]["used_bytes"], small.len());
    assert_eq!(pf["delta_bytes"], 150);
    // Nothing was written.
    assert!(manifest_entry(&ctx, &v, "big.bin").await.is_none());
    let (_, m) = call_json(&ctx, Method::GET, &format!("/v1/vaults/{v}/manifest"), None).await;
    assert_eq!(m["seq"], 1);

    // A clean preflight is ok.
    let (_, pf) = call_json(
        &ctx,
        Method::POST,
        &format!("/v1/vaults/{v}/commit?dry_run=true"),
        Some(serde_json::to_value(CommitRequest { ops: vec![put("keep.md", 1, b"edit")] }).unwrap()),
    )
    .await;
    assert_eq!(pf["ok"], true, "{pf}");
    assert_eq!(pf["missing_blobs"].as_array().unwrap().len(), 1);

    // The real commit fails with the numbers needed to explain it.
    upload(&ctx, &v, &big).await;
    let (st, err) = commit(&ctx, &v, vec![put("big.bin", 0, &big)]).await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE, "{err}");
    assert_eq!(err["code"], "quota_exceeded");
    assert_eq!(err["scope"], "vault");
    assert_eq!(err["needed_bytes"], 150);
    assert_eq!(err["available_bytes"], 100 - small.len() as i64);
}

async fn vault_info(ctx: &Ctx, v: &str) -> Value {
    let (_, list) = call_json(ctx, Method::GET, "/v1/vaults", None).await;
    list.as_array().unwrap().iter().find(|x| x["id"] == v).cloned().unwrap()
}

#[tokio::test]
async fn live_byte_counters_follow_every_write_and_gc_repairs_drift() {
    let ctx = setup();
    let v = create_vault(&ctx, "C", false).await;
    let (a, b) = (b"aaaa".to_vec(), b"bbbbbbbbbb".to_vec());
    upload(&ctx, &v, &a).await;
    upload(&ctx, &v, &b).await;
    commit(&ctx, &v, vec![put("a.md", 0, &a), put("b.md", 0, &b)]).await;
    let info = vault_info(&ctx, &v).await;
    assert_eq!(info["file_count"], 2, "{info}");
    assert_eq!(info["total_bytes"], 14);
    commit(&ctx, &v, vec![put("a.md", 1, &b), del("b.md", 1)]).await;
    let info = vault_info(&ctx, &v).await;
    assert_eq!((info["file_count"].as_i64(), info["total_bytes"].as_i64()), (Some(1), Some(10)));
    let (_, usage) = call_json(&ctx, Method::GET, "/v1/usage", None).await;
    assert_eq!(usage["total_bytes"], 10);
    assert_eq!(usage["file_count"], 1);

    // Restore brings b.md back through the same counters.
    let (st, _) =
        call_json(&ctx, Method::POST, &format!("/v1/vaults/{v}/restore"), Some(json!({"path": "b.md", "rev": 2})))
            .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(vault_info(&ctx, &v).await["total_bytes"], 20);

    // Corrupt the counter: GC notices and repairs it.
    ctx.state.db.with_conn(|c| Ok(c.execute("UPDATE vaults SET live_bytes = 999, live_files = 7", [])?)).unwrap();
    let rep = run_gc(&ctx.state.db, &ctx.state.blobs, 30, false).unwrap();
    assert_eq!(rep.recounted_vaults, 1);
    let info = vault_info(&ctx, &v).await;
    assert_eq!((info["file_count"].as_i64(), info["total_bytes"].as_i64()), (Some(2), Some(20)));
}

#[tokio::test]
async fn revisions_continue_after_gc_purges_a_tombstone() {
    let ctx = setup();
    let v = create_vault(&ctx, "T", false).await;
    let (d1, d2) = (b"one".to_vec(), b"two".to_vec());
    upload(&ctx, &v, &d1).await;
    upload(&ctx, &v, &d2).await;
    commit(&ctx, &v, vec![put("n.md", 0, &d1)]).await;
    commit(&ctx, &v, vec![put("n.md", 1, &d1)]).await;
    let (_, r) = commit(&ctx, &v, vec![del("n.md", 2)]).await;
    assert_eq!(committed(r).committed[0].rev, 3);

    // Age the tombstone and its history past retention, then collect it.
    ctx.state
        .db
        .with_conn(|c| {
            c.execute("UPDATE files SET deleted_at = 0 WHERE path = 'n.md'", [])?;
            c.execute("UPDATE revisions SET created_at = 0 WHERE path = 'n.md'", [])?;
            c.execute("UPDATE changes SET created_at = 0 WHERE path = 'n.md'", [])?;
            Ok(())
        })
        .unwrap();
    let rep = run_gc(&ctx.state.db, &ctx.state.blobs, 30, false).unwrap();
    assert_eq!(rep.pruned_tombstones, 1);
    assert!(manifest_entry(&ctx, &v, "n.md").await.is_none());

    // A device that still holds the tombstone's rev may recreate the file; numbering goes on.
    let (st, r) = commit(&ctx, &v, vec![put("n.md", 3, &d2)]).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(committed(r).committed[0].rev, 4);
    // A stale rev is a conflict that reports the real current rev.
    let (st, r) = commit(&ctx, &v, vec![put("n.md", 1, &d1)]).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(r["conflicts"][0]["current_rev"], 4);

    // Deleting a purged path with base_rev 0 still works, as before the purge.
    commit(&ctx, &v, vec![put("m.md", 0, &d1)]).await;
    commit(&ctx, &v, vec![del("m.md", 1)]).await;
    ctx.state
        .db
        .with_conn(|c| {
            c.execute("UPDATE files SET deleted_at = 0 WHERE path = 'm.md'", [])?;
            Ok(())
        })
        .unwrap();
    run_gc(&ctx.state.db, &ctx.state.blobs, 30, false).unwrap();
    let (st, r) = commit(&ctx, &v, vec![del("m.md", 0)]).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(committed(r).committed[0].rev, 3);
}

#[tokio::test]
async fn manifest_at_rewinds_the_vault_within_retention() {
    let ctx = setup();
    let v = create_vault(&ctx, "M", false).await;
    let (d1, d2, d3) = (b"v1".to_vec(), b"v2".to_vec(), b"other".to_vec());
    for d in [&d1, &d2, &d3] {
        upload(&ctx, &v, d).await;
    }
    commit(&ctx, &v, vec![put("doc.md", 0, &d1), put("gone.md", 0, &d3)]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let t_mid = baper_server::db::now_ms();
    tokio::time::sleep(Duration::from_millis(20)).await;
    commit(&ctx, &v, vec![put("doc.md", 1, &d2), del("gone.md", 1), put("new.md", 0, &d3)]).await;

    let (st, m) = call_json(&ctx, Method::GET, &format!("/v1/vaults/{v}/manifest?at={t_mid}"), None).await;
    assert_eq!(st, StatusCode::OK, "{m}");
    assert_eq!(m["seq"], 2);
    let files = m["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{m}");
    assert_eq!(files[0]["path"], "doc.md");
    assert_eq!(files[0]["hash"], sha256_hex(&d1));
    assert_eq!(files[0]["rev"], 1);
    assert_eq!(files[1]["path"], "gone.md");

    // Now: gone.md is deleted (listed only with include_deleted), new.md exists.
    let now = baper_server::db::now_ms();
    let (_, m) =
        call_json(&ctx, Method::GET, &format!("/v1/vaults/{v}/manifest?at={now}&include_deleted=true"), None).await;
    let gone = m["files"].as_array().unwrap().iter().find(|f| f["path"] == "gone.md").unwrap().clone();
    assert_eq!(gone["deleted"], true);
    assert_eq!(gone["hash"], "");

    let (st, _) = call_json(&ctx, Method::GET, &format!("/v1/vaults/{v}/manifest?at=1000"), None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// GC keeps each path's state at the start of the retention window, so a manifest for any
/// time inside the window stays complete even when the file last changed before it.
#[tokio::test]
async fn manifest_at_stays_complete_after_gc() {
    const DAY: i64 = 24 * 3600 * 1000;
    let ctx = setup();
    let v = create_vault(&ctx, "MG", false).await;
    let (old, older, new, gone) = (b"old".to_vec(), b"older".to_vec(), b"new".to_vec(), b"gone".to_vec());
    for d in [&old, &older, &new, &gone] {
        upload(&ctx, &v, d).await;
    }
    commit(&ctx, &v, vec![put("a.md", 0, &older), put("g.md", 0, &gone)]).await; // a rev 1, g rev 1
    commit(&ctx, &v, vec![put("a.md", 1, &old)]).await; // a rev 2
    commit(&ctx, &v, vec![put("a.md", 2, &new), del("g.md", 1)]).await; // a rev 3, g rev 2 (deleted)
    let now = baper_server::db::now_ms();
    ctx.state
        .db
        .with_conn(|c| {
            // a: rev 1 at day -70, rev 2 at day -60, rev 3 at day -10; g deleted at day -50.
            for (path, rev, at) in
                [("a.md", 1, now - 70 * DAY), ("a.md", 2, now - 60 * DAY), ("a.md", 3, now - 10 * DAY)]
            {
                c.execute(
                    "UPDATE revisions SET created_at = ?1 WHERE path = ?2 AND rev = ?3",
                    rusqlite::params![at, path, rev],
                )?;
            }
            c.execute("UPDATE revisions SET created_at = ?1 WHERE path = 'g.md'", [now - 50 * DAY])?;
            c.execute("UPDATE files SET deleted_at = ?1 WHERE path = 'g.md'", [now - 50 * DAY])?;
            Ok(())
        })
        .unwrap();
    let rep = run_gc(&ctx.state.db, &ctx.state.blobs, 30, false).unwrap();
    // a rev 1 (superseded before the cutoff) and both g revisions go; a rev 2 stays.
    assert_eq!(rep.pruned_revisions, 3, "{rep:?}");

    let at = now - 20 * DAY;
    let (st, m) = call_json(&ctx, Method::GET, &format!("/v1/vaults/{v}/manifest?at={at}"), None).await;
    assert_eq!(st, StatusCode::OK, "{m}");
    let files = m["files"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{m}");
    assert_eq!(files[0]["path"], "a.md");
    assert_eq!(files[0]["rev"], 2);
    assert_eq!(files[0]["hash"], sha256_hex(&old));
    // ...and that revision can still be restored.
    let (st, r) =
        call_json(&ctx, Method::POST, &format!("/v1/vaults/{v}/restore"), Some(json!({"path": "a.md", "rev": 2})))
            .await;
    assert_eq!(st, StatusCode::OK, "{r}");
}

/// A garbage collector in another process (CLI `gc` beside the server) racing commits must
/// never leave a committed file whose blob file is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_in_another_process_never_strands_a_committed_blob() {
    let ctx = setup_with(|c| {
        c.rate_limit_per_sec = 1e9;
        c.rate_limit_burst = 1e9;
    });
    let v = create_vault(&ctx, "X", false).await;
    // Blobs stored on disk with old, unreferenced rows: GC will try to collect them while
    // the server re-uploads (deduplicated: the file exists) and commits them.
    let mut datas = Vec::new();
    for i in 0..200 {
        let d = format!("racing blob {i}").into_bytes();
        let h = sha256_hex(&d);
        let st = ctx.state.blobs.put_bytes(&h, bytes::Bytes::from(d.clone())).await.unwrap();
        ctx.state
            .db
            .with_conn(|c| {
                c.execute(
                    "INSERT INTO blobs (hash, raw_size, stored_size, compressed, created_at) VALUES (?1, ?2, ?3, 0, 0)",
                    rusqlite::params![h, st.raw_size, st.stored_size],
                )?;
                Ok(())
            })
            .unwrap();
        datas.push(d);
    }

    // A second, independent Db + BlobStore on the same files = a separate process.
    let cli = ServerConfig { data_dir: ctx.state.config.data_dir.clone(), ..Default::default() };
    let cli_state = AppState::open(cli).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_c = stop.clone();
    let gc = std::thread::spawn(move || {
        let mut runs = 0;
        while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
            run_gc(&cli_state.db, &cli_state.blobs, 30, false).unwrap();
            runs += 1;
        }
        runs
    });
    let mut committed_n = 0;
    for (i, d) in datas.iter().enumerate() {
        if upload(&ctx, &v, d).await.0 == StatusCode::OK
            && commit(&ctx, &v, vec![put(&format!("f{i}.md"), 0, d)]).await.0 == StatusCode::OK
        {
            committed_n += 1;
        }
    }
    assert!(committed_n > 0);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(gc.join().unwrap() > 0);

    let (st, m) = call_json(&ctx, Method::GET, &format!("/v1/vaults/{v}/manifest"), None).await;
    assert_eq!(st, StatusCode::OK, "{m}");
    for f in m["files"].as_array().unwrap() {
        let h = f["hash"].as_str().unwrap();
        assert!(ctx.state.blobs.exists(h), "committed {} points at deleted blob {h}", f["path"]);
    }
}

fn age_file(path: &std::path::Path, secs: u64) {
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(secs)).unwrap();
}

#[tokio::test]
async fn gc_sweeps_temp_leftovers_and_stray_blob_files_but_keeps_live_ones() {
    let ctx = setup();
    let v = create_vault(&ctx, "G", false).await;
    let live = b"live content".to_vec();
    upload(&ctx, &v, &live).await;
    commit(&ctx, &v, vec![put("live.md", 0, &live)]).await;
    let blobs = &ctx.state.blobs;

    // A crashed upload's temp file (old) and an in-flight one (fresh).
    let tmp_dir = blobs.root().join(".tmp");
    std::fs::write(tmp_dir.join("dead.tmp"), vec![0u8; 4096]).unwrap();
    age_file(&tmp_dir.join("dead.tmp"), 2 * 3600);
    std::fs::write(tmp_dir.join("active.tmp"), b"x").unwrap();

    // A stray blob file with no row (old) — and one that is fresh (grace window).
    let stray = b"stray".to_vec();
    let sh = sha256_hex(&stray);
    blobs.put_bytes(&sh, bytes::Bytes::from(stray)).await.unwrap();
    age_file(&blobs.blob_path(&sh).unwrap(), 2 * 3600);
    let fresh = b"fresh stray".to_vec();
    let fh = sha256_hex(&fresh);
    blobs.put_bytes(&fh, bytes::Bytes::from(fresh)).await.unwrap();

    let dry = run_gc(&ctx.state.db, blobs, 30, true).unwrap();
    assert_eq!((dry.pruned_tmp_files, dry.pruned_blobs), (1, 1), "{dry:?}");
    assert!(tmp_dir.join("dead.tmp").exists() && blobs.exists(&sh));

    let rep = run_gc(&ctx.state.db, blobs, 30, false).unwrap();
    assert_eq!(rep.pruned_tmp_files, 1);
    assert_eq!(rep.freed_tmp_bytes, 4096);
    assert_eq!(rep.pruned_blobs, 1);
    assert!(!tmp_dir.join("dead.tmp").exists());
    assert!(tmp_dir.join("active.tmp").exists());
    assert!(!blobs.exists(&sh));
    assert!(blobs.exists(&fh));
    assert!(blobs.exists(&sha256_hex(&live)));
    let (_, _, body) =
        call(&ctx, Method::GET, &format!("/v1/vaults/{v}/blobs/{}", sha256_hex(&live)), &[], Body::empty()).await;
    assert_eq!(body, live);
}

#[tokio::test]
async fn gc_deletes_unreferenced_blobs_in_batches_and_keeps_referenced_ones() {
    let ctx = setup();
    let v = create_vault(&ctx, "B", false).await;
    let keep = b"kept".to_vec();
    upload(&ctx, &v, &keep).await;
    commit(&ctx, &v, vec![put("k.md", 0, &keep)]).await;
    // 1200 uploaded-but-never-committed blobs (more than two GC batches).
    for i in 0..1200 {
        let d = format!("orphan {i}").into_bytes();
        let h = sha256_hex(&d);
        let st = ctx.state.blobs.put_bytes(&h, bytes::Bytes::from(d)).await.unwrap();
        ctx.state
            .db
            .with_conn(|c| {
                c.execute(
                    "INSERT INTO blobs (hash, raw_size, stored_size, compressed, created_at) VALUES (?1, ?2, ?3, 0, 0)",
                    rusqlite::params![h, st.raw_size, st.stored_size],
                )?;
                Ok(())
            })
            .unwrap();
    }
    let rep = run_gc(&ctx.state.db, &ctx.state.blobs, 30, false).unwrap();
    assert_eq!(rep.pruned_blobs, 1200, "{rep:?}");
    let left: i64 =
        ctx.state.db.with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM blobs", [], |r| r.get(0))?)).unwrap();
    assert_eq!(left, 1);
    assert_eq!(ctx.state.blobs.list_hashes().unwrap(), vec![sha256_hex(&keep)]);
}

// --- WebSocket over a real socket ---------------------------------------------------------

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message as WsMsg;

async fn serve(ctx: &Ctx) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = ctx.app.clone();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
    });
    addr
}

async fn next_json<S>(ws: &mut S) -> Value
where
    S: StreamExt<Item = Result<WsMsg, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("ws timeout").unwrap().unwrap();
        if let WsMsg::Text(t) = msg {
            return serde_json::from_str(&t).unwrap();
        }
    }
}

#[tokio::test]
async fn ws_sends_hello_and_closes_revoked_sessions() {
    let ctx = setup();
    let v = create_vault(&ctx, "W", false).await;
    let addr = serve(&ctx).await;
    let url = format!("ws://{addr}/v1/ws?token={}", ctx.token);
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();

    let hello = next_json(&mut ws).await;
    assert_eq!(hello["type"], "hello", "{hello}");
    assert_eq!(hello["vaults"], json!([{"vault_id": v, "seq": 0}]));

    let d = b"push me".to_vec();
    upload(&ctx, &v, &d).await;
    commit(&ctx, &v, vec![put("p.md", 0, &d)]).await;
    let ev = next_json(&mut ws).await;
    assert_eq!(ev["type"], "vault_changed");
    assert_eq!(ev["seq"], 1);

    // Signing out closes the socket with 4001 right away.
    let (st, _) = call_json(&ctx, Method::POST, "/v1/auth/logout", None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let close = loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("no close").unwrap().unwrap() {
            WsMsg::Close(frame) => break frame,
            _ => continue,
        }
    };
    let frame = close.expect("close frame");
    assert_eq!(u16::from(frame.code), baper_sync_proto::WS_CLOSE_SESSION_REVOKED);
    let _ = ws.send(WsMsg::Close(None)).await;
    // The subscription was released when the socket task ended.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(ctx.state.ws.tracked_users(), 0);
}
