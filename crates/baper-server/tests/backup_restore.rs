//! Operator commands end to end through the real binary: `backup` (integrity check,
//! incremental blob copies), `restore-drill` on that backup, `blobs downgrade-raw`,
//! `purge-excluded`.

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use baper_server::auth::{create_user_sync, issue_device_sync};
use baper_server::config::ServerConfig;
use baper_server::state::AppState;
use baper_sync_proto::sha256_hex;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::path::Path;
use std::process::{Command, Output};
use tower::ServiceExt;

const BIN: &str = env!("CARGO_BIN_EXE_baper-backend");

/// Run the server binary on `data` with a clean environment for its settings.
fn run(data: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(BIN);
    for (k, _) in std::env::vars() {
        if k.starts_with("BAPER_") {
            cmd.env_remove(k);
        }
    }
    cmd.env("BAPER_DATA_DIR", data).env("RUST_LOG", "warn").args(args).output().expect("run baper-backend")
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

async fn call(
    app: &axum::Router,
    token: &str,
    method: Method,
    uri: &str,
    body: Body,
    json: bool,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri).header(AUTHORIZATION, format!("Bearer {token}"));
    if json {
        b = b.header(CONTENT_TYPE, "application/json");
    }
    let resp = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let st = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// A data dir with one vault holding a compressible note, an incompressible (raw-stored)
/// file and a `.git/config` written before the server refused such paths.
async fn seed(data: &Path) -> Vec<String> {
    let state = AppState::open(ServerConfig { data_dir: data.to_path_buf(), ..Default::default() }).unwrap();
    let uid = create_user_sync(&state.db, "ops@baper.app", "strongpass123", None).unwrap();
    let token = issue_device_sync(&state.db, &uid, "Dev", "linux", 3600, 7200).unwrap().access_token;
    let app = baper_server::build_router(state.clone());
    let (st, v) = call(
        &app,
        &token,
        Method::POST,
        "/v1/vaults",
        Body::from(json!({"name": "Ops", "e2ee": false}).to_string()),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let vault = v["id"].as_str().unwrap().to_string();

    let note = b"# Notes\n\nSome text that compresses well.\n".repeat(400);
    let mut x: u32 = 99;
    let pdf: Vec<u8> = (0..300_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect();
    let mut hashes = Vec::new();
    let mut ops = Vec::new();
    for (path, data) in [("notes/a.md", &note), ("papers/p.pdf", &pdf)] {
        let h = sha256_hex(data);
        let (st, v) =
            call(&app, &token, Method::PUT, &format!("/v1/vaults/{vault}/blobs/{h}"), Body::from(data.clone()), false)
                .await;
        assert!(st.is_success(), "{st} {v}");
        ops.push(json!({"op": "put", "path": path, "base_rev": 0, "hash": h, "size": data.len(), "mtime_ms": 1}));
        hashes.push(h);
    }
    let (st, v) = call(
        &app,
        &token,
        Method::POST,
        &format!("/v1/vaults/{vault}/commit"),
        Body::from(json!({ "ops": ops }).to_string()),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // An old client's upload of an always-excluded path (the API refuses it now).
    state
        .db
        .with_conn(|c| {
            c.execute(
                "INSERT INTO files VALUES (?1, '.git/config', '.git/config', 1, ?2, 1, 0, 0, NULL, NULL, 0, NULL)",
                rusqlite::params![vault, hashes[0]],
            )?;
            Ok(())
        })
        .unwrap();
    hashes
}

#[tokio::test]
async fn backup_then_restore_drill_through_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let backups = dir.path().join("backups");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let hashes = seed(&data).await;
    let bak = backups.to_str().unwrap();

    let out = run(&data, &["backup", "--out", bak, "--dry-run"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("copy 2 of 2 blob(s)"), "{}", text(&out));
    assert!(!backups.exists());

    let out = run(&data, &["backup", "--out", bak, "--keep", "3"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("integrity ok") && text(&out).contains("2 copied"), "{}", text(&out));
    for h in &hashes {
        assert!(backups.join("blobs").join(&h[..2]).join(format!("{h}.zst")).is_file());
    }

    // Second backup: nothing new to copy.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let out = run(&data, &["backup", "--out", bak, "--keep", "3"]);
    assert!(text(&out).contains("0 copied") && text(&out).contains("2 already present"), "{}", text(&out));

    let drill = |extra: &[&str]| {
        let mut args = vec!["restore-drill", "--from", bak, "--work-dir", work.to_str().unwrap(), "--json"];
        args.extend_from_slice(extra);
        run(&data, &args)
    };
    let out = drill(&["--verify-blobs"]);
    assert!(out.status.success(), "{}", text(&out));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["integrity"], "ok");
    assert_eq!(report["referenced_blobs"], 2);
    assert_eq!(report["blobs_verified"], 2);
    assert_eq!(report["live_files"], 3);
    assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0, "scratch restore left behind");

    // Damage one blob in the backup: presence check passes, --verify-blobs fails (exit 1).
    let victim = backups.join("blobs").join(&hashes[1][..2]).join(format!("{}.zst", hashes[1]));
    let mut bytes = std::fs::read(&victim).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&victim, bytes).unwrap();
    assert!(drill(&[]).status.success());
    let out = drill(&["--verify-blobs"]);
    assert!(!out.status.success(), "{}", text(&out));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["corrupt_blobs"], 1);

    // A missing blob fails even without --verify-blobs.
    std::fs::remove_file(&victim).unwrap();
    let out = drill(&[]);
    assert!(!out.status.success());
    assert!(text(&out).contains("missing"), "{}", text(&out));
}

#[tokio::test]
async fn downgrade_raw_and_purge_excluded_through_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    seed(&data).await;

    let out = run(&data, &["blobs", "downgrade-raw"]);
    assert!(!out.status.success(), "needs --dry-run or --apply: {}", text(&out));
    let out = run(&data, &["blobs", "downgrade-raw", "--dry-run"]);
    assert!(out.status.success() && text(&out).contains("1 stored raw"), "{}", text(&out));
    let out = run(&data, &["blobs", "downgrade-raw", "--apply"]);
    assert!(out.status.success() && text(&out).contains("Rewrote 1"), "{}", text(&out));
    let out = run(&data, &["blobs", "downgrade-raw", "--dry-run"]);
    assert!(text(&out).contains("0 stored raw"), "{}", text(&out));

    let out = run(&data, &["purge-excluded", "--dry-run"]);
    assert!(out.status.success() && text(&out).contains("Would tombstone 1"), "{}", text(&out));
    let out = run(&data, &["purge-excluded"]);
    assert!(out.status.success() && text(&out).contains("Tombstoned 1"), "{}", text(&out));
    let out = run(&data, &["purge-excluded"]);
    assert!(text(&out).contains("Tombstoned 0"), "{}", text(&out));
}
