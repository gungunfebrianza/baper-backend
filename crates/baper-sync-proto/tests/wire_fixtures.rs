//! The wire fixtures in `fixtures/wire/` are real server responses (written by the
//! `baper-server` test `wire_fixtures`). Every fixture must deserialize into its proto type
//! and serialize back to exactly the same JSON, so clients built on these types read and
//! write the same shapes the server sends.

use baper_sync_proto::{
    AuthTokensResponse, ChangesResponse, CommitResponse, CreateUploadResponse, DeviceInfo, ErrorBody, HealthResponse,
    HistoryResponse, ManifestResponse, MeResponse, SecurityEvent, TotpEnableResponse, TotpSetupResponse,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

fn fixture(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/wire").join(format!("{name}.json"));
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap()
}

fn round_trip<T: DeserializeOwned + Serialize>(name: &str) -> T {
    let v = fixture(name);
    let parsed: T = serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(serde_json::to_value(&parsed).unwrap(), v, "{name}: re-serialized JSON differs");
    parsed
}

#[test]
fn every_wire_fixture_round_trips_through_its_type() {
    let m: ManifestResponse = round_trip("manifest");
    assert!(m.files.iter().any(|f| f.meta.is_some()) && m.files.iter().any(|f| f.meta.is_none()));
    let c: ChangesResponse = round_trip("changes");
    assert!(c.changes.iter().any(|f| f.meta.is_some()));
    let h: HistoryResponse = round_trip("history");
    assert!(h.revisions.iter().any(|f| f.meta.is_some()));
    round_trip::<CommitResponse>("commit_response");
    let d: Vec<DeviceInfo> = round_trip("devices");
    assert!(d.iter().any(|x| x.current));
    round_trip::<DeviceInfo>("device_rename");
    let ev: Vec<SecurityEvent> = round_trip("security_events");
    assert!(ev.iter().any(|e| e.kind == "login_new_device"));
    round_trip::<MeResponse>("me");
    round_trip::<CreateUploadResponse>("upload_create");
    round_trip::<AuthTokensResponse>("login_tokens");
    round_trip::<TotpSetupResponse>("totp_setup");
    let codes: TotpEnableResponse = round_trip("totp_enable");
    assert_eq!(codes.recovery_codes.len(), 10);
    let health: HealthResponse = round_trip("healthz");
    for f in ["device_rename", "totp", "password_reset", "security_events", "client_meta"] {
        assert!(health.features.iter().any(|x| x == f), "healthz fixture lacks {f}");
    }
}

#[test]
fn login_error_bodies() {
    for (name, code) in [
        ("error_totp_required", "totp_required"),
        ("error_totp_invalid", "totp_invalid"),
        ("error_unauthorized", "unauthorized"),
    ] {
        let e: ErrorBody = round_trip(name);
        assert_eq!(e.code, code);
    }
    // `login_locked` carries `retry_after` (seconds) next to error/code; clients also get `Retry-After`.
    let v = fixture("error_login_locked");
    assert_eq!(v["code"], "login_locked");
    assert!(v["retry_after"].as_u64().is_some_and(|s| s > 0));
    let e: ErrorBody = serde_json::from_value(v).unwrap();
    assert!(!e.error.is_empty());
}
