//! The wire fixtures in `fixtures/wire/` are real server responses (written by the
//! `baper-server` test `wire_fixtures`). Every fixture must deserialize into its proto type
//! and serialize back to exactly the same JSON, so clients built on these types read and
//! write the same shapes the server sends.

use baper_sync_proto::{
    AuthTokensResponse, ChangesResponse, CommitResponse, ConflictResponse, CreateUploadResponse, DeviceInfo, ErrorBody,
    ErrorCode, HealthResponse, HistoryResponse, ManifestResponse, MeResponse, MissingChunksBody, SecurityEvent,
    TotpEnableResponse, TotpSetupResponse,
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
fn error_bodies_round_trip_and_parse_codes() {
    for (name, code) in [
        ("error_bad_request", ErrorCode::BadRequest),
        ("error_invalid_body", ErrorCode::InvalidBody),
        ("error_invalid_email", ErrorCode::InvalidEmail),
        ("error_invalid_device_name", ErrorCode::InvalidDeviceName),
        ("error_blob_not_uploaded", ErrorCode::BlobNotUploaded),
        ("error_idempotency_conflict", ErrorCode::IdempotencyConflict),
        ("error_unsupported_media_type", ErrorCode::UnsupportedMediaType),
        ("error_not_found", ErrorCode::NotFound),
        ("error_method_not_allowed", ErrorCode::MethodNotAllowed),
        ("error_totp_required", ErrorCode::TotpRequired),
        ("error_totp_invalid", ErrorCode::TotpInvalid),
        ("error_unauthorized", ErrorCode::Unauthorized),
    ] {
        let e: ErrorBody = round_trip(name);
        assert_eq!(e.code, code.as_str());
        assert_eq!(e.error_code(), code);
        assert!(e.request_id.is_some(), "{name} should carry request_id");
    }
    // Structured error fixtures with extra fields.
    let conflict: ConflictResponse = round_trip("error_conflict");
    assert_eq!(ErrorCode::parse(&conflict.code), ErrorCode::Conflict);
    assert!(!conflict.conflicts.is_empty());

    let missing: MissingChunksBody = round_trip("error_missing_chunks");
    assert_eq!(ErrorCode::parse(&missing.code), ErrorCode::MissingChunks);
    assert!(!missing.missing.is_empty());

    // `login_locked` carries `retry_after`, `offset_mismatch` carries `offset`, `path_excluded` carries `path`.
    let v = fixture("error_login_locked");
    assert_eq!(v["code"], "login_locked");
    assert!(v["retry_after"].as_u64().is_some_and(|s| s > 0));
    let e: ErrorBody = serde_json::from_value(v).unwrap();
    assert_eq!(e.error_code(), ErrorCode::LoginLocked);
    assert!(!e.error.is_empty());

    let v = fixture("error_offset_mismatch");
    assert_eq!(v["code"], "offset_mismatch");
    assert!(v["offset"].as_i64().is_some());
    let e: ErrorBody = serde_json::from_value(v).unwrap();
    assert_eq!(e.error_code(), ErrorCode::OffsetMismatch);

    let v = fixture("error_path_excluded");
    assert_eq!(v["code"], "path_excluded");
    assert!(v["path"].as_str().is_some());
    let e: ErrorBody = serde_json::from_value(v).unwrap();
    assert_eq!(e.error_code(), ErrorCode::PathExcluded);
}

#[test]
fn every_error_code_is_covered_by_fixture_or_explicitly_classified() {
    // Transient, synthetic, or size-limit codes without standalone wire fixtures; every other
    // client-facing code must have a real `fixtures/wire/error_<name>.json` checked above.
    const NO_FIXTURE: &[ErrorCode] = &[
        ErrorCode::WeakPassword,
        ErrorCode::TotpNotEnabled,
        ErrorCode::TotpAlreadyEnabled,
        ErrorCode::Forbidden,
        ErrorCode::PayloadTooLarge,
        ErrorCode::QuotaExceeded,
        ErrorCode::RateLimited,
        ErrorCode::Internal,
        ErrorCode::RetryUpload,
        ErrorCode::DbBusy,
        ErrorCode::ServiceUnavailable,
        ErrorCode::RequestTimeout,
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/wire");
    for &code in ErrorCode::ALL {
        let path = dir.join(format!("error_{}.json", code.as_str()));
        if !path.is_file() {
            assert!(
                NO_FIXTURE.contains(&code),
                "ErrorCode::{code:?} ({}) lacks a wire fixture at {} and is not in NO_FIXTURE",
                code.as_str(),
                path.display()
            );
        }
    }
}
