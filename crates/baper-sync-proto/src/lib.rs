//! Shared wire types, hashing, path normalization, layout sync rules, JSON
//! state merge, and E2EE envelope helpers shared between `baper-server` and
//! Baper desktop clients.

pub mod e2ee;
pub mod merge;
pub mod paths;
pub mod retry;
pub mod rules;
pub mod state_hash;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Compute lowercase hex SHA-256 digest of `bytes` (matches Baper `files::revision`).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Validate a 64-char lowercase hex SHA-256 hash.
pub fn is_valid_sha256(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub db_ok: bool,
    pub blobs_ok: bool,
    /// Sync protocol version (0 = pre-protocol-2 server that did not report it).
    #[serde(default)]
    pub protocol: u32,
    /// Largest blob the server accepts (0 = unknown).
    #[serde(default)]
    pub max_blob_bytes: u64,
    /// Optional server features, e.g. `resumable_uploads`, `vault_scoped_blobs`.
    #[serde(default)]
    pub features: Vec<String>,
}

/// Current sync protocol version spoken by this server.
pub const SYNC_PROTOCOL_VERSION: u32 = 2;

/// Feature flags advertised by `GET /healthz` for protocol 2.
pub const SERVER_FEATURES: &[&str] = &[
    "resumable_uploads",
    "vault_scoped_blobs",
    "raw_blobs",
    "restore_tombstone",
    "recreate_deleted",
    "server_sync_rules",
    "retry_after",
    "device_rename",
    "totp",
    "password_reset",
    "security_events",
    "client_meta",
    // `GET /v1/sync-rules` serves the hard-excluded path set (`rules::SyncRulesDocument`).
    "sync_rules",
    // `GET .../blobs/{hash}` sends `Content-Length` and honours single `Range` / `If-Range`.
    "blob_ranges",
    // `POST .../commit?dry_run=true` answers a `CommitPreflightResponse` without writing.
    "commit_preflight",
    // `quota_exceeded` errors carry `scope`, `quota_bytes`, `used_bytes`, `needed_bytes`, `available_bytes`.
    "quota_details",
    // WebSocket: `hello` on connect, `resync` after missed events, server pings, and close
    // code 4001 (session revoked) / 4002 (access token expired).
    "ws_hello",
    "ws_resync",
    "ws_heartbeat",
    // `GET .../manifest?at=<unix ms>` returns the vault as it was at that time (within retention).
    "manifest_at",
    // `POST /v1/vaults/{id}/blobs/compose` builds a blob from uploaded chunks and
    // `GET /v1/vaults/{id}/blobs/{hash}/chunks` lists the chunks a blob was composed from.
    "chunked_blobs",
    // Mutating endpoints (`POST /v1/vaults`, `POST .../commit`, `POST .../uploads`) honour
    // `Idempotency-Key` so retries after transient failures do not duplicate work.
    "idempotency_keys",
    // `GET .../manifest` sends `ETag: "seq-<N>"` (honouring `If-None-Match` -> 304) and
    // accepts optional cursor pagination (`?after=<path>&limit=<N>`).
    "manifest_etag",
    "manifest_pagination",
    // Next-gen platform features:
    "virtual_compose",
    "zstd_wire",
    "blob_batch",
    "vault_state_hash",
    "ws_repair",
    "ws_presence",
    "rename_lineage",
    "batch_restore",
    "trash_purge",
    "server_diff",
    "multi_handoff",
    "storage_breakdown",
    "api_tokens",
    "inbox",
    "vault_shares",
    "vault_webhooks",
    "vault_export",
    "device_pairing",
    "passkeys",
    "delta_patch",
    "encrypted_snapshots",
    "e2ee_key_wrap",
    "sparse_sync",
    "admin_api",
];

/// Close code sent when the server is restarting / shutting down (reconnect with jittered backoff).
pub const WS_CLOSE_GOING_AWAY: u16 = 1001;
/// Close code sent when the device's session was revoked (sign out; do not reconnect).
pub const WS_CLOSE_SESSION_REVOKED: u16 = 4001;
/// Close code sent when the access token expired (refresh it, then reconnect).
pub const WS_CLOSE_TOKEN_EXPIRED: u16 = 4002;

/// Numbers behind a `quota_exceeded` error (feature `quota_details`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuotaInfo {
    /// `vault` or `account`.
    pub scope: String,
    pub quota_bytes: i64,
    /// Live bytes stored before the commit.
    pub used_bytes: i64,
    /// Net bytes the commit adds.
    pub needed_bytes: i64,
}

impl QuotaInfo {
    /// Bytes still free before the commit (never negative).
    pub fn available_bytes(&self) -> i64 {
        (self.quota_bytes - self.used_bytes).max(0)
    }
}

/// `POST /v1/vaults/{id}/commit?dry_run=true` answer (feature `commit_preflight`): what the
/// commit would do, checked inside the same transaction logic as a real commit and rolled
/// back. Lets a client warn about conflicts or quota before uploading any blob.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitPreflightResponse {
    pub vault_id: String,
    pub latest_seq: i64,
    /// True when the commit would succeed once `missing_blobs` are uploaded.
    pub ok: bool,
    /// Ops that would be applied (renames count as a delete plus a put).
    pub would_commit: usize,
    pub conflicts: Vec<ConflictDetail>,
    /// Hashes the vault cannot use yet; upload them before the real commit.
    pub missing_blobs: Vec<String>,
    /// Set when the commit would exceed a quota.
    pub quota: Option<QuotaInfo>,
    /// Net change in live bytes the commit would make.
    pub delta_bytes: i64,
}

/// One vault's position in the `hello` WebSocket message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultSeq {
    pub vault_id: String,
    pub seq: i64,
}

/// Largest accepted `meta` string on a commit `put` op (bytes).
pub const MAX_CLIENT_META_BYTES: usize = 512;

/// `POST /v1/vaults/{id}/uploads` body: start a resumable upload of blob `hash`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateUploadRequest {
    pub hash: String,
    pub size: i64,
}

/// `POST /v1/vaults/{id}/uploads` response. `upload_id` is `None` (and `complete` true)
/// when the blob is already visible to the vault.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateUploadResponse {
    pub upload_id: Option<String>,
    pub offset: i64,
    #[serde(default)]
    pub complete: bool,
}

/// `PATCH /v1/vaults/{id}/uploads/{upload_id}` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UploadOffsetResponse {
    pub offset: i64,
}

/// `POST /v1/vaults/{id}/uploads/{upload_id}/complete` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompleteUploadResponse {
    pub hash: String,
    #[serde(default)]
    pub raw_size: i64,
    #[serde(default)]
    pub stored_size: i64,
    #[serde(default)]
    pub deduplicated: bool,
}

/// Header carrying the per-request correlation id. The server echoes a client-supplied
/// value (when it is a short token) or generates one; error bodies repeat it as `request_id`.
pub const REQUEST_ID_HEADER: &str = "x-request-id";
/// Client-supplied key making a mutating request safe to retry (`POST /v1/vaults`, `commit`, `uploads`).
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
/// Set to `"true"` when a response was replayed from a previous request with the same `Idempotency-Key`.
pub const IDEMPOTENCY_REPLAYED_HEADER: &str = "idempotency-replayed";

/// Machine-readable `code` of every error body the server sends (`{"error", "code", ...}`).
///
/// The serialized names are part of the wire protocol and never change. Codes a client does
/// not know yet deserialize as [`ErrorCode::Unknown`]; branch on [`ErrorCode::http_status`]
/// or [`ErrorCode::is_retryable`] for those.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ErrorCode {
    /// 400: the request is invalid (see `error` for the reason).
    BadRequest,
    /// 400/422: the JSON body is malformed or does not match the expected shape.
    InvalidBody,
    /// 400: the email address is missing or malformed.
    InvalidEmail,
    /// 400: the password does not meet minimum strength requirements.
    WeakPassword,
    /// 400: the device name is empty, too long, or contains control characters.
    InvalidDeviceName,
    /// 400: two-factor authentication is not enabled for this account.
    TotpNotEnabled,
    /// 400: a referenced blob has not been uploaded to this vault yet.
    BlobNotUploaded,
    /// 400: the path is in a folder or file type that is never synced (`path`).
    PathExcluded,
    /// 401: missing, invalid, expired or revoked credentials.
    Unauthorized,
    /// 401: the account has 2FA enabled and the request carries no code.
    TotpRequired,
    /// 401: the 2FA or recovery code is wrong.
    TotpInvalid,
    /// 403: authenticated, but not allowed to do this.
    Forbidden,
    /// 404: no such resource or route.
    NotFound,
    /// 405: the route exists but not with this method.
    MethodNotAllowed,
    /// 409: the request conflicts with the current state (sync conflicts carry `conflicts`).
    Conflict,
    /// 409: two-factor authentication is already enabled on this account.
    TotpAlreadyEnabled,
    /// 409: an `Idempotency-Key` was reused with a different request payload.
    IdempotencyConflict,
    /// 409: resumable upload offset differs from the server's (`offset`).
    OffsetMismatch,
    /// 409: chunks must be uploaded before composing (`missing`).
    MissingChunks,
    /// 413: the body or blob is too large.
    PayloadTooLarge,
    /// 415: missing or wrong `Content-Type`.
    UnsupportedMediaType,
    /// 429: too many requests; honour `Retry-After`.
    RateLimited,
    /// 429: too many failed sign-ins; honour `retry_after`.
    LoginLocked,
    /// 500: unexpected server error; report the `request_id`.
    Internal,
    /// 503: the blob vanished during its upload; upload it again.
    RetryUpload,
    /// 503: the database is busy; retry after `Retry-After`.
    DbBusy,
    /// 503: the server is temporarily unable to handle the request.
    ServiceUnavailable,
    /// 504: the server timed out while handling the request; retry later.
    RequestTimeout,
    /// 507: a storage quota would be exceeded (details with feature `quota_details`).
    QuotaExceeded,
    /// A code this version of the protocol crate does not know.
    #[serde(other)]
    Unknown,
}

impl ErrorCode {
    /// Every known code (excluding [`ErrorCode::Unknown`]).
    pub const ALL: &'static [ErrorCode] = &[
        Self::BadRequest,
        Self::InvalidBody,
        Self::InvalidEmail,
        Self::WeakPassword,
        Self::InvalidDeviceName,
        Self::TotpNotEnabled,
        Self::BlobNotUploaded,
        Self::PathExcluded,
        Self::Unauthorized,
        Self::TotpRequired,
        Self::TotpInvalid,
        Self::Forbidden,
        Self::NotFound,
        Self::MethodNotAllowed,
        Self::Conflict,
        Self::TotpAlreadyEnabled,
        Self::IdempotencyConflict,
        Self::OffsetMismatch,
        Self::MissingChunks,
        Self::PayloadTooLarge,
        Self::UnsupportedMediaType,
        Self::RateLimited,
        Self::LoginLocked,
        Self::Internal,
        Self::RetryUpload,
        Self::DbBusy,
        Self::ServiceUnavailable,
        Self::RequestTimeout,
        Self::QuotaExceeded,
    ];

    /// Wire name (the serialized form).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::InvalidBody => "invalid_body",
            Self::InvalidEmail => "invalid_email",
            Self::WeakPassword => "weak_password",
            Self::InvalidDeviceName => "invalid_device_name",
            Self::TotpNotEnabled => "totp_not_enabled",
            Self::BlobNotUploaded => "blob_not_uploaded",
            Self::PathExcluded => "path_excluded",
            Self::Unauthorized => "unauthorized",
            Self::TotpRequired => "totp_required",
            Self::TotpInvalid => "totp_invalid",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::Conflict => "conflict",
            Self::TotpAlreadyEnabled => "totp_already_enabled",
            Self::IdempotencyConflict => "idempotency_conflict",
            Self::OffsetMismatch => "offset_mismatch",
            Self::MissingChunks => "missing_chunks",
            Self::PayloadTooLarge => "payload_too_large",
            Self::UnsupportedMediaType => "unsupported_media_type",
            Self::RateLimited => "rate_limited",
            Self::LoginLocked => "login_locked",
            Self::Internal => "internal",
            Self::RetryUpload => "retry_upload",
            Self::DbBusy => "db_busy",
            Self::ServiceUnavailable => "service_unavailable",
            Self::RequestTimeout => "request_timeout",
            Self::QuotaExceeded => "quota_exceeded",
            Self::Unknown => "unknown",
        }
    }

    /// Parse a wire name; unknown names give [`ErrorCode::Unknown`].
    pub fn parse(s: &str) -> Self {
        Self::ALL.iter().copied().find(|c| c.as_str() == s).unwrap_or(Self::Unknown)
    }

    /// HTTP status the server answers with for this code. `InvalidBody` may also be sent
    /// as 422 for a well-formed body of the wrong shape.
    pub const fn http_status(self) -> u16 {
        match self {
            Self::BadRequest
            | Self::InvalidBody
            | Self::InvalidEmail
            | Self::WeakPassword
            | Self::InvalidDeviceName
            | Self::TotpNotEnabled
            | Self::BlobNotUploaded
            | Self::PathExcluded => 400,
            Self::Unauthorized | Self::TotpRequired | Self::TotpInvalid => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::Conflict
            | Self::TotpAlreadyEnabled
            | Self::IdempotencyConflict
            | Self::OffsetMismatch
            | Self::MissingChunks => 409,
            Self::PayloadTooLarge => 413,
            Self::UnsupportedMediaType => 415,
            Self::RateLimited | Self::LoginLocked => 429,
            Self::Internal | Self::Unknown => 500,
            Self::RetryUpload | Self::DbBusy | Self::ServiceUnavailable => 503,
            Self::RequestTimeout => 504,
            Self::QuotaExceeded => 507,
        }
    }

    /// Whether repeating the same request later can succeed without changing it.
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::RateLimited
                | Self::LoginLocked
                | Self::RetryUpload
                | Self::DbBusy
                | Self::ServiceUnavailable
                | Self::RequestTimeout
        )
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Common shape of every error response. Specific errors add fields next to these
/// (`conflicts`, `missing`, `offset`, `retry_after`, quota numbers, ...).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorBody {
    pub error: String,
    pub code: String,
    /// Correlation id of the failed request (also in the `X-Request-Id` header).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl ErrorBody {
    /// Typed form of [`ErrorBody::code`].
    pub fn error_code(&self) -> ErrorCode {
        ErrorCode::parse(&self.code)
    }
}

/// Role of a user inside a shared or owned vault.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum VaultRole {
    Viewer = 1,
    Editor = 2,
    Owner = 3,
}

impl VaultRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Editor => "editor",
            Self::Owner => "owner",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "viewer" => Some(Self::Viewer),
            "editor" => Some(Self::Editor),
            "owner" => Some(Self::Owner),
            _ => None,
        }
    }
}

fn default_owner_role() -> VaultRole {
    VaultRole::Owner
}

/// A cloud project ("vault") metadata record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultInfo {
    pub id: String,
    pub name: String,
    #[serde(default = "default_owner_role")]
    pub role: VaultRole,
    pub e2ee: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e2ee_salt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e2ee_check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee_wrapped_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee_key_version: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_hash: Option<String>,
    pub archived: bool,
    pub latest_seq: i64,
    pub file_count: i64,
    pub total_bytes: i64,
    pub quota_bytes: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateVaultRequest {
    pub name: String,
    #[serde(default)]
    pub e2ee: bool,
    #[serde(default)]
    pub e2ee_salt: Option<String>,
    #[serde(default)]
    pub e2ee_check: Option<String>,
    #[serde(default)]
    pub e2ee_wrapped_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateVaultRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub archived: Option<bool>,
    /// Rotate E2EE passphrase in O(1) by updating salt + check + wrapped DEK.
    #[serde(default)]
    pub e2ee_salt: Option<String>,
    #[serde(default)]
    pub e2ee_check: Option<String>,
    #[serde(default)]
    pub e2ee_wrapped_key: Option<String>,
}

/// One live file or tombstone in a vault manifest or change feed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub rev: i64,
    pub hash: String,
    pub size: i64,
    pub mtime_ms: i64,
    pub deleted: bool,
    pub updated_by: Option<String>,
    pub updated_at: i64,
    /// Opaque client metadata of this revision (feature `client_meta`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangeEntry {
    pub seq: i64,
    pub path: String,
    pub rev: i64,
    pub hash: String,
    pub size: i64,
    pub mtime_ms: i64,
    pub deleted: bool,
    pub device_id: Option<String>,
    pub created_at: i64,
    /// Opaque client metadata of this revision (feature `client_meta`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<String>,
    /// Previous path when this change originated from a rename (feature `rename_lineage`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_path: Option<String>,
    /// Semantic op kind (`put`, `delete`, `rename`, `restore`, `patch`, `inbox`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangesResponse {
    pub vault_id: String,
    pub since: i64,
    pub latest_seq: i64,
    pub has_more: bool,
    pub changes: Vec<ChangeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestResponse {
    pub vault_id: String,
    pub seq: i64,
    pub files: Vec<FileEntry>,
    /// Present only when the caller passed `?limit=...` (`manifest_pagination`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_more: Option<bool>,
    /// Last path in this page; pass as `?after=...` to fetch the next page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MissingBlobsRequest {
    pub hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MissingBlobsResponse {
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlobUploadResponse {
    pub hash: String,
    pub raw_size: i64,
    pub stored_size: i64,
    pub deduplicated: bool,
}

/// Most chunks one `POST /v1/vaults/{id}/blobs/compose` may name.
pub const MAX_COMPOSE_CHUNKS: usize = 4096;
/// Largest single chunk accepted by `POST /v1/vaults/{id}/blobs/compose` (8 MiB).
pub const MAX_CHUNK_BYTES: i64 = 8 * 1024 * 1024;

/// One chunk of a composed blob: the chunk's own blob hash and its length in bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkRef {
    pub hash: String,
    pub size: i64,
}

/// `POST /v1/vaults/{id}/blobs/compose` body: store blob `hash` (`size` bytes) as the
/// concatenation of `chunks`, in order. Every chunk must already be visible to the vault.
/// Answered with [`BlobUploadResponse`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeBlobRequest {
    pub hash: String,
    pub size: i64,
    pub chunks: Vec<ChunkRef>,
}

/// `GET /v1/vaults/{id}/blobs/{hash}/chunks` response: the chunks a composed blob was built from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlobChunksResponse {
    pub hash: String,
    pub size: i64,
    pub chunks: Vec<ChunkRef>,
}

/// 409 `missing_chunks` body of `POST /v1/vaults/{id}/blobs/compose`: the chunk hashes the
/// vault cannot use yet (upload them, then retry).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MissingChunksBody {
    pub error: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CommitOp {
    Put {
        path: String,
        base_rev: i64,
        hash: String,
        size: i64,
        mtime_ms: i64,
        /// Optional opaque client metadata (at most [`MAX_CLIENT_META_BYTES`]), stored on the
        /// revision and echoed on manifest / changes / history entries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        meta: Option<String>,
    },
    Delete {
        path: String,
        base_rev: i64,
    },
    Rename {
        from_path: String,
        from_base_rev: i64,
        to_path: String,
        to_base_rev: i64,
        hash: String,
        size: i64,
        mtime_ms: i64,
        /// Optional opaque client metadata for the new revision at `to_path`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        meta: Option<String>,
    },
    /// Delta-patch commit (`feature: delta_patch`): server reconstructs new blob from
    /// `base_hash` + `patch_b64` (`codec`: `"zstd_dict"` or `"json_patch"`), verifies
    /// resulting SHA-256 == `hash` and size == `size`, and commits atomically.
    Patch {
        path: String,
        base_rev: i64,
        base_hash: String,
        hash: String,
        size: i64,
        mtime_ms: i64,
        codec: String,
        patch_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        meta: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitRequest {
    pub ops: Vec<CommitOp>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommittedFile {
    pub path: String,
    pub rev: i64,
    pub seq: i64,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitResponse {
    pub vault_id: String,
    pub latest_seq: i64,
    pub committed: Vec<CommittedFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictDetail {
    pub path: String,
    pub expected_rev: i64,
    pub current_rev: i64,
    pub current_hash: String,
    pub current_deleted: bool,
    pub reason: String,
    /// Hash of the common-ancestor revision (`expected_rev`) for 3-way merge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_hash: Option<String>,
    /// Friendly name of the device that wrote `current_rev`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_device_name: Option<String>,
    /// Unix ms timestamp of `current_rev`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_updated_at: Option<i64>,
    /// Client metadata of `current_rev`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_meta: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictResponse {
    pub error: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub conflicts: Vec<ConflictDetail>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileSettings {
    pub rev: i64,
    pub settings: serde_json::Value,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateProfileSettingsRequest {
    pub base_rev: i64,
    pub settings: serde_json::Value,
}

/// Real-time WebSocket message pushed from server to connected devices.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsEvent {
    VaultChanged {
        vault_id: String,
        seq: i64,
        origin_device_id: Option<String>,
    },
    ProfileChanged {
        rev: i64,
        origin_device_id: Option<String>,
    },
    HandoffUpdated {
        vault_id: String,
        doc_path: String,
        line: i64,
        device_id: String,
        device_name: String,
    },
    /// An account security event (see [`SecurityEvent`]); clients toast `login_new_device`.
    SecurityEvent {
        kind: String,
        device_name: Option<String>,
        created_at: i64,
        /// Device whose action caused the event (clients ignore their own events).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin_device_id: Option<String>,
    },
    Pong,
    /// First message on every connection (feature `ws_hello`): the current `seq` of every
    /// vault the user can open, so a reconnecting client knows what is stale at once.
    Hello {
        vaults: Vec<VaultSeq>,
        server_time: i64,
    },
    /// The server dropped events for this connection (it fell behind): compare every
    /// vault's `seq` again (`HEAD /v1/vaults/{id}/seq`) instead of trusting missed pushes.
    Resync {
        reason: String,
        vaults: Vec<VaultSeq>,
    },
    /// Active bit-rot self-healing (`ws_repair`): server asks healthy clients to re-upload
    /// quarantined/missing blobs if they hold a matching local copy.
    RepairRequested {
        vault_id: String,
        hashes: Vec<String>,
    },
    /// Ephemeral collaborative presence in shared vaults (`ws_presence`, never persisted).
    PresenceUpdated {
        vault_id: String,
        user_id: String,
        email: String,
        device_id: String,
        device_name: String,
        doc_path: String,
        editing: bool,
        ts: i64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevisionInfo {
    pub id: i64,
    pub path: String,
    pub rev: i64,
    pub hash: String,
    pub size: i64,
    pub mtime_ms: i64,
    pub deleted: bool,
    pub device_id: Option<String>,
    pub created_at: i64,
    /// Opaque client metadata of this revision (feature `client_meta`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<String>,
    /// Previous path when this revision came from a rename (`rename_lineage`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryResponse {
    pub vault_id: String,
    pub path: Option<String>,
    pub revisions: Vec<RevisionInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestoreRevisionRequest {
    pub path: String,
    pub rev: i64,
    /// Optional optimistic concurrency guard: when set, fails with 409 if the live file's
    /// current revision differs from `base_rev`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_rev: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
    /// TOTP code or recovery code when the account has 2FA enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthTokensResponse {
    pub user_id: String,
    pub email: String,
    pub device_id: String,
    pub device_name: String,
    pub access_token: String,
    pub refresh_token: String,
    pub access_expires_at: i64,
    pub refresh_expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub current: bool,
    /// Per-vault last synced `seq` reported by this device (omitted when never reported).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_seqs: Option<std::collections::BTreeMap<String, i64>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisterInviteRequest {
    pub invite_token: String,
    pub email: String,
    pub password: String,
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

/// `PATCH /v1/auth/devices/{id}` body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RenameDeviceRequest {
    pub name: String,
}

/// `GET /v1/auth/me` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeResponse {
    pub user_id: String,
    pub email: String,
    pub device_id: String,
    pub device_name: String,
    #[serde(default)]
    pub totp_enabled: bool,
}

/// `POST /v1/auth/2fa/setup` response (pending until enabled).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpSetupResponse {
    pub secret: String,
    pub otpauth_url: String,
}

/// `POST /v1/auth/2fa/enable` body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpEnableRequest {
    pub code: String,
}

/// `POST /v1/auth/2fa/enable` response: single-use recovery codes, shown once.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpEnableResponse {
    pub recovery_codes: Vec<String>,
}

/// `POST /v1/auth/2fa/disable` body (`code` = TOTP or recovery code).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpDisableRequest {
    pub password: String,
    pub code: String,
}

/// `POST /v1/auth/password-reset/request` body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordResetRequest {
    pub email: String,
}

/// `POST /v1/auth/password-reset/confirm` body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordResetConfirmRequest {
    pub email: String,
    pub token: String,
    pub new_password: String,
}

/// One entry of `GET /v1/auth/security-events` (newest first).
///
/// `kind`: `login_new_device`, `login`, `password_changed`, `password_reset`,
/// `totp_enabled`, `totp_disabled`, `device_revoked`, `login_locked`, `token_theft_suspected`,
/// `passkey_added`, `passkey_removed`, `api_token_created`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityEvent {
    pub id: i64,
    pub kind: String,
    pub device_name: Option<String>,
    pub ip: Option<String>,
    pub created_at: i64,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandoffState {
    pub vault_id: String,
    pub doc_path: String,
    pub line: i64,
    pub col: i64,
    pub scroll_top: i64,
    #[serde(default)]
    pub basket_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    pub device_id: String,
    pub device_name: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateHandoffRequest {
    pub doc_path: String,
    #[serde(default)]
    pub line: i64,
    #[serde(default)]
    pub col: i64,
    #[serde(default)]
    pub scroll_top: i64,
    #[serde(default)]
    pub basket_paths: Vec<String>,
    /// Optional extensible workspace state (open tabs, PDF viewport, or E2EE ciphertext).
    #[serde(default)]
    pub payload: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultMemberInfo {
    pub user_id: String,
    pub email: String,
    pub role: VaultRole,
    pub added_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee_wrapped_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AddMemberRequest {
    pub email: String,
    pub role: VaultRole,
    #[serde(default)]
    pub e2ee_wrapped_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateMemberRequest {
    pub role: VaultRole,
    #[serde(default)]
    pub e2ee_wrapped_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivityEntry {
    pub seq: i64,
    pub path: String,
    pub rev: i64,
    pub deleted: bool,
    pub device_id: Option<String>,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub vault_id: String,
    pub kind: String,
    pub seq: i64,
    pub model_id: String,
    pub blob_hash: String,
    pub size: i64,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub encrypted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PutSnapshotRequest {
    pub seq: i64,
    #[serde(default)]
    pub model_id: String,
    pub blob_hash: String,
    pub size: i64,
    #[serde(default)]
    pub encrypted: bool,
}

// ---------------------------------------------------------------------------
// Next-Gen Platform Wire Types (Batch Restore, Diff, Trash Purge, Breakdown,
// PATs, Inbox, Shares, Webhooks, Device Pairing, Passkeys, Sync Status)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchRestoreItem {
    pub path: String,
    pub rev: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchRestoreRequest {
    /// Restore specific `(path, rev)` pairs.
    #[serde(default)]
    pub items: Vec<BatchRestoreItem>,
    /// Alternatively, rewind the vault (or `prefix`) to this Unix ms timestamp.
    #[serde(default)]
    pub at: Option<i64>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchRestoreResponse {
    pub vault_id: String,
    pub latest_seq: i64,
    pub dry_run: bool,
    pub restored: Vec<CommittedFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PurgeTrashRequest {
    /// Empty list = purge all soft-deleted tombstones in this vault.
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PurgeTrashResponse {
    pub vault_id: String,
    pub purged_files: usize,
    pub purged_revisions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffResponse {
    pub vault_id: String,
    pub path: String,
    pub from_rev: i64,
    pub to_rev: i64,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub unified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathUsageItem {
    pub path: String,
    pub size: i64,
    pub revisions: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultUsageBreakdown {
    pub vault_id: String,
    pub live_files: i64,
    pub live_bytes: i64,
    pub stored_bytes: i64,
    pub history_revisions: i64,
    pub history_bytes: i64,
    pub trash_files: i64,
    pub snapshot_bytes: i64,
    pub pending_bytes: i64,
    pub quota_bytes: Option<i64>,
    pub savings_ratio_pct: i64,
    pub largest_files: Vec<PathUsageItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportSyncStateRequest {
    pub vault_id: String,
    pub seq: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateApiTokenRequest {
    pub name: String,
    /// Optional vault scope (`None` = all vaults owned/accessible by the user).
    #[serde(default)]
    pub vault_id: Option<String>,
    /// `"viewer"`, `"editor"`, or `"inbox"`.
    pub role: String,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub expires_in_days: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiTokenInfo {
    pub id: String,
    pub name: String,
    pub vault_id: Option<String>,
    pub role: String,
    pub path_prefix: Option<String>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateApiTokenResponse {
    pub token: String,
    pub info: ApiTokenInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InboxCaptureRequest {
    /// Target path (defaults to `inbox/<timestamp>-<slug>.md` when omitted).
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    pub content: String,
    /// Append to existing file instead of creating a new one.
    #[serde(default)]
    pub append: bool,
    #[serde(default)]
    pub meta: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InboxCaptureResponse {
    pub vault_id: String,
    pub path: String,
    pub rev: i64,
    pub seq: i64,
    pub hash: String,
    pub size: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateShareRequest {
    pub path: String,
    #[serde(default)]
    pub is_prefix: bool,
    #[serde(default)]
    pub password: Option<String>,
    /// Optional opaque client E2EE hint/metadata (never the secret key, which stays in `#k=`).
    #[serde(default)]
    pub e2ee_meta: Option<String>,
    #[serde(default)]
    pub expires_in_hours: Option<i64>,
    #[serde(default)]
    pub max_views: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareInfo {
    pub id: String,
    pub vault_id: String,
    pub path_prefix: String,
    pub is_prefix: bool,
    pub has_password: bool,
    pub e2ee_meta: Option<String>,
    pub expires_at: Option<i64>,
    pub max_views: Option<i64>,
    pub view_count: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateShareResponse {
    pub token: String,
    pub share: ShareInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicShareResponse {
    pub vault_name: String,
    pub e2ee: bool,
    pub e2ee_meta: Option<String>,
    pub path_prefix: String,
    pub is_prefix: bool,
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateWebhookRequest {
    pub url: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookInfo {
    pub id: String,
    pub vault_id: String,
    pub url: String,
    pub events: Vec<String>,
    pub path_prefix: Option<String>,
    pub enabled: bool,
    pub failure_count: i64,
    pub last_error: Option<String>,
    pub last_delivered_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateWebhookResponse {
    pub secret: String,
    pub webhook: WebhookInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StartPairingRequest {
    pub requester_pubkey: String,
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StartPairingResponse {
    pub pairing_id: String,
    pub code: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovePairingRequest {
    pub code: String,
    /// Optional E2EE-encrypted vault-key bundle sealed to `requester_pubkey`.
    #[serde(default)]
    pub encrypted_bundle: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingStatusResponse {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_bundle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<AuthTokensResponse>,
}

/// `POST /v1/auth/passkeys/register/start` body. A passkey signs in without the password, so
/// adding one requires it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyRegisterStartRequest {
    pub current_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyRegisterStartResponse {
    pub challenge_id: String,
    pub challenge: String,
    pub rp_id: String,
    pub user_id: String,
    pub user_email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyRegisterFinishRequest {
    pub challenge_id: String,
    pub credential_id: String,
    pub public_key_spki: String,
    #[serde(default = "default_passkey_alg")]
    pub algorithm: String,
    pub name: String,
    /// Base64 signature or attestation proof over `challenge` (verified on finish).
    pub client_data_json: String,
}

fn default_passkey_alg() -> String {
    "ES256".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyInfo {
    pub id: String,
    pub credential_id: String,
    pub name: String,
    pub algorithm: String,
    pub sign_count: i64,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyLoginStartRequest {
    pub email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyLoginStartResponse {
    pub challenge_id: String,
    pub challenge: String,
    pub allow_credentials: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyLoginFinishRequest {
    pub challenge_id: String,
    pub credential_id: String,
    pub client_data_json: String,
    /// Base64/base64url WebAuthn `authenticatorData` (>= 37 bytes: rpIdHash || flags || signCount).
    pub authenticator_data_b64: String,
    /// Base64/base64url asymmetric signature (`ES256` DER/raw-64 or `EdDSA` raw-64) over
    /// `authenticatorData || SHA-256(clientDataJSON)`.
    pub signature_b64: String,
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingLookupResponse {
    pub status: String,
    pub requester_pubkey: String,
    pub device_name: String,
    pub platform: String,
    pub expires_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_validation_works() {
        let h = sha256_hex(b"hello baper");
        assert_eq!(h.len(), 64);
        assert!(is_valid_sha256(&h));
        assert!(!is_valid_sha256("not-a-hash"));
        assert!(!is_valid_sha256(&h.to_uppercase()));
    }

    #[test]
    fn error_code_round_trips_and_handles_unknown() {
        let mut seen = std::collections::HashSet::new();
        for &code in ErrorCode::ALL {
            assert!(seen.insert(code.as_str()), "duplicate wire name {}", code.as_str());
            assert_eq!(ErrorCode::parse(code.as_str()), code);
            assert_eq!(code.to_string(), code.as_str());
            let json = serde_json::to_string(&code).unwrap();
            assert_eq!(json, format!("\"{}\"", code.as_str()));
            let back: ErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, code);
            assert!((400..600).contains(&code.http_status()), "{code} has non-error status");
        }
        // Forward compatibility: unknown codes deserialize as ErrorCode::Unknown.
        let future: ErrorCode = serde_json::from_str("\"some_future_code\"").unwrap();
        assert_eq!(future, ErrorCode::Unknown);
        assert_eq!(ErrorCode::parse("some_future_code"), ErrorCode::Unknown);
        assert!(!ErrorCode::Unknown.is_retryable());
        assert!(ErrorCode::DbBusy.is_retryable());
        assert!(ErrorCode::RateLimited.is_retryable());
        assert!(!ErrorCode::BadRequest.is_retryable());
    }
}
