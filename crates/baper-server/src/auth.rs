use crate::db::{now_ms, now_secs, Db};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::state::AppState;
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use baper_sync_proto::sha256_hex;
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Throttle `devices.last_seen_at` writes to at most once per minute per device and batch
/// them into a single writer transaction (flushed periodically and on shutdown) so
/// reconnect waves never spawn hundreds of individual writer transactions.
const LAST_SEEN_TOUCH_INTERVAL_MS: i64 = 60_000;
const LAST_SEEN_CACHE_CAP: usize = 8_192;

#[derive(Default)]
struct LastSeenBatch {
    last_queued: HashMap<String, i64>,
    dirty: HashMap<String, i64>,
    pat_last_queued: HashMap<String, i64>,
    pat_dirty: HashMap<String, i64>,
}

fn last_seen_batch() -> &'static Mutex<LastSeenBatch> {
    static BATCH: OnceLock<Mutex<LastSeenBatch>> = OnceLock::new();
    BATCH.get_or_init(|| Mutex::new(LastSeenBatch::default()))
}

fn queue_pat_last_used(token_id: &str, now_ms: i64) {
    let mut guard = last_seen_batch().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(&prev) = guard.pat_last_queued.get(token_id) {
        if now_ms - prev < LAST_SEEN_TOUCH_INTERVAL_MS {
            return;
        }
    }
    if guard.pat_last_queued.len() >= LAST_SEEN_CACHE_CAP {
        guard.pat_last_queued.retain(|_, &mut ts| now_ms - ts < LAST_SEEN_TOUCH_INTERVAL_MS);
        if guard.pat_last_queued.len() >= LAST_SEEN_CACHE_CAP {
            guard.pat_last_queued.clear();
        }
    }
    guard.pat_last_queued.insert(token_id.to_string(), now_ms);
    if guard.pat_dirty.len() < LAST_SEEN_CACHE_CAP {
        guard.pat_dirty.insert(token_id.to_string(), now_ms);
    }
}

fn queue_last_seen_touch(device_id: &str, now_ms: i64) {
    let mut guard = last_seen_batch().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(&prev) = guard.last_queued.get(device_id) {
        if now_ms - prev < LAST_SEEN_TOUCH_INTERVAL_MS {
            return;
        }
    }
    if guard.last_queued.len() >= LAST_SEEN_CACHE_CAP {
        guard.last_queued.retain(|_, &mut ts| now_ms - ts < LAST_SEEN_TOUCH_INTERVAL_MS);
        if guard.last_queued.len() >= LAST_SEEN_CACHE_CAP {
            guard.last_queued.clear();
        }
    }
    guard.last_queued.insert(device_id.to_string(), now_ms);
    if guard.dirty.len() < LAST_SEEN_CACHE_CAP {
        guard.dirty.insert(device_id.to_string(), now_ms);
    }
}

/// Flush all buffered `devices.last_seen_at` updates in a single SQLite transaction.
/// If the write fails transiently (e.g. `SQLITE_BUSY`), the batch is re-queued so timestamps
/// are retried on the next tick instead of dropped.
pub async fn flush_last_seen(db: &Db) -> AppResult<usize> {
    type BatchUpdates = Vec<(String, i64)>;
    let (updates, pat_updates): (BatchUpdates, BatchUpdates) = {
        let mut guard = last_seen_batch().lock().unwrap_or_else(|p| p.into_inner());
        (guard.dirty.drain().collect(), guard.pat_dirty.drain().collect())
    };
    if updates.is_empty() && pat_updates.is_empty() {
        return Ok(0);
    }
    let count = updates.len() + pat_updates.len();
    let batch = updates.clone();
    let pat_batch = pat_updates.clone();
    let res = db
        .run(move |conn| {
            let tx = conn.transaction()?;
            if !batch.is_empty() {
                let mut stmt =
                    tx.prepare_cached("UPDATE devices SET last_seen_at = ?1 WHERE id = ?2 AND last_seen_at < ?1")?;
                for (device_id, ts) in batch {
                    stmt.execute(params![ts, device_id])?;
                }
            }
            if !pat_batch.is_empty() {
                let mut stmt = tx.prepare_cached(
                    "UPDATE api_tokens SET last_used_at = ?1 WHERE id = ?2 AND (last_used_at IS NULL OR last_used_at < ?1)",
                )?;
                for (token_id, ts) in pat_batch {
                    stmt.execute(params![ts, token_id])?;
                }
            }
            tx.commit()?;
            Ok(count)
        })
        .await;
    if res.is_err() {
        let mut guard = last_seen_batch().lock().unwrap_or_else(|p| p.into_inner());
        for (device_id, ts) in updates {
            if guard.dirty.len() >= LAST_SEEN_CACHE_CAP && !guard.dirty.contains_key(&device_id) {
                break;
            }
            guard.dirty.entry(device_id).and_modify(|cur| *cur = (*cur).max(ts)).or_insert(ts);
        }
        for (token_id, ts) in pat_updates {
            if guard.pat_dirty.len() >= LAST_SEEN_CACHE_CAP && !guard.pat_dirty.contains_key(&token_id) {
                break;
            }
            guard.pat_dirty.entry(token_id).and_modify(|cur| *cur = (*cur).max(ts)).or_insert(ts);
        }
    }
    res
}

/// Boundary-safe vault path prefix matching: `prefix = "inbox"` matches `"inbox"` and
/// `"inbox/a.md"`, NOT sibling folder `"inbox-private/secret.md"`.
pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let pref = prefix.trim().trim_matches('/');
    if pref.is_empty() {
        return true;
    }
    let p = path.trim().trim_start_matches('/');
    p == pref || p.starts_with(&format!("{pref}/"))
}

/// SQL counterpart of [`path_matches_prefix`]: `(exact, dir)` for
/// `(path = ?1 OR substr(path, 1, length(?2)) = ?2)`. Not `LIKE`, which ignores ASCII case
/// and would let a token for `Notes` read `notes/`.
pub fn sql_prefix_bounds(prefix: &str) -> (String, String) {
    let pref = prefix.trim().trim_matches('/').to_string();
    let dir = format!("{pref}/");
    (pref, dir)
}

/// Scope restriction for a Personal Access Token (`bpt_...`). Regular device sessions
/// (`bpa_...`) have `token_scope: None`.
#[derive(Debug, Clone)]
pub struct TokenScope {
    pub token_id: String,
    pub vault_id: Option<String>,
    /// `"viewer"`, `"editor"`, or `"inbox"`.
    pub role: String,
    pub path_prefix: Option<String>,
}

/// Authenticated request identity extracted from `Authorization: Bearer <token>`.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub user_id: String,
    pub email: String,
    pub device_id: String,
    pub device_name: String,
    pub token_scope: Option<TokenScope>,
}

impl AuthContext {
    /// Returns the normalized path-prefix restriction if this request uses a path-scoped PAT.
    pub fn path_prefix_restriction(&self) -> Option<&str> {
        self.token_scope
            .as_ref()
            .and_then(|s| s.path_prefix.as_deref())
            .map(|p| p.trim().trim_matches('/'))
            .filter(|p| !p.is_empty())
    }

    /// Enforce that a scoped PAT (`bpt_...`) permits access to `vault_id` at `min_role`
    /// (and optional `path`). Regular device tokens always pass.
    pub fn check_scope(
        &self,
        vault_id: &str,
        min_role: baper_sync_proto::VaultRole,
        path: Option<&str>,
    ) -> AppResult<()> {
        let Some(scope) = &self.token_scope else {
            return Ok(());
        };
        if let Some(ref allowed_vault) = scope.vault_id {
            if allowed_vault != vault_id {
                return Err(AppError::forbidden("API token is not scoped to this vault"));
            }
        }
        let granted = match scope.role.as_str() {
            "editor" => baper_sync_proto::VaultRole::Editor,
            "viewer" => baper_sync_proto::VaultRole::Viewer,
            "inbox" => {
                return Err(AppError::forbidden("inbox-scoped API token may only call /inbox"));
            }
            _ => return Err(AppError::forbidden("invalid API token role")),
        };
        if granted < min_role {
            return Err(AppError::forbidden(format!("API token requires '{}' role", min_role.as_str())));
        }
        if let (Some(ref pref), Some(p)) = (&scope.path_prefix, path) {
            if !path_matches_prefix(p, pref) {
                return Err(AppError::forbidden(format!("API token is restricted to paths under '{pref}'")));
            }
        }
        Ok(())
    }

    /// Enforce that this auth context may call `POST /v1/vaults/{id}/inbox` on `path`.
    pub fn check_inbox_scope(&self, vault_id: &str, path: &str) -> AppResult<()> {
        let Some(scope) = &self.token_scope else {
            return Ok(());
        };
        if let Some(ref allowed_vault) = scope.vault_id {
            if allowed_vault != vault_id {
                return Err(AppError::forbidden("API token is not scoped to this vault"));
            }
        }
        if !matches!(scope.role.as_str(), "editor" | "inbox") {
            return Err(AppError::forbidden("API token does not allow inbox capture"));
        }
        if let Some(ref pref) = scope.path_prefix {
            if !path_matches_prefix(path, pref) {
                return Err(AppError::forbidden(format!("API token is restricted to paths under '{pref}'")));
            }
        }
        Ok(())
    }

    /// Reject scoped PATs on account-level security/admin/device management endpoints.
    pub fn require_device_session(&self) -> AppResult<()> {
        if self.token_scope.is_some() {
            return Err(AppError::forbidden("this endpoint requires a full device session, not a scoped API token"));
        }
        Ok(())
    }
}

/// Extractor for endpoints that permit BOTH full device sessions (`bpa_...`) AND
/// scoped Personal Access Tokens (`bpt_...`). Handlers using [`ScopedAuth`] MUST call
/// [`ScopedAuth::require_vault_access`], `auth.check_scope(...)`, or `auth.check_inbox_scope(...)`.
#[derive(Debug, Clone)]
pub struct ScopedAuth(pub AuthContext);

impl ScopedAuth {
    /// Enforce BOTH PAT scope restrictions (vault, role, path prefix) AND database vault
    /// membership RBAC in a single call, returning the caller's effective [`VaultRole`].
    pub fn require_vault_access(
        &self,
        conn: &rusqlite::Connection,
        vault_id: &str,
        min_role: baper_sync_proto::VaultRole,
        path: Option<&str>,
    ) -> AppResult<baper_sync_proto::VaultRole> {
        self.0.check_scope(vault_id, min_role, path)?;
        verify_vault_role(conn, vault_id, &self.0.user_id, min_role)
    }
}

impl std::ops::Deref for ScopedAuth {
    type Target = AuthContext;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

async fn extract_auth_inner(parts: &mut Parts, state: &AppState) -> Result<AuthContext, AppError> {
    let header = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::unauthorized("missing Authorization header"))?;

    let token = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| AppError::unauthorized("invalid Authorization header"))?;

    let ctx = authenticate_access_token(&state.db, token).await?;
    let span = tracing::Span::current();
    span.record("user_id", ctx.user_id.as_str());
    span.record("device_id", ctx.device_id.as_str());
    Ok(ctx)
}

impl FromRequestParts<AppState> for ScopedAuth {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        Ok(Self(extract_auth_inner(parts, state).await?))
    }
}

/// Full device session extractor: rejects scoped PATs (`bpt_...`) by default so account,
/// profile, vault-admin, security, and WebSocket endpoints can never accidentally accept a PAT.
impl FromRequestParts<AppState> for AuthContext {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let ctx = extract_auth_inner(parts, state).await?;
        ctx.require_device_session()?;
        Ok(ctx)
    }
}

/// Generate a cryptographically random URL-safe token (`bpr_<48 hex>`).
pub fn generate_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

pub fn hash_token(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

pub fn hash_password(password: &str) -> AppResult<String> {
    if password.len() < 8 {
        return Err(AppError::new(ErrorCode::WeakPassword, "password must be at least 8 characters"));
    }
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AppError::internal(format!("password hash failed: {e}")))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok()
}

/// Hash of a random password nobody knows, for spending the usual time on unknown accounts.
pub fn dummy_password_hash() -> &'static str {
    static HASH: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| hash_password(&generate_token("dummy")).unwrap_or_default());
    &HASH
}

/// Create a user in SQLite (used by CLI `user add` and tests).
pub fn create_user_sync(db: &Db, email: &str, password: &str, quota_bytes: Option<i64>) -> AppResult<String> {
    let email = email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::new(ErrorCode::InvalidEmail, "invalid email address"));
    }
    let pw_hash = hash_password(password)?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = now_ms();
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO users (id, email, password_hash, quota_bytes, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![id, email, pw_hash, quota_bytes, now],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _) if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE => {
                AppError::conflict(format!("user {email} already exists"))
            }
            other => AppError::from(other),
        })?;
        Ok(())
    })?;
    Ok(id)
}

/// Issued credentials for one device session.
#[derive(Debug, Clone)]
pub struct IssuedDevice {
    pub device_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub access_expires_at: i64,
    pub refresh_expires_at: i64,
}

pub fn issue_device_sync(
    db: &Db,
    user_id: &str,
    device_name: &str,
    platform: &str,
    access_ttl_secs: i64,
    refresh_ttl_secs: i64,
) -> AppResult<IssuedDevice> {
    let device_id = uuid::Uuid::new_v4().to_string();
    let access_token = generate_token("bpa");
    let refresh_token = generate_token("bpr");
    let now_s = now_secs();
    let now_m = now_ms();
    let access_expires_at = now_s + access_ttl_secs;
    let refresh_expires_at = now_s + refresh_ttl_secs;
    let name = if device_name.trim().is_empty() { "Baper Desktop" } else { device_name.trim() };

    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO devices (
                id, user_id, name, platform, access_token_hash, refresh_token_hash,
                access_expires_at, refresh_expires_at, revoked_at, created_at, last_seen_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?9)",
            params![
                device_id,
                user_id,
                name,
                platform.trim(),
                hash_token(&access_token),
                hash_token(&refresh_token),
                access_expires_at,
                refresh_expires_at,
                now_m,
            ],
        )?;
        Ok(())
    })?;

    Ok(IssuedDevice { device_id, access_token, refresh_token, access_expires_at, refresh_expires_at })
}

pub async fn authenticate_access_token(db: &Db, token: &str) -> AppResult<AuthContext> {
    let token_hash = hash_token(token);
    let now_s = now_secs();
    let now_m = now_ms();

    // Scoped Personal Access Token (`bpt_...`)
    if token.starts_with("bpt_") {
        let th = token_hash.clone();
        let (ctx, db_last_used) = db
            .run_read(move |conn| {
                type PatRow = (
                    String,
                    String,
                    String,
                    String,
                    Option<String>,
                    String,
                    Option<String>,
                    Option<i64>,
                    Option<i64>,
                    Option<i64>,
                    Option<i64>,
                );
                let row: Option<PatRow> = conn
                    .query_row(
                        "SELECT t.id, t.user_id, u.email, t.name, t.vault_id, t.role, t.path_prefix,
                                t.expires_at, t.revoked_at, u.suspended_at, t.last_used_at
                         FROM api_tokens t
                         JOIN users u ON u.id = t.user_id
                         WHERE t.token_hash = ?1",
                        [&th],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get(5)?,
                                r.get(6)?,
                                r.get(7)?,
                                r.get(8)?,
                                r.get(9)?,
                                r.get(10)?,
                            ))
                        },
                    )
                    .optional()?;
                let Some((
                    id,
                    user_id,
                    email,
                    name,
                    vault_id,
                    role,
                    path_prefix,
                    expires_at,
                    revoked_at,
                    suspended_at,
                    last_used_at,
                )) = row
                else {
                    return Err(AppError::unauthorized("invalid API token"));
                };
                if suspended_at.is_some() {
                    return Err(AppError::forbidden("account has been suspended"));
                }
                if revoked_at.is_some() {
                    return Err(AppError::unauthorized("API token has been revoked"));
                }
                if expires_at.is_some_and(|e| e <= now_s) {
                    return Err(AppError::unauthorized("API token expired"));
                }
                Ok((
                    AuthContext {
                        user_id,
                        email,
                        device_id: format!("pat:{id}"),
                        device_name: format!("Token: {name}"),
                        token_scope: Some(TokenScope { token_id: id, vault_id, role, path_prefix }),
                    },
                    last_used_at,
                ))
            })
            .await?;
        if let Some(ref scope) = ctx.token_scope {
            if db_last_used.is_none_or(|prev| now_m - prev >= LAST_SEEN_TOUCH_INTERVAL_MS) {
                queue_pat_last_used(&scope.token_id, now_m);
            }
        }
        return Ok(ctx);
    }

    struct AuthRow {
        device_id: String,
        user_id: String,
        email: String,
        device_name: String,
        expires_at: i64,
        revoked_at: Option<i64>,
        last_seen_at: i64,
        suspended_at: Option<i64>,
    }
    let (ctx, db_last_seen) = db
        .run_read(move |conn| {
            let row = conn
                .query_row(
                    "SELECT d.id, d.user_id, u.email, d.name, d.access_expires_at, d.revoked_at, d.last_seen_at, u.suspended_at
                     FROM devices d
                     JOIN users u ON u.id = d.user_id
                     WHERE d.access_token_hash = ?1",
                    [token_hash],
                    |r| {
                        Ok(AuthRow {
                            device_id: r.get(0)?,
                            user_id: r.get(1)?,
                            email: r.get(2)?,
                            device_name: r.get(3)?,
                            expires_at: r.get(4)?,
                            revoked_at: r.get(5)?,
                            last_seen_at: r.get(6)?,
                            suspended_at: r.get(7)?,
                        })
                    },
                )
                .optional()?;

            let Some(row) = row else {
                return Err(AppError::unauthorized("invalid access token"));
            };
            if row.suspended_at.is_some() {
                return Err(AppError::forbidden("account has been suspended"));
            }
            if row.revoked_at.is_some() {
                return Err(AppError::unauthorized("device has been revoked"));
            }
            if row.expires_at <= now_s {
                return Err(AppError::unauthorized("access token expired"));
            }
            Ok((
                AuthContext {
                    user_id: row.user_id,
                    email: row.email,
                    device_id: row.device_id,
                    device_name: row.device_name,
                    token_scope: None,
                },
                row.last_seen_at,
            ))
        })
        .await?;

    if now_m - db_last_seen >= LAST_SEEN_TOUCH_INTERVAL_MS {
        queue_last_seen_touch(&ctx.device_id, now_m);
    }
    Ok(ctx)
}

/// Ensure vault `vault_id` exists and `user_id` holds at least `min_role`.
pub fn verify_vault_role(
    conn: &rusqlite::Connection,
    vault_id: &str,
    user_id: &str,
    min_role: baper_sync_proto::VaultRole,
) -> AppResult<baper_sync_proto::VaultRole> {
    let owner: Option<String> =
        conn.query_row("SELECT user_id FROM vaults WHERE id = ?1", [vault_id], |r| r.get(0)).optional()?;
    let Some(owner_id) = owner else {
        return Err(AppError::not_found(format!("vault {vault_id} not found")));
    };
    let actual = if owner_id == user_id {
        baper_sync_proto::VaultRole::Owner
    } else {
        let role_str: Option<String> = conn
            .query_row(
                "SELECT role FROM vault_members WHERE vault_id = ?1 AND user_id = ?2",
                params![vault_id, user_id],
                |r| r.get(0),
            )
            .optional()?;
        match role_str.as_deref().and_then(baper_sync_proto::VaultRole::parse) {
            Some(r) => r,
            None => return Err(AppError::forbidden("you do not have access to this vault")),
        }
    };
    if actual < min_role {
        return Err(AppError::forbidden(format!("requires '{}' role or higher", min_role.as_str())));
    }
    Ok(actual)
}

/// Ensure vault `vault_id` exists and belongs to `user_id` (Owner role).
pub fn verify_vault_owner(conn: &rusqlite::Connection, vault_id: &str, user_id: &str) -> AppResult<()> {
    verify_vault_role(conn, vault_id, user_id, baper_sync_proto::VaultRole::Owner).map(|_| ())
}

/// Return all user IDs with access to `vault_id` (owner + shared members) for WS broadcasts.
pub fn vault_member_user_ids(conn: &rusqlite::Connection, vault_id: &str) -> AppResult<Vec<String>> {
    let mut out = Vec::new();
    if let Some(owner) =
        conn.query_row("SELECT user_id FROM vaults WHERE id = ?1", [vault_id], |r| r.get::<_, String>(0)).optional()?
    {
        out.push(owner);
    }
    let mut stmt = conn.prepare("SELECT user_id FROM vault_members WHERE vault_id = ?1")?;
    for uid in stmt.query_map([vault_id], |r| r.get::<_, String>(0))? {
        let u = uid?;
        if !out.contains(&u) {
            out.push(u);
        }
    }
    Ok(out)
}

/// Create a one-time invite token for registering a new account (`baper-backend invite create`).
pub fn create_invite_sync(
    db: &Db,
    email: Option<&str>,
    quota_bytes: Option<i64>,
    expires_hours: i64,
    created_by: Option<&str>,
) -> AppResult<(String, i64)> {
    let token = generate_token("bpi");
    let token_hash = hash_token(&token);
    let now_s = now_secs();
    let now_m = now_ms();
    let expires_at = now_s + expires_hours.max(1) * 3600;
    let email_norm = email.map(|e| e.trim().to_lowercase()).filter(|e| !e.is_empty());

    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO invites (token_hash, email, quota_bytes, created_by, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![token_hash, email_norm, quota_bytes, created_by, expires_at, now_m],
        )?;
        Ok(())
    })?;
    Ok((token, expires_at))
}
