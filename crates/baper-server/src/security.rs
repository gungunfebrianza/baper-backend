//! Account security helpers: the security event log (+ WebSocket push and email
//! notification), second-factor verification, password reset tokens and the pluggable
//! mail transport (`mail_command`, the message is written to the command's stdin).

use crate::auth::hash_token;
use crate::config::ServerConfig;
use crate::db::{now_ms, now_secs};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::state::AppState;
use crate::totp;
use axum::http::header::USER_AGENT;
use axum::http::HeaderMap;
use baper_sync_proto::{SecurityEvent, WsEvent};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// Password reset tokens are valid for 30 minutes.
pub const RESET_TOKEN_TTL_SECS: i64 = 30 * 60;
/// Older security events beyond this many per user are dropped on insert.
pub const MAX_EVENTS_PER_USER: i64 = 500;
/// Upper bound for one `mail_command` run.
const MAIL_TIMEOUT: Duration = Duration::from_secs(60);

/// Security event kinds.
pub mod kind {
    pub const LOGIN_NEW_DEVICE: &str = "login_new_device";
    pub const LOGIN: &str = "login";
    pub const PASSWORD_CHANGED: &str = "password_changed";
    pub const PASSWORD_RESET: &str = "password_reset";
    pub const TOTP_ENABLED: &str = "totp_enabled";
    pub const TOTP_DISABLED: &str = "totp_disabled";
    pub const DEVICE_REVOKED: &str = "device_revoked";
    pub const LOGIN_LOCKED: &str = "login_locked";
    pub const TOKEN_THEFT_SUSPECTED: &str = "token_theft_suspected";
    pub const PASSKEY_ADDED: &str = "passkey_added";
    pub const PASSKEY_REMOVED: &str = "passkey_removed";
    pub const API_TOKEN_CREATED: &str = "api_token_created";
}

const SECRET_ENC_V1_PREFIX: &str = "enc1:";
const SECRET_ENC_V2_PREFIX: &str = "enc2:";

/// A parsed 32-byte at-rest encryption key paired with its deterministic non-secret 8-hex key ID.
#[derive(Clone)]
pub struct VersionedKey {
    pub kid: String,
    pub key: [u8; 32],
}

impl std::fmt::Debug for VersionedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VersionedKey").field("kid", &self.kid).field("key", &"<redacted>").finish()
    }
}

/// Keyring for envelope-encrypting sensitive DB values (TOTP secrets, vault webhook secrets)
/// at rest with zero-downtime key rotation (`BAPER_SECRET_KEY` + `BAPER_PREVIOUS_SECRET_KEYS`).
#[derive(Clone, Default)]
pub struct SecretKeyRing {
    pub primary: Option<VersionedKey>,
    pub previous: Vec<VersionedKey>,
}

impl std::fmt::Debug for SecretKeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKeyRing")
            .field("primary_kid", &self.primary.as_ref().map(|k| k.kid.as_str()))
            .field("previous_kids", &self.previous.iter().map(|k| k.kid.as_str()).collect::<Vec<_>>())
            .finish()
    }
}

/// Compute a deterministic, non-secret 8-char hex fingerprint for a 32-byte key.
pub fn secret_key_id(key: &[u8; 32]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"baper-secret-kid-v1:");
    h.update(key);
    let digest = h.finalize();
    hex::encode(&digest[..4])
}

/// Derive an optional 32-byte server secret key from config (`BAPER_SECRET_KEY`).
pub fn parse_server_secret_key(raw: Option<&str>) -> Option<[u8; 32]> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if s.len() == 64 {
        if let Ok(bytes) = hex::decode(s) {
            if bytes.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(&bytes);
                return Some(out);
            }
        }
    }
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"baper-server-secret-v1:");
    h.update(s.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

impl SecretKeyRing {
    /// Build a keyring from the primary key and a comma-separated list of previous keys.
    pub fn from_config(primary_raw: Option<&str>, previous_csv: &str) -> Self {
        let primary = parse_server_secret_key(primary_raw).map(|key| VersionedKey { kid: secret_key_id(&key), key });
        let mut previous = Vec::new();
        for part in previous_csv.split(',') {
            if let Some(key) = parse_server_secret_key(Some(part)) {
                let kid = secret_key_id(&key);
                let dup_primary = primary.as_ref().is_some_and(|p| p.kid == kid);
                let dup_prev = previous.iter().any(|p: &VersionedKey| p.kid == kid);
                if !dup_primary && !dup_prev {
                    previous.push(VersionedKey { kid, key });
                }
            }
        }
        Self { primary, previous }
    }

    /// Build a single-key keyring (compatibility helper).
    pub fn from_single_key(key: Option<&[u8; 32]>) -> Self {
        Self { primary: key.map(|k| VersionedKey { kid: secret_key_id(k), key: *k }), previous: Vec::new() }
    }

    pub fn primary_kid(&self) -> Option<&str> {
        self.primary.as_ref().map(|k| k.kid.as_str())
    }

    /// Returns true if `stored` is already encrypted in `enc2:` format under the current primary key.
    pub fn is_encrypted_with_primary(&self, stored: &str) -> bool {
        let Some(p) = &self.primary else {
            return false;
        };
        stored
            .strip_prefix(SECRET_ENC_V2_PREFIX)
            .and_then(|rest| rest.split_once(':'))
            .is_some_and(|(kid, _)| kid == p.kid)
    }

    fn all_keys(&self) -> impl Iterator<Item = &VersionedKey> {
        self.primary.iter().chain(self.previous.iter())
    }

    /// Envelope-encrypt `plain` with the primary key as `enc2:<kid>:<base64(nonce || ct)>`.
    /// Returns `plain` unchanged when no primary key is configured.
    pub fn encrypt(&self, plain: &str) -> AppResult<String> {
        let Some(p) = &self.primary else {
            return Ok(plain.to_string());
        };
        use base64::Engine;
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        let cipher = XChaCha20Poly1305::new((&p.key).into());
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let aad = format!("baper-secret-v2:{}", p.kid);
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain.as_bytes(), aad: aad.as_bytes() })
            .map_err(|_| AppError::internal("failed to encrypt secret at rest"))?;
        let mut raw = Vec::with_capacity(24 + ct.len());
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&ct);
        Ok(format!("{SECRET_ENC_V2_PREFIX}{}:{}", p.kid, base64::engine::general_purpose::STANDARD.encode(raw)))
    }

    /// Decrypt `enc2:<kid>:...`, legacy `enc1:...`, or legacy plaintext values using the keyring.
    pub fn decrypt(&self, stored: &str) -> AppResult<String> {
        use base64::Engine;
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};

        if let Some(rest) = stored.strip_prefix(SECRET_ENC_V2_PREFIX) {
            let Some((kid, body)) = rest.split_once(':') else {
                return Err(AppError::internal("malformed enc2 secret envelope"));
            };
            let Some(vk) = self.all_keys().find(|k| k.kid == kid) else {
                return Err(AppError::internal(format!(
                    "encrypted secret uses unknown key id '{kid}' (configure BAPER_SECRET_KEY or BAPER_PREVIOUS_SECRET_KEYS)"
                )));
            };
            let raw = base64::engine::general_purpose::STANDARD
                .decode(body)
                .map_err(|_| AppError::internal("corrupt encrypted secret encoding"))?;
            if raw.len() < 24 + 16 {
                return Err(AppError::internal("truncated encrypted secret"));
            }
            let cipher = XChaCha20Poly1305::new((&vk.key).into());
            let aad = format!("baper-secret-v2:{kid}");
            let pt = cipher
                .decrypt(XNonce::from_slice(&raw[..24]), Payload { msg: &raw[24..], aad: aad.as_bytes() })
                .map_err(|_| AppError::internal("failed to decrypt enc2 secret at rest"))?;
            return String::from_utf8(pt).map_err(|_| AppError::internal("decrypted secret is not UTF-8"));
        }

        if let Some(body) = stored.strip_prefix(SECRET_ENC_V1_PREFIX) {
            let keys: Vec<&VersionedKey> = self.all_keys().collect();
            if keys.is_empty() {
                return Err(AppError::internal("encrypted secret in DB requires BAPER_SECRET_KEY to be configured"));
            }
            let raw = base64::engine::general_purpose::STANDARD
                .decode(body)
                .map_err(|_| AppError::internal("corrupt encrypted secret encoding"))?;
            if raw.len() < 24 + 16 {
                return Err(AppError::internal("truncated encrypted secret"));
            }
            for vk in keys {
                let cipher = XChaCha20Poly1305::new((&vk.key).into());
                if let Ok(pt) = cipher
                    .decrypt(XNonce::from_slice(&raw[..24]), Payload { msg: &raw[24..], aad: b"baper-totp-secret-v1" })
                {
                    return String::from_utf8(pt).map_err(|_| AppError::internal("decrypted secret is not UTF-8"));
                }
            }
            return Err(AppError::internal(
                "failed to decrypt secret at rest (wrong BAPER_SECRET_KEY / BAPER_PREVIOUS_SECRET_KEYS?)",
            ));
        }

        Ok(stored.to_string())
    }
}

/// Envelope-encrypt a sensitive string at rest using XChaCha20-Poly1305 (`enc2:<kid>:...`)
/// when `BAPER_SECRET_KEY` is configured. Returns the original string when no key is set.
pub fn encrypt_secret_at_rest(plain: &str, key: Option<&[u8; 32]>) -> AppResult<String> {
    SecretKeyRing::from_single_key(key).encrypt(plain)
}

/// Decrypt a secret encrypted with [`encrypt_secret_at_rest`] (`enc2:` or legacy `enc1:`),
/// transparently reading legacy plaintext values when no prefix is present.
pub fn decrypt_secret_at_rest(stored: &str, key: Option<&[u8; 32]>) -> AppResult<String> {
    SecretKeyRing::from_single_key(key).decrypt(stored)
}

/// Summary of a `baper-backend rekey-secrets` run (contains no secret material).
#[derive(Debug, Clone, serde::Serialize)]
pub struct RekeyReport {
    pub target_kid: String,
    pub dry_run: bool,
    pub totp_rekeyed: usize,
    pub totp_pending_rekeyed: usize,
    pub webhooks_rekeyed: usize,
    pub already_current: usize,
}

/// Re-encrypt all at-rest secrets (`users.totp_secret`, `users.totp_pending_secret`,
/// `vault_webhooks.secret`) to `enc2:<primary_kid>:...` inside one atomic `IMMEDIATE` transaction.
pub fn rekey_secrets_at_rest(db: &crate::db::Db, ring: &SecretKeyRing, dry_run: bool) -> AppResult<RekeyReport> {
    let Some(primary) = &ring.primary else {
        return Err(AppError::bad_request("BAPER_SECRET_KEY must be configured before running rekey-secrets"));
    };
    let target_kid = primary.kid.clone();
    db.with_conn(|conn| {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut totp_rekeyed = 0usize;
        let mut totp_pending_rekeyed = 0usize;
        let mut webhooks_rekeyed = 0usize;
        let mut already_current = 0usize;

        let users: Vec<(String, Option<String>, Option<String>)> = {
            let mut stmt = tx.prepare(
                "SELECT id, totp_secret, totp_pending_secret FROM users
                 WHERE totp_secret IS NOT NULL OR totp_pending_secret IS NOT NULL",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<Vec<_>, _>>()?;
            rows
        };

        for (uid, totp_sec, pending_sec) in users {
            if let Some(val) = totp_sec {
                if ring.is_encrypted_with_primary(&val) {
                    already_current += 1;
                } else {
                    let pt = ring.decrypt(&val)?;
                    let ct = ring.encrypt(&pt)?;
                    if !dry_run {
                        tx.execute("UPDATE users SET totp_secret = ?1 WHERE id = ?2", params![ct, &uid])?;
                    }
                    totp_rekeyed += 1;
                }
            }
            if let Some(val) = pending_sec {
                if ring.is_encrypted_with_primary(&val) {
                    already_current += 1;
                } else {
                    let pt = ring.decrypt(&val)?;
                    let ct = ring.encrypt(&pt)?;
                    if !dry_run {
                        tx.execute("UPDATE users SET totp_pending_secret = ?1 WHERE id = ?2", params![ct, &uid])?;
                    }
                    totp_pending_rekeyed += 1;
                }
            }
        }

        let webhooks: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, secret FROM vault_webhooks")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
            rows
        };

        for (wid, sec) in webhooks {
            if ring.is_encrypted_with_primary(&sec) {
                already_current += 1;
            } else {
                let pt = ring.decrypt(&sec)?;
                let ct = ring.encrypt(&pt)?;
                if !dry_run {
                    tx.execute("UPDATE vault_webhooks SET secret = ?1 WHERE id = ?2", params![ct, &wid])?;
                }
                webhooks_rekeyed += 1;
            }
        }

        if !dry_run {
            tx.commit()?;
        }
        Ok(RekeyReport { target_kid, dry_run, totp_rekeyed, totp_pending_rekeyed, webhooks_rekeyed, already_current })
    })
}

/// Request context stored with an event.
#[derive(Debug, Clone, Default)]
pub struct EventCtx {
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

impl EventCtx {
    pub fn from_request(headers: &HeaderMap, ip: &str) -> Self {
        Self {
            ip: (ip != "unknown" && !ip.is_empty()).then(|| ip.to_string()),
            user_agent: headers.get(USER_AGENT).and_then(|v| v.to_str().ok()).map(|s| s.chars().take(200).collect()),
            ..Self::default()
        }
    }

    pub fn device(mut self, id: Option<&str>, name: Option<&str>) -> Self {
        self.device_id = id.map(str::to_string);
        self.device_name = name.map(str::to_string);
        self
    }
}

/// Insert one event and keep only the newest [`MAX_EVENTS_PER_USER`] for the user.
pub fn insert_event_sync(conn: &Connection, user_id: &str, kind: &str, ctx: &EventCtx, now: i64) -> AppResult<i64> {
    conn.execute(
        "INSERT INTO security_events (user_id, kind, device_id, device_name, ip, user_agent, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![user_id, kind, ctx.device_id, ctx.device_name, ctx.ip, ctx.user_agent, now],
    )?;
    let id = conn.last_insert_rowid();
    conn.execute(
        "DELETE FROM security_events WHERE user_id = ?1 AND id <= (
             SELECT id FROM security_events WHERE user_id = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2)",
        params![user_id, MAX_EVENTS_PER_USER],
    )?;
    Ok(id)
}

/// Newest-first security events of a user.
pub fn list_events_sync(conn: &Connection, user_id: &str, limit: i64) -> AppResult<Vec<SecurityEvent>> {
    let mut stmt = conn.prepare(
        "SELECT id, kind, device_name, ip, created_at FROM security_events
         WHERE user_id = ?1 ORDER BY id DESC LIMIT ?2",
    )?;
    let rows = stmt
        .query_map(params![user_id, limit], |r| {
            Ok(SecurityEvent {
                id: r.get(0)?,
                kind: r.get(1)?,
                device_name: r.get(2)?,
                ip: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Record an event, push `security_event` over WebSocket to the user's devices and, for
/// `login_new_device` / `password_reset`, email the user when mail is configured.
/// Never fails the request: errors are logged.
pub async fn record_event(state: &AppState, user_id: &str, kind: &'static str, ctx: EventCtx) {
    let now = now_ms();
    let wants_mail = mail_configured(&state.config) && matches!(kind, kind::LOGIN_NEW_DEVICE | kind::PASSWORD_RESET);
    let uid = user_id.to_string();
    let ctx_db = ctx.clone();
    let res = state
        .db
        .run(move |conn| {
            insert_event_sync(conn, &uid, kind, &ctx_db, now)?;
            if !wants_mail {
                return Ok(None);
            }
            let email: Option<String> =
                conn.query_row("SELECT email FROM users WHERE id = ?1", [&uid], |r| r.get(0)).optional()?;
            Ok(email)
        })
        .await;
    let email = match res {
        Ok(e) => e,
        Err(e) => {
            tracing::error!(error = %e, kind, "failed to record security event");
            return;
        }
    };
    state.ws.publish(
        user_id,
        WsEvent::SecurityEvent {
            kind: kind.to_string(),
            device_name: ctx.device_name.clone(),
            created_at: now,
            origin_device_id: ctx.device_id.clone(),
        },
    );
    if let Some(to) = email {
        let (subject, body) = notification_text(kind, &ctx, now);
        spawn_mail(state.config.as_ref().clone(), to, subject, body);
    }
}

/// Record an event for the account with `email` (if it exists), e.g. `login_locked`.
pub async fn record_event_for_email(state: &AppState, email: &str, kind: &'static str, ctx: EventCtx) {
    let email = email.to_string();
    let uid = state
        .db
        .run_read(move |conn| {
            Ok(conn
                .query_row("SELECT id FROM users WHERE email = ?1", [&email], |r| r.get::<_, String>(0))
                .optional()?)
        })
        .await;
    if let Ok(Some(uid)) = uid {
        record_event(state, &uid, kind, ctx).await;
    }
}

fn notification_text(kind: &str, ctx: &EventCtx, now_ms: i64) -> (String, String) {
    let when = chrono::DateTime::from_timestamp_millis(now_ms)
        .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default();
    let device = ctx.device_name.as_deref().unwrap_or("unknown device");
    let ip = ctx.ip.as_deref().unwrap_or("unknown");
    match kind {
        kind::PASSWORD_RESET => (
            "Your Baper password was reset".into(),
            format!(
                "The password of your Baper account was reset at {when} (IP {ip}).\n\
                 All devices were signed out.\n\n\
                 If this was not you, contact your server administrator immediately.\n"
            ),
        ),
        _ => (
            "New sign-in to your Baper account".into(),
            format!(
                "A new device signed in to your Baper account.\n\n\
                 Device: {device}\nIP address: {ip}\nTime: {when}\n\n\
                 If this was you, no action is needed. Otherwise change your password and\n\
                 revoke the device in Baper > Settings > Cloud Sync > Devices.\n"
            ),
        ),
    }
}

// ---------------------------------------------------------------------------
// Second factor
// ---------------------------------------------------------------------------

pub fn totp_required_error() -> AppError {
    AppError::new(ErrorCode::TotpRequired, "two-factor authentication code required")
}

pub fn totp_invalid_error() -> AppError {
    AppError::new(ErrorCode::TotpInvalid, "invalid two-factor authentication code")
}

/// Verify a TOTP code (±1 step, no replay) or consume an unused recovery code.
pub fn verify_second_factor(conn: &Connection, user_id: &str, secret: &str, code: &str) -> AppResult<()> {
    let last_step: Option<i64> =
        conn.query_row("SELECT totp_last_step FROM users WHERE id = ?1", [user_id], |r| r.get(0))?;
    let now = u64::try_from(now_secs()).unwrap_or(0);
    if let Some(step) = totp::verify(secret, code, now, last_step) {
        // Conditional update: a concurrent request that used the same step loses.
        let n = conn.execute(
            "UPDATE users SET totp_last_step = ?1
             WHERE id = ?2 AND (totp_last_step IS NULL OR totp_last_step < ?1)",
            params![step, user_id],
        )?;
        if n == 1 {
            return Ok(());
        }
        return Err(totp_invalid_error());
    }
    if let Some(norm) = totp::normalize_recovery_code(code) {
        let n = conn.execute(
            "UPDATE totp_recovery_codes SET used_at = ?1
             WHERE user_id = ?2 AND code_hash = ?3 AND used_at IS NULL",
            params![now_ms(), user_id, totp::hash_recovery_code(user_id, &norm)],
        )?;
        if n == 1 {
            return Ok(());
        }
    }
    Err(totp_invalid_error())
}

/// Replace the user's recovery codes with fresh ones; returns the plaintext codes.
pub fn replace_recovery_codes(conn: &Connection, user_id: &str) -> AppResult<Vec<String>> {
    let codes = totp::generate_recovery_codes();
    let now = now_ms();
    conn.execute("DELETE FROM totp_recovery_codes WHERE user_id = ?1", [user_id])?;
    for c in &codes {
        let norm = totp::normalize_recovery_code(c).expect("generated codes are well formed");
        conn.execute(
            "INSERT OR IGNORE INTO totp_recovery_codes (user_id, code_hash, used_at, created_at)
             VALUES (?1, ?2, NULL, ?3)",
            params![user_id, totp::hash_recovery_code(user_id, &norm), now],
        )?;
    }
    Ok(codes)
}

/// Turn 2FA off for a user (also used by the admin CLI).
pub fn disable_totp_sync(conn: &Connection, user_id: &str) -> AppResult<bool> {
    let n = conn.execute(
        "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL, totp_enabled_at = NULL,
                          totp_last_step = NULL
         WHERE id = ?1 AND totp_secret IS NOT NULL",
        [user_id],
    )?;
    conn.execute("DELETE FROM totp_recovery_codes WHERE user_id = ?1", [user_id])?;
    Ok(n > 0)
}

// ---------------------------------------------------------------------------
// Password reset tokens
// ---------------------------------------------------------------------------

/// Canonical token form: lowercase base32 characters only.
pub fn normalize_reset_token(token: &str) -> String {
    token.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect()
}

fn reset_token_hash(token: &str) -> String {
    hash_token(&format!("baper-reset:{}", normalize_reset_token(token)))
}

/// Create a single-use reset token (32 base32 chars, 160 bits) valid for 30 minutes.
/// Earlier unused tokens of the user are invalidated. Returns `(token, expires_at_secs)`.
pub fn create_reset_token_sync(conn: &Connection, user_id: &str) -> AppResult<(String, i64)> {
    let mut bytes = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token = totp::base32_encode(&bytes).to_ascii_lowercase();
    let now_s = now_secs();
    let expires_at = now_s + RESET_TOKEN_TTL_SECS;
    conn.execute("DELETE FROM password_resets WHERE user_id = ?1 AND used_at IS NULL", [user_id])?;
    conn.execute("DELETE FROM password_resets WHERE expires_at < ?1", [now_s - 7 * 24 * 3600])?;
    conn.execute(
        "INSERT INTO password_resets (token_hash, user_id, expires_at, used_at, created_at)
         VALUES (?1, ?2, ?3, NULL, ?4)",
        params![reset_token_hash(&token), user_id, expires_at, now_ms()],
    )?;
    Ok((token, expires_at))
}

/// Create a reset token for the account `email` (admin CLI).
pub fn create_reset_token_for_email(conn: &Connection, email: &str) -> AppResult<(String, i64)> {
    let email = email.trim().to_lowercase();
    let uid: Option<String> =
        conn.query_row("SELECT id FROM users WHERE email = ?1", [&email], |r| r.get(0)).optional()?;
    let uid = uid.ok_or_else(|| AppError::not_found(format!("user {email} not found")))?;
    create_reset_token_sync(conn, &uid)
}

/// Counts of credentials invalidated by [`revoke_all_user_credentials`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokedCredentials {
    pub devices: usize,
    pub api_tokens: usize,
    pub pairings: usize,
    pub password_resets: usize,
}

/// Atomically revoke every active credential for `user_id` inside an open transaction:
/// active device sessions, scoped Personal Access Tokens (`api_tokens`), in-flight
/// `device_pairings`, and unused `password_resets`.
///
/// Centralizing this guarantees password reset, account suspension, CLI revocation, and
/// account deletion can never leave stale PATs or pending pairings behind.
pub fn revoke_all_user_credentials(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
    now_ms: i64,
) -> AppResult<RevokedCredentials> {
    let devices = tx.execute(
        "UPDATE devices SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
        params![now_ms, user_id],
    )?;
    let api_tokens = tx.execute(
        "UPDATE api_tokens SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
        params![now_ms, user_id],
    )?;
    let pairings = tx.execute("DELETE FROM device_pairings WHERE user_id = ?1", [user_id])?;
    let password_resets =
        tx.execute("DELETE FROM password_resets WHERE user_id = ?1 AND used_at IS NULL", [user_id])?;
    Ok(RevokedCredentials { devices, api_tokens, pairings, password_resets })
}

/// After the user changed their own password: sign out every device but `keep_device`, and drop
/// pending pairings, reset tokens and passkey registrations that could open a new session.
/// Registered passkeys and API tokens stay. Returns the ids of the revoked devices.
pub fn revoke_other_sessions(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
    keep_device: &str,
    now_ms: i64,
) -> AppResult<Vec<String>> {
    let revoked = tx
        .prepare(
            "UPDATE devices SET revoked_at = ?1 WHERE user_id = ?2 AND id != ?3 AND revoked_at IS NULL RETURNING id",
        )?
        .query_map(params![now_ms, user_id, keep_device], |r| r.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    tx.execute("DELETE FROM device_pairings WHERE user_id = ?1", [user_id])?;
    tx.execute("DELETE FROM password_resets WHERE user_id = ?1 AND used_at IS NULL", [user_id])?;
    tx.execute("DELETE FROM webauthn_challenges WHERE user_id = ?1", [user_id])?;
    Ok(revoked)
}

/// Delete the user's passkeys and pending passkey challenges. For account recovery only
/// (password reset): a passkey signs in without the password, so one planted by an intruder
/// would outlive the reset. Suspension keeps passkeys, which are blocked while it lasts.
pub fn remove_passkeys(tx: &rusqlite::Transaction<'_>, user_id: &str) -> AppResult<usize> {
    tx.execute("DELETE FROM webauthn_challenges WHERE user_id = ?1", [user_id])?;
    Ok(tx.execute("DELETE FROM webauthn_credentials WHERE user_id = ?1", [user_id])?)
}

/// Outcome of a successful reset.
#[derive(Debug)]
pub struct ResetDone {
    pub user_id: String,
    pub revoked_devices: usize,
}

/// Revoke the public share links the user created, in any vault. For account recovery only:
/// an intruder could have created links that outlive the reset. Other members' links stay.
pub fn revoke_share_links(tx: &rusqlite::Transaction<'_>, user_id: &str, now_ms: i64) -> AppResult<usize> {
    Ok(tx.execute(
        "UPDATE vault_shares SET revoked_at = ?1 WHERE created_by = ?2 AND revoked_at IS NULL",
        params![now_ms, user_id],
    )?)
}

/// Consume `token` for `email`, set the new password hash and revoke every active session,
/// scoped API token, passkey, share link, and in-flight device pairing for the account.
pub fn confirm_reset_sync(conn: &mut Connection, email: &str, token: &str, new_hash: &str) -> AppResult<ResetDone> {
    let invalid = || AppError::unauthorized("invalid or expired password reset token");
    let tx = conn.transaction()?;
    type ResetRow = (String, String, i64, Option<i64>, Option<i64>);
    let row: Option<ResetRow> = tx
        .query_row(
            "SELECT r.user_id, u.email, r.expires_at, r.used_at, u.suspended_at
             FROM password_resets r JOIN users u ON u.id = r.user_id
             WHERE r.token_hash = ?1",
            [reset_token_hash(token)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((user_id, user_email, expires_at, used_at, suspended_at)) = row else {
        return Err(invalid());
    };
    if suspended_at.is_some() {
        return Err(AppError::forbidden("account has been suspended"));
    }
    if !user_email.eq_ignore_ascii_case(email.trim()) || used_at.is_some() || expires_at <= now_secs() {
        return Err(invalid());
    }
    let now = now_ms();
    tx.execute("UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = ?3", params![new_hash, now, &user_id])?;
    tx.execute("UPDATE password_resets SET used_at = ?1 WHERE token_hash = ?2", params![now, reset_token_hash(token)])?;
    let revoked = revoke_all_user_credentials(&tx, &user_id, now)?;
    remove_passkeys(&tx, &user_id)?;
    revoke_share_links(&tx, &user_id, now)?;
    tx.commit()?;
    Ok(ResetDone { user_id, revoked_devices: revoked.devices })
}

// ---------------------------------------------------------------------------
// Mail
// ---------------------------------------------------------------------------

pub fn mail_configured(cfg: &ServerConfig) -> bool {
    cfg.mail_command.as_deref().is_some_and(|c| !c.trim().is_empty())
}

fn header_safe(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string()
}

/// RFC 5322 plain-text message (UTF-8, 8bit).
pub fn build_message(from: &str, to: &str, subject: &str, body: &str) -> String {
    let date = chrono::Utc::now().to_rfc2822();
    let body = body.replace("\r\n", "\n").replace('\n', "\r\n");
    format!(
        "From: {}\r\nTo: {}\r\nSubject: {}\r\nDate: {date}\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\
         Auto-Submitted: auto-generated\r\n\r\n{body}",
        header_safe(from),
        header_safe(to),
        header_safe(subject),
    )
}

/// Deliver one email through `mail_command` (`/bin/sh -c`, message on stdin; the recipient
/// is also in `$BAPER_MAIL_TO`). Returns a failure description (never the message body).
pub async fn send_mail(cfg: &ServerConfig, to: &str, subject: &str, body: &str) -> Result<(), String> {
    let Some(cmd) = cfg.mail_command.as_deref().filter(|c| !c.trim().is_empty()) else {
        return Err("no mail_command configured".into());
    };
    let message = build_message(&cfg.mail_from, to, subject, body);
    #[cfg(unix)]
    let mut c = {
        let mut c = tokio::process::Command::new("/bin/sh");
        c.arg("-c").arg(cmd);
        c
    };
    #[cfg(not(unix))]
    let mut c = {
        let mut c = tokio::process::Command::new("cmd");
        c.arg("/C").raw_arg(cmd);
        c
    };
    c.env("BAPER_MAIL_TO", header_safe(to))
        .env("BAPER_MAIL_SUBJECT", header_safe(subject))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = c.spawn().map_err(|e| format!("failed to start mail command: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("mail command has no stdin")?;
    let run = async move {
        // A command that exits without reading stdin is reported by its exit status.
        let _ = stdin.write_all(message.as_bytes()).await;
        drop(stdin);
        child.wait_with_output().await
    };
    match tokio::time::timeout(MAIL_TIMEOUT, run).await {
        Err(_) => Err(format!("mail command timed out after {} s", MAIL_TIMEOUT.as_secs())),
        Ok(Err(e)) => Err(format!("mail command failed: {e}")),
        Ok(Ok(out)) if out.status.success() => Ok(()),
        Ok(Ok(out)) => {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(format!(
                "mail command exited with {}: {}",
                out.status,
                err.trim().chars().take(500).collect::<String>()
            ))
        }
    }
}

/// Fire-and-forget email (request latency must not reveal whether an account exists).
pub fn spawn_mail(cfg: ServerConfig, to: String, subject: String, body: String) {
    tokio::spawn(async move {
        match send_mail(&cfg, &to, &subject, &body).await {
            Ok(()) => tracing::info!(subject = %subject, "notification email sent"),
            Err(e) => tracing::error!(subject = %subject, error = %e, "notification email failed"),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_headers_cannot_be_injected() {
        let m = build_message("Baper <a@b>", "x@y\r\nBcc: evil@z", "Hi\nthere", "line1\nline2");
        assert!(m.contains("To: x@yBcc: evil@z\r\n"));
        assert!(m.contains("Subject: Hithere\r\n"));
        assert!(m.ends_with("\r\n\r\nline1\r\nline2"));
        assert_eq!(m.matches("\r\nBcc:").count(), 0);
    }

    #[test]
    fn secret_keyring_versions_rotates_and_redacts_debug() {
        let k1_hex = "1111111111111111111111111111111111111111111111111111111111111111";
        let k2_hex = "2222222222222222222222222222222222222222222222222222222222222222";
        let ring1 = SecretKeyRing::from_config(Some(k1_hex), "");
        let kid1 = ring1.primary_kid().unwrap().to_string();
        assert_eq!(kid1.len(), 8);

        // Debug output never contains raw key hex.
        let dbg = format!("{ring1:?}");
        assert!(!dbg.contains("11111111"));
        assert!(dbg.contains(&kid1));

        // Encrypt produces enc2:<kid1>:... and decrypts cleanly.
        let ct2 = ring1.encrypt("JBSWY3DPEHPK3PXP").unwrap();
        assert!(ct2.starts_with(&format!("enc2:{kid1}:")));
        assert!(ring1.is_encrypted_with_primary(&ct2));
        assert_eq!(ring1.decrypt(&ct2).unwrap(), "JBSWY3DPEHPK3PXP");

        // Legacy plaintext transparently decrypts.
        assert_eq!(ring1.decrypt("LEGACYPLAINTEXT").unwrap(), "LEGACYPLAINTEXT");
        assert!(!ring1.is_encrypted_with_primary("LEGACYPLAINTEXT"));

        // Legacy enc1: format (with AAD b"baper-totp-secret-v1") transparently decrypts across rotation.
        use base64::Engine;
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        let k1_bytes = parse_server_secret_key(Some(k1_hex)).unwrap();
        let nonce = [7u8; 24];
        let legacy_ct = XChaCha20Poly1305::new((&k1_bytes).into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: b"whsec_legacy", aad: b"baper-totp-secret-v1" })
            .unwrap();
        let mut legacy_raw = nonce.to_vec();
        legacy_raw.extend_from_slice(&legacy_ct);
        let enc1 = format!("enc1:{}", base64::engine::general_purpose::STANDARD.encode(legacy_raw));
        assert_eq!(ring1.decrypt(&enc1).unwrap(), "whsec_legacy");
        assert!(!ring1.is_encrypted_with_primary(&enc1));

        // Rotation: k2 primary + k1 previous decrypts both enc2:<kid1> and enc1, encrypts as enc2:<kid2>.
        let ring_rot = SecretKeyRing::from_config(Some(k2_hex), k1_hex);
        let kid2 = ring_rot.primary_kid().unwrap().to_string();
        assert_ne!(kid1, kid2);
        assert_eq!(ring_rot.decrypt(&ct2).unwrap(), "JBSWY3DPEHPK3PXP");
        assert_eq!(ring_rot.decrypt(&enc1).unwrap(), "whsec_legacy");
        assert!(!ring_rot.is_encrypted_with_primary(&ct2));
        let ct2_new = ring_rot.encrypt("JBSWY3DPEHPK3PXP").unwrap();
        assert!(ct2_new.starts_with(&format!("enc2:{kid2}:")));
        assert!(ring_rot.is_encrypted_with_primary(&ct2_new));

        // Without k1 in previous, decrypting enc2:<kid1> returns a clear error naming kid1.
        let ring2_only = SecretKeyRing::from_config(Some(k2_hex), "");
        let err = ring2_only.decrypt(&ct2).unwrap_err();
        assert!(err.to_string().contains(&kid1));
        assert_eq!(ring2_only.decrypt(&ct2_new).unwrap(), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn reset_token_normalization() {
        assert_eq!(normalize_reset_token(" ABCD-efgh 1234 "), "abcdefgh1234");
        assert_eq!(reset_token_hash("ABCD-EFGH"), reset_token_hash("abcdefgh"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mail_command_receives_message_on_stdin() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("mail.txt");
        let cfg = ServerConfig {
            mail_command: Some(format!("cat > '{}'; echo \"$BAPER_MAIL_TO\" >> '{}'", out.display(), out.display())),
            ..Default::default()
        };
        send_mail(&cfg, "u@x.io", "Subj", "Body").await.unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("Subject: Subj\r\n") && text.contains("Body") && text.ends_with("u@x.io\n"));

        let bad = ServerConfig { mail_command: Some("exit 3".into()), ..Default::default() };
        assert!(send_mail(&bad, "u@x.io", "s", "b").await.unwrap_err().contains("exited"));
    }
}
