use crate::db::{now_ms, now_secs, Db};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use baper_sync_proto::sha256_hex;
use rand::RngCore;
use rusqlite::{params, OptionalExtension};

/// Authenticated request identity extracted from `Authorization: Bearer <token>`.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub user_id: String,
    pub email: String,
    pub device_id: String,
    pub device_name: String,
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| AppError::Unauthorized("missing Authorization header".into()))?;

        let token = header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| AppError::Unauthorized("invalid Authorization header".into()))?;

        authenticate_access_token(&state.db, token).await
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
        return Err(AppError::BadRequest("password must be at least 8 characters".into()));
    }
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AppError::Internal(format!("password hash failed: {e}")))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok()
}

/// Create a user in SQLite (used by CLI `user add` and tests).
pub fn create_user_sync(db: &Db, email: &str, password: &str, quota_bytes: Option<i64>) -> AppResult<String> {
    let email = email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::BadRequest("invalid email address".into()));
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
                AppError::SimpleConflict(format!("user {email} already exists"))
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
    db.run(move |conn| {
        let row: Option<(String, String, String, String, i64, Option<i64>)> = conn
            .query_row(
                "SELECT d.id, d.user_id, u.email, d.name, d.access_expires_at, d.revoked_at
                 FROM devices d
                 JOIN users u ON u.id = d.user_id
                 WHERE d.access_token_hash = ?1",
                [token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;

        let Some((device_id, user_id, email, device_name, expires_at, revoked_at)) = row else {
            return Err(AppError::Unauthorized("invalid access token".into()));
        };
        if revoked_at.is_some() {
            return Err(AppError::Unauthorized("device has been revoked".into()));
        }
        if expires_at <= now_s {
            return Err(AppError::Unauthorized("access token expired".into()));
        }
        let _ = conn.execute("UPDATE devices SET last_seen_at = ?1 WHERE id = ?2", params![now_m, device_id]);
        Ok(AuthContext { user_id, email, device_id, device_name })
    })
    .await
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
        return Err(AppError::NotFound(format!("vault {vault_id} not found")));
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
            None => return Err(AppError::Forbidden("you do not have access to this vault".into())),
        }
    };
    if actual < min_role {
        return Err(AppError::Forbidden(format!("requires '{}' role or higher", min_role.as_str())));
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
