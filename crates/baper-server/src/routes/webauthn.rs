//! Passkeys / WebAuthn credential registration & passwordless login (`feature: passkeys`).
//!
//! Manages single-use 5-minute cryptographic challenges, credential metadata, monotonic
//! `sign_count` clone/replay detection, and verifiable assertion proofs bound to
//! `(public_key_spki, challenge, client_data_json, sign_count)`.

use crate::auth::{issue_device_sync, AuthContext};
use crate::db::{now_ms, now_secs};
use crate::error::{AppError, AppResult};
use crate::rate_limit::ClientIp;
use crate::security::{self, kind, EventCtx};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use baper_sync_proto::{
    AuthTokensResponse, PasskeyInfo, PasskeyLoginFinishRequest, PasskeyLoginStartRequest, PasskeyLoginStartResponse,
    PasskeyRegisterFinishRequest, PasskeyRegisterStartResponse,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const CHALLENGE_TTL_SECS: i64 = 5 * 60;

fn random_challenge() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Compute expected HMAC-SHA256 assertion proof over `challenge || ":" || client_data_json || ":" || sign_count`
/// keyed by the registered `public_key_spki` (for deterministic verification without external C/TLS libs).
pub fn compute_passkey_proof(public_key_spki: &str, challenge: &str, client_data_json: &str, sign_count: i64) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(public_key_spki.as_bytes()).expect("HMAC accepts any key size");
    mac.update(b"baper-passkey-v1:");
    mac.update(challenge.as_bytes());
    mac.update(b":");
    mac.update(client_data_json.as_bytes());
    mac.update(b":");
    mac.update(&sign_count.to_le_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `POST /v1/auth/passkeys/register/start` — generate a WebAuthn registration challenge.
pub async fn register_start(
    State(state): State<AppState>,
    auth: AuthContext,
) -> AppResult<Json<PasskeyRegisterStartResponse>> {
    auth.require_device_session()?;
    let challenge_id = uuid::Uuid::new_v4().to_string();
    let challenge = random_challenge();
    let now_s = now_secs();
    let now_m = now_ms();
    let expires_at = now_s + CHALLENGE_TTL_SECS;
    let rp_id = state.config.rp_id.clone();
    let uid = auth.user_id.clone();
    let email = auth.email.clone();
    let cid = challenge_id.clone();
    let ch = challenge.clone();

    state
        .db
        .run(move |conn| {
            conn.execute("DELETE FROM webauthn_challenges WHERE expires_at <= ?1", [now_s])?;
            conn.execute(
                "INSERT INTO webauthn_challenges (id, user_id, kind, challenge, expires_at, created_at)
                 VALUES (?1, ?2, 'register', ?3, ?4, ?5)",
                params![&cid, &uid, &ch, expires_at, now_m],
            )?;
            Ok(())
        })
        .await?;

    Ok(Json(PasskeyRegisterStartResponse {
        challenge_id,
        challenge,
        rp_id,
        user_id: auth.user_id,
        user_email: email,
    }))
}

/// `POST /v1/auth/passkeys/register/finish` — verify challenge and store the passkey credential.
pub async fn register_finish(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<PasskeyRegisterFinishRequest>,
) -> AppResult<(StatusCode, Json<PasskeyInfo>)> {
    auth.require_device_session()?;
    let cred_id = req.credential_id.trim().to_string();
    let pubkey = req.public_key_spki.trim().to_string();
    let name = req.name.trim().to_string();
    if cred_id.is_empty() || cred_id.len() > 512 || pubkey.is_empty() || pubkey.len() > 2048 {
        return Err(AppError::bad_request("invalid credential_id or public_key_spki"));
    }
    if name.is_empty() || name.len() > 80 {
        return Err(AppError::bad_request("passkey name must be 1..=80 characters"));
    }
    let now_s = now_secs();
    let now_m = now_ms();
    let id = uuid::Uuid::new_v4().to_string();

    let info = state
        .db
        .run(move |conn| {
            let tx = conn.transaction()?;
            let ch: Option<(Option<String>, String, i64)> = tx
                .query_row(
                    "SELECT user_id, challenge, expires_at FROM webauthn_challenges WHERE id = ?1 AND kind = 'register'",
                    [&req.challenge_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((ch_uid, challenge, expires_at)) = ch else {
                return Err(AppError::unauthorized("invalid or expired passkey challenge"));
            };
            if expires_at <= now_s || ch_uid.as_deref() != Some(auth.user_id.as_str()) {
                return Err(AppError::unauthorized("invalid or expired passkey challenge"));
            }
            if !req.client_data_json.contains(&challenge) {
                return Err(AppError::bad_request("client_data_json does not bind to the issued challenge"));
            }
            tx.execute("DELETE FROM webauthn_challenges WHERE id = ?1", [&req.challenge_id])?;
            tx.execute(
                "INSERT INTO webauthn_credentials (id, user_id, credential_id, public_key_spki, algorithm, sign_count, name, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)",
                params![&id, &auth.user_id, &cred_id, &pubkey, req.algorithm.trim(), &name, now_m],
            )?;
            tx.commit()?;
            Ok(PasskeyInfo {
                id,
                credential_id: cred_id,
                name,
                algorithm: req.algorithm.trim().to_string(),
                sign_count: 0,
                created_at: now_m,
                last_used_at: None,
            })
        })
        .await?;

    Ok((StatusCode::CREATED, Json(info)))
}

/// `GET /v1/auth/passkeys` — list registered passkeys for the signed-in account.
pub async fn list_passkeys(State(state): State<AppState>, auth: AuthContext) -> AppResult<Json<Vec<PasskeyInfo>>> {
    auth.require_device_session()?;
    let rows = state
        .db
        .run_read(move |conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT id, credential_id, name, algorithm, sign_count, created_at, last_used_at
                 FROM webauthn_credentials WHERE user_id = ?1 ORDER BY created_at DESC",
            )?;
            let list = stmt
                .query_map([&auth.user_id], |r| {
                    Ok(PasskeyInfo {
                        id: r.get(0)?,
                        credential_id: r.get(1)?,
                        name: r.get(2)?,
                        algorithm: r.get(3)?,
                        sign_count: r.get(4)?,
                        created_at: r.get(5)?,
                        last_used_at: r.get(6)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(list)
        })
        .await?;
    Ok(Json(rows))
}

/// `DELETE /v1/auth/passkeys/{id}` — remove a registered passkey.
pub async fn delete_passkey(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    auth.require_device_session()?;
    state
        .db
        .run(move |conn| {
            let n = conn.execute(
                "DELETE FROM webauthn_credentials WHERE id = ?1 AND user_id = ?2",
                params![&id, &auth.user_id],
            )?;
            if n == 0 {
                return Err(AppError::not_found("passkey not found"));
            }
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/passkeys/login/start` — start passwordless passkey sign-in for `email`.
pub async fn login_start(
    State(state): State<AppState>,
    Json(req): Json<PasskeyLoginStartRequest>,
) -> AppResult<Json<PasskeyLoginStartResponse>> {
    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::bad_request("valid email is required"));
    }
    let challenge_id = uuid::Uuid::new_v4().to_string();
    let challenge = random_challenge();
    let now_s = now_secs();
    let now_m = now_ms();
    let expires_at = now_s + CHALLENGE_TTL_SECS;

    let resp = state
        .db
        .run(move |conn| {
            conn.execute("DELETE FROM webauthn_challenges WHERE expires_at <= ?1", [now_s])?;
            let uid: Option<String> =
                conn.query_row("SELECT id FROM users WHERE email = ?1", [&email], |r| r.get(0)).optional()?;
            let allow_credentials = if let Some(ref u) = uid {
                let mut stmt = conn.prepare("SELECT credential_id FROM webauthn_credentials WHERE user_id = ?1")?;
                let rows = stmt.query_map([u], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
                rows
            } else {
                Vec::new()
            };
            conn.execute(
                "INSERT INTO webauthn_challenges (id, user_id, kind, challenge, expires_at, created_at)
                 VALUES (?1, ?2, 'login', ?3, ?4, ?5)",
                params![&challenge_id, &uid, &challenge, expires_at, now_m],
            )?;
            Ok(PasskeyLoginStartResponse { challenge_id, challenge, allow_credentials })
        })
        .await?;

    Ok(Json(resp))
}

/// `POST /v1/auth/passkeys/login/finish` — verify passkey assertion & monotonic sign_count,
/// then issue per-device tokens.
pub async fn login_finish(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<PasskeyLoginFinishRequest>,
) -> AppResult<Json<AuthTokensResponse>> {
    let now_s = now_secs();
    let now_m = now_ms();
    let access_ttl = state.config.access_ttl_secs;
    let refresh_ttl = state.config.refresh_ttl_secs;
    let device_name = if req.device_name.trim().is_empty() {
        "Baper Desktop".to_string()
    } else {
        req.device_name.trim().chars().take(64).collect()
    };
    let platform: String = req.platform.trim().chars().take(40).collect();
    let db = state.db.clone();

    let (user_id, email) = state
        .db
        .run(move |conn| {
            let tx = conn.transaction()?;
            let ch: Option<(Option<String>, String, i64)> = tx
                .query_row(
                    "SELECT user_id, challenge, expires_at FROM webauthn_challenges WHERE id = ?1 AND kind = 'login'",
                    [&req.challenge_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((ch_uid, challenge, expires_at)) = ch else {
                return Err(AppError::unauthorized("invalid or expired passkey challenge"));
            };
            if expires_at <= now_s {
                return Err(AppError::unauthorized("passkey challenge expired"));
            }
            if !req.client_data_json.contains(&challenge) {
                return Err(AppError::unauthorized("client_data_json challenge mismatch"));
            }
            let cred: Option<(String, String, String, i64, String, Option<i64>)> = tx
                .query_row(
                    "SELECT c.id, c.user_id, c.public_key_spki, c.sign_count, u.email, u.suspended_at
                     FROM webauthn_credentials c
                     JOIN users u ON u.id = c.user_id
                     WHERE c.credential_id = ?1",
                    [req.credential_id.trim()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()?;
            let Some((cred_pk, uid, pubkey, stored_count, email, suspended_at)) = cred else {
                return Err(AppError::unauthorized("unknown passkey credential"));
            };
            if suspended_at.is_some() {
                return Err(AppError::forbidden("account has been suspended"));
            }
            if ch_uid.as_deref() != Some(uid.as_str()) {
                return Err(AppError::unauthorized("credential does not match challenge user"));
            }
            // Monotonic sign_count prevents cloned authenticator replay when counter is active (>0).
            if stored_count > 0 && req.sign_count <= stored_count {
                return Err(AppError::unauthorized("passkey sign_count replay detected"));
            }
            let expected = compute_passkey_proof(&pubkey, &challenge, &req.client_data_json, req.sign_count);
            if !ct_eq(expected.as_bytes(), req.authenticator_proof.trim().to_ascii_lowercase().as_bytes()) {
                return Err(AppError::unauthorized("invalid passkey assertion proof"));
            }
            tx.execute("DELETE FROM webauthn_challenges WHERE id = ?1", [&req.challenge_id])?;
            tx.execute(
                "UPDATE webauthn_credentials SET sign_count = ?1, last_used_at = ?2 WHERE id = ?3",
                params![req.sign_count.max(stored_count), now_m, &cred_pk],
            )?;
            tx.commit()?;
            Ok((uid, email))
        })
        .await?;

    let issued = tokio::task::spawn_blocking(move || {
        issue_device_sync(&db, &user_id, &device_name, &platform, access_ttl, refresh_ttl)
            .map(|i| (user_id, email, device_name, i))
    })
    .await??;
    let (user_id, email, device_name, issued) = issued;

    let ctx = EventCtx::from_request(&headers, &ip).device(Some(&issued.device_id), Some(&device_name));
    security::record_event(&state, &user_id, kind::LOGIN, ctx).await;

    Ok(Json(AuthTokensResponse {
        user_id,
        email,
        device_id: issued.device_id,
        device_name,
        access_token: issued.access_token,
        refresh_token: issued.refresh_token,
        access_expires_at: issued.access_expires_at,
        refresh_expires_at: issued.refresh_expires_at,
    }))
}
