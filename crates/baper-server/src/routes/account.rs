//! Account security endpoints: `GET /v1/auth/me`, TOTP 2FA, password reset and the
//! security event log.

use crate::auth::{hash_password, verify_password, AuthContext};
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::rate_limit::{rate_limited_error, ClientIp};
use crate::routes::auth::{credential_failure, guard_check, guard_record};
use crate::security::{self, kind, EventCtx};
use crate::state::AppState;
use crate::totp;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use baper_sync_proto::{
    MeResponse, PasswordResetConfirmRequest, PasswordResetRequest, SecurityEvent, TotpDisableRequest,
    TotpEnableRequest, TotpEnableResponse, TotpSetupResponse,
};
use rusqlite::params;
use serde::Deserialize;

/// `GET /v1/auth/me` — the signed-in account and device.
pub async fn me(State(state): State<AppState>, auth: AuthContext) -> AppResult<Json<MeResponse>> {
    let uid = auth.user_id.clone();
    let totp_enabled = state
        .db
        .run_read(move |conn| {
            Ok(conn.query_row("SELECT totp_secret IS NOT NULL FROM users WHERE id = ?1", [&uid], |r| r.get(0))?)
        })
        .await?;
    Ok(Json(MeResponse {
        user_id: auth.user_id,
        email: auth.email,
        device_id: auth.device_id,
        device_name: auth.device_name,
        totp_enabled,
    }))
}

/// `POST /v1/auth/2fa/setup` — create a pending TOTP secret (replaces an earlier pending one).
pub async fn totp_setup(State(state): State<AppState>, auth: AuthContext) -> AppResult<Json<TotpSetupResponse>> {
    auth.require_device_session()?;
    let secret = totp::generate_secret();
    let secret_db = security::encrypt_secret_at_rest(&secret, state.secret_key.as_ref())?;
    let uid = auth.user_id.clone();
    state
        .db
        .run(move |conn| {
            let n = conn.execute(
                "UPDATE users SET totp_pending_secret = ?1 WHERE id = ?2 AND totp_secret IS NULL",
                params![secret_db, uid],
            )?;
            if n == 0 {
                return Err(AppError::new(
                    ErrorCode::TotpAlreadyEnabled,
                    "two-factor authentication is already enabled; disable it first",
                ));
            }
            Ok(())
        })
        .await?;
    let otpauth_url = totp::otpauth_url(&auth.email, &secret);
    Ok(Json(TotpSetupResponse { secret, otpauth_url }))
}

/// `POST /v1/auth/2fa/enable` — confirm the pending secret with a code; returns 10 recovery codes.
pub async fn totp_enable(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<TotpEnableRequest>,
) -> AppResult<Json<TotpEnableResponse>> {
    let uid = auth.user_id.clone();
    let secret_key = state.secret_key;
    let codes = state
        .db
        .run(move |conn| {
            let tx = conn.transaction()?;
            let (enabled, pending): (bool, Option<String>) = tx.query_row(
                "SELECT totp_secret IS NOT NULL, totp_pending_secret FROM users WHERE id = ?1",
                [&uid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if enabled {
                return Err(AppError::new(
                    ErrorCode::TotpAlreadyEnabled,
                    "two-factor authentication is already enabled",
                ));
            }
            let Some(pending_stored) = pending else {
                return Err(AppError::bad_request("start with POST /v1/auth/2fa/setup"));
            };
            let pending = security::decrypt_secret_at_rest(&pending_stored, secret_key.as_ref())?;
            let now = u64::try_from(crate::db::now_secs()).unwrap_or(0);
            let Some(step) = totp::verify(&pending, &req.code, now, None) else {
                return Err(security::totp_invalid_error());
            };
            tx.execute(
                "UPDATE users SET totp_secret = totp_pending_secret, totp_pending_secret = NULL,
                                  totp_enabled_at = ?1, totp_last_step = ?2
                 WHERE id = ?3",
                params![now_ms(), step, &uid],
            )?;
            let codes = security::replace_recovery_codes(&tx, &uid)?;
            tx.commit()?;
            Ok(codes)
        })
        .await?;
    let ctx = EventCtx::from_request(&headers, &ip).device(Some(&auth.device_id), Some(&auth.device_name));
    security::record_event(&state, &auth.user_id, kind::TOTP_ENABLED, ctx).await;
    Ok(Json(TotpEnableResponse { recovery_codes: codes }))
}

/// `POST /v1/auth/2fa/disable` — needs the password and a TOTP or recovery code. Failed checks
/// count toward the sign-in lockout.
pub async fn totp_disable(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<TotpDisableRequest>,
) -> AppResult<StatusCode> {
    let email = auth.email.trim().to_lowercase();
    let ctx = EventCtx::from_request(&headers, &ip).device(Some(&auth.device_id), Some(&auth.device_name));
    guard_check(&state, &email, &ip)?;
    let db = state.db.clone();
    let uid = auth.user_id.clone();
    let secret_key = state.secret_key;
    let res = state
        .run_argon2(move || -> AppResult<()> {
            let (pw_hash, secret): (String, Option<String>) = db.with_read_conn(|conn| {
                Ok(conn.query_row("SELECT password_hash, totp_secret FROM users WHERE id = ?1", [&uid], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?)
            })?;
            if !verify_password(&req.password, &pw_hash) {
                return Err(AppError::unauthorized("password is incorrect"));
            }
            let Some(stored_secret) = secret else {
                return Err(AppError::new(ErrorCode::TotpNotEnabled, "two-factor authentication is not enabled"));
            };
            let secret = security::decrypt_secret_at_rest(&stored_secret, secret_key.as_ref())?;
            db.with_conn(|conn| {
                let tx = conn.transaction()?;
                security::verify_second_factor(&tx, &uid, &secret, &req.code)?;
                security::disable_totp_sync(&tx, &uid)?;
                tx.commit()?;
                Ok(())
            })
        })
        .await;
    guard_record(&state, &email, &ip, &ctx, &res, credential_failure).await;
    res?;
    security::record_event(&state, &auth.user_id, kind::TOTP_DISABLED, ctx).await;
    Ok(StatusCode::NO_CONTENT)
}

fn normalize_email(raw: &str) -> AppResult<String> {
    let email = raw.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') || email.len() > 320 {
        return Err(AppError::new(ErrorCode::InvalidEmail, "valid email address is required"));
    }
    Ok(email)
}

/// `POST /v1/auth/password-reset/request` — always 202 (no account enumeration). With a mail
/// transport configured, emails a one-time token valid for 30 minutes.
pub async fn password_reset_request(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<PasswordResetRequest>,
) -> AppResult<StatusCode> {
    let email = normalize_email(&req.email)?;
    // Every request counts, whether or not the account exists, so limits reveal nothing.
    if let Err(wait) = state.reset_guard.check(&email, &ip) {
        return Err(rate_limited_error("too many password reset requests; try again later", wait));
    }
    state.reset_guard.record_failure(&email, &ip);

    if !security::mail_configured(&state.config) {
        tracing::info!("password reset requested but no mail transport is configured; ignoring");
        return Ok(StatusCode::ACCEPTED);
    }
    let email_db = email.clone();
    let token = state
        .db
        .run(move |conn| {
            let uid: Option<String> = rusqlite::OptionalExtension::optional(conn.query_row(
                "SELECT id FROM users WHERE email = ?1 AND suspended_at IS NULL",
                [&email_db],
                |r| r.get(0),
            ))?;
            match uid {
                Some(uid) => Ok(Some(security::create_reset_token_sync(conn, &uid)?.0)),
                None => Ok(None),
            }
        })
        .await?;
    if let Some(token) = token {
        let body = format!(
            "Someone (hopefully you) asked to reset the password of your Baper account.\n\n\
             Reset code: {token}\n\n\
             Enter it in Baper > Settings > Cloud Sync > Forgot password within 30 minutes.\n\
             It works once. All your devices will be signed out.\n\n\
             If you did not ask for this, ignore this email; your password stays unchanged.\n"
        );
        security::spawn_mail(state.config.as_ref().clone(), email, "Reset your Baper password".into(), body);
    }
    Ok(StatusCode::ACCEPTED)
}

/// `POST /v1/auth/password-reset/confirm` — set a new password with a valid token; revokes
/// every session of the account. Wrong tokens count toward the sign-in lockout.
pub async fn password_reset_confirm(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<PasswordResetConfirmRequest>,
) -> AppResult<StatusCode> {
    let email = normalize_email(&req.email)?;
    let ctx = EventCtx::from_request(&headers, &ip);
    guard_check(&state, &email, &ip)?;
    if req.token.trim().is_empty() {
        return Err(AppError::bad_request("reset token is required"));
    }
    let db = state.db.clone();
    let email_c = email.clone();
    let res = state
        .run_argon2(move || -> AppResult<security::ResetDone> {
            let new_hash = hash_password(&req.new_password)?;
            db.with_conn(|conn| security::confirm_reset_sync(conn, &email_c, &req.token, &new_hash))
        })
        .await;
    guard_record(&state, &email, &ip, &ctx, &res, |e| e.is(ErrorCode::Unauthorized).then_some("reset_token")).await;
    let done = res?;
    tracing::info!(revoked_devices = done.revoked_devices, "password reset completed");
    security::record_event(&state, &done.user_id, kind::PASSWORD_RESET, ctx).await;
    // Every session was revoked: close all of the user's sockets (after the event above,
    // so devices can tell the user why they were signed out).
    state.ws.disconnect_user(&done.user_id, baper_sync_proto::WS_CLOSE_SESSION_REVOKED, "password_reset");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    #[serde(default = "default_events_limit")]
    pub limit: i64,
}

fn default_events_limit() -> i64 {
    50
}

/// `GET /v1/auth/security-events?limit=50` — newest first.
pub async fn security_events(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<EventsQuery>,
) -> AppResult<Json<Vec<SecurityEvent>>> {
    let limit = q.limit.clamp(1, 200);
    let events = state.db.run_read(move |conn| security::list_events_sync(conn, &auth.user_id, limit)).await?;
    Ok(Json(events))
}
