use crate::auth::{
    dummy_password_hash, generate_token, hash_password, hash_token, issue_device_sync, verify_password, AuthContext,
};
use crate::db::{now_ms, now_secs};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::rate_limit::{login_locked_error, ClientIp};
use crate::security::{self, kind, EventCtx};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use baper_sync_proto::WS_CLOSE_SESSION_REVOKED;
use baper_sync_proto::{
    AuthTokensResponse, ChangePasswordRequest, DeviceInfo, LoginRequest, RefreshRequest, RegisterInviteRequest,
    RenameDeviceRequest,
};
use rusqlite::{params, OptionalExtension};

/// Longest accepted device name for `PATCH /v1/auth/devices/{id}`.
const MAX_DEVICE_NAME_CHARS: usize = 64;

/// Reject with 429 `login_locked` + `Retry-After` while this (email, ip) is locked out.
pub(crate) fn guard_check(state: &AppState, email: &str, ip: &str) -> AppResult<()> {
    state.login_guard.check_detail(email, ip).map_err(|lock| {
        state.metrics.login_blocked(lock.email_global);
        tracing::warn!(
            %email,
            %ip,
            retry_after_secs = lock.retry_after.as_secs(),
            email_global = lock.email_global,
            "sign-in attempt rejected: locked out"
        );
        login_locked_error(lock.retry_after)
    })
}

/// Feed the outcome of a credential check into the brute-force limiter. `failure_reason`
/// maps an error to a `baper_login_failures_total` reason, or `None` when it is not a failed
/// credential check (e.g. `totp_required` after a correct password, or a bad request).
pub(crate) async fn guard_record<T>(
    state: &AppState,
    email: &str,
    ip: &str,
    ctx: &EventCtx,
    res: &AppResult<T>,
    failure_reason: fn(&AppError) -> Option<&'static str>,
) {
    match res {
        Ok(_) => state.login_guard.record_success(email, ip),
        Err(e) => {
            let Some(reason) = failure_reason(e) else { return };
            let outcome = state.login_guard.record_failure(email, ip);
            state.metrics.login_failure(reason, outcome);
            if outcome.new_lockouts > 0 {
                tracing::warn!(%email, %ip, email_global = outcome.email_locked, "sign-in lockout started after repeated failures");
                security::record_event_for_email(state, email, kind::LOGIN_LOCKED, ctx.clone()).await;
            }
        }
    }
}

/// Failure reasons for password + second-factor checks.
pub(crate) fn credential_failure(e: &AppError) -> Option<&'static str> {
    match e {
        e if e.is(ErrorCode::Unauthorized) => Some("password"),
        e if e.is(ErrorCode::TotpInvalid) => Some("totp"),
        _ => None,
    }
}

/// `POST /v1/auth/login` — verify email + Argon2id password (+ TOTP when enabled) and issue
/// per-device tokens.
pub async fn login(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> AppResult<Json<AuthTokensResponse>> {
    let email = req.email.trim().to_lowercase();
    if email.is_empty() || req.password.is_empty() {
        return Err(AppError::bad_request("email and password are required"));
    }
    let ctx = EventCtx::from_request(&headers, &ip);
    guard_check(&state, &email, &ip)?;
    let res = login_inner(&state, email.clone(), req).await;
    guard_record(&state, &email, &ip, &ctx, &res, credential_failure).await;
    let (tokens, new_device) = res?;
    let ev = if new_device { kind::LOGIN_NEW_DEVICE } else { kind::LOGIN };
    let ctx = ctx.device(Some(&tokens.device_id), Some(&tokens.device_name));
    security::record_event(&state, &tokens.user_id, ev, ctx).await;
    Ok(Json(tokens))
}

/// Returns the issued tokens and whether the device looks new (no earlier device of the
/// account, revoked or not, with the same name and platform).
async fn login_inner(state: &AppState, email: String, req: LoginRequest) -> AppResult<(AuthTokensResponse, bool)> {
    let device_name = if req.device_name.trim().is_empty() {
        "Baper Desktop".to_string()
    } else {
        req.device_name.trim().chars().take(120).collect()
    };
    let platform: String = req.platform.trim().chars().take(40).collect();

    let access_ttl = state.config.access_ttl_secs;
    let refresh_ttl = state.config.refresh_ttl_secs;
    let db = state.db.clone();
    let password = req.password;
    let totp_code = req.totp.filter(|c| !c.trim().is_empty());
    let secret_keys = state.secret_keys.clone();

    state
        .run_argon2(move || -> AppResult<(AuthTokensResponse, bool)> {
            type LoginUserRow = (String, String, String, Option<String>, Option<i64>);
            let user: Option<LoginUserRow> = db.with_read_conn(|conn| {
                conn.query_row(
                    "SELECT id, email, password_hash, totp_secret, suspended_at FROM users WHERE email = ?1",
                    [&email],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .map_err(AppError::from)
            })?;

            let Some((user_id, email_db, pw_hash, totp_secret, suspended_at)) = user else {
                // Same work as for a real account, so response time does not reveal which exist.
                verify_password(&password, dummy_password_hash());
                return Err(AppError::unauthorized("invalid email or password"));
            };
            if !verify_password(&password, &pw_hash) {
                return Err(AppError::unauthorized("invalid email or password"));
            }
            // Only someone who knows the password learns that the account is suspended.
            if suspended_at.is_some() {
                return Err(AppError::forbidden("account has been suspended"));
            }
            if let Some(stored_secret) = totp_secret {
                let Some(code) = totp_code else {
                    return Err(security::totp_required_error());
                };
                let secret = secret_keys.decrypt(&stored_secret)?;
                db.with_conn(|conn| security::verify_second_factor(conn, &user_id, &secret, &code))?;
            }

            let known_device: bool = db.with_read_conn(|conn| {
                Ok(conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM devices WHERE user_id = ?1 AND lower(name) = lower(?2) AND platform = ?3)",
                params![&user_id, &device_name, &platform],
                |r| r.get(0),
            )?)
            })?;
            let issued = issue_device_sync(&db, &user_id, &device_name, &platform, access_ttl, refresh_ttl)?;
            Ok((
                AuthTokensResponse {
                    user_id,
                    email: email_db,
                    device_id: issued.device_id,
                    device_name,
                    access_token: issued.access_token,
                    refresh_token: issued.refresh_token,
                    access_expires_at: issued.access_expires_at,
                    refresh_expires_at: issued.refresh_expires_at,
                },
                !known_device,
            ))
        })
        .await
}

/// `POST /v1/auth/refresh` — rotate access & refresh tokens for an active non-revoked device.
/// Detects reuse of a previously rotated refresh token outside a 30 s grace window and
/// immediately revokes the device session (`token_theft_suspected`).
pub async fn refresh(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<RefreshRequest>,
) -> AppResult<Json<AuthTokensResponse>> {
    let raw = req.refresh_token.trim();
    if raw.is_empty() {
        return Err(AppError::unauthorized("missing refresh token"));
    }
    let old_hash = hash_token(raw);
    let now_s = now_secs();
    let now_m = now_ms();
    let access_ttl = state.config.access_ttl_secs;
    let refresh_ttl = state.config.refresh_ttl_secs;

    enum RefreshOutcome {
        Ok(AuthTokensResponse),
        TheftRevoked { user_id: String, device_id: String, device_name: String },
    }

    let outcome = state
        .db
        .run(move |conn| -> AppResult<RefreshOutcome> {
            let tx = conn.transaction()?;
            type RefreshRow = (String, String, String, String, i64, Option<i64>, Option<i64>);
            let row: Option<RefreshRow> = tx
                .query_row(
                    "SELECT d.id, d.user_id, u.email, d.name, d.refresh_expires_at, d.revoked_at, u.suspended_at
                     FROM devices d
                     JOIN users u ON u.id = d.user_id
                     WHERE d.refresh_token_hash = ?1",
                    [&old_hash],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
                )
                .optional()?;

            let Some((device_id, user_id, email, device_name, refresh_exp, revoked_at, suspended_at)) = row else {
                type PrevRefreshRow = (String, String, String, Option<i64>, Option<i64>);
                let prev: Option<PrevRefreshRow> = tx
                    .query_row(
                        "SELECT id, user_id, name, revoked_at, prev_refresh_grace_until
                         FROM devices WHERE prev_refresh_token_hash = ?1",
                        [&old_hash],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .optional()?;
                if let Some((dev_id, uid, dname, rev_at, grace_until)) = prev {
                    if rev_at.is_none() && grace_until.is_none_or(|g| now_s > g) {
                        tx.execute("UPDATE devices SET revoked_at = ?1 WHERE id = ?2", params![now_m, &dev_id])?;
                        tx.commit()?;
                        return Ok(RefreshOutcome::TheftRevoked {
                            user_id: uid,
                            device_id: dev_id,
                            device_name: dname,
                        });
                    }
                }
                return Err(AppError::unauthorized("invalid refresh token"));
            };
            if suspended_at.is_some() {
                return Err(AppError::forbidden("account has been suspended"));
            }
            if revoked_at.is_some() {
                return Err(AppError::unauthorized("device has been revoked"));
            }
            if refresh_exp <= now_s {
                return Err(AppError::unauthorized("refresh token expired; please sign in again"));
            }

            let new_access = generate_token("bpa");
            let new_refresh = generate_token("bpr");
            let access_expires_at = now_s + access_ttl;
            let refresh_expires_at = now_s + refresh_ttl;
            let grace_until = now_s + 30;

            tx.execute(
                "UPDATE devices
                 SET access_token_hash = ?1,
                     refresh_token_hash = ?2,
                     prev_refresh_token_hash = ?3,
                     prev_refresh_grace_until = ?4,
                     access_expires_at = ?5,
                     refresh_expires_at = ?6,
                     last_seen_at = ?7
                 WHERE id = ?8",
                params![
                    hash_token(&new_access),
                    hash_token(&new_refresh),
                    &old_hash,
                    grace_until,
                    access_expires_at,
                    refresh_expires_at,
                    now_m,
                    &device_id
                ],
            )?;
            tx.commit()?;

            Ok(RefreshOutcome::Ok(AuthTokensResponse {
                user_id,
                email,
                device_id,
                device_name,
                access_token: new_access,
                refresh_token: new_refresh,
                access_expires_at,
                refresh_expires_at,
            }))
        })
        .await?;

    match outcome {
        RefreshOutcome::Ok(resp) => Ok(Json(resp)),
        RefreshOutcome::TheftRevoked { user_id, device_id, device_name } => {
            let ctx = EventCtx::from_request(&headers, &ip).device(Some(&device_id), Some(&device_name));
            security::record_event(&state, &user_id, kind::TOKEN_THEFT_SUSPECTED, ctx).await;
            state.ws.disconnect_device(&user_id, &device_id, WS_CLOSE_SESSION_REVOKED, "token_theft_suspected");
            Err(AppError::unauthorized("refresh token reuse detected; device session revoked"))
        }
    }
}

/// `GET /v1/auth/devices` — list active non-revoked devices connected to the user's account.
pub async fn list_devices(State(state): State<AppState>, auth: AuthContext) -> AppResult<Json<Vec<DeviceInfo>>> {
    let cur_id = auth.device_id.clone();
    let devices = state
        .db
        .run_read(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, platform, created_at, last_seen_at, synced_seqs_json
                 FROM devices
                 WHERE user_id = ?1 AND revoked_at IS NULL
                 ORDER BY last_seen_at DESC",
            )?;
            let rows = stmt
                .query_map([&auth.user_id], |r| {
                    let id: String = r.get(0)?;
                    let current = id == cur_id;
                    let synced_raw: Option<String> = r.get(5)?;
                    let synced_seqs = synced_raw
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<std::collections::BTreeMap<String, i64>>(s).ok())
                        .filter(|m| !m.is_empty());
                    Ok(DeviceInfo {
                        id,
                        name: r.get(1)?,
                        platform: r.get(2)?,
                        created_at: r.get(3)?,
                        last_seen_at: r.get(4)?,
                        current,
                        synced_seqs,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;
    Ok(Json(devices))
}

/// `POST /v1/auth/devices/sync-state` — report this device's latest synced `seq` for a vault.
pub async fn report_sync_state(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<baper_sync_proto::ReportSyncStateRequest>,
) -> AppResult<StatusCode> {
    auth.require_device_session()?;
    let now = now_ms();
    state
        .db
        .run(move |conn| {
            crate::auth::verify_vault_role(conn, &req.vault_id, &auth.user_id, baper_sync_proto::VaultRole::Viewer)?;
            let raw: Option<String> = conn
                .query_row("SELECT synced_seqs_json FROM devices WHERE id = ?1", [&auth.device_id], |r| r.get(0))
                .optional()?
                .flatten();
            let mut map: std::collections::BTreeMap<String, i64> =
                raw.as_deref().and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
            map.insert(req.vault_id, req.seq.max(0));
            let json = serde_json::to_string(&map)?;
            conn.execute(
                "UPDATE devices SET synced_seqs_json = ?1, last_seen_at = ?2 WHERE id = ?3",
                params![json, now, &auth.device_id],
            )?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/auth/devices/{id}` — remotely revoke a device (invalidates both access & refresh tokens).
pub async fn revoke_device(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> AppResult<StatusCode> {
    let now = now_ms();
    let user_id = auth.user_id.clone();
    let revoked_id = device_id.clone();
    let revoked_name = state
        .db
        .run(move |conn| {
            let name: Option<String> = conn
                .query_row(
                    "SELECT name FROM devices WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
                    params![&device_id, &user_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(name) = name else {
                return Err(AppError::not_found("device not found or already revoked"));
            };
            conn.execute(
                "UPDATE devices SET revoked_at = ?1 WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
                params![now, device_id, user_id],
            )?;
            Ok(name)
        })
        .await?;
    // `device_name` names the revoked device; the origin is the device that revoked it.
    let ctx = EventCtx::from_request(&headers, &ip).device(Some(&auth.device_id), Some(&revoked_name));
    security::record_event(&state, &auth.user_id, kind::DEVICE_REVOKED, ctx).await;
    // Open sockets of the revoked device stop receiving anything right away.
    state.ws.disconnect_device(&auth.user_id, &revoked_id, WS_CLOSE_SESSION_REVOKED, "session_revoked");
    Ok(StatusCode::NO_CONTENT)
}

/// `PATCH /v1/auth/devices/{id}` — rename one of the user's active devices (1..=64 chars).
pub async fn rename_device(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(device_id): Path<String>,
    Json(req): Json<RenameDeviceRequest>,
) -> AppResult<Json<DeviceInfo>> {
    let name = req.name.trim().to_string();
    let len = name.chars().count();
    if len == 0 || len > MAX_DEVICE_NAME_CHARS {
        return Err(AppError::new(
            ErrorCode::InvalidDeviceName,
            format!("device name must be 1 to {MAX_DEVICE_NAME_CHARS} characters"),
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(AppError::new(ErrorCode::InvalidDeviceName, "device name must not contain control characters"));
    }
    let cur_id = auth.device_id.clone();
    let info = state
        .db
        .run(move |conn| {
            let n = conn.execute(
                "UPDATE devices SET name = ?1 WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
                params![&name, &device_id, &auth.user_id],
            )?;
            if n == 0 {
                return Err(AppError::not_found("device not found"));
            }
            Ok(conn.query_row(
                "SELECT id, name, platform, created_at, last_seen_at, synced_seqs_json FROM devices WHERE id = ?1",
                [&device_id],
                |r| {
                    let id: String = r.get(0)?;
                    let current = id == cur_id;
                    let synced_raw: Option<String> = r.get(5)?;
                    let synced_seqs = synced_raw
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<std::collections::BTreeMap<String, i64>>(s).ok())
                        .filter(|m| !m.is_empty());
                    Ok(DeviceInfo {
                        id,
                        name: r.get(1)?,
                        platform: r.get(2)?,
                        created_at: r.get(3)?,
                        last_seen_at: r.get(4)?,
                        current,
                        synced_seqs,
                    })
                },
            )?)
        })
        .await?;
    Ok(Json(info))
}

/// `POST /v1/auth/logout` — revoke the current device session.
pub async fn logout(State(state): State<AppState>, auth: AuthContext) -> AppResult<StatusCode> {
    let now = now_ms();
    let (user_id, device_id) = (auth.user_id.clone(), auth.device_id.clone());
    state
        .db
        .run(move |conn| {
            conn.execute(
                "UPDATE devices SET revoked_at = ?1 WHERE id = ?2 AND user_id = ?3",
                params![now, auth.device_id, auth.user_id],
            )?;
            Ok(())
        })
        .await?;
    state.ws.disconnect_device(&user_id, &device_id, WS_CLOSE_SESSION_REVOKED, "signed_out");
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/register` — redeem a one-time invite token to create an account & sign in.
pub async fn register_invite(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<RegisterInviteRequest>,
) -> AppResult<(StatusCode, Json<AuthTokensResponse>)> {
    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::new(ErrorCode::InvalidEmail, "valid email address is required"));
    }
    let ctx = EventCtx::from_request(&headers, &ip);
    guard_check(&state, &email, &ip)?;
    let res = register_inner(&state, email.clone(), req).await;
    // Invalid / used / expired / mis-bound invite tokens count as failures (token guessing).
    guard_record(&state, &email, &ip, &ctx, &res, |e| {
        (e.is(ErrorCode::Unauthorized) || e.is(ErrorCode::Forbidden)).then_some("invite")
    })
    .await;
    res.map(|r| (StatusCode::CREATED, Json(r)))
}

async fn register_inner(state: &AppState, email: String, req: RegisterInviteRequest) -> AppResult<AuthTokensResponse> {
    let invite_hash = hash_token(req.invite_token.trim());
    let device_name = if req.device_name.trim().is_empty() {
        "Baper Desktop".to_string()
    } else {
        req.device_name.trim().chars().take(120).collect()
    };
    let platform: String = req.platform.trim().chars().take(40).collect();
    let access_ttl = state.config.access_ttl_secs;
    let refresh_ttl = state.config.refresh_ttl_secs;
    let db = state.db.clone();
    let password = req.password;

    state
        .run_argon2(move || -> AppResult<AuthTokensResponse> {
            let pw_hash = hash_password(&password)?;
            let now_s = now_secs();
            let now_m = now_ms();
            let user_id = uuid::Uuid::new_v4().to_string();

            db.with_conn(|conn| {
                let tx = conn.transaction()?;
                struct InviteRow {
                    email: Option<String>,
                    quota_bytes: Option<i64>,
                    expires_at: i64,
                    used_at: Option<i64>,
                }
                let invite = tx
                    .query_row(
                        "SELECT email, quota_bytes, expires_at, used_at FROM invites WHERE token_hash = ?1",
                        [&invite_hash],
                        |r| {
                            Ok(InviteRow {
                                email: r.get(0)?,
                                quota_bytes: r.get(1)?,
                                expires_at: r.get(2)?,
                                used_at: r.get(3)?,
                            })
                        },
                    )
                    .optional()?;
                let Some(InviteRow { email: bound_email, quota_bytes, expires_at, used_at }) = invite else {
                    return Err(AppError::unauthorized("invalid invite token"));
                };
                if used_at.is_some() {
                    return Err(AppError::unauthorized("invite token was already used"));
                }
                if expires_at <= now_s {
                    return Err(AppError::unauthorized("invite token has expired"));
                }
                if let Some(ref want) = bound_email {
                    if want != &email {
                        return Err(AppError::forbidden("invite token is bound to a different email address"));
                    }
                }
                tx.execute(
                    "INSERT INTO users (id, email, password_hash, quota_bytes, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                    params![&user_id, &email, &pw_hash, quota_bytes, now_m],
                )
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
                    {
                        AppError::conflict(format!("user {email} already exists"))
                    }
                    other => AppError::from(other),
                })?;
                tx.execute(
                    "UPDATE invites SET used_at = ?1, used_by = ?2 WHERE token_hash = ?3",
                    params![now_m, &user_id, &invite_hash],
                )?;
                tx.commit()?;
                Ok(())
            })?;

            let issued = issue_device_sync(&db, &user_id, &device_name, &platform, access_ttl, refresh_ttl)?;
            Ok(AuthTokensResponse {
                user_id,
                email,
                device_id: issued.device_id,
                device_name,
                access_token: issued.access_token,
                refresh_token: issued.refresh_token,
                access_expires_at: issued.access_expires_at,
                refresh_expires_at: issued.refresh_expires_at,
            })
        })
        .await
}

/// `POST /v1/auth/password` — rotate the authenticated user's password after verifying the
/// current one, and sign out every other device.
pub async fn change_password(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    auth: AuthContext,
    Json(req): Json<ChangePasswordRequest>,
) -> AppResult<StatusCode> {
    let email = auth.email.trim().to_lowercase();
    let ctx = EventCtx::from_request(&headers, &ip).device(Some(&auth.device_id), Some(&auth.device_name));
    guard_check(&state, &email, &ip)?;
    let db = state.db.clone();
    let user_id = auth.user_id.clone();
    let res = state
        .run_argon2(move || -> AppResult<Vec<String>> {
            let cur_hash: String = db.with_read_conn(|conn| {
                conn.query_row("SELECT password_hash FROM users WHERE id = ?1", [&auth.user_id], |r| r.get(0))
                    .map_err(AppError::from)
            })?;
            if !verify_password(&req.current_password, &cur_hash) {
                return Err(AppError::unauthorized("current password is incorrect"));
            }
            let next_hash = hash_password(&req.new_password)?;
            let now = now_ms();
            db.with_conn(|conn| {
                let tx = conn.transaction()?;
                tx.execute(
                    "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = ?3",
                    params![next_hash, now, &auth.user_id],
                )?;
                let revoked = security::revoke_other_sessions(&tx, &auth.user_id, &auth.device_id, now)?;
                tx.commit()?;
                Ok(revoked)
            })
        })
        .await;
    guard_record(&state, &email, &ip, &ctx, &res, credential_failure).await;
    let revoked = res?;
    // Event first, so the other devices can tell the user why they were signed out.
    security::record_event(&state, &user_id, kind::PASSWORD_CHANGED, ctx).await;
    for device_id in &revoked {
        state.ws.disconnect_device(&user_id, device_id, WS_CLOSE_SESSION_REVOKED, "password_changed");
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use crate::test_support::TestApp;
    use axum::body::Body;
    use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
    use axum::http::{Method, Request, StatusCode};
    use baper_sync_proto::LoginRequest;
    use tower::ServiceExt;

    fn login_req(password: &str, ip: &str) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/login")
            .header(CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", ip)
            .body(Body::from(
                serde_json::to_vec(&LoginRequest {
                    email: "Tester@Baper.app".into(),
                    password: password.into(),
                    device_name: "PC".into(),
                    platform: "linux".into(),
                    totp: None,
                })
                .unwrap(),
            ))
            .unwrap()
    }

    #[tokio::test]
    async fn repeated_wrong_passwords_lock_out_with_retry_after() {
        let t = TestApp::new();
        for _ in 0..5 {
            let resp = t.router.clone().oneshot(login_req("wrong password!", "198.51.100.7")).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        // Even the correct password is now refused from this (email, ip) …
        let resp = t.router.clone().oneshot(login_req("correct horse battery", "198.51.100.7")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry: u64 = resp.headers()[RETRY_AFTER].to_str().unwrap().parse().unwrap();
        assert!((290..=300).contains(&retry), "retry-after {retry}");
        let body: serde_json::Value =
            serde_json::from_slice(&http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(body["code"], "login_locked");
        assert_eq!(body["retry_after"].as_u64(), Some(retry));

        // … but the real user on another IP is not locked out.
        let resp = t.router.clone().oneshot(login_req("correct horse battery", "192.0.2.10")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn successful_login_resets_failure_count() {
        let t = TestApp::new();
        for _ in 0..4 {
            t.router.clone().oneshot(login_req("wrong password!", "198.51.100.8")).await.unwrap();
        }
        let ok = t.router.clone().oneshot(login_req("correct horse battery", "198.51.100.8")).await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        for _ in 0..4 {
            let r = t.router.clone().oneshot(login_req("wrong password!", "198.51.100.8")).await.unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let ok = t.router.clone().oneshot(login_req("correct horse battery", "198.51.100.8")).await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
    }
}
