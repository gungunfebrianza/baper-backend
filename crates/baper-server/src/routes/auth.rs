use crate::auth::{generate_token, hash_password, hash_token, issue_device_sync, verify_password, AuthContext};
use crate::db::{now_ms, now_secs};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use baper_sync_proto::{
    AuthTokensResponse, ChangePasswordRequest, DeviceInfo, LoginRequest, RefreshRequest, RegisterInviteRequest,
};
use rusqlite::{params, OptionalExtension};

/// `POST /v1/auth/login` — verify email + Argon2id password and issue per-device tokens.
pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> AppResult<Json<AuthTokensResponse>> {
    let email = req.email.trim().to_lowercase();
    if email.is_empty() || req.password.is_empty() {
        return Err(AppError::BadRequest("email and password are required".into()));
    }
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

    let resp = tokio::task::spawn_blocking(move || -> AppResult<AuthTokensResponse> {
        let user: Option<(String, String, String)> = db.with_conn(|conn| {
            conn.query_row("SELECT id, email, password_hash FROM users WHERE email = ?1", [&email], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()
            .map_err(AppError::from)
        })?;

        let Some((user_id, email_db, pw_hash)) = user else {
            return Err(AppError::Unauthorized("invalid email or password".into()));
        };
        if !verify_password(&password, &pw_hash) {
            return Err(AppError::Unauthorized("invalid email or password".into()));
        }

        let issued = issue_device_sync(&db, &user_id, &device_name, &platform, access_ttl, refresh_ttl)?;
        Ok(AuthTokensResponse {
            user_id,
            email: email_db,
            device_id: issued.device_id,
            device_name,
            access_token: issued.access_token,
            refresh_token: issued.refresh_token,
            access_expires_at: issued.access_expires_at,
            refresh_expires_at: issued.refresh_expires_at,
        })
    })
    .await
    .map_err(AppError::internal)??;

    Ok(Json(resp))
}

/// `POST /v1/auth/refresh` — rotate access & refresh tokens for an active non-revoked device.
pub async fn refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> AppResult<Json<AuthTokensResponse>> {
    let raw = req.refresh_token.trim();
    if raw.is_empty() {
        return Err(AppError::Unauthorized("missing refresh token".into()));
    }
    let old_hash = hash_token(raw);
    let now_s = now_secs();
    let now_m = now_ms();
    let access_ttl = state.config.access_ttl_secs;
    let refresh_ttl = state.config.refresh_ttl_secs;

    let resp = state
        .db
        .run(move |conn| {
            let tx = conn.transaction()?;
            let row: Option<(String, String, String, String, i64, Option<i64>)> = tx
                .query_row(
                    "SELECT d.id, d.user_id, u.email, d.name, d.refresh_expires_at, d.revoked_at
                     FROM devices d
                     JOIN users u ON u.id = d.user_id
                     WHERE d.refresh_token_hash = ?1",
                    [&old_hash],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()?;

            let Some((device_id, user_id, email, device_name, refresh_exp, revoked_at)) = row else {
                return Err(AppError::Unauthorized("invalid refresh token".into()));
            };
            if revoked_at.is_some() {
                return Err(AppError::Unauthorized("device has been revoked".into()));
            }
            if refresh_exp <= now_s {
                return Err(AppError::Unauthorized("refresh token expired; please sign in again".into()));
            }

            let new_access = generate_token("bpa");
            let new_refresh = generate_token("bpr");
            let access_expires_at = now_s + access_ttl;
            let refresh_expires_at = now_s + refresh_ttl;

            tx.execute(
                "UPDATE devices
                 SET access_token_hash = ?1,
                     refresh_token_hash = ?2,
                     access_expires_at = ?3,
                     refresh_expires_at = ?4,
                     last_seen_at = ?5
                 WHERE id = ?6",
                params![
                    hash_token(&new_access),
                    hash_token(&new_refresh),
                    access_expires_at,
                    refresh_expires_at,
                    now_m,
                    &device_id
                ],
            )?;
            tx.commit()?;

            Ok(AuthTokensResponse {
                user_id,
                email,
                device_id,
                device_name,
                access_token: new_access,
                refresh_token: new_refresh,
                access_expires_at,
                refresh_expires_at,
            })
        })
        .await?;

    Ok(Json(resp))
}

/// `GET /v1/auth/devices` — list active non-revoked devices connected to the user's account.
pub async fn list_devices(State(state): State<AppState>, auth: AuthContext) -> AppResult<Json<Vec<DeviceInfo>>> {
    let cur_id = auth.device_id.clone();
    let devices = state
        .db
        .run(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, platform, created_at, last_seen_at
                 FROM devices
                 WHERE user_id = ?1 AND revoked_at IS NULL
                 ORDER BY last_seen_at DESC",
            )?;
            let rows = stmt
                .query_map([&auth.user_id], |r| {
                    let id: String = r.get(0)?;
                    let current = id == cur_id;
                    Ok(DeviceInfo {
                        id,
                        name: r.get(1)?,
                        platform: r.get(2)?,
                        created_at: r.get(3)?,
                        last_seen_at: r.get(4)?,
                        current,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;
    Ok(Json(devices))
}

/// `DELETE /v1/auth/devices/{id}` — remotely revoke a device (invalidates both access & refresh tokens).
pub async fn revoke_device(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(device_id): Path<String>,
) -> AppResult<StatusCode> {
    let now = now_ms();
    state
        .db
        .run(move |conn| {
            let updated = conn.execute(
                "UPDATE devices SET revoked_at = ?1 WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
                params![now, device_id, auth.user_id],
            )?;
            if updated == 0 {
                return Err(AppError::NotFound("device not found or already revoked".into()));
            }
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/logout` — revoke the current device session.
pub async fn logout(State(state): State<AppState>, auth: AuthContext) -> AppResult<StatusCode> {
    let now = now_ms();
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
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/register` — redeem a one-time invite token to create an account & sign in.
pub async fn register_invite(
    State(state): State<AppState>,
    Json(req): Json<RegisterInviteRequest>,
) -> AppResult<(StatusCode, Json<AuthTokensResponse>)> {
    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::BadRequest("valid email address is required".into()));
    }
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

    let resp = tokio::task::spawn_blocking(move || -> AppResult<AuthTokensResponse> {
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
                return Err(AppError::Unauthorized("invalid invite token".into()));
            };
            if used_at.is_some() {
                return Err(AppError::Unauthorized("invite token was already used".into()));
            }
            if expires_at <= now_s {
                return Err(AppError::Unauthorized("invite token has expired".into()));
            }
            if let Some(ref want) = bound_email {
                if want != &email {
                    return Err(AppError::Forbidden("invite token is bound to a different email address".into()));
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
                    AppError::SimpleConflict(format!("user {email} already exists"))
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
    .map_err(AppError::internal)??;

    Ok((StatusCode::CREATED, Json(resp)))
}

/// `POST /v1/auth/password` — rotate the authenticated user's password after verifying current password.
pub async fn change_password(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<ChangePasswordRequest>,
) -> AppResult<StatusCode> {
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || -> AppResult<()> {
        let cur_hash: String = db.with_conn(|conn| {
            conn.query_row("SELECT password_hash FROM users WHERE id = ?1", [&auth.user_id], |r| r.get(0))
                .map_err(AppError::from)
        })?;
        if !verify_password(&req.current_password, &cur_hash) {
            return Err(AppError::Unauthorized("current password is incorrect".into()));
        }
        let next_hash = hash_password(&req.new_password)?;
        let now = now_ms();
        db.with_conn(|conn| {
            conn.execute(
                "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = ?3",
                params![next_hash, now, &auth.user_id],
            )?;
            Ok(())
        })?;
        Ok(())
    })
    .await
    .map_err(AppError::internal)??;

    Ok(StatusCode::NO_CONTENT)
}
