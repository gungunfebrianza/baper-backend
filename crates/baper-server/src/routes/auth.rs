use crate::auth::{generate_token, hash_password, hash_token, issue_device_sync, verify_password, AuthContext};
use crate::db::{now_ms, now_secs};
use crate::error::{AppError, AppResult};
use crate::rate_limit::{login_locked_error, ClientIp};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use baper_sync_proto::{
    AuthTokensResponse, ChangePasswordRequest, DeviceInfo, LoginRequest, RefreshRequest, RegisterInviteRequest,
};
use rusqlite::{params, OptionalExtension};

/// Reject with 429 + `Retry-After` while this (email, ip) is locked out after repeated failures.
fn guard_check(state: &AppState, email: &str, ip: &str) -> AppResult<()> {
    state.login_guard.check(email, ip).map_err(|wait| {
        state.metrics.login_blocked();
        tracing::warn!(%email, %ip, retry_after_secs = wait.as_secs(), "sign-in attempt rejected: locked out");
        login_locked_error(wait)
    })
}

/// Feed the outcome of a credential check into the brute-force limiter.
fn guard_record<T>(state: &AppState, email: &str, ip: &str, res: &AppResult<T>, is_failure: fn(&AppError) -> bool) {
    match res {
        Ok(_) => state.login_guard.record_success(email, ip),
        Err(e) if is_failure(e) => {
            let outcome = state.login_guard.record_failure(email, ip);
            state.metrics.login_failure(outcome.new_lockouts);
            if outcome.new_lockouts > 0 {
                tracing::warn!(%email, %ip, "sign-in lockout started after repeated failures");
            }
        }
        Err(_) => {}
    }
}

fn is_unauthorized(e: &AppError) -> bool {
    matches!(e, AppError::Unauthorized(_))
}

/// `POST /v1/auth/login` — verify email + Argon2id password and issue per-device tokens.
pub async fn login(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<LoginRequest>,
) -> AppResult<Json<AuthTokensResponse>> {
    let email = req.email.trim().to_lowercase();
    if email.is_empty() || req.password.is_empty() {
        return Err(AppError::BadRequest("email and password are required".into()));
    }
    guard_check(&state, &email, &ip)?;
    let res = login_inner(&state, email.clone(), req).await;
    guard_record(&state, &email, &ip, &res, is_unauthorized);
    res.map(Json)
}

async fn login_inner(state: &AppState, email: String, req: LoginRequest) -> AppResult<AuthTokensResponse> {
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

    tokio::task::spawn_blocking(move || -> AppResult<AuthTokensResponse> {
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
    .map_err(AppError::internal)?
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
    ClientIp(ip): ClientIp,
    Json(req): Json<RegisterInviteRequest>,
) -> AppResult<(StatusCode, Json<AuthTokensResponse>)> {
    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::BadRequest("valid email address is required".into()));
    }
    guard_check(&state, &email, &ip)?;
    let res = register_inner(&state, email.clone(), req).await;
    // Invalid / used / expired / mis-bound invite tokens count as failures (token guessing).
    guard_record(&state, &email, &ip, &res, |e| matches!(e, AppError::Unauthorized(_) | AppError::Forbidden(_)));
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

    tokio::task::spawn_blocking(move || -> AppResult<AuthTokensResponse> {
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
    .map_err(AppError::internal)?
}

/// `POST /v1/auth/password` — rotate the authenticated user's password after verifying current password.
pub async fn change_password(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    auth: AuthContext,
    Json(req): Json<ChangePasswordRequest>,
) -> AppResult<StatusCode> {
    let email = auth.email.trim().to_lowercase();
    guard_check(&state, &email, &ip)?;
    let db = state.db.clone();
    let res = tokio::task::spawn_blocking(move || -> AppResult<()> {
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
    .map_err(AppError::internal)
    .and_then(|r| r);
    guard_record(&state, &email, &ip, &res, is_unauthorized);
    res.map(|()| StatusCode::NO_CONTENT)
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
        assert_eq!(body["code"], "rate_limited");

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
