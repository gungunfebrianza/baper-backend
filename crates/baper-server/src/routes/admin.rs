//! Optional token-gated Admin HTTP API (`/v1/admin/*`, `feature: admin_api`).
//!
//! Disabled (`404`) unless `admin_token` (`BAPER_ADMIN_TOKEN`) is configured. Uses
//! constant-time token comparison.

use crate::auth::create_invite_sync;
use crate::db::{now_ms, now_secs};
use crate::error::{AppError, AppResult};
use crate::gc::{run_gc, GcReport};
use crate::ops::{run_doctor, run_status, DoctorReport, StatusReport};
use crate::scrub::{broadcast_repair_requests, scrub_batch, ScrubReport};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use baper_sync_proto::WS_CLOSE_SESSION_REVOKED;
use rusqlite::params;
use serde::{Deserialize, Serialize};

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> AppResult<()> {
    let Some(expected) = state.config.admin_token.as_deref().filter(|t| !t.is_empty()) else {
        return Err(AppError::not_found("not found"));
    };
    let provided = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
        .map(str::trim)
        .unwrap_or("");
    if !ct_eq(provided.as_bytes(), expected.as_bytes()) {
        return Err(AppError::unauthorized("invalid admin token"));
    }
    Ok(())
}

/// `GET /v1/admin/status`
pub async fn admin_status(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<StatusReport>> {
    require_admin(&state, &headers)?;
    let db = state.db.clone();
    let blobs = state.blobs.clone();
    let bak = state.config.resolved_backup_dir();
    let rep = tokio::task::spawn_blocking(move || run_status(&db, &blobs, Some(&bak))).await??;
    Ok(Json(rep))
}

/// `GET /v1/admin/doctor`
pub async fn admin_doctor(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<DoctorReport>> {
    require_admin(&state, &headers)?;
    let db = state.db.clone();
    let blobs = state.blobs.clone();
    let bak = state.config.resolved_backup_dir();
    let rep = tokio::task::spawn_blocking(move || run_doctor(&db, &blobs, Some(&bak))).await??;
    Ok(Json(rep))
}

#[derive(Debug, Serialize)]
pub struct AdminUserItem {
    pub id: String,
    pub email: String,
    pub quota_bytes: Option<i64>,
    pub suspended: bool,
    pub vault_count: i64,
    pub live_bytes: i64,
    pub active_devices: i64,
    pub created_at: i64,
}

/// `GET /v1/admin/users`
pub async fn admin_list_users(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<Vec<AdminUserItem>>> {
    require_admin(&state, &headers)?;
    let users = state
        .db
        .run_read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT u.id, u.email, u.quota_bytes, u.suspended_at IS NOT NULL,
                        (SELECT COUNT(*) FROM vaults v WHERE v.user_id = u.id),
                        (SELECT COALESCE(SUM(v.live_bytes), 0) FROM vaults v WHERE v.user_id = u.id),
                        (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NULL),
                        u.created_at
                 FROM users u ORDER BY u.created_at ASC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(AdminUserItem {
                        id: r.get(0)?,
                        email: r.get(1)?,
                        quota_bytes: r.get(2)?,
                        suspended: r.get(3)?,
                        vault_count: r.get(4)?,
                        live_bytes: r.get(5)?,
                        active_devices: r.get(6)?,
                        created_at: r.get(7)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;
    Ok(Json(users))
}

#[derive(Debug, Deserialize)]
pub struct AdminUpdateUserRequest {
    /// Set to `Some(Some(bytes))` to set quota, `Some(None)` to clear (unlimited), `None` to leave unchanged.
    #[serde(default)]
    pub quota_bytes: Option<Option<i64>>,
    #[serde(default)]
    pub suspended: Option<bool>,
}

/// `PATCH /v1/admin/users/{id}` — dynamically update user quota or suspend/unsuspend an account.
pub async fn admin_update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<AdminUpdateUserRequest>,
) -> AppResult<StatusCode> {
    require_admin(&state, &headers)?;
    let now = now_ms();
    let uid_ws = user_id.clone();
    let did_suspend = req.suspended == Some(true);

    state
        .db
        .run(move |conn| {
            let tx = conn.transaction()?;
            let exists: bool =
                tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1)", [&user_id], |r| r.get(0))?;
            if !exists {
                return Err(AppError::not_found("user not found"));
            }
            if let Some(q) = req.quota_bytes {
                if q.is_some_and(|b| b < 0) {
                    return Err(AppError::bad_request("quota_bytes must be non-negative"));
                }
                tx.execute(
                    "UPDATE users SET quota_bytes = ?1, updated_at = ?2 WHERE id = ?3",
                    params![q, now, &user_id],
                )?;
            }
            if let Some(susp) = req.suspended {
                let val = if susp { Some(now) } else { None };
                tx.execute(
                    "UPDATE users SET suspended_at = ?1, updated_at = ?2 WHERE id = ?3",
                    params![val, now, &user_id],
                )?;
                if susp {
                    tx.execute(
                        "UPDATE devices SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                        params![now, &user_id],
                    )?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await?;

    if did_suspend {
        state.ws.disconnect_user(&uid_ws, WS_CLOSE_SESSION_REVOKED, "account_suspended");
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct AdminUpdateVaultQuotaRequest {
    pub quota_bytes: Option<i64>,
}

/// `PATCH /v1/admin/vaults/{id}/quota` — dynamically update a vault's storage quota.
pub async fn admin_update_vault_quota(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(vault_id): Path<String>,
    Json(req): Json<AdminUpdateVaultQuotaRequest>,
) -> AppResult<StatusCode> {
    require_admin(&state, &headers)?;
    if req.quota_bytes.is_some_and(|b| b < 0) {
        return Err(AppError::bad_request("quota_bytes must be non-negative"));
    }
    let now = now_ms();
    state
        .db
        .run(move |conn| {
            let n = conn.execute(
                "UPDATE vaults SET quota_bytes = ?1, updated_at = ?2 WHERE id = ?3",
                params![req.quota_bytes, now, &vault_id],
            )?;
            if n == 0 {
                return Err(AppError::not_found("vault not found"));
            }
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct AdminCreateInviteRequest {
    pub email: Option<String>,
    pub quota_bytes: Option<i64>,
    #[serde(default = "default_invite_hours")]
    pub expires_hours: i64,
}

fn default_invite_hours() -> i64 {
    72
}

#[derive(Debug, Serialize)]
pub struct AdminCreateInviteResponse {
    pub invite_token: String,
    pub expires_at: i64,
}

/// `POST /v1/admin/invites` — issue a one-time registration invite token.
pub async fn admin_create_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminCreateInviteRequest>,
) -> AppResult<(StatusCode, Json<AdminCreateInviteResponse>)> {
    require_admin(&state, &headers)?;
    let db = state.db.clone();
    let (token, expires_at) = tokio::task::spawn_blocking(move || {
        create_invite_sync(&db, req.email.as_deref(), req.quota_bytes, req.expires_hours, Some("admin_api"))
    })
    .await??;
    Ok((StatusCode::CREATED, Json(AdminCreateInviteResponse { invite_token: token, expires_at })))
}

#[derive(Debug, Deserialize, Default)]
pub struct AdminGcRequest {
    #[serde(default)]
    pub dry_run: bool,
    pub retention_days: Option<u64>,
}

/// `POST /v1/admin/gc` — run garbage collection on demand.
pub async fn admin_run_gc(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<AdminGcRequest>>,
) -> AppResult<Json<GcReport>> {
    require_admin(&state, &headers)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let days = req.retention_days.unwrap_or(state.config.retention_days);
    let db = state.db.clone();
    let blobs = state.blobs.clone();
    let rep = tokio::task::spawn_blocking(move || run_gc(&db, &blobs, days, req.dry_run)).await??;
    Ok(Json(rep))
}

#[derive(Debug, Deserialize, Default)]
pub struct AdminScrubRequest {
    #[serde(default)]
    pub dry_run: bool,
    pub limit: Option<usize>,
}

/// `POST /v1/admin/scrub` — trigger blob integrity scrub and broadcast WS self-healing repair
/// requests for any quarantined or missing blobs.
pub async fn admin_run_scrub(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<AdminScrubRequest>>,
) -> AppResult<Json<ScrubReport>> {
    require_admin(&state, &headers)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let limit = req.limit.unwrap_or(500).clamp(1, 10_000);
    let db = state.db.clone();
    let blobs = state.blobs.clone();
    let rep = tokio::task::spawn_blocking(move || {
        let mut cursor = String::new();
        scrub_batch(&db, &blobs, &mut cursor, limit, !req.dry_run)
    })
    .await??;
    if !req.dry_run {
        let broken: Vec<String> = rep.corrupt.iter().chain(&rep.missing).cloned().collect();
        if !broken.is_empty() {
            broadcast_repair_requests(&state.db, &state.ws, &broken);
        }
    }
    Ok(Json(rep))
}

#[derive(Debug, Serialize)]
pub struct PruneExpiredReport {
    pub pruned_devices: usize,
    pub pruned_invites: usize,
    pub pruned_pairings: usize,
    pub pruned_challenges: usize,
    pub pruned_tokens: usize,
}

/// `POST /v1/admin/maintenance/prune-expired` — clean up stale revoked devices, expired/used
/// invites, expired pairing sessions, expired WebAuthn challenges, and revoked API tokens.
pub async fn admin_prune_expired(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<PruneExpiredReport>> {
    require_admin(&state, &headers)?;
    let now_s = now_secs();
    let cutoff_ms = now_ms() - 30 * 24 * 3600 * 1000;
    let rep = state
        .db
        .run(move |conn| {
            let tx = conn.transaction()?;
            let pruned_devices = tx.execute(
                "DELETE FROM devices WHERE (revoked_at IS NOT NULL AND revoked_at < ?1) OR refresh_expires_at < ?2",
                params![cutoff_ms, now_s],
            )?;
            let pruned_invites = tx.execute(
                "DELETE FROM invites WHERE expires_at < ?1 OR (used_at IS NOT NULL AND used_at < ?2)",
                params![now_s, cutoff_ms],
            )?;
            let pruned_pairings = tx.execute("DELETE FROM device_pairings WHERE expires_at < ?1", [now_s])?;
            let pruned_challenges = tx.execute("DELETE FROM webauthn_challenges WHERE expires_at < ?1", [now_s])?;
            let pruned_tokens = tx.execute(
                "DELETE FROM api_tokens WHERE (revoked_at IS NOT NULL AND revoked_at < ?1) OR (expires_at IS NOT NULL AND expires_at < ?2)",
                params![cutoff_ms, now_s],
            )?;
            tx.commit()?;
            Ok(PruneExpiredReport {
                pruned_devices,
                pruned_invites,
                pruned_pairings,
                pruned_challenges,
                pruned_tokens,
            })
        })
        .await?;
    Ok(Json(rep))
}
