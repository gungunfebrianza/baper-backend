//! Optional token-gated Admin HTTP API (`/v1/admin/*`, `feature: admin_api`).
//!
//! Disabled (`404`) unless `admin_token` (`BAPER_ADMIN_TOKEN`) is configured. Uses
//! constant-time token comparison.

use crate::auth::create_invite_sync;
use crate::db::{now_ms, now_secs};
use crate::error::{AppError, AppResult};
use crate::gc::{run_gc_with_s3, GcReport};
use crate::metrics::{ip_in_cidr, parse_cidr};
use crate::ops::{run_doctor, run_status, DoctorReport, StatusReport};
use crate::rate_limit::ClientIp;
use crate::scrub::{broadcast_repair_requests, scrub_batch, ScrubReport};
use crate::security;
use crate::state::AppState;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use baper_sync_proto::WS_CLOSE_SESSION_REVOKED;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn require_admin(state: &AppState, headers: &HeaderMap, ip: &str) -> AppResult<()> {
    let Some(expected) = state.config.admin_token.as_deref().filter(|t| !t.is_empty()) else {
        return Err(AppError::not_found("not found"));
    };
    let allow = state.config.admin_allow.trim();
    if !allow.is_empty() {
        let allowed = ip
            .parse::<IpAddr>()
            .ok()
            .is_some_and(|addr| allow.split(',').filter_map(parse_cidr).any(|(net, len)| ip_in_cidr(addr, net, len)));
        if !allowed {
            return Err(AppError::forbidden("admin API access denied from this IP"));
        }
    }
    // Key per client IP so external scanners cannot trigger a global lockout against the real admin.
    let guard_key = format!("admin_ip:{ip}");
    if let Err(block) = state.login_guard.check(&guard_key, ip) {
        return Err(AppError::rate_limited(
            "too many failed admin authentication attempts; try again later",
            block.as_secs().max(1),
        ));
    }
    let provided = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
        .map(str::trim)
        .unwrap_or("");
    if !ct_eq(provided.as_bytes(), expected.as_bytes()) {
        state.login_guard.record_failure(&guard_key, ip);
        return Err(AppError::unauthorized("invalid admin token"));
    }
    state.login_guard.record_success(&guard_key, ip);
    Ok(())
}

/// Compile-time Axum extractor for `/v1/admin/*` endpoints. Enforces `admin_token`
/// presence (404 when disabled), `admin_allow` CIDR allowlist, per-IP brute-force lockout,
/// and constant-time bearer verification before any admin handler executes.
#[derive(Debug, Clone)]
pub struct AdminAuth {
    pub ip: String,
}

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let ClientIp(ip) = ClientIp::from_request_parts(parts, state)
            .await
            .map_err(|_| AppError::internal("failed to extract client IP"))?;
        require_admin(state, &parts.headers, &ip)?;
        Ok(Self { ip })
    }
}

fn record_admin_audit(conn: &rusqlite::Connection, action: &str, target: Option<&str>, ip: &str, detail: Option<&str>) {
    let _ = conn.execute(
        "INSERT INTO admin_audit_log (action, target, ip, detail, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![action, target, ip, detail, now_ms()],
    );
}

#[derive(Debug, Serialize)]
pub struct AdminAuditEntry {
    pub id: i64,
    pub action: String,
    pub target: Option<String>,
    pub ip: Option<String>,
    pub detail: Option<String>,
    pub created_at: i64,
}

/// `GET /v1/admin/audit` — list the latest 100 admin mutation audit log entries.
pub async fn admin_audit_log(
    State(state): State<AppState>,
    _admin: AdminAuth,
) -> AppResult<Json<Vec<AdminAuditEntry>>> {
    let rows = state
        .db
        .run_read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT id, action, target, ip, detail, created_at FROM admin_audit_log ORDER BY id DESC LIMIT 100",
            )?;
            let list = stmt
                .query_map([], |r| {
                    Ok(AdminAuditEntry {
                        id: r.get(0)?,
                        action: r.get(1)?,
                        target: r.get(2)?,
                        ip: r.get(3)?,
                        detail: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(list)
        })
        .await?;
    Ok(Json(rows))
}

/// `GET /v1/admin/status`
pub async fn admin_status(State(state): State<AppState>, _admin: AdminAuth) -> AppResult<Json<StatusReport>> {
    let db = state.db.clone();
    let blobs = state.blobs.clone();
    let bak = state.config.resolved_backup_dir();
    let rep = tokio::task::spawn_blocking(move || run_status(&db, &blobs, Some(&bak))).await??;
    Ok(Json(rep))
}

/// `GET /v1/admin/doctor`
pub async fn admin_doctor(State(state): State<AppState>, _admin: AdminAuth) -> AppResult<Json<DoctorReport>> {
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
pub async fn admin_list_users(State(state): State<AppState>, _admin: AdminAuth) -> AppResult<Json<Vec<AdminUserItem>>> {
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

/// Keep an explicit JSON `null` apart from an absent field: serde maps both to the outer `None`.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Option::deserialize(d).map(Some)
}

#[derive(Debug, Deserialize)]
pub struct AdminUpdateUserRequest {
    /// Set to `Some(Some(bytes))` to set quota, `Some(None)` to clear (unlimited), `None` to leave unchanged.
    #[serde(default, deserialize_with = "present")]
    pub quota_bytes: Option<Option<i64>>,
    #[serde(default)]
    pub suspended: Option<bool>,
}

/// `PATCH /v1/admin/users/{id}` — dynamically update user quota or suspend/unsuspend an account.
pub async fn admin_update_user(
    State(state): State<AppState>,
    admin: AdminAuth,
    Path(user_id): Path<String>,
    Json(req): Json<AdminUpdateUserRequest>,
) -> AppResult<StatusCode> {
    let ip = admin.ip;
    let now = now_ms();
    let uid_ws = user_id.clone();
    let did_suspend = req.suspended == Some(true);
    let detail = format!("quota={:?}, suspended={:?}", req.quota_bytes, req.suspended);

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
                    security::revoke_all_user_credentials(&tx, &user_id, now)?;
                }
            }
            record_admin_audit(&tx, "update_user", Some(&user_id), &ip, Some(&detail));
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
    admin: AdminAuth,
    Path(vault_id): Path<String>,
    Json(req): Json<AdminUpdateVaultQuotaRequest>,
) -> AppResult<StatusCode> {
    let ip = admin.ip;
    if req.quota_bytes.is_some_and(|b| b < 0) {
        return Err(AppError::bad_request("quota_bytes must be non-negative"));
    }
    let now = now_ms();
    let detail = format!("quota_bytes={:?}", req.quota_bytes);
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
            record_admin_audit(conn, "update_vault_quota", Some(&vault_id), &ip, Some(&detail));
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
    admin: AdminAuth,
    Json(req): Json<AdminCreateInviteRequest>,
) -> AppResult<(StatusCode, Json<AdminCreateInviteResponse>)> {
    let ip = admin.ip;
    let db = state.db.clone();
    let email_target = req.email.clone();
    let (token, expires_at) = tokio::task::spawn_blocking(move || {
        create_invite_sync(&db, req.email.as_deref(), req.quota_bytes, req.expires_hours, Some("admin_api"))
    })
    .await??;
    let _ = state
        .db
        .run(move |c| {
            record_admin_audit(c, "create_invite", email_target.as_deref(), &ip, None);
            Ok(())
        })
        .await;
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
    admin: AdminAuth,
    body: Option<Json<AdminGcRequest>>,
) -> AppResult<Json<GcReport>> {
    let ip = admin.ip;
    let req = body.map(|b| b.0).unwrap_or_default();
    let days = req.retention_days.unwrap_or(state.config.retention_days);
    let db = state.db.clone();
    let blobs = state.blobs.clone();
    let s3 = state.s3.clone();
    let dry_run = req.dry_run;
    let rep = tokio::task::spawn_blocking(move || run_gc_with_s3(&db, &blobs, s3.as_deref(), days, dry_run)).await??;
    let detail = format!("dry_run={dry_run}, days={days}, pruned_blobs={}", rep.pruned_blobs);
    let _ = state
        .db
        .run(move |c| {
            record_admin_audit(c, "run_gc", None, &ip, Some(&detail));
            Ok(())
        })
        .await;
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
    admin: AdminAuth,
    body: Option<Json<AdminScrubRequest>>,
) -> AppResult<Json<ScrubReport>> {
    let ip = admin.ip;
    let req = body.map(|b| b.0).unwrap_or_default();
    let limit = req.limit.unwrap_or(500).clamp(1, 10_000);
    let db = state.db.clone();
    let blobs = state.blobs.clone();
    let dry_run = req.dry_run;
    let rep = tokio::task::spawn_blocking(move || {
        let mut cursor = String::new();
        scrub_batch(&db, &blobs, &mut cursor, limit, !dry_run)
    })
    .await??;
    if !dry_run {
        let broken: Vec<String> = rep.corrupt.iter().chain(&rep.missing).cloned().collect();
        if !broken.is_empty() {
            broadcast_repair_requests(&state.db, &state.ws, &broken);
        }
    }
    let detail = format!("dry_run={dry_run}, checked={}, corrupt={}", rep.checked, rep.corrupt.len());
    let _ = state
        .db
        .run(move |c| {
            record_admin_audit(c, "run_scrub", None, &ip, Some(&detail));
            Ok(())
        })
        .await;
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
    admin: AdminAuth,
) -> AppResult<Json<PruneExpiredReport>> {
    let ip = admin.ip;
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
            let audit_cutoff = now_ms() - 180 * 24 * 3600 * 1000;
            tx.execute(
                "DELETE FROM admin_audit_log WHERE created_at < ?1
                 OR id NOT IN (SELECT id FROM admin_audit_log ORDER BY id DESC LIMIT 10000)",
                [audit_cutoff],
            )?;
            let detail = format!("devices={pruned_devices}, invites={pruned_invites}, tokens={pruned_tokens}");
            record_admin_audit(&tx, "prune_expired", None, &ip, Some(&detail));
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
