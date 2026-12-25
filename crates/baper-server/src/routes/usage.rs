use crate::auth::{verify_vault_role, AuthContext, ScopedAuth};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::Json;
use baper_sync_proto::{PathUsageItem, VaultRole, VaultUsageBreakdown};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageSummary {
    pub user_id: String,
    pub email: String,
    pub vault_count: i64,
    pub file_count: i64,
    pub total_bytes: i64,
    pub quota_bytes: Option<i64>,
    pub active_devices: i64,
}

/// `GET /v1/usage` — per-account storage, vault, and active device summary.
pub async fn get_usage(State(state): State<AppState>, auth: AuthContext) -> AppResult<Json<UsageSummary>> {
    let summary = state
        .db
        .run_read(move |conn| {
            let quota_bytes: Option<i64> =
                conn.query_row("SELECT quota_bytes FROM users WHERE id = ?1", [&auth.user_id], |r| r.get(0))?;
            let vault_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM vaults WHERE user_id = ?1 AND archived = 0",
                [&auth.user_id],
                |r| r.get(0),
            )?;
            let (file_count, total_bytes): (i64, i64) = conn.query_row(
                "SELECT COALESCE(SUM(live_files), 0), COALESCE(SUM(live_bytes), 0) FROM vaults WHERE user_id = ?1",
                [&auth.user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let active_devices: i64 = conn.query_row(
                "SELECT COUNT(*) FROM devices WHERE user_id = ?1 AND revoked_at IS NULL",
                [&auth.user_id],
                |r| r.get(0),
            )?;
            Ok(UsageSummary {
                user_id: auth.user_id,
                email: auth.email,
                vault_count,
                file_count,
                total_bytes,
                quota_bytes,
                active_devices,
            })
        })
        .await?;
    Ok(Json(summary))
}

/// `GET /v1/vaults/{id}/usage/breakdown` — detailed storage breakdown: live vs stored
/// (dedup + zstd compression savings), revision history, trash, snapshots, pending uploads,
/// and top-10 largest files (paths redacted on E2EE vaults).
pub async fn get_vault_breakdown(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
) -> AppResult<Json<VaultUsageBreakdown>> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    if auth.path_prefix_restriction().is_some() {
        return Err(AppError::forbidden("path-scoped API token cannot read vault-wide storage breakdown"));
    }
    let breakdown = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let (live_files, live_bytes, quota_bytes): (i64, i64, Option<i64>) = conn.query_row(
                "SELECT live_files, live_bytes, quota_bytes FROM vaults WHERE id = ?1",
                [&vault_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let stored_bytes: i64 = conn.query_row(
                "SELECT COALESCE(SUM(b.stored_size), 0)
                 FROM (SELECT DISTINCT hash FROM files WHERE vault_id = ?1 AND deleted = 0 AND hash != '') f
                 JOIN blobs b ON b.hash = f.hash",
                [&vault_id],
                |r| r.get(0),
            )?;
            let (history_revisions, history_bytes): (i64, i64) = conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM revisions WHERE vault_id = ?1 AND deleted = 0",
                [&vault_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let trash_files: i64 =
                conn.query_row("SELECT COUNT(*) FROM files WHERE vault_id = ?1 AND deleted = 1", [&vault_id], |r| {
                    r.get(0)
                })?;
            let snapshot_bytes: i64 = conn.query_row(
                "SELECT COALESCE(SUM(size), 0) FROM vault_snapshots WHERE vault_id = ?1",
                [&vault_id],
                |r| r.get(0),
            )?;
            let pending_uploads: i64 =
                conn.query_row("SELECT COALESCE(SUM(size), 0) FROM uploads WHERE vault_id = ?1", [&vault_id], |r| {
                    r.get(0)
                })?;
            let uncommitted_blobs: i64 = conn.query_row(
                "SELECT COALESCE(SUM(b.raw_size), 0)
                 FROM vault_blobs vb JOIN blobs b ON b.hash = vb.hash
                 WHERE vb.vault_id = ?1 AND vb.committed = 0",
                [&vault_id],
                |r| r.get(0),
            )?;
            let pending_bytes = pending_uploads.saturating_add(uncommitted_blobs);
            let savings_ratio_pct = if live_bytes > 0 {
                (((live_bytes - stored_bytes).max(0) * 100) / live_bytes).clamp(0, 100)
            } else {
                0
            };

            let mut stmt = conn.prepare_cached(
                "SELECT f.path, f.size,
                        (SELECT COUNT(*) FROM revisions r WHERE r.vault_id = f.vault_id AND r.path = f.path)
                 FROM files f
                 WHERE f.vault_id = ?1 AND f.deleted = 0
                 ORDER BY f.size DESC
                 LIMIT 10",
            )?;
            let largest_files = stmt
                .query_map([&vault_id], |r| {
                    Ok(PathUsageItem { path: r.get(0)?, size: r.get(1)?, revisions: r.get(2)? })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            Ok(VaultUsageBreakdown {
                vault_id,
                live_files,
                live_bytes,
                stored_bytes,
                history_revisions,
                history_bytes,
                trash_files,
                snapshot_bytes,
                pending_bytes,
                quota_bytes,
                savings_ratio_pct,
                largest_files,
            })
        })
        .await?;
    Ok(Json(breakdown))
}
