use crate::auth::AuthContext;
use crate::error::AppResult;
use crate::state::AppState;
use axum::extract::State;
use axum::Json;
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
