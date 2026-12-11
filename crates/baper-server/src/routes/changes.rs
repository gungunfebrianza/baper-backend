use crate::auth::{verify_vault_owner, AuthContext};
use crate::error::AppResult;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::Json;
use baper_sync_proto::{ChangeEntry, ChangesResponse};
use rusqlite::params;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct ChangesQuery {
    #[serde(default)]
    pub since: i64,
    #[serde(default = "default_limit")]
    pub limit: i64,
}

fn default_limit() -> i64 {
    500
}

/// `GET /v1/vaults/{id}/changes?since=N&limit=M` — monotonic cursor-based delta feed.
pub async fn list_changes(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Query(q): Query<ChangesQuery>,
) -> AppResult<Json<ChangesResponse>> {
    let since = q.since.max(0);
    let limit = q.limit.clamp(1, 2000);

    let resp = state
        .db
        .run(move |conn| {
            verify_vault_owner(conn, &vault_id, &auth.user_id)?;
            let latest_seq: i64 =
                conn.query_row("SELECT latest_seq FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;

            let mut stmt = conn.prepare(
                "SELECT seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at
                 FROM changes
                 WHERE vault_id = ?1 AND seq > ?2
                 ORDER BY seq ASC
                 LIMIT ?3",
            )?;
            let mut rows = stmt
                .query_map(params![&vault_id, since, limit + 1], |r| {
                    Ok(ChangeEntry {
                        seq: r.get(0)?,
                        path: r.get(1)?,
                        rev: r.get(2)?,
                        hash: r.get(3)?,
                        size: r.get(4)?,
                        mtime_ms: r.get(5)?,
                        deleted: r.get::<_, i64>(6)? != 0,
                        device_id: r.get(7)?,
                        created_at: r.get(8)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            let has_more = rows.len() as i64 > limit;
            if has_more {
                rows.truncate(limit as usize);
            }

            Ok(ChangesResponse { vault_id, since, latest_seq, has_more, changes: rows })
        })
        .await?;

    Ok(Json(resp))
}
