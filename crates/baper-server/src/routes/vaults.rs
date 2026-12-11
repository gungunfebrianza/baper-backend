use crate::auth::{verify_vault_owner, AuthContext};
use crate::db::now_ms;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use baper_sync_proto::{CreateVaultRequest, UpdateVaultRequest, VaultInfo};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct ListVaultsQuery {
    #[serde(default)]
    pub include_archived: bool,
}

fn load_vault_info(conn: &Connection, vault_id: &str) -> AppResult<Option<VaultInfo>> {
    conn.query_row(
        "SELECT v.id, v.name, v.e2ee, v.e2ee_salt, v.e2ee_check, v.archived, v.latest_seq,
                v.quota_bytes, v.created_at, v.updated_at,
                (SELECT COUNT(*) FROM files f WHERE f.vault_id = v.id AND f.deleted = 0),
                (SELECT COALESCE(SUM(f.size), 0) FROM files f WHERE f.vault_id = v.id AND f.deleted = 0)
         FROM vaults v
         WHERE v.id = ?1",
        [vault_id],
        |r| {
            Ok(VaultInfo {
                id: r.get(0)?,
                name: r.get(1)?,
                e2ee: r.get::<_, i64>(2)? != 0,
                e2ee_salt: r.get(3)?,
                e2ee_check: r.get(4)?,
                archived: r.get::<_, i64>(5)? != 0,
                latest_seq: r.get(6)?,
                quota_bytes: r.get(7)?,
                created_at: r.get(8)?,
                updated_at: r.get(9)?,
                file_count: r.get(10)?,
                total_bytes: r.get(11)?,
            })
        },
    )
    .optional()
    .map_err(AppError::from)
}

/// `GET /v1/vaults` — list all vaults for the authenticated user with storage stats.
pub async fn list_vaults(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<ListVaultsQuery>,
) -> AppResult<Json<Vec<VaultInfo>>> {
    let vaults = state
        .db
        .run(move |conn| {
            let sql = if q.include_archived {
                "SELECT v.id, v.name, v.e2ee, v.e2ee_salt, v.e2ee_check, v.archived, v.latest_seq,
                        v.quota_bytes, v.created_at, v.updated_at,
                        (SELECT COUNT(*) FROM files f WHERE f.vault_id = v.id AND f.deleted = 0),
                        (SELECT COALESCE(SUM(f.size), 0) FROM files f WHERE f.vault_id = v.id AND f.deleted = 0)
                 FROM vaults v
                 WHERE v.user_id = ?1
                 ORDER BY v.updated_at DESC"
            } else {
                "SELECT v.id, v.name, v.e2ee, v.e2ee_salt, v.e2ee_check, v.archived, v.latest_seq,
                        v.quota_bytes, v.created_at, v.updated_at,
                        (SELECT COUNT(*) FROM files f WHERE f.vault_id = v.id AND f.deleted = 0),
                        (SELECT COALESCE(SUM(f.size), 0) FROM files f WHERE f.vault_id = v.id AND f.deleted = 0)
                 FROM vaults v
                 WHERE v.user_id = ?1 AND v.archived = 0
                 ORDER BY v.updated_at DESC"
            };
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt
                .query_map([auth.user_id], |r| {
                    Ok(VaultInfo {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        e2ee: r.get::<_, i64>(2)? != 0,
                        e2ee_salt: r.get(3)?,
                        e2ee_check: r.get(4)?,
                        archived: r.get::<_, i64>(5)? != 0,
                        latest_seq: r.get(6)?,
                        quota_bytes: r.get(7)?,
                        created_at: r.get(8)?,
                        updated_at: r.get(9)?,
                        file_count: r.get(10)?,
                        total_bytes: r.get(11)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;
    Ok(Json(vaults))
}

/// `POST /v1/vaults` — create a new cloud project vault.
pub async fn create_vault(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<CreateVaultRequest>,
) -> AppResult<(StatusCode, Json<VaultInfo>)> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 200 {
        return Err(AppError::BadRequest("vault name must be 1..=200 characters".into()));
    }
    if req.e2ee && req.e2ee_salt.as_deref().unwrap_or("").trim().is_empty() {
        return Err(AppError::BadRequest("e2ee vault requires e2ee_salt".into()));
    }
    let id = uuid::Uuid::new_v4().to_string();
    let now = now_ms();
    let default_quota = state.config.default_vault_quota_bytes;

    let info = state
        .db
        .run(move |conn| {
            conn.execute(
                "INSERT INTO vaults (
                    id, user_id, name, e2ee, e2ee_salt, e2ee_check, archived,
                    latest_seq, quota_bytes, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?8, ?8)",
                params![
                    id,
                    auth.user_id,
                    name,
                    if req.e2ee { 1i64 } else { 0i64 },
                    req.e2ee_salt,
                    req.e2ee_check,
                    default_quota,
                    now
                ],
            )?;
            load_vault_info(conn, &id)?.ok_or_else(|| AppError::Internal("created vault missing".into()))
        })
        .await?;

    Ok((StatusCode::CREATED, Json(info)))
}

/// `GET /v1/vaults/{id}` — get single vault info & storage usage.
pub async fn get_vault(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
) -> AppResult<Json<VaultInfo>> {
    let info = state
        .db
        .run(move |conn| {
            verify_vault_owner(conn, &vault_id, &auth.user_id)?;
            load_vault_info(conn, &vault_id)?.ok_or_else(|| AppError::NotFound(format!("vault {vault_id} not found")))
        })
        .await?;
    Ok(Json(info))
}

/// `PATCH /v1/vaults/{id}` — rename or archive/unarchive a vault.
pub async fn update_vault(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Json(req): Json<UpdateVaultRequest>,
) -> AppResult<Json<VaultInfo>> {
    let now = now_ms();
    let info = state
        .db
        .run(move |conn| {
            verify_vault_owner(conn, &vault_id, &auth.user_id)?;
            if let Some(ref name) = req.name {
                let trimmed = name.trim();
                if trimmed.is_empty() || trimmed.len() > 200 {
                    return Err(AppError::BadRequest("vault name must be 1..=200 characters".into()));
                }
                conn.execute(
                    "UPDATE vaults SET name = ?1, updated_at = ?2 WHERE id = ?3",
                    params![trimmed, now, vault_id],
                )?;
            }
            if let Some(archived) = req.archived {
                conn.execute(
                    "UPDATE vaults SET archived = ?1, updated_at = ?2 WHERE id = ?3",
                    params![if archived { 1i64 } else { 0i64 }, now, vault_id],
                )?;
            }
            load_vault_info(conn, &vault_id)?.ok_or_else(|| AppError::NotFound(format!("vault {vault_id} not found")))
        })
        .await?;
    Ok(Json(info))
}

/// `DELETE /v1/vaults/{id}` — delete a vault (cascades files/changes/revisions; GC cleans unreferenced blobs).
pub async fn delete_vault(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
) -> AppResult<StatusCode> {
    state
        .db
        .run(move |conn| {
            verify_vault_owner(conn, &vault_id, &auth.user_id)?;
            conn.execute("DELETE FROM vaults WHERE id = ?1", [vault_id])?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
