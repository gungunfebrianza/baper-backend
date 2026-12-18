use crate::auth::{verify_vault_owner, verify_vault_role, AuthContext};
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ResultExt};
use crate::idempotency;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baper_sync_proto::{CreateVaultRequest, UpdateVaultRequest, VaultInfo, VaultRole};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct ListVaultsQuery {
    #[serde(default)]
    pub include_archived: bool,
}

fn load_vault_info(conn: &Connection, vault_id: &str, role: VaultRole) -> AppResult<Option<VaultInfo>> {
    conn.query_row(
        "SELECT v.id, v.name, v.e2ee, v.e2ee_salt, v.e2ee_check, v.archived, v.latest_seq,
                v.quota_bytes, v.created_at, v.updated_at,
                v.live_files, v.live_bytes
         FROM vaults v
         WHERE v.id = ?1",
        [vault_id],
        |r| {
            Ok(VaultInfo {
                id: r.get(0)?,
                name: r.get(1)?,
                role,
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

/// `GET /v1/vaults` — list all owned AND shared vaults for the authenticated user.
pub async fn list_vaults(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<ListVaultsQuery>,
) -> AppResult<Json<Vec<VaultInfo>>> {
    let vaults = state
        .db
        .run_read(move |conn| {
            let sql = if q.include_archived {
                "SELECT v.id, v.name,
                        CASE WHEN v.user_id = ?1 THEN 'owner' ELSE COALESCE(m.role, 'viewer') END AS role,
                        v.e2ee, v.e2ee_salt, v.e2ee_check, v.archived, v.latest_seq,
                        v.quota_bytes, v.created_at, v.updated_at,
                        v.live_files, v.live_bytes
                 FROM vaults v
                 LEFT JOIN vault_members m ON m.vault_id = v.id AND m.user_id = ?1
                 WHERE v.user_id = ?1 OR m.user_id = ?1
                 ORDER BY v.updated_at DESC"
            } else {
                "SELECT v.id, v.name,
                        CASE WHEN v.user_id = ?1 THEN 'owner' ELSE COALESCE(m.role, 'viewer') END AS role,
                        v.e2ee, v.e2ee_salt, v.e2ee_check, v.archived, v.latest_seq,
                        v.quota_bytes, v.created_at, v.updated_at,
                        v.live_files, v.live_bytes
                 FROM vaults v
                 LEFT JOIN vault_members m ON m.vault_id = v.id AND m.user_id = ?1
                 WHERE (v.user_id = ?1 OR m.user_id = ?1) AND v.archived = 0
                 ORDER BY v.updated_at DESC"
            };
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt
                .query_map([auth.user_id], |r| {
                    let role_s: String = r.get(2)?;
                    Ok(VaultInfo {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        role: VaultRole::parse(&role_s).unwrap_or(VaultRole::Viewer),
                        e2ee: r.get::<_, i64>(3)? != 0,
                        e2ee_salt: r.get(4)?,
                        e2ee_check: r.get(5)?,
                        archived: r.get::<_, i64>(6)? != 0,
                        latest_seq: r.get(7)?,
                        quota_bytes: r.get(8)?,
                        created_at: r.get(9)?,
                        updated_at: r.get(10)?,
                        file_count: r.get(11)?,
                        total_bytes: r.get(12)?,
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
    headers: HeaderMap,
    Json(req): Json<CreateVaultRequest>,
) -> AppResult<Response> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 200 {
        return Err(AppError::bad_request("vault name must be 1..=200 characters"));
    }
    if req.e2ee && req.e2ee_salt.as_deref().unwrap_or("").trim().is_empty() {
        return Err(AppError::bad_request("e2ee vault requires e2ee_salt"));
    }
    let idem = idempotency::prepare(&headers, &req)?;
    if let Some(check) = &idem {
        if let Some(replayed) = idempotency::lookup(&state.db, &auth.user_id, "create_vault", check).await? {
            return Ok(replayed);
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    let now = now_ms();
    let default_quota = state.config.default_vault_quota_bytes;

    let outcome = state
        .db
        .run(move |conn| -> AppResult<Result<VaultInfo, Response>> {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if let Some(check) = &idem {
                if let Some(replayed) = idempotency::lookup_in_tx(&tx, &auth.user_id, "create_vault", check, now)? {
                    return Ok(Err(replayed));
                }
            }
            tx.execute(
                "INSERT INTO vaults (
                    id, user_id, name, e2ee, e2ee_salt, e2ee_check, archived,
                    latest_seq, quota_bytes, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?8, ?8)",
                params![
                    &id,
                    &auth.user_id,
                    name,
                    if req.e2ee { 1i64 } else { 0i64 },
                    req.e2ee_salt,
                    req.e2ee_check,
                    default_quota,
                    now
                ],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO vault_members (vault_id, user_id, role, added_at) VALUES (?1, ?2, 'owner', ?3)",
                params![&id, &auth.user_id, now],
            )?;
            let info = load_vault_info(&tx, &id, VaultRole::Owner)?
                .ok_or_else(|| AppError::internal("created vault missing"))?;
            if let Some(check) = &idem {
                idempotency::save_in_tx(&tx, &auth.user_id, "create_vault", check, StatusCode::CREATED, &info, now)?;
            }
            tx.commit()?;
            Ok(Ok(info))
        })
        .await
        .context("create_vault: insert vault")?;

    match outcome {
        Ok(info) => Ok((StatusCode::CREATED, Json(info)).into_response()),
        Err(replayed) => Ok(replayed),
    }
}

/// `GET /v1/vaults/{id}` — get single vault info & storage usage.
pub async fn get_vault(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
) -> AppResult<Json<VaultInfo>> {
    let info = state
        .db
        .run_read(move |conn| {
            let role = verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            load_vault_info(conn, &vault_id, role)?
                .ok_or_else(|| AppError::not_found(format!("vault {vault_id} not found")))
        })
        .await?;
    Ok(Json(info))
}

/// `PATCH /v1/vaults/{id}` — rename or archive/unarchive a vault (Owner only).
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
                    return Err(AppError::bad_request("vault name must be 1..=200 characters"));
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
            load_vault_info(conn, &vault_id, VaultRole::Owner)?
                .ok_or_else(|| AppError::not_found(format!("vault {vault_id} not found")))
        })
        .await?;
    Ok(Json(info))
}

/// `DELETE /v1/vaults/{id}` — delete a vault (Owner only).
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
