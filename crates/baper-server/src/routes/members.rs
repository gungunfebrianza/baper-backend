use crate::auth::{
    path_matches_prefix, sql_prefix_bounds, verify_vault_owner, verify_vault_role, AuthContext, ScopedAuth,
};
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ResultExt};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use baper_sync_proto::{ActivityEntry, AddMemberRequest, UpdateMemberRequest, VaultMemberInfo, VaultRole};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;

/// `GET /v1/vaults/{id}/members` — list owner and shared collaborators of a vault.
pub async fn list_members(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
) -> AppResult<Json<Vec<VaultMemberInfo>>> {
    let members = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let mut stmt = conn.prepare(
                "SELECT m.user_id, u.email, m.role, m.added_at, m.e2ee_wrapped_key
                 FROM vault_members m
                 JOIN users u ON u.id = m.user_id
                 WHERE m.vault_id = ?1
                 ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'editor' THEN 1 ELSE 2 END, u.email ASC",
            )?;
            let rows = stmt
                .query_map([&vault_id], |r| {
                    let role_s: String = r.get(2)?;
                    Ok(VaultMemberInfo {
                        user_id: r.get(0)?,
                        email: r.get(1)?,
                        role: VaultRole::parse(&role_s).unwrap_or(VaultRole::Viewer),
                        added_at: r.get(3)?,
                        e2ee_wrapped_key: r.get(4)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
        .context("list_members: query members")?;
    Ok(Json(members))
}

/// `POST /v1/vaults/{id}/members` — invite an existing user on this server to a vault (`editor` or `viewer`).
pub async fn add_member(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Json(req): Json<AddMemberRequest>,
) -> AppResult<(StatusCode, Json<VaultMemberInfo>)> {
    if req.role == VaultRole::Owner {
        return Err(AppError::bad_request("cannot grant owner role; choose editor or viewer"));
    }
    let target_email = req.email.trim().to_lowercase();
    if target_email.is_empty() {
        return Err(AppError::bad_request("member email is required"));
    }
    let now = now_ms();

    let info = state
        .db
        .run(move |conn| {
            verify_vault_owner(conn, &vault_id, &auth.user_id)?;
            let target: Option<(String, String)> = conn
                .query_row("SELECT id, email FROM users WHERE email = ?1", [&target_email], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let Some((user_id, email)) = target else {
                return Err(AppError::not_found(format!("user '{target_email}' not found on this server")));
            };
            if user_id == auth.user_id {
                return Err(AppError::bad_request("you are already the owner of this vault"));
            }
            conn.execute(
                "INSERT INTO vault_members (vault_id, user_id, role, added_at, e2ee_wrapped_key)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(vault_id, user_id) DO UPDATE SET
                    role = excluded.role,
                    e2ee_wrapped_key = COALESCE(excluded.e2ee_wrapped_key, vault_members.e2ee_wrapped_key)",
                params![&vault_id, &user_id, req.role.as_str(), now, &req.e2ee_wrapped_key],
            )?;
            Ok(VaultMemberInfo {
                user_id,
                email,
                role: req.role,
                added_at: now,
                e2ee_wrapped_key: req.e2ee_wrapped_key,
            })
        })
        .await
        .context("add_member: insert membership")?;

    Ok((StatusCode::CREATED, Json(info)))
}

/// `PATCH /v1/vaults/{id}/members/{uid}` — change a member's role (`editor` <-> `viewer`).
pub async fn update_member(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((vault_id, member_uid)): Path<(String, String)>,
    Json(req): Json<UpdateMemberRequest>,
) -> AppResult<StatusCode> {
    if req.role == VaultRole::Owner {
        return Err(AppError::bad_request("cannot assign owner role via member update"));
    }
    state
        .db
        .run(move |conn| {
            verify_vault_owner(conn, &vault_id, &auth.user_id)?;
            if member_uid == auth.user_id {
                return Err(AppError::bad_request("cannot change the vault owner's own role"));
            }
            let n = conn.execute(
                "UPDATE vault_members SET role = ?1, e2ee_wrapped_key = COALESCE(?2, e2ee_wrapped_key)
                 WHERE vault_id = ?3 AND user_id = ?4",
                params![req.role.as_str(), &req.e2ee_wrapped_key, &vault_id, &member_uid],
            )?;
            if n == 0 {
                return Err(AppError::not_found("member not found"));
            }
            Ok(())
        })
        .await
        .context("update_member: update role")?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/vaults/{id}/members/{uid}` — remove a collaborator from a vault (owner or self-leave).
pub async fn remove_member(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((vault_id, member_uid)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    state
        .db
        .run(move |conn| {
            let owner_id: Option<String> =
                conn.query_row("SELECT user_id FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0)).optional()?;
            let Some(owner_id) = owner_id else {
                return Err(AppError::not_found(format!("vault {vault_id} not found")));
            };
            if member_uid == owner_id {
                return Err(AppError::bad_request("cannot remove the vault owner"));
            }
            if auth.user_id != owner_id && auth.user_id != member_uid {
                return Err(AppError::forbidden("only the vault owner or the member can remove access"));
            }
            let n = conn.execute(
                "DELETE FROM vault_members WHERE vault_id = ?1 AND user_id = ?2",
                params![&vault_id, &member_uid],
            )?;
            if n == 0 {
                return Err(AppError::not_found("member not found"));
            }
            Ok(())
        })
        .await
        .context("remove_member: delete membership")?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct ActivityQuery {
    #[serde(default = "default_activity_limit")]
    pub limit: i64,
}

fn default_activity_limit() -> i64 {
    50
}

/// `GET /v1/vaults/{id}/activity` — recent per-vault collaboration activity feed enriched
/// with human-readable actor email, device name, semantic operation kind, and rename lineage.
pub async fn vault_activity(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Query(q): Query<ActivityQuery>,
) -> AppResult<Json<Vec<ActivityEntry>>> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    let limit = q.limit.clamp(1, 200);
    let scope_prefix = auth.path_prefix_restriction().map(str::to_string);
    let rows = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ActivityEntry> {
                Ok(ActivityEntry {
                    seq: r.get(0)?,
                    path: r.get(1)?,
                    rev: r.get(2)?,
                    deleted: r.get::<_, i64>(3)? != 0,
                    device_id: r.get(4)?,
                    created_at: r.get(5)?,
                    device_name: r.get(6)?,
                    user_email: r.get(7)?,
                    op: r.get(8)?,
                    prev_path: r.get(9)?,
                })
            };
            let list = if let Some(ref sp) = scope_prefix {
                let (exact, dir) = sql_prefix_bounds(sp);
                let mut stmt = conn.prepare_cached(
                    "SELECT c.seq, c.path, c.rev, c.deleted, c.device_id, c.created_at,
                            d.name, u.email, c.op, c.prev_path
                     FROM changes c
                     LEFT JOIN devices d ON d.id = c.device_id
                     LEFT JOIN users u ON u.id = d.user_id
                     WHERE c.vault_id = ?1 AND (c.path = ?2 OR substr(c.path, 1, length(?3)) = ?3)
                     ORDER BY c.seq DESC
                     LIMIT ?4",
                )?;
                let mut rows =
                    stmt.query_map(params![&vault_id, exact, dir, limit], map_row)?.collect::<Result<Vec<_>, _>>()?;
                for entry in &mut rows {
                    if let Some(ref pp) = entry.prev_path {
                        if !path_matches_prefix(pp, sp) {
                            entry.prev_path = None;
                        }
                    }
                }
                rows
            } else {
                let mut stmt = conn.prepare_cached(
                    "SELECT c.seq, c.path, c.rev, c.deleted, c.device_id, c.created_at,
                            d.name, u.email, c.op, c.prev_path
                     FROM changes c
                     LEFT JOIN devices d ON d.id = c.device_id
                     LEFT JOIN users u ON u.id = d.user_id
                     WHERE c.vault_id = ?1
                     ORDER BY c.seq DESC
                     LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![&vault_id, limit], map_row)?.collect::<Result<Vec<_>, _>>()?;
                rows
            };
            Ok(list)
        })
        .await
        .context("vault_activity: query changes")?;
    Ok(Json(rows))
}
