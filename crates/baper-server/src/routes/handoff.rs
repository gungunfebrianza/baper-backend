use crate::auth::{verify_vault_role, ScopedAuth};
use crate::db::now_ms;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::Json;
use baper_sync_proto::{HandoffState, UpdateHandoffRequest, VaultRole, WsEvent};
use rusqlite::{params, OptionalExtension};

const MAX_HANDOFF_PAYLOAD_BYTES: usize = 64 * 1024;

/// `GET /v1/vaults/{id}/handoff` — fetch the user's latest cross-device "Continue Working" state.
pub async fn get_handoff(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
) -> AppResult<Json<Option<HandoffState>>> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    if auth.path_prefix_restriction().is_some() {
        return Err(AppError::forbidden("path-scoped API token cannot access vault-wide handoff state"));
    }
    let got = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            // Prefer newest multi-device card; fall back to legacy `handoff_state`.
            let from_devices = conn
                .query_row(
                    "SELECT doc_path, line, col, scroll_top, basket_json, payload_json, device_id, device_name, updated_at
                     FROM handoff_devices
                     WHERE vault_id = ?1 AND user_id = ?2
                     ORDER BY updated_at DESC LIMIT 1",
                    params![&vault_id, &auth.user_id],
                    |r| map_handoff_row(&vault_id, r, true),
                )
                .optional()?;
            if from_devices.is_some() {
                return Ok(from_devices);
            }
            let got = conn
                .query_row(
                    "SELECT doc_path, line, col, scroll_top, basket_json, device_id, device_name, updated_at
                     FROM handoff_state
                     WHERE vault_id = ?1 AND user_id = ?2",
                    params![&vault_id, &auth.user_id],
                    |r| map_handoff_row(&vault_id, r, false),
                )
                .optional()?;
            Ok(got)
        })
        .await?;
    Ok(Json(got))
}

/// `GET /v1/vaults/{id}/handoff/devices` — fetch per-device "Continue Working" handoff cards
/// for all active devices of the current user (newest first, `feature: multi_handoff`).
pub async fn list_handoff_devices(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
) -> AppResult<Json<Vec<HandoffState>>> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    if auth.path_prefix_restriction().is_some() {
        return Err(AppError::forbidden("path-scoped API token cannot access vault-wide handoff state"));
    }
    let list = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let mut stmt = conn.prepare_cached(
                "SELECT doc_path, line, col, scroll_top, basket_json, payload_json, device_id, device_name, updated_at
                 FROM handoff_devices
                 WHERE vault_id = ?1 AND user_id = ?2
                 ORDER BY updated_at DESC
                 LIMIT 32",
            )?;
            let rows = stmt
                .query_map(params![&vault_id, &auth.user_id], |r| map_handoff_row(&vault_id, r, true))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;
    Ok(Json(list))
}

fn map_handoff_row(vault_id: &str, r: &rusqlite::Row<'_>, has_payload: bool) -> rusqlite::Result<HandoffState> {
    let basket_json: String = r.get(4)?;
    let basket_paths = serde_json::from_str(&basket_json).unwrap_or_else(|e| {
        tracing::warn!(%vault_id, error = %e, "corrupt basket_json in handoff; falling back to empty");
        Vec::new()
    });
    if has_payload {
        let payload_raw: Option<String> = r.get(5)?;
        let payload = payload_raw.as_deref().and_then(|s| serde_json::from_str(s).ok());
        Ok(HandoffState {
            vault_id: vault_id.to_string(),
            doc_path: r.get(0)?,
            line: r.get(1)?,
            col: r.get(2)?,
            scroll_top: r.get(3)?,
            basket_paths,
            payload,
            device_id: r.get(6)?,
            device_name: r.get(7)?,
            updated_at: r.get(8)?,
        })
    } else {
        Ok(HandoffState {
            vault_id: vault_id.to_string(),
            doc_path: r.get(0)?,
            line: r.get(1)?,
            col: r.get(2)?,
            scroll_top: r.get(3)?,
            basket_paths,
            payload: None,
            device_id: r.get(5)?,
            device_name: r.get(6)?,
            updated_at: r.get(7)?,
        })
    }
}

/// `PUT /v1/vaults/{id}/handoff` — record active note, line, scroll position, AI basket, and
/// optional extensible workspace payload per device (up to 4096 chars for E2EE paths).
pub async fn put_handoff(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Json(req): Json<UpdateHandoffRequest>,
) -> AppResult<Json<HandoffState>> {
    // Scoped PATs must hold Editor role and have no path_prefix restriction to mutate handoff state.
    let pat_role = if auth.token_scope.is_some() { VaultRole::Editor } else { VaultRole::Viewer };
    auth.check_scope(&vault_id, pat_role, None)?;
    if auth.path_prefix_restriction().is_some() {
        return Err(AppError::forbidden("path-scoped API token cannot mutate vault-wide handoff state"));
    }
    let now = now_ms();
    let basket_clean: Vec<String> = req.basket_paths.into_iter().take(64).collect();
    let basket_json = serde_json::to_string(&basket_clean).unwrap_or_else(|_| "[]".into());
    // Allow up to 4096 chars so E2EE ciphertext paths are never truncated/corrupted.
    let doc_path: String = req.doc_path.trim().chars().take(4096).collect();
    let payload_json = match &req.payload {
        Some(v) => {
            let s = serde_json::to_string(v)?;
            if s.len() > MAX_HANDOFF_PAYLOAD_BYTES {
                return Err(AppError::payload_too_large("handoff payload exceeds 64 KiB"));
            }
            Some(s)
        }
        None => None,
    };
    let user_id_ws = auth.user_id.clone();

    let saved = state
        .db
        .run(move |conn| {
            let tx = conn.transaction()?;
            verify_vault_role(&tx, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            tx.execute(
                "INSERT INTO handoff_state (
                    vault_id, user_id, doc_path, line, col, scroll_top, basket_json,
                    device_id, device_name, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(vault_id, user_id) DO UPDATE SET
                    doc_path = excluded.doc_path,
                    line = excluded.line,
                    col = excluded.col,
                    scroll_top = excluded.scroll_top,
                    basket_json = excluded.basket_json,
                    device_id = excluded.device_id,
                    device_name = excluded.device_name,
                    updated_at = excluded.updated_at",
                params![
                    &vault_id,
                    &auth.user_id,
                    &doc_path,
                    req.line.max(0),
                    req.col.max(0),
                    req.scroll_top.max(0),
                    &basket_json,
                    &auth.device_id,
                    &auth.device_name,
                    now
                ],
            )?;
            tx.execute(
                "INSERT INTO handoff_devices (
                    vault_id, user_id, device_id, doc_path, line, col, scroll_top, basket_json,
                    payload_json, device_name, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(vault_id, user_id, device_id) DO UPDATE SET
                    doc_path = excluded.doc_path,
                    line = excluded.line,
                    col = excluded.col,
                    scroll_top = excluded.scroll_top,
                    basket_json = excluded.basket_json,
                    payload_json = excluded.payload_json,
                    device_name = excluded.device_name,
                    updated_at = excluded.updated_at",
                params![
                    &vault_id,
                    &auth.user_id,
                    &auth.device_id,
                    &doc_path,
                    req.line.max(0),
                    req.col.max(0),
                    req.scroll_top.max(0),
                    &basket_json,
                    &payload_json,
                    &auth.device_name,
                    now
                ],
            )?;
            tx.commit()?;
            Ok(HandoffState {
                vault_id,
                doc_path,
                line: req.line.max(0),
                col: req.col.max(0),
                scroll_top: req.scroll_top.max(0),
                basket_paths: basket_clean,
                payload: req.payload,
                device_id: auth.device_id,
                device_name: auth.device_name,
                updated_at: now,
            })
        })
        .await?;

    state.ws.publish(
        &user_id_ws,
        WsEvent::HandoffUpdated {
            vault_id: saved.vault_id.clone(),
            doc_path: saved.doc_path.clone(),
            line: saved.line,
            device_id: saved.device_id.clone(),
            device_name: saved.device_name.clone(),
        },
    );

    Ok(Json(saved))
}
