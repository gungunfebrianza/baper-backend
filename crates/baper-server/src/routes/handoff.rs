use crate::auth::{verify_vault_role, AuthContext};
use crate::db::now_ms;
use crate::error::AppResult;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::Json;
use baper_sync_proto::{HandoffState, UpdateHandoffRequest, VaultRole, WsEvent};
use rusqlite::{params, OptionalExtension};

/// `GET /v1/vaults/{id}/handoff` — fetch the user's latest cross-device "Continue Working" state.
pub async fn get_handoff(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
) -> AppResult<Json<Option<HandoffState>>> {
    let got = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let got = conn
                .query_row(
                    "SELECT doc_path, line, col, scroll_top, basket_json, device_id, device_name, updated_at
                     FROM handoff_state
                     WHERE vault_id = ?1 AND user_id = ?2",
                    params![&vault_id, &auth.user_id],
                    |r| {
                        let basket_json: String = r.get(4)?;
                        let basket_paths = serde_json::from_str(&basket_json).unwrap_or_else(|e| {
                            tracing::warn!(%vault_id, error = %e, "corrupt basket_json in handoff_state; falling back to empty");
                            Vec::new()
                        });
                        Ok(HandoffState {
                            vault_id: vault_id.clone(),
                            doc_path: r.get(0)?,
                            line: r.get(1)?,
                            col: r.get(2)?,
                            scroll_top: r.get(3)?,
                            basket_paths,
                            device_id: r.get(5)?,
                            device_name: r.get(6)?,
                            updated_at: r.get(7)?,
                        })
                    },
                )
                .optional()?;
            Ok(got)
        })
        .await?;
    Ok(Json(got))
}

/// `PUT /v1/vaults/{id}/handoff` — record active note, line, scroll position, and AI basket for handoff.
pub async fn put_handoff(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Json(req): Json<UpdateHandoffRequest>,
) -> AppResult<Json<HandoffState>> {
    let now = now_ms();
    let basket_clean: Vec<String> = req.basket_paths.into_iter().take(64).collect();
    let basket_json = serde_json::to_string(&basket_clean).unwrap_or_else(|_| "[]".into());
    let doc_path: String = req.doc_path.trim().chars().take(512).collect();
    let user_id_ws = auth.user_id.clone();

    let saved = state
        .db
        .run(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            conn.execute(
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
            Ok(HandoffState {
                vault_id,
                doc_path,
                line: req.line.max(0),
                col: req.col.max(0),
                scroll_top: req.scroll_top.max(0),
                basket_paths: basket_clean,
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
