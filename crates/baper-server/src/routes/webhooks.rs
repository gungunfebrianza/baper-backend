//! Per-vault webhook CRUD endpoints (`POST/GET/DELETE /v1/vaults/{id}/webhooks`).

use crate::auth::{generate_token, verify_vault_owner, AuthContext};
use crate::db::now_ms;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::webhooks::validate_webhook_url;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use baper_sync_proto::{CreateWebhookRequest, CreateWebhookResponse, WebhookInfo};
use rusqlite::params;

const MAX_WEBHOOKS_PER_VAULT: i64 = 16;

/// `POST /v1/vaults/{id}/webhooks` — register an SSRF-checked HMAC-signed vault webhook (Owner only).
pub async fn create_webhook(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Json(req): Json<CreateWebhookRequest>,
) -> AppResult<(StatusCode, Json<CreateWebhookResponse>)> {
    auth.require_device_session()?;
    let url = validate_webhook_url(&req.url)?;
    let events: Vec<String> = if req.events.is_empty() {
        vec!["commit".into(), "restore".into()]
    } else {
        let mut clean = Vec::new();
        for e in req.events {
            let low = e.trim().to_ascii_lowercase();
            if !matches!(low.as_str(), "commit" | "restore" | "*") {
                return Err(AppError::bad_request(format!("unsupported webhook event '{low}'")));
            }
            if !clean.contains(&low) {
                clean.push(low);
            }
        }
        clean
    };
    let events_csv = events.join(",");
    let path_prefix = req
        .path_prefix
        .as_deref()
        .map(|p| p.trim().trim_start_matches('/').to_string())
        .filter(|p| !p.is_empty());
    let id = uuid::Uuid::new_v4().to_string();
    let secret = generate_token("whsec");
    let secret_db = crate::security::encrypt_secret_at_rest(&secret, state.secret_key.as_ref())?;
    let now = now_ms();

    let webhook = state
        .db
        .run(move |conn| {
            verify_vault_owner(conn, &vault_id, &auth.user_id)?;
            let count: i64 =
                conn.query_row("SELECT COUNT(*) FROM vault_webhooks WHERE vault_id = ?1", [&vault_id], |r| r.get(0))?;
            if count >= MAX_WEBHOOKS_PER_VAULT {
                return Err(AppError::bad_request(format!("maximum of {MAX_WEBHOOKS_PER_VAULT} webhooks per vault")));
            }
            conn.execute(
                "INSERT INTO vault_webhooks (id, vault_id, created_by, url, secret, events, path_prefix, enabled, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)",
                params![&id, &vault_id, &auth.user_id, &url, &secret_db, &events_csv, &path_prefix, now],
            )?;
            Ok(WebhookInfo {
                id,
                vault_id,
                url,
                events,
                path_prefix,
                enabled: true,
                failure_count: 0,
                last_error: None,
                last_delivered_at: None,
                created_at: now,
            })
        })
        .await?;

    Ok((StatusCode::CREATED, Json(CreateWebhookResponse { secret, webhook })))
}

/// `GET /v1/vaults/{id}/webhooks` — list configured webhooks for a vault (Owner only).
pub async fn list_webhooks(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
) -> AppResult<Json<Vec<WebhookInfo>>> {
    auth.require_device_session()?;
    let rows = state
        .db
        .run_read(move |conn| {
            verify_vault_owner(conn, &vault_id, &auth.user_id)?;
            let mut stmt = conn.prepare_cached(
                "SELECT id, url, events, path_prefix, enabled, failure_count, last_error, last_delivered_at, created_at
                 FROM vault_webhooks
                 WHERE vault_id = ?1
                 ORDER BY created_at DESC",
            )?;
            let list = stmt
                .query_map([&vault_id], |r| {
                    let ev_csv: String = r.get(2)?;
                    Ok(WebhookInfo {
                        id: r.get(0)?,
                        vault_id: vault_id.clone(),
                        url: r.get(1)?,
                        events: ev_csv.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect(),
                        path_prefix: r.get(3)?,
                        enabled: r.get::<_, i64>(4)? != 0,
                        failure_count: r.get(5)?,
                        last_error: r.get(6)?,
                        last_delivered_at: r.get(7)?,
                        created_at: r.get(8)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(list)
        })
        .await?;
    Ok(Json(rows))
}

/// `DELETE /v1/vaults/{id}/webhooks/{webhook_id}` — remove a vault webhook (Owner only).
pub async fn delete_webhook(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((vault_id, webhook_id)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    auth.require_device_session()?;
    state
        .db
        .run(move |conn| {
            verify_vault_owner(conn, &vault_id, &auth.user_id)?;
            let n = conn.execute(
                "DELETE FROM vault_webhooks WHERE id = ?1 AND vault_id = ?2",
                params![&webhook_id, &vault_id],
            )?;
            if n == 0 {
                return Err(AppError::not_found("webhook not found"));
            }
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
