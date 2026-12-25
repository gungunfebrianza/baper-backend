use crate::auth::AuthContext;
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ResultExt};
use crate::state::AppState;
use axum::extract::State;
use axum::Json;
use baper_sync_proto::{ProfileSettings, UpdateProfileSettingsRequest, WsEvent};
use rusqlite::{params, OptionalExtension};

const MAX_PROFILE_SETTINGS_BYTES: usize = 512 * 1024;

/// `GET /v1/profile/settings` — fetch synced non-sensitive global Baper settings.
pub async fn get_profile_settings(
    State(state): State<AppState>,
    auth: AuthContext,
) -> AppResult<Json<ProfileSettings>> {
    let got = state
        .db
        .run_read(move |conn| {
            let row: Option<(i64, String, i64)> = conn
                .query_row(
                    "SELECT rev, settings, updated_at FROM profile_settings WHERE user_id = ?1",
                    [auth.user_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            match row {
                Some((rev, raw, updated_at)) => {
                    let settings = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
                    Ok(ProfileSettings { rev, settings, updated_at })
                }
                None => Ok(ProfileSettings { rev: 0, settings: serde_json::json!({}), updated_at: 0 }),
            }
        })
        .await
        .context("get_profile_settings: load profile")?;
    Ok(Json(got))
}

/// `PUT /v1/profile/settings` — update synced global settings with optimistic `base_rev` CAS.
pub async fn put_profile_settings(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<UpdateProfileSettingsRequest>,
) -> AppResult<Json<ProfileSettings>> {
    if !req.settings.is_object() {
        return Err(AppError::bad_request("settings must be a JSON object"));
    }
    let serialized = serde_json::to_string(&req.settings)?;
    if serialized.len() > MAX_PROFILE_SETTINGS_BYTES {
        return Err(AppError::payload_too_large("profile settings exceed 512 KiB"));
    }

    let user_id_ws = auth.user_id.clone();
    let device_id_ws = auth.device_id.clone();
    let now = now_ms();
    let updated = state
        .db
        .run(move |conn| {
            let tx = conn.transaction()?;
            let current: Option<i64> = tx
                .query_row("SELECT rev FROM profile_settings WHERE user_id = ?1", [&auth.user_id], |r| r.get(0))
                .optional()?;
            let cur_rev = current.unwrap_or(0);
            if req.base_rev != cur_rev {
                return Err(AppError::conflict(format!(
                    "profile settings conflict: expected rev {}, current rev {}",
                    req.base_rev, cur_rev
                )));
            }
            let next_rev = cur_rev + 1;
            if current.is_some() {
                tx.execute(
                    "UPDATE profile_settings SET rev = ?1, settings = ?2, updated_at = ?3 WHERE user_id = ?4",
                    params![next_rev, serialized, now, auth.user_id],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO profile_settings (user_id, rev, settings, updated_at) VALUES (?1, ?2, ?3, ?4)",
                    params![auth.user_id, next_rev, serialized, now],
                )?;
            }
            tx.commit()?;
            Ok(ProfileSettings { rev: next_rev, settings: req.settings, updated_at: now })
        })
        .await
        .context("put_profile_settings: save profile")?;

    state.ws.publish(&user_id_ws, WsEvent::ProfileChanged { rev: updated.rev, origin_device_id: Some(device_id_ws) });

    Ok(Json(updated))
}
