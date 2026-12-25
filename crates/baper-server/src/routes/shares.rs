//! Capability Share Links: public/unlisted read-only sharing of a single file or folder
//! prefix with optional password, expiry, view-count cap, and zero-knowledge E2EE support
//! (`e2ee_meta` stored server-side while decryption key stays in URL `#k=` fragment).

use crate::auth::{generate_token, hash_password, hash_token, verify_password, verify_vault_role, AuthContext};
use crate::db::{now_ms, now_secs};
use crate::error::{AppError, AppResult};
use crate::routes::sync::{normalize_path_for, vault_is_e2ee};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Json;
use baper_sync_proto::{
    is_valid_sha256, CreateShareRequest, CreateShareResponse, FileEntry, PublicShareResponse, ShareInfo, VaultRole,
};
use rusqlite::{params, OptionalExtension};

/// `POST /v1/vaults/{id}/shares` — create a capability share link for a file or folder prefix.
pub async fn create_share(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Json(req): Json<CreateShareRequest>,
) -> AppResult<(StatusCode, Json<CreateShareResponse>)> {
    auth.require_device_session()?;
    let password_hash = match req.password.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(pw) => {
            let pw_owned = pw.to_string();
            Some(state.run_argon2(move || hash_password(&pw_owned)).await?)
        }
        None => None,
    };
    let token = generate_token("bps");
    let token_hash = hash_token(&token);
    let id = uuid::Uuid::new_v4().to_string();
    let now = now_ms();
    let expires_at = req.expires_in_hours.map(|h| now_secs() + h.clamp(1, 24 * 365 * 5) * 3600);
    let max_views = req.max_views.map(|m| m.max(1));

    let share = state
        .db
        .run(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Editor)?;
            let e2ee = vault_is_e2ee(conn, &vault_id)?;
            let norm_path = if req.is_prefix {
                let p = req.path.trim().trim_start_matches('/').to_string();
                if p.is_empty() {
                    String::new()
                } else {
                    normalize_path_for(p.trim_end_matches('/'), e2ee)?
                }
            } else {
                normalize_path_for(&req.path, e2ee)?
            };
            conn.execute(
                "INSERT INTO vault_shares (
                    id, vault_id, created_by, token_hash, path_prefix, is_prefix,
                    password_hash, e2ee_meta, expires_at, max_views, view_count, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11)",
                params![
                    &id,
                    &vault_id,
                    &auth.user_id,
                    &token_hash,
                    &norm_path,
                    i64::from(req.is_prefix),
                    &password_hash,
                    &req.e2ee_meta,
                    expires_at,
                    max_views,
                    now
                ],
            )?;
            Ok(ShareInfo {
                id,
                vault_id,
                path_prefix: norm_path,
                is_prefix: req.is_prefix,
                has_password: password_hash.is_some(),
                e2ee_meta: req.e2ee_meta,
                expires_at,
                max_views,
                view_count: 0,
                created_at: now,
            })
        })
        .await?;

    Ok((StatusCode::CREATED, Json(CreateShareResponse { token, share })))
}

/// `GET /v1/vaults/{id}/shares` — list active share links for a vault.
pub async fn list_shares(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
) -> AppResult<Json<Vec<ShareInfo>>> {
    auth.require_device_session()?;
    let rows = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Editor)?;
            let mut stmt = conn.prepare_cached(
                "SELECT id, path_prefix, is_prefix, password_hash IS NOT NULL, e2ee_meta,
                        expires_at, max_views, view_count, created_at
                 FROM vault_shares
                 WHERE vault_id = ?1 AND revoked_at IS NULL
                 ORDER BY created_at DESC",
            )?;
            let list = stmt
                .query_map([&vault_id], |r| {
                    Ok(ShareInfo {
                        id: r.get(0)?,
                        vault_id: vault_id.clone(),
                        path_prefix: r.get(1)?,
                        is_prefix: r.get::<_, i64>(2)? != 0,
                        has_password: r.get(3)?,
                        e2ee_meta: r.get(4)?,
                        expires_at: r.get(5)?,
                        max_views: r.get(6)?,
                        view_count: r.get(7)?,
                        created_at: r.get(8)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(list)
        })
        .await?;
    Ok(Json(rows))
}

/// `DELETE /v1/vaults/{id}/shares/{share_id}` — revoke a share link.
pub async fn revoke_share(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((vault_id, share_id)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    auth.require_device_session()?;
    let now = now_ms();
    state
        .db
        .run(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Editor)?;
            let n = conn.execute(
                "UPDATE vault_shares SET revoked_at = ?1 WHERE id = ?2 AND vault_id = ?3 AND revoked_at IS NULL",
                params![now, &share_id, &vault_id],
            )?;
            if n == 0 {
                return Err(AppError::not_found("share link not found or already revoked"));
            }
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

struct ShareRecord {
    id: String,
    vault_id: String,
    vault_name: String,
    e2ee: bool,
    path_prefix: String,
    is_prefix: bool,
    password_hash: Option<String>,
    e2ee_meta: Option<String>,
    expires_at: Option<i64>,
    max_views: Option<i64>,
    view_count: i64,
}

async fn load_and_verify_share(state: &AppState, token: &str, headers: &HeaderMap) -> AppResult<ShareRecord> {
    let th = hash_token(token.trim());
    let now_s = now_secs();
    let rec = state
        .db
        .run_read(move |conn| {
            conn.query_row(
                "SELECT s.id, s.vault_id, v.name, v.e2ee, s.path_prefix, s.is_prefix,
                        s.password_hash, s.e2ee_meta, s.expires_at, s.max_views, s.view_count
                 FROM vault_shares s
                 JOIN vaults v ON v.id = s.vault_id
                 WHERE s.token_hash = ?1 AND s.revoked_at IS NULL",
                [&th],
                |r| {
                    Ok(ShareRecord {
                        id: r.get(0)?,
                        vault_id: r.get(1)?,
                        vault_name: r.get(2)?,
                        e2ee: r.get::<_, i64>(3)? != 0,
                        path_prefix: r.get(4)?,
                        is_prefix: r.get::<_, i64>(5)? != 0,
                        password_hash: r.get(6)?,
                        e2ee_meta: r.get(7)?,
                        expires_at: r.get(8)?,
                        max_views: r.get(9)?,
                        view_count: r.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(AppError::from)
        })
        .await?
        .ok_or_else(|| AppError::not_found("share link not found or revoked"))?;

    if rec.expires_at.is_some_and(|e| e <= now_s) {
        return Err(AppError::not_found("share link has expired"));
    }
    if rec.max_views.is_some_and(|m| rec.view_count >= m) {
        return Err(AppError::not_found("share link view limit reached"));
    }
    if let Some(ref pw_hash) = rec.password_hash {
        let supplied = headers
            .get("x-share-password")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if supplied.is_empty() {
            return Err(AppError::unauthorized("share password required in X-Share-Password header"));
        }
        let hash_c = pw_hash.clone();
        let ok = state.run_argon2(move || Ok(verify_password(&supplied, &hash_c))).await?;
        if !ok {
            return Err(AppError::unauthorized("invalid share password"));
        }
    }
    Ok(rec)
}

fn path_matches_share(rec: &ShareRecord, path: &str) -> bool {
    if !rec.is_prefix {
        path == rec.path_prefix
    } else if rec.path_prefix.is_empty() {
        true
    } else {
        path == rec.path_prefix || path.starts_with(&format!("{}/", rec.path_prefix))
    }
}

/// `GET /v1/shares/{token}` — public read-only file listing for a capability share link.
pub async fn get_public_share(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> AppResult<Json<PublicShareResponse>> {
    let rec = load_and_verify_share(&state, &token, &headers).await?;
    let share_id = rec.id.clone();
    let vid = rec.vault_id.clone();
    let is_prefix = rec.is_prefix;
    let pref = rec.path_prefix.clone();

    let files = state
        .db
        .run(move |conn| {
            conn.execute("UPDATE vault_shares SET view_count = view_count + 1 WHERE id = ?1", [&share_id])?;
            let mut stmt = conn.prepare_cached(
                "SELECT path, rev, hash, size, mtime_ms, deleted, updated_by, updated_at, meta
                 FROM files WHERE vault_id = ?1 AND deleted = 0 ORDER BY path ASC",
            )?;
            let rows = stmt
                .query_map([&vid], |r| {
                    Ok(FileEntry {
                        path: r.get(0)?,
                        rev: r.get(1)?,
                        hash: r.get(2)?,
                        size: r.get(3)?,
                        mtime_ms: r.get(4)?,
                        deleted: r.get::<_, i64>(5)? != 0,
                        updated_by: r.get(6)?,
                        updated_at: r.get(7)?,
                        meta: r.get(8)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows
                .into_iter()
                .filter(|f| {
                    if !is_prefix {
                        f.path == pref
                    } else if pref.is_empty() {
                        true
                    } else {
                        f.path == pref || f.path.starts_with(&format!("{pref}/"))
                    }
                })
                .collect::<Vec<_>>())
        })
        .await?;

    Ok(Json(PublicShareResponse {
        vault_name: rec.vault_name,
        e2ee: rec.e2ee,
        e2ee_meta: rec.e2ee_meta,
        path_prefix: rec.path_prefix,
        is_prefix: rec.is_prefix,
        files,
    }))
}

/// `GET /v1/shares/{token}/blobs/{hash}` — public read-only download of a blob belonging to
/// a live file covered by this capability share link.
pub async fn download_shared_blob(
    State(state): State<AppState>,
    Path((token, hash)): Path<(String, String)>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let hash = hash.trim().to_lowercase();
    if !is_valid_sha256(&hash) {
        return Err(AppError::bad_request("invalid sha256 hash"));
    }
    let rec = load_and_verify_share(&state, &token, &headers).await?;
    let vid = rec.vault_id.clone();
    let h_c = hash.clone();
    let allowed: Option<i64> = state
        .db
        .run_read(move |conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT f.path, b.raw_size FROM files f JOIN blobs b ON b.hash = f.hash
                 WHERE f.vault_id = ?1 AND f.hash = ?2 AND f.deleted = 0",
            )?;
            let rows = stmt
                .query_map(params![&vid, &h_c], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows.into_iter().find(|(p, _)| path_matches_share(&rec, p)).map(|(_, sz)| sz))
        })
        .await?;
    let Some(raw_size) = allowed else {
        return Err(AppError::not_found("blob is not shared by this link"));
    };
    let stream = state.blobs.open_decompressed_stream(&hash).await?;
    let mut resp = Response::new(Body::from_stream(stream));
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(CONTENT_LENGTH, HeaderValue::from(raw_size.max(0) as u64));
    if let Ok(v) = HeaderValue::from_str(&format!("\"{hash}\"")) {
        h.insert(ETAG, v);
    }
    h.insert(CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    Ok(resp)
}
