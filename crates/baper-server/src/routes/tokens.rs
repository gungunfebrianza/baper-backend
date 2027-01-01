//! Scoped Personal Access Tokens (`bpt_...`) and one-shot Quick-Capture `/inbox` endpoint.

use crate::auth::{generate_token, hash_token, vault_member_user_ids, verify_vault_role, AuthContext, ScopedAuth};
use crate::db::{now_ms, now_secs};
use crate::error::{AppError, AppResult};
use crate::rate_limit::ClientIp;
use crate::routes::blobs::{
    check_pending_upload_quota, load_blob_bytes, maybe_replicate_to_s3, record_blob, record_inline_blob,
};
use crate::routes::sync::{
    check_case_collision, fetch_file_or_purged, validate_meta, validate_write_path, vault_is_e2ee,
};
use crate::security::{self, kind, EventCtx};
use crate::state::AppState;
use crate::state_hash;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use baper_sync_proto::paths::case_fold_key;
use baper_sync_proto::{
    sha256_hex, ApiTokenInfo, CreateApiTokenRequest, CreateApiTokenResponse, InboxCaptureRequest, InboxCaptureResponse,
    QuotaInfo, VaultRole, WsEvent,
};
use rusqlite::{params, OptionalExtension};

/// `POST /v1/auth/tokens` — create a scoped Personal Access Token (`bpt_...`).
pub async fn create_token(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    auth: AuthContext,
    Json(req): Json<CreateApiTokenRequest>,
) -> AppResult<(StatusCode, Json<CreateApiTokenResponse>)> {
    auth.require_device_session()?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::bad_request("token name must be 1..=100 characters"));
    }
    let role = req.role.trim().to_ascii_lowercase();
    if !matches!(role.as_str(), "viewer" | "editor" | "inbox") {
        return Err(AppError::bad_request("token role must be 'viewer', 'editor', or 'inbox'"));
    }
    let path_prefix =
        req.path_prefix.as_deref().map(|p| p.trim().trim_start_matches('/').to_string()).filter(|p| !p.is_empty());
    let expires_at = req.expires_in_days.map(|d| now_secs() + d.clamp(1, 3650) * 86_400);
    let token = generate_token("bpt");
    let token_hash = hash_token(&token);
    let id = uuid::Uuid::new_v4().to_string();
    let now = now_ms();
    let user_id = auth.user_id.clone();
    let ctx = EventCtx::from_request(&headers, &ip).device(Some(&auth.device_id), Some(&auth.device_name));

    let info = state
        .db
        .run(move |conn| {
            if let Some(ref vid) = req.vault_id {
                let min_role = if role == "viewer" { VaultRole::Viewer } else { VaultRole::Editor };
                verify_vault_role(conn, vid, &auth.user_id, min_role)?;
            }
            conn.execute(
                "INSERT INTO api_tokens (id, user_id, name, token_hash, vault_id, role, path_prefix, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![&id, &auth.user_id, &name, &token_hash, &req.vault_id, &role, &path_prefix, expires_at, now],
            )?;
            Ok(ApiTokenInfo {
                id,
                name,
                vault_id: req.vault_id,
                role,
                path_prefix,
                expires_at,
                created_at: now,
                last_used_at: None,
            })
        })
        .await?;

    security::record_event(&state, &user_id, kind::API_TOKEN_CREATED, ctx).await;
    Ok((StatusCode::CREATED, Json(CreateApiTokenResponse { token, info })))
}

/// `GET /v1/auth/tokens` — list active (non-revoked) API tokens for the authenticated user.
pub async fn list_tokens(State(state): State<AppState>, auth: AuthContext) -> AppResult<Json<Vec<ApiTokenInfo>>> {
    auth.require_device_session()?;
    let rows = state
        .db
        .run_read(move |conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT id, name, vault_id, role, path_prefix, expires_at, created_at, last_used_at
                 FROM api_tokens
                 WHERE user_id = ?1 AND revoked_at IS NULL
                 ORDER BY created_at DESC",
            )?;
            let list = stmt
                .query_map([&auth.user_id], |r| {
                    Ok(ApiTokenInfo {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        vault_id: r.get(2)?,
                        role: r.get(3)?,
                        path_prefix: r.get(4)?,
                        expires_at: r.get(5)?,
                        created_at: r.get(6)?,
                        last_used_at: r.get(7)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(list)
        })
        .await?;
    Ok(Json(rows))
}

/// `DELETE /v1/auth/tokens/{id}` — revoke a scoped API token.
pub async fn revoke_token(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(token_id): Path<String>,
) -> AppResult<StatusCode> {
    auth.require_device_session()?;
    let now = now_ms();
    state
        .db
        .run(move |conn| {
            let n = conn.execute(
                "UPDATE api_tokens SET revoked_at = ?1 WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
                params![now, &token_id, &auth.user_id],
            )?;
            if n == 0 {
                return Err(AppError::not_found("API token not found or already revoked"));
            }
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn slugify_title(title: &str) -> String {
    let mut s = String::new();
    let mut prev_dash = false;
    for ch in title.chars().take(60) {
        if ch.is_ascii_alphanumeric() {
            s.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !s.is_empty() {
            s.push('-');
            prev_dash = true;
        }
    }
    let trimmed = s.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "capture".into()
    } else {
        trimmed
    }
}

/// `POST /v1/vaults/{id}/inbox` — one-shot quick-capture endpoint for web clippers, iOS
/// Shortcuts, and automation scripts. Creates or appends a note without requiring clients
/// to run the two-phase CAS upload + commit protocol.
pub async fn capture_inbox(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path(vault_id): Path<String>,
    Json(req): Json<InboxCaptureRequest>,
) -> AppResult<(StatusCode, Json<InboxCaptureResponse>)> {
    let now = now_ms();
    let raw_path = match req.path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => p.to_string(),
        None => {
            let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
            let slug = req.title.as_deref().map(slugify_title).unwrap_or_else(|| "capture".into());
            format!("inbox/{stamp}-{slug}.md")
        }
    };

    // Pre-verify vault role, non-E2EE check, path validation, and optional existing content for append.
    let v_id = vault_id.clone();
    let u_id = auth.user_id.clone();
    let rp = raw_path.clone();
    let want_append = req.append;
    let (norm_path, existing_hash) = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_id, &u_id, VaultRole::Editor)?;
            if vault_is_e2ee(conn, &v_id)? {
                return Err(AppError::bad_request("server-side /inbox capture is only supported on non-E2EE vaults"));
            }
            let p = validate_write_path(&rp, false)?;
            let existing = if want_append {
                conn.query_row(
                    "SELECT hash FROM files WHERE vault_id = ?1 AND path = ?2 AND deleted = 0",
                    params![&v_id, &p],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
            } else {
                None
            };
            Ok((p, existing))
        })
        .await?;

    auth.check_inbox_scope(&vault_id, &norm_path)?;
    let meta = validate_meta(req.meta, &norm_path)?;

    let mut content = if let Some(ref eh) = existing_hash {
        let mut prev = String::from_utf8(load_blob_bytes(&state, eh).await?)
            .map_err(|_| AppError::bad_request("cannot append to non-UTF-8 file"))?;
        if !prev.ends_with('\n') && !prev.is_empty() {
            prev.push('\n');
        }
        prev.push_str(&req.content);
        prev
    } else if let Some(ref title) = req.title {
        if !req.content.trim_start().starts_with('#') {
            format!("# {}\n\n{}\n", title.trim(), req.content)
        } else {
            req.content.clone()
        }
    } else {
        req.content.clone()
    };
    if !content.ends_with('\n') && !content.is_empty() {
        content.push('\n');
    }
    let bytes = content.into_bytes();
    if bytes.len() as u64 > state.blobs.max_blob_bytes() {
        return Err(AppError::payload_too_large("inbox payload exceeds max_blob_bytes"));
    }
    let hash = sha256_hex(&bytes);
    let size = bytes.len() as i64;

    // Pre-verify case collision, vault/account quota, and pending upload quota BEFORE writing to disk.
    let v_pre = vault_id.clone();
    let u_pre = auth.user_id.clone();
    let p_pre = norm_path.clone();
    let pending_limit = state.config.max_pending_blob_bytes;
    state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &v_pre, &u_pre, VaultRole::Editor)?;
            check_pending_upload_quota(conn, &v_pre, size, pending_limit)?;
            let path_lower = case_fold_key(&p_pre);
            if let Some(other) = check_case_collision(conn, &v_pre, &p_pre, &path_lower)? {
                return Err(AppError::conflict(format!("case-insensitive path collision with '{other}'")));
            }
            let cur = fetch_file_or_purged(conn, &v_pre, &p_pre)?;
            let old_live_size = cur.as_ref().filter(|c| !c.deleted).map_or(0, |c| c.size);
            let (owner_id, quota_bytes, vault_live): (String, Option<i64>, i64) =
                conn.query_row("SELECT user_id, quota_bytes, live_bytes FROM vaults WHERE id = ?1", [&v_pre], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            let user_quota_bytes: Option<i64> =
                conn.query_row("SELECT quota_bytes FROM users WHERE id = ?1", [&owner_id], |r| r.get(0))?;
            let account_live: i64 = conn.query_row(
                "SELECT COALESCE(SUM(live_bytes), 0) FROM vaults WHERE user_id = ?1",
                [&owner_id],
                |r| r.get(0),
            )?;
            let delta = size - old_live_size;
            if let Some(q) = quota_bytes {
                if vault_live + delta > q {
                    return Err(AppError::quota(QuotaInfo {
                        scope: "vault".into(),
                        quota_bytes: q,
                        used_bytes: vault_live,
                        needed_bytes: delta,
                    }));
                }
            }
            if let Some(uq) = user_quota_bytes {
                if account_live + delta > uq {
                    return Err(AppError::quota(QuotaInfo {
                        scope: "account".into(),
                        quota_bytes: uq,
                        used_bytes: account_live,
                        needed_bytes: delta,
                    }));
                }
            }
            Ok(())
        })
        .await?;

    let inline_limit = state.config.inline_blob_max_bytes;
    let use_inline = inline_limit > 0 && (bytes.len() as u64) <= inline_limit;
    let (disk_stored, inline_raw) = if use_inline {
        (None, Some(bytes))
    } else {
        (Some(state.blobs.put_bytes(&hash, bytes::Bytes::from(bytes)).await?), None)
    };

    let blobs_store = state.blobs.clone();
    let v_id_ws = vault_id.clone();
    let dev_ws = auth.device_id.clone();
    let expected_append_hash = existing_hash;
    let (resp, members) = state
        .db
        .run(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            verify_vault_role(&tx, &vault_id, &auth.user_id, VaultRole::Editor)?;

            let path_lower = case_fold_key(&norm_path);
            if let Some(other) = check_case_collision(&tx, &vault_id, &norm_path, &path_lower)? {
                return Err(AppError::conflict(format!("case-insensitive path collision with '{other}'")));
            }
            let cur = fetch_file_or_purged(&tx, &vault_id, &norm_path)?;
            // CAS protection for `append: true`: reject concurrent modifications instead of clobbering.
            if want_append {
                let cur_live_hash = cur.as_ref().filter(|c| !c.deleted).map(|c| c.hash.as_str());
                if cur_live_hash != expected_append_hash.as_deref() {
                    return Err(AppError::conflict("file changed concurrently during inbox append; retry"));
                }
            }

            if let Some(ref stored) = disk_stored {
                record_blob(&tx, &blobs_store, &vault_id, stored, now)?;
            } else if let Some(ref raw) = inline_raw {
                record_inline_blob(&tx, &blobs_store, &vault_id, &hash, raw, now)?;
            }

            let cur_rev = cur.as_ref().map_or(0, |c| c.rev);
            let old_live_size = cur.as_ref().filter(|c| !c.deleted).map_or(0, |c| c.size);

            let (owner_id, latest_seq, quota_bytes, vault_live, cur_state_hex): (
                String,
                i64,
                Option<i64>,
                i64,
                String,
            ) = tx.query_row(
                "SELECT user_id, latest_seq, quota_bytes, live_bytes, state_hash FROM vaults WHERE id = ?1",
                [&vault_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;
            let user_quota_bytes: Option<i64> =
                tx.query_row("SELECT quota_bytes FROM users WHERE id = ?1", [&owner_id], |r| r.get(0))?;
            let account_live: i64 = tx.query_row(
                "SELECT COALESCE(SUM(live_bytes), 0) FROM vaults WHERE user_id = ?1",
                [&owner_id],
                |r| r.get(0),
            )?;
            let delta = size - old_live_size;
            if let Some(q) = quota_bytes {
                if vault_live + delta > q {
                    return Err(AppError::quota(QuotaInfo {
                        scope: "vault".into(),
                        quota_bytes: q,
                        used_bytes: vault_live,
                        needed_bytes: delta,
                    }));
                }
            }
            if let Some(uq) = user_quota_bytes {
                if account_live + delta > uq {
                    return Err(AppError::quota(QuotaInfo {
                        scope: "account".into(),
                        quota_bytes: uq,
                        used_bytes: account_live,
                        needed_bytes: delta,
                    }));
                }
            }

            let next_rev = cur_rev + 1;
            let next_seq = latest_seq + 1;
            let mut state_root = state_hash::decode_root(&cur_state_hex);
            let old_pair = cur.as_ref().filter(|c| !c.deleted).map(|c| (c.rev, c.hash.as_str()));
            state_hash::apply_transition(&mut state_root, &norm_path, old_pair, Some((next_rev, &hash)));

            tx.execute(
                "INSERT INTO files (
                    vault_id, path, path_lower, rev, hash, size, mtime_ms,
                    deleted, deleted_at, updated_by, updated_at, meta
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, NULL, ?8, ?7, ?9)
                 ON CONFLICT(vault_id, path) DO UPDATE SET
                    rev = excluded.rev,
                    hash = excluded.hash,
                    size = excluded.size,
                    mtime_ms = excluded.mtime_ms,
                    deleted = 0,
                    deleted_at = NULL,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at,
                    meta = excluded.meta",
                params![&vault_id, &norm_path, &path_lower, next_rev, &hash, size, now, &auth.device_id, &meta],
            )?;
            tx.execute(
                "INSERT INTO changes (vault_id, seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta, op)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?7, ?9, 'inbox')",
                params![&vault_id, next_seq, &norm_path, next_rev, &hash, size, now, &auth.device_id, &meta],
            )?;
            tx.execute(
                "INSERT INTO revisions (vault_id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at, meta)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?6, ?8)",
                params![&vault_id, &norm_path, next_rev, &hash, size, now, &auth.device_id, &meta],
            )?;
            tx.execute(
                "UPDATE vault_blobs SET committed = 1 WHERE vault_id = ?1 AND hash = ?2 AND committed = 0",
                params![&vault_id, &hash],
            )?;
            tx.execute(
                "UPDATE vaults SET latest_seq = ?1, state_hash = ?2, updated_at = ?3 WHERE id = ?4",
                params![next_seq, state_hash::encode_root(&state_root), now, &vault_id],
            )?;
            let members = vault_member_user_ids(&tx, &vault_id)?;
            tx.commit()?;
            Ok((
                InboxCaptureResponse { vault_id, path: norm_path, rev: next_rev, seq: next_seq, hash, size },
                members,
            ))
        })
        .await?;

    if !use_inline {
        maybe_replicate_to_s3(&state, resp.hash.clone(), resp.size);
    }
    let ev = WsEvent::VaultChanged { vault_id: v_id_ws.clone(), seq: resp.seq, origin_device_id: Some(dev_ws) };
    for uid in members {
        state.ws.publish(&uid, ev.clone());
    }
    crate::webhooks::dispatch_vault_webhooks(
        state.db.clone(),
        state.secret_keys.clone(),
        v_id_ws,
        "commit",
        resp.seq,
        vec![resp.path.clone()],
    );

    Ok((StatusCode::CREATED, Json(resp)))
}
