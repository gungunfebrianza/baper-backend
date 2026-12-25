//! Zero-knowledge QR / short-code device pairing relay (`feature: device_pairing`).
//!
//! Flow:
//! 1. New device generates an ephemeral keypair (`requester_pubkey`) and calls
//!    `POST /v1/auth/pair/start` -> receives `pairing_id` + human-typeable `code` (valid 10 min).
//! 2. Existing logged-in device scans QR / enters `code`, encrypts its E2EE vault keys to
//!    `requester_pubkey` (`encrypted_bundle`), and calls `POST /v1/auth/pair/approve`.
//! 3. New device polls `GET /v1/auth/pair/{pairing_id}?code=...` and atomically claims the
//!    freshly issued device tokens + `encrypted_bundle` (wiped from DB immediately on claim).

use crate::auth::{hash_token, issue_device_sync, AuthContext};
use crate::db::{now_ms, now_secs};
use crate::error::{AppError, AppResult};
use crate::rate_limit::ClientIp;
use crate::security::{self, kind, EventCtx};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use baper_sync_proto::{
    ApprovePairingRequest, AuthTokensResponse, PairingStatusResponse, StartPairingRequest, StartPairingResponse,
};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;

const PAIRING_TTL_SECS: i64 = 10 * 60;
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn generate_pairing_code() -> String {
    let mut raw = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let chars: String = raw.iter().map(|b| CODE_ALPHABET[(*b as usize) % CODE_ALPHABET.len()] as char).collect();
    format!("{}-{}", &chars[..4], &chars[4..])
}

fn normalize_code(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

/// `POST /v1/auth/pair/start` — initiate a 10-minute ephemeral device pairing session.
pub async fn start_pairing(
    State(state): State<AppState>,
    Json(req): Json<StartPairingRequest>,
) -> AppResult<(StatusCode, Json<StartPairingResponse>)> {
    let pubkey = req.requester_pubkey.trim().to_string();
    if pubkey.is_empty() || pubkey.len() > 2048 {
        return Err(AppError::bad_request("requester_pubkey must be 1..=2048 characters"));
    }
    let device_name = if req.device_name.trim().is_empty() {
        "Baper Desktop".to_string()
    } else {
        req.device_name.trim().chars().take(64).collect()
    };
    let platform: String = req.platform.trim().chars().take(40).collect();

    let id = uuid::Uuid::new_v4().to_string();
    let code = generate_pairing_code();
    let code_hash = hash_token(&format!("pair:{}", normalize_code(&code)));
    let now_s = now_secs();
    let now_m = now_ms();
    let expires_at = now_s + PAIRING_TTL_SECS;

    state
        .db
        .run(move |conn| {
            conn.execute("DELETE FROM device_pairings WHERE expires_at <= ?1", [now_s])?;
            conn.execute(
                "INSERT INTO device_pairings (id, code_hash, requester_pubkey, device_name, platform, status, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
                params![&id, &code_hash, &pubkey, &device_name, &platform, expires_at, now_m],
            )?;
            Ok(StartPairingResponse { pairing_id: id, code, expires_at })
        })
        .await
        .map(|r| (StatusCode::CREATED, Json(r)))
}

/// `POST /v1/auth/pair/approve` — existing signed-in device approves a pending pairing code,
/// optionally attaching an E2EE `encrypted_bundle` sealed to the requester's public key.
pub async fn approve_pairing(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<ApprovePairingRequest>,
) -> AppResult<Json<PairingStatusResponse>> {
    auth.require_device_session()?;
    let norm = normalize_code(&req.code);
    if norm.len() < 6 {
        return Err(AppError::bad_request("invalid pairing code"));
    }
    if req.encrypted_bundle.as_deref().is_some_and(|b| b.len() > 64 * 1024) {
        return Err(AppError::payload_too_large("encrypted_bundle exceeds 64 KiB"));
    }
    let code_hash = hash_token(&format!("pair:{norm}"));
    let now_s = now_secs();
    let access_ttl = state.config.access_ttl_secs;
    let refresh_ttl = state.config.refresh_ttl_secs;
    let db = state.db.clone();
    let uid = auth.user_id.clone();

    let (requester_pubkey, new_device_id, new_device_name) = state
        .db
        .run(move |conn| {
            let row: Option<(String, String, String, String, String, i64)> = conn
                .query_row(
                    "SELECT id, requester_pubkey, device_name, platform, status, expires_at
                     FROM device_pairings WHERE code_hash = ?1",
                    [&code_hash],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()?;
            let Some((id, pubkey, device_name, platform, status, expires_at)) = row else {
                return Err(AppError::not_found("pairing code not found or expired"));
            };
            if expires_at <= now_s || status != "pending" {
                return Err(AppError::conflict("pairing session is no longer pending"));
            }
            // Issue device directly inside writer conn.
            let dev_id = uuid::Uuid::new_v4().to_string();
            let access_token = crate::auth::generate_token("bpa");
            let refresh_token = crate::auth::generate_token("bpr");
            let access_exp = now_s + access_ttl;
            let refresh_exp = now_s + refresh_ttl;
            let now_m = now_ms();
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO devices (
                    id, user_id, name, platform, access_token_hash, refresh_token_hash,
                    access_expires_at, refresh_expires_at, revoked_at, created_at, last_seen_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?9)",
                params![
                    &dev_id,
                    &uid,
                    &device_name,
                    &platform,
                    hash_token(&access_token),
                    hash_token(&refresh_token),
                    access_exp,
                    refresh_exp,
                    now_m
                ],
            )?;
            let n = tx.execute(
                "UPDATE device_pairings
                 SET status = 'approved',
                     user_id = ?1,
                     encrypted_bundle = ?2,
                     issued_device_id = ?3,
                     issued_access_token = ?4,
                     issued_refresh_token = ?5,
                     access_expires_at = ?6,
                     refresh_expires_at = ?7
                 WHERE id = ?8 AND status = 'pending'",
                params![&uid, &req.encrypted_bundle, &dev_id, &access_token, &refresh_token, access_exp, refresh_exp, &id],
            )?;
            if n != 1 {
                return Err(AppError::conflict("pairing session was already approved"));
            }
            tx.commit()?;
            Ok((pubkey, dev_id, device_name))
        })
        .await?;
    let _ = (db, issue_device_sync);

    let ctx = EventCtx::from_request(&headers, &ip).device(Some(&new_device_id), Some(&new_device_name));
    security::record_event(&state, &auth.user_id, kind::LOGIN_NEW_DEVICE, ctx).await;

    Ok(Json(PairingStatusResponse {
        status: "approved".into(),
        requester_pubkey: Some(requester_pubkey),
        encrypted_bundle: None,
        tokens: None,
    }))
}

#[derive(Debug, Deserialize)]
pub struct PollPairingQuery {
    pub code: String,
}

/// `GET /v1/auth/pair/{id}?code=...` — new device polls and atomically claims tokens once approved.
pub async fn poll_pairing(
    State(state): State<AppState>,
    Path(pairing_id): Path<String>,
    Query(q): Query<PollPairingQuery>,
) -> AppResult<Json<PairingStatusResponse>> {
    let code_hash = hash_token(&format!("pair:{}", normalize_code(&q.code)));
    let now_s = now_secs();

    let resp = state
        .db
        .run(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let row: Option<(
                String,
                String,
                String,
                i64,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<i64>,
                Option<i64>,
            )> = tx
                .query_row(
                    "SELECT p.status, p.requester_pubkey, p.device_name, p.expires_at,
                            p.user_id, p.encrypted_bundle, p.issued_device_id,
                            p.issued_access_token, p.issued_refresh_token,
                            p.access_expires_at, p.refresh_expires_at
                     FROM device_pairings p
                     WHERE p.id = ?1 AND p.code_hash = ?2",
                    params![&pairing_id, &code_hash],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                            r.get(8)?,
                            r.get(9)?,
                            r.get(10)?,
                        ))
                    },
                )
                .optional()?;
            let Some((status, pubkey, device_name, expires_at, uid, bundle, dev_id, acc, refr, acc_exp, refr_exp)) =
                row
            else {
                return Err(AppError::not_found("pairing session not found"));
            };
            if expires_at <= now_s {
                tx.execute("DELETE FROM device_pairings WHERE id = ?1", [&pairing_id])?;
                tx.commit()?;
                return Err(AppError::not_found("pairing session expired"));
            }
            if status == "pending" {
                return Ok(PairingStatusResponse {
                    status: "pending".into(),
                    requester_pubkey: Some(pubkey),
                    encrypted_bundle: None,
                    tokens: None,
                });
            }
            if status != "approved" {
                return Err(AppError::conflict("pairing session already claimed"));
            }
            let user_id = uid.ok_or_else(|| AppError::internal("approved pairing missing user_id"))?;
            let email: String = tx.query_row("SELECT email FROM users WHERE id = ?1", [&user_id], |r| r.get(0))?;
            // Wipe tokens immediately on first claim so they can never be fetched twice.
            tx.execute("DELETE FROM device_pairings WHERE id = ?1", [&pairing_id])?;
            tx.commit()?;
            Ok(PairingStatusResponse {
                status: "approved".into(),
                requester_pubkey: Some(pubkey),
                encrypted_bundle: bundle,
                tokens: Some(AuthTokensResponse {
                    user_id,
                    email,
                    device_id: dev_id.unwrap_or_default(),
                    device_name,
                    access_token: acc.unwrap_or_default(),
                    refresh_token: refr.unwrap_or_default(),
                    access_expires_at: acc_exp.unwrap_or(0),
                    refresh_expires_at: refr_exp.unwrap_or(0),
                }),
            })
        })
        .await?;

    Ok(Json(resp))
}
