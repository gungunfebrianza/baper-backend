//! Zero-knowledge QR / short-code device pairing relay (`feature: device_pairing`).
//!
//! Security properties:
//! - Plaintext access/refresh tokens are **NEVER** stored in SQLite; the new device session
//!   is minted atomically at claim time (`poll_pairing`) right as the pairing row is deleted.
//! - Authenticated `GET /v1/auth/pair/lookup?code=...` lets the approving device inspect
//!   `requester_pubkey`, `device_name`, and `platform` to seal `encrypted_bundle` BEFORE
//!   calling `POST /v1/auth/pair/approve`.
//! - All pairing endpoints enforce `LoginGuard` brute-force protection.

use crate::auth::{generate_token, hash_token, AuthContext};
use crate::db::{now_ms, now_secs};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::rate_limit::ClientIp;
use crate::routes::auth::{guard_check, guard_record};
use crate::security::{self, kind, EventCtx};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use baper_sync_proto::{
    ApprovePairingRequest, AuthTokensResponse, PairingLookupResponse, PairingStatusResponse, StartPairingRequest,
    StartPairingResponse,
};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;

const PAIRING_TTL_SECS: i64 = 10 * 60;
const MAX_ACTIVE_PAIRINGS: i64 = 1_000;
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
    ClientIp(ip): ClientIp,
    Json(req): Json<StartPairingRequest>,
) -> AppResult<(StatusCode, Json<StartPairingResponse>)> {
    guard_check(&state, &format!("pair:start:{ip}"), &ip)?;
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
            let active: i64 = conn.query_row("SELECT COUNT(*) FROM device_pairings", [], |r| r.get(0))?;
            if active >= MAX_ACTIVE_PAIRINGS {
                return Err(AppError::rate_limited("too many active pairing sessions; retry shortly", 10));
            }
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

#[derive(Debug, Deserialize)]
pub struct CodeQuery {
    pub code: String,
}

/// `GET /v1/auth/pair/lookup?code=...` — authenticated approving device inspects pending
/// pairing details (`requester_pubkey`, `device_name`, `platform`) BEFORE sealing its E2EE bundle.
pub async fn lookup_pairing(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(q): Query<CodeQuery>,
) -> AppResult<Json<PairingLookupResponse>> {
    let ctx = EventCtx::from_request(&headers, &ip);
    let guard_key = format!("pair:lookup:{}", auth.user_id);
    guard_check(&state, &guard_key, &ip)?;
    let norm = normalize_code(&q.code);
    let code_hash = hash_token(&format!("pair:{norm}"));
    let now_s = now_secs();

    let res = state
        .db
        .run_read(move |conn| {
            let row: Option<(String, String, String, String, i64)> = conn
                .query_row(
                    "SELECT status, requester_pubkey, device_name, platform, expires_at
                     FROM device_pairings WHERE code_hash = ?1",
                    [&code_hash],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let Some((status, requester_pubkey, device_name, platform, expires_at)) = row else {
                return Err(AppError::not_found("pairing code not found or expired"));
            };
            if expires_at <= now_s || status != "pending" {
                return Err(AppError::not_found("pairing code not found or expired"));
            }
            Ok(PairingLookupResponse { status, requester_pubkey, device_name, platform, expires_at })
        })
        .await;
    guard_record(&state, &guard_key, &ip, &ctx, &res, |e| e.is(ErrorCode::NotFound).then_some("other")).await;
    Ok(Json(res?))
}

/// `POST /v1/auth/pair/approve` — existing signed-in device approves a pending pairing code,
/// optionally attaching an E2EE `encrypted_bundle` sealed to the requester's public key.
/// Tokens are NOT stored in SQLite; they are minted atomically when the new device claims.
pub async fn approve_pairing(
    State(state): State<AppState>,
    auth: AuthContext,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<ApprovePairingRequest>,
) -> AppResult<Json<PairingStatusResponse>> {
    let ctx = EventCtx::from_request(&headers, &ip);
    let guard_key = format!("pair:approve:{}", auth.user_id);
    guard_check(&state, &guard_key, &ip)?;
    let norm = normalize_code(&req.code);
    if norm.len() < 6 {
        return Err(AppError::bad_request("invalid pairing code"));
    }
    if req.encrypted_bundle.as_deref().is_some_and(|b| b.len() > 64 * 1024) {
        return Err(AppError::payload_too_large("encrypted_bundle exceeds 64 KiB"));
    }
    let code_hash = hash_token(&format!("pair:{norm}"));
    let now_s = now_secs();
    let uid = auth.user_id.clone();

    let res = state
        .db
        .run(move |conn| {
            let tx = conn.transaction()?;
            let row: Option<(String, String, String, i64)> = tx
                .query_row(
                    "SELECT id, requester_pubkey, status, expires_at
                     FROM device_pairings WHERE code_hash = ?1",
                    [&code_hash],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((id, pubkey, status, expires_at)) = row else {
                return Err(AppError::not_found("pairing code not found or expired"));
            };
            if expires_at <= now_s || status != "pending" {
                return Err(AppError::conflict("pairing session is no longer pending"));
            }
            let n = tx.execute(
                "UPDATE device_pairings
                 SET status = 'approved', user_id = ?1, encrypted_bundle = ?2
                 WHERE id = ?3 AND status = 'pending'",
                params![&uid, &req.encrypted_bundle, &id],
            )?;
            if n != 1 {
                return Err(AppError::conflict("pairing session was already approved"));
            }
            tx.commit()?;
            Ok(pubkey)
        })
        .await;
    guard_record(&state, &guard_key, &ip, &ctx, &res, |e| e.is(ErrorCode::NotFound).then_some("other")).await;
    let requester_pubkey = res?;

    Ok(Json(PairingStatusResponse {
        status: "approved".into(),
        requester_pubkey: Some(requester_pubkey),
        encrypted_bundle: None,
        tokens: None,
    }))
}

/// `GET /v1/auth/pair/{id}?code=...` — new device polls and atomically mints + claims
/// its device tokens once approved (zero plaintext tokens ever persisted in SQLite).
pub async fn poll_pairing(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(pairing_id): Path<String>,
    Query(q): Query<CodeQuery>,
) -> AppResult<Json<PairingStatusResponse>> {
    let ctx = EventCtx::from_request(&headers, &ip);
    let guard_key = format!("pair:poll:{pairing_id}");
    guard_check(&state, &guard_key, &ip)?;
    let code_hash = hash_token(&format!("pair:{}", normalize_code(&q.code)));
    let now_s = now_secs();
    let now_m = now_ms();
    let access_ttl = state.config.access_ttl_secs;
    let refresh_ttl = state.config.refresh_ttl_secs;

    let res = state
        .db
        .run(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            type PairingRow = (String, String, String, String, i64, Option<String>, Option<String>);
            let row: Option<PairingRow> = tx
                .query_row(
                    "SELECT status, requester_pubkey, device_name, platform, expires_at, user_id, encrypted_bundle
                     FROM device_pairings
                     WHERE id = ?1 AND code_hash = ?2",
                    params![&pairing_id, &code_hash],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
                )
                .optional()?;
            let Some((status, pubkey, device_name, platform, expires_at, uid, bundle)) = row else {
                return Err(AppError::not_found("pairing session not found"));
            };
            if expires_at <= now_s {
                tx.execute("DELETE FROM device_pairings WHERE id = ?1", [&pairing_id])?;
                tx.commit()?;
                return Err(AppError::not_found("pairing session expired"));
            }
            if status == "pending" {
                return Ok((
                    PairingStatusResponse {
                        status: "pending".into(),
                        requester_pubkey: Some(pubkey),
                        encrypted_bundle: None,
                        tokens: None,
                    },
                    None,
                ));
            }
            if status != "approved" {
                return Err(AppError::conflict("pairing session already claimed"));
            }
            let user_id = uid.ok_or_else(|| AppError::internal("approved pairing missing user_id"))?;
            let (email, suspended_at): (String, Option<i64>) =
                tx.query_row("SELECT email, suspended_at FROM users WHERE id = ?1", [&user_id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            if suspended_at.is_some() {
                tx.execute("DELETE FROM device_pairings WHERE id = ?1", [&pairing_id])?;
                tx.commit()?;
                return Err(AppError::forbidden("account has been suspended"));
            }
            // Mint device tokens directly at claim time; only token hashes are stored in `devices`.
            let dev_id = uuid::Uuid::new_v4().to_string();
            let access_token = generate_token("bpa");
            let refresh_token = generate_token("bpr");
            let access_expires_at = now_s + access_ttl;
            let refresh_expires_at = now_s + refresh_ttl;
            tx.execute(
                "INSERT INTO devices (
                    id, user_id, name, platform, access_token_hash, refresh_token_hash,
                    access_expires_at, refresh_expires_at, revoked_at, created_at, last_seen_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?9)",
                params![
                    &dev_id,
                    &user_id,
                    &device_name,
                    &platform,
                    hash_token(&access_token),
                    hash_token(&refresh_token),
                    access_expires_at,
                    refresh_expires_at,
                    now_m
                ],
            )?;
            tx.execute("DELETE FROM device_pairings WHERE id = ?1", [&pairing_id])?;
            tx.commit()?;

            let claimed_info = (user_id.clone(), dev_id.clone(), device_name.clone());
            Ok((
                PairingStatusResponse {
                    status: "approved".into(),
                    requester_pubkey: Some(pubkey),
                    encrypted_bundle: bundle,
                    tokens: Some(AuthTokensResponse {
                        user_id,
                        email,
                        device_id: dev_id,
                        device_name,
                        access_token,
                        refresh_token,
                        access_expires_at,
                        refresh_expires_at,
                    }),
                },
                Some(claimed_info),
            ))
        })
        .await;

    guard_record(&state, &guard_key, &ip, &ctx, &res, |e| e.is(ErrorCode::NotFound).then_some("other")).await;
    let (resp, claimed) = res?;
    if let Some((uid, dev_id, dev_name)) = claimed {
        let ev_ctx = ctx.device(Some(&dev_id), Some(&dev_name));
        security::record_event(&state, &uid, kind::LOGIN_NEW_DEVICE, ev_ctx).await;
    }
    Ok(Json(resp))
}
