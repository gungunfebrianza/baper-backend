use crate::auth::{authenticate_access_token, AuthContext};
use crate::db::{now_secs, Db};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::state::AppState;
use crate::ws_hub::HubMessage;
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use axum::extract::{Query, State, WebSocketUpgrade};
use axum::http::header::AUTHORIZATION;
use axum::http::HeaderMap;
use axum::response::Response;
use baper_sync_proto::{VaultSeq, WsEvent, WS_CLOSE_SESSION_REVOKED, WS_CLOSE_TOKEN_EXPIRED};
use rusqlite::OptionalExtension;
use serde::Deserialize;
use std::time::{Duration, Instant};
use tokio::sync::broadcast::error::RecvError;

/// Server → client ping interval; also how often the session is re-checked.
const PING_EVERY: Duration = Duration::from_secs(30);
/// Close a connection that sent nothing (not even a pong) for this long: a half-open TCP
/// connection (sleeping laptop, NAT drop) would otherwise live forever.
const IDLE_TIMEOUT: Duration = Duration::from_secs(75);
/// A peer that does not drain its socket within this time is dropped instead of
/// blocking its task (and its subscription) forever.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Deserialize)]
pub struct WsQuery {
    pub token: Option<String>,
}

/// `GET /v1/ws` — real-time vault & profile change notifications.
/// Accepts `Authorization: Bearer <token>` or `?token=<token>`.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<WsQuery>,
) -> AppResult<Response> {
    let bearer = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| q.token.map(|t| t.trim().to_string()).filter(|s| !s.is_empty()))
        .ok_or_else(|| AppError::unauthorized("missing WebSocket access token"))?;

    let auth = authenticate_access_token(&state.db, &bearer).await?;
    auth.require_device_session()?;
    let max_per_user = state.config.max_ws_per_user;
    if max_per_user > 0 && state.ws.active_subscribers(&auth.user_id) >= max_per_user {
        return Err(AppError::rate_limited("too many open WebSocket connections for this account", 5));
    }
    let max_total = state.config.max_ws_total;
    if max_total > 0 && state.ws.total_subscribers() >= max_total {
        return Err(AppError::new(ErrorCode::ServiceUnavailable, "WebSocket connection limit reached; retry shortly")
            .retry_after(5));
    }
    Ok(ws.on_upgrade(move |socket| handle_socket(socket, state, auth)))
}

/// Current `seq` of every non-archived vault the user owns or is a member of.
pub(crate) async fn vault_seqs(db: &Db, user_id: &str) -> AppResult<Vec<VaultSeq>> {
    let uid = user_id.to_string();
    db.run_read(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT v.id, v.latest_seq FROM vaults v
             LEFT JOIN vault_members m ON m.vault_id = v.id AND m.user_id = ?1
             WHERE (v.user_id = ?1 OR m.user_id = ?1) AND v.archived = 0
             ORDER BY v.id",
        )?;
        let rows = stmt
            .query_map([&uid], |r| Ok(VaultSeq { vault_id: r.get(0)?, seq: r.get(1)? }))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await
}

#[derive(Debug, PartialEq, Eq)]
enum Session {
    Active,
    Revoked,
    Expired,
}

/// Re-check the device behind a socket: revocation (also by the CLI), account suspension,
/// and access-token expiry end the connection.
async fn session_state(db: &Db, device_id: &str) -> AppResult<Session> {
    let id = device_id.to_string();
    db.run_read(move |conn| {
        let row: Option<(Option<i64>, i64, Option<i64>)> = conn
            .query_row(
                "SELECT d.revoked_at, d.access_expires_at, u.suspended_at
                 FROM devices d JOIN users u ON u.id = d.user_id
                 WHERE d.id = ?1",
                [&id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(match row {
            None | Some((Some(_), _, _)) | Some((_, _, Some(_))) => Session::Revoked,
            Some((None, exp, None)) if exp <= now_secs() => Session::Expired,
            Some(_) => Session::Active,
        })
    })
    .await
}

async fn send(socket: &mut WebSocket, msg: Message) -> bool {
    matches!(tokio::time::timeout(SEND_TIMEOUT, socket.send(msg)).await, Ok(Ok(())))
}

/// Standard WebSocket close code (1011 = unexpected server condition); tells clients to
/// reconnect and perform a full sync rather than acting on incomplete state.
const WS_CLOSE_INTERNAL_ERROR: u16 = 1011;

async fn send_event(socket: &mut WebSocket, ev: &WsEvent) -> bool {
    match serde_json::to_string(ev) {
        Ok(json) => send(socket, Message::Text(json.into())).await,
        Err(e) => {
            tracing::error!(error = %e, "failed to serialize ws event");
            true
        }
    }
}

async fn close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let _ = send(socket, Message::Close(Some(CloseFrame { code, reason: reason.into() }))).await;
}

async fn handle_socket(mut socket: WebSocket, state: AppState, auth: AuthContext) {
    let AuthContext { user_id, email, device_id, device_name, .. } = auth;
    // Subscribe before reading seqs so no change between the two is missed.
    let mut sub = state.ws.subscribe(&user_id);
    tracing::debug!(%user_id, %device_id, "ws client connected");

    match vault_seqs(&state.db, &user_id).await {
        Ok(vaults) => {
            if !send_event(&mut socket, &WsEvent::Hello { vaults, server_time: crate::db::now_ms() }).await {
                return;
            }
        }
        Err(e) => {
            tracing::warn!(%user_id, %device_id, error = %e, "ws failed to load initial vault seqs; closing for retry");
            close(&mut socket, WS_CLOSE_INTERNAL_ERROR, "vault_seqs_unavailable").await;
            return;
        }
    }

    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_EVERY, PING_EVERY);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_seen = Instant::now();

    loop {
        tokio::select! {
            recv = sub.recv() => {
                match recv {
                    Ok(HubMessage::Event(ev)) => {
                        if !send_event(&mut socket, &ev).await {
                            break;
                        }
                    }
                    Ok(HubMessage::Disconnect { device_id: target, code, reason }) => {
                        if target.as_deref().is_none_or(|d| d == device_id) {
                            close(&mut socket, code, reason).await;
                            break;
                        }
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        crate::metrics::record_ws_lagged();
                        tracing::warn!(%user_id, %device_id, skipped, "ws client lagged; asking it to resync");
                        match vault_seqs(&state.db, &user_id).await {
                            Ok(vaults) => {
                                let ev = WsEvent::Resync { reason: format!("{skipped} events dropped"), vaults };
                                if !send_event(&mut socket, &ev).await {
                                    break;
                                }
                            }
                            Err(e) => {
                                // Never send an empty vault list on DB error: clients could skip resyncing.
                                tracing::warn!(%user_id, %device_id, error = %e, "ws failed to load vault seqs for resync; closing for retry");
                                close(&mut socket, WS_CLOSE_INTERNAL_ERROR, "resync_unavailable").await;
                                break;
                            }
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            _ = ping.tick() => {
                if last_seen.elapsed() > IDLE_TIMEOUT {
                    tracing::debug!(%user_id, %device_id, "ws client idle; closing");
                    break;
                }
                match session_state(&state.db, &device_id).await {
                    Ok(Session::Revoked) => {
                        close(&mut socket, WS_CLOSE_SESSION_REVOKED, "session_revoked").await;
                        break;
                    }
                    Ok(Session::Expired) => {
                        close(&mut socket, WS_CLOSE_TOKEN_EXPIRED, "token_expired").await;
                        break;
                    }
                    Ok(Session::Active) => {}
                    Err(e) => {
                        tracing::warn!(%user_id, %device_id, error = %e, "ws failed to re-check session state");
                    }
                }
                if !send(&mut socket, Message::Ping(Default::default())).await {
                    break;
                }
            }
            incoming = socket.recv() => {
                last_seen = Instant::now();
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if !send(&mut socket, Message::Pong(payload)).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(txt))) if txt.trim() == "ping" => {
                        if !send_event(&mut socket, &WsEvent::Pong).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(txt))) if txt.trim().starts_with('{') => {
                        handle_client_json(&state, &user_id, &email, &device_id, &device_name, &txt).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
    tracing::debug!(%user_id, %device_id, "ws client disconnected");
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientWsMessage {
    /// Ephemeral collaborative presence heartbeat (`ws_presence`, zero DB writes).
    Presence {
        vault_id: String,
        doc_path: String,
        #[serde(default)]
        editing: bool,
    },
    /// Piggybacked device sync progress (`seq` synced so far).
    SyncState { vault_id: String, seq: i64 },
}

async fn handle_client_json(
    state: &AppState,
    user_id: &str,
    email: &str,
    device_id: &str,
    device_name: &str,
    txt: &str,
) {
    let Ok(msg) = serde_json::from_str::<ClientWsMessage>(txt) else {
        return;
    };
    match msg {
        ClientWsMessage::Presence { vault_id, doc_path, editing } => {
            let uid = user_id.to_string();
            let vid = vault_id.clone();
            let members = state
                .db
                .run_read(move |conn| {
                    crate::auth::verify_vault_role(conn, &vid, &uid, baper_sync_proto::VaultRole::Viewer)?;
                    crate::auth::vault_member_user_ids(conn, &vid)
                })
                .await;
            if let Ok(members) = members {
                let ev = WsEvent::PresenceUpdated {
                    vault_id,
                    user_id: user_id.to_string(),
                    email: email.to_string(),
                    device_id: device_id.to_string(),
                    device_name: device_name.to_string(),
                    doc_path: doc_path.chars().take(512).collect(),
                    editing,
                    ts: crate::db::now_ms(),
                };
                for m in members {
                    state.ws.publish(&m, ev.clone());
                }
            }
        }
        ClientWsMessage::SyncState { vault_id, seq } => {
            let uid = user_id.to_string();
            let did = device_id.to_string();
            let vid = vault_id;
            let _ = state
                .db
                .run(move |conn| {
                    crate::auth::verify_vault_role(conn, &vid, &uid, baper_sync_proto::VaultRole::Viewer)?;
                    let raw: Option<String> = conn
                        .query_row("SELECT synced_seqs_json FROM devices WHERE id = ?1", [&did], |r| r.get(0))
                        .optional()?
                        .flatten();
                    let mut map: std::collections::BTreeMap<String, i64> =
                        raw.as_deref().and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
                    map.insert(vid, seq.max(0));
                    let json = serde_json::to_string(&map)?;
                    conn.execute(
                        "UPDATE devices SET synced_seqs_json = ?1 WHERE id = ?2",
                        rusqlite::params![json, &did],
                    )?;
                    Ok(())
                })
                .await;
        }
    }
}
