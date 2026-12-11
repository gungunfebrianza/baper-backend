use crate::auth::authenticate_access_token;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Query, State, WebSocketUpgrade};
use axum::http::header::AUTHORIZATION;
use axum::http::HeaderMap;
use axum::response::Response;
use baper_sync_proto::WsEvent;
use serde::Deserialize;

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
        .ok_or_else(|| AppError::Unauthorized("missing WebSocket access token".into()))?;

    let auth = authenticate_access_token(&state.db, &bearer).await?;
    let hub = state.ws.clone();
    Ok(ws.on_upgrade(move |socket| handle_socket(socket, hub, auth.user_id, auth.device_id)))
}

async fn handle_socket(mut socket: WebSocket, hub: crate::ws_hub::WsHub, user_id: String, device_id: String) {
    let mut rx = hub.subscribe(&user_id);
    tracing::debug!(%user_id, %device_id, "ws client connected");

    loop {
        tokio::select! {
            recv = rx.recv() => {
                match recv {
                    Ok(ev) => {
                        if let Ok(json) = serde_json::to_string(&ev) {
                            if socket.send(Message::Text(json.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(%user_id, %device_id, skipped, "ws client lagged");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(txt))) if txt.trim() == "ping" => {
                        if let Ok(json) = serde_json::to_string(&WsEvent::Pong) {
                            if socket.send(Message::Text(json.into())).await.is_err() {
                                break;
                            }
                        }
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
