//! HTTP-level error handling shared by every route:
//!
//! - [`json_errors_middleware`]: any error response that is not already a JSON error body
//!   (axum extractor rejections such as malformed JSON or a missing `Content-Type`, the
//!   request-body limit, a WebSocket upgrade rejection, the default 405) is rewritten into the
//!   standard `{"error", "code", "request_id"}` body, keeping its status and headers.
//! - [`handle_panic`]: a handler panic answers a JSON 500 instead of dropping the connection.
//! - [`not_found_fallback`]: unknown routes answer JSON 404.

use crate::error::{AppError, ErrorCode};
use axum::body::{Body, HttpBody};
use axum::extract::{MatchedPath, State};
use axum::http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, VARY};
use axum::http::{HeaderValue, Method, Request, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::any::Any;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

/// Largest plain-text error body read to reuse as the message.
const MAX_TEXT_BODY: usize = 16 * 1024;

/// Handler panics caught since start (`baper_http_panics_total`).
pub static PANICS: AtomicU64 = AtomicU64::new(0);

fn is_json(resp: &Response) -> bool {
    resp.headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.trim_start().to_ascii_lowercase().starts_with("application/json"))
}

/// Code for a bare error status; `None` leaves the response alone (e.g. 416 on blob ranges).
fn code_for(status: StatusCode, text: &str) -> Option<ErrorCode> {
    Some(match status.as_u16() {
        400 if text.contains("JSON") => ErrorCode::InvalidBody,
        400 => ErrorCode::BadRequest,
        401 => ErrorCode::Unauthorized,
        403 => ErrorCode::Forbidden,
        404 => ErrorCode::NotFound,
        405 => ErrorCode::MethodNotAllowed,
        409 => ErrorCode::Conflict,
        413 => ErrorCode::PayloadTooLarge,
        415 => ErrorCode::UnsupportedMediaType,
        422 => ErrorCode::InvalidBody,
        429 => ErrorCode::RateLimited,
        500 => ErrorCode::Internal,
        504 => ErrorCode::RequestTimeout,
        502..=503 => ErrorCode::ServiceUnavailable,
        _ => return None,
    })
}

pub async fn json_errors_middleware(req: Request<Body>, next: Next) -> Response {
    let head = req.method() == Method::HEAD;
    let resp = next.run(req).await;
    let status = resp.status();
    if head
        || !(status.is_client_error() || status.is_server_error())
        || resp.extensions().get::<ErrorCode>().is_some()
        || is_json(&resp)
    {
        return resp;
    }
    let (parts, body) = resp.into_parts();
    let text = axum::body::to_bytes(body, MAX_TEXT_BODY)
        .await
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .unwrap_or_default();
    let Some(code) = code_for(status, &text) else {
        return Response::from_parts(parts, Body::from(text));
    };
    let message =
        if text.is_empty() { status.canonical_reason().unwrap_or("error").to_ascii_lowercase() } else { text };
    let mut out = AppError::new(code, message).with_status(status).into_response();
    // Keep headers such as `Allow` (405) or `Retry-After`, but not the old body's framing.
    for (name, value) in parts.headers.iter() {
        if name != CONTENT_TYPE && name != CONTENT_LENGTH && !out.headers().contains_key(name) {
            out.headers_mut().insert(name.clone(), value.clone());
        }
    }
    out
}

/// `CatchPanicLayer` handler: log the payload and answer the standard internal error.
pub fn handle_panic(payload: Box<dyn Any + Send + 'static>) -> Response {
    PANICS.fetch_add(1, Ordering::Relaxed);
    let detail = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("non-string panic payload");
    AppError::internal(format!("handler panicked: {detail}")).into_response()
}

/// Router fallback: JSON 404 for unknown routes.
pub async fn not_found_fallback(uri: Uri) -> AppError {
    AppError::not_found(format!("no route for {}", uri.path()))
}

/// Route-level middleware that records Axum's [`MatchedPath`] template onto the active
/// `request` tracing span (outer `.layer` runs before routing so `MatchedPath` is not yet set there).
pub async fn record_matched_route(req: Request<Body>, next: Next) -> Response {
    if let Some(matched) = req.extensions().get::<MatchedPath>() {
        tracing::Span::current().record("route", matched.as_str());
    }
    next.run(req).await
}

/// Per-request timeout for JSON API routes; answers 504 `request_timeout` with `Retry-After: 1`.
pub async fn timeout_middleware(State(limit): State<Duration>, req: Request<Body>, next: Next) -> Response {
    match tokio::time::timeout(limit, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => {
            AppError::new(ErrorCode::RequestTimeout, "request timed out; retry shortly").retry_after(1).into_response()
        }
    }
}

/// Compress JSON API responses (1 KiB..=16 MiB) with zstd when the client sends
/// `Accept-Encoding: zstd`. Checks `size_hint()` up front so huge/unbounded streams are
/// passed through untouched without ever truncating a response body.
pub async fn zstd_response_middleware(req: Request<Body>, next: Next) -> Response {
    const MAX_COMPRESS_BYTES: usize = 16 * 1024 * 1024;
    let accepts_zstd = req
        .headers()
        .get(ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|p| p.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("zstd")));
    let is_head = req.method() == Method::HEAD;
    let resp = next.run(req).await;
    if !accepts_zstd || is_head || resp.headers().contains_key(CONTENT_ENCODING) || !is_json(&resp) {
        return resp;
    }
    // Only buffer responses whose exact/upper size is known and within our ceiling.
    match resp.body().size_hint().upper() {
        Some(len) if len >= 1024 && (len as usize) <= MAX_COMPRESS_BYTES => {}
        _ => return resp,
    }
    let (mut parts, body) = resp.into_parts();
    let bytes = match axum::body::to_bytes(body, MAX_COMPRESS_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return AppError::internal_source("failed to buffer JSON response for compression", e).into_response();
        }
    };
    if bytes.len() < 1024 {
        return Response::from_parts(parts, Body::from(bytes));
    }
    let raw = bytes.clone();
    let compressed = tokio::task::spawn_blocking(move || zstd::bulk::compress(&raw, 3)).await;
    match compressed {
        Ok(Ok(z)) if z.len() < bytes.len() => {
            parts.headers.insert(CONTENT_ENCODING, HeaderValue::from_static("zstd"));
            parts.headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
            parts.headers.insert(CONTENT_LENGTH, HeaderValue::from(z.len()));
            Response::from_parts(parts, Body::from(z))
        }
        _ => Response::from_parts(parts, Body::from(bytes)),
    }
}

/// Shed excess in-flight requests with 503 `service_unavailable` instead of queuing unboundedly.
pub async fn concurrency_limit_middleware(
    State(sem): State<Arc<Semaphore>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let Ok(_permit) = sem.try_acquire_owned() else {
        return AppError::new(ErrorCode::ServiceUnavailable, "server busy; retry shortly")
            .retry_after(1)
            .into_response();
    };
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_map_to_codes() {
        assert_eq!(
            code_for(StatusCode::BAD_REQUEST, "Failed to parse the request body as JSON"),
            Some(ErrorCode::InvalidBody)
        );
        assert_eq!(code_for(StatusCode::BAD_REQUEST, "Invalid URL"), Some(ErrorCode::BadRequest));
        assert_eq!(code_for(StatusCode::UNPROCESSABLE_ENTITY, ""), Some(ErrorCode::InvalidBody));
        assert_eq!(code_for(StatusCode::UNSUPPORTED_MEDIA_TYPE, ""), Some(ErrorCode::UnsupportedMediaType));
        assert_eq!(code_for(StatusCode::RANGE_NOT_SATISFIABLE, ""), None);
    }

    #[test]
    fn panic_payloads_become_internal_errors() {
        let before = PANICS.load(Ordering::Relaxed);
        let r = handle_panic(Box::new("boom"));
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(r.extensions().get::<ErrorCode>(), Some(&ErrorCode::Internal));
        assert!(PANICS.load(Ordering::Relaxed) > before);
    }
}
