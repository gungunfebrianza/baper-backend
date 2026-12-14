use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baper_sync_proto::{ConflictDetail, ConflictResponse, ErrorBody};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    NotFound(String),
    #[error("sync conflict")]
    Conflict(Vec<ConflictDetail>),
    #[error("{0}")]
    SimpleConflict(String),
    #[error("{0}")]
    PayloadTooLarge(String),
    #[error("{0}")]
    QuotaExceeded(String),
    /// 507 `quota_exceeded` with the numbers a client needs to tell the user what to free.
    #[error("{} storage quota of {} bytes exceeded", .0.scope, .0.quota_bytes)]
    QuotaDetail(QuotaInfo),
    #[error("rate limit exceeded")]
    TooManyRequests,
    /// 429 with an explicit `Retry-After` (seconds, at least 1).
    #[error("{message}")]
    RateLimited { message: String, retry_after_secs: u64 },
    /// Any status with a specific machine-readable `code` (e.g. `totp_required`,
    /// `login_locked`). With `retry_after_secs` the body gains `retry_after` and the
    /// response a `Retry-After` header.
    #[error("{message}")]
    Coded { status: StatusCode, code: &'static str, message: String, retry_after_secs: Option<u64> },
    #[error("internal server error: {0}")]
    Internal(String),
}

impl AppError {
    pub fn internal(e: impl std::fmt::Display) -> Self {
        Self::Internal(e.to_string())
    }

    pub fn coded(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self::Coded { status, code, message: message.into(), retry_after_secs: None }
    }

    /// Machine-readable code of a [`AppError::Coded`] error.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Coded { code, .. } => Some(code),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for AppError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Internal(e.to_string())
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        Self::Internal(e.to_string())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            Self::BadRequest(msg) => {
                (StatusCode::BAD_REQUEST, Json(ErrorBody { error: msg, code: "bad_request".into() })).into_response()
            }
            Self::Unauthorized(msg) => {
                (StatusCode::UNAUTHORIZED, Json(ErrorBody { error: msg, code: "unauthorized".into() })).into_response()
            }
            Self::Forbidden(msg) => {
                (StatusCode::FORBIDDEN, Json(ErrorBody { error: msg, code: "forbidden".into() })).into_response()
            }
            Self::NotFound(msg) => {
                (StatusCode::NOT_FOUND, Json(ErrorBody { error: msg, code: "not_found".into() })).into_response()
            }
            Self::Conflict(conflicts) => (
                StatusCode::CONFLICT,
                Json(ConflictResponse {
                    error: "one or more files have newer revisions on the server".into(),
                    code: "conflict".into(),
                    conflicts,
                }),
            )
                .into_response(),
            Self::SimpleConflict(msg) => {
                (StatusCode::CONFLICT, Json(ErrorBody { error: msg, code: "conflict".into() })).into_response()
            }
            Self::PayloadTooLarge(msg) => {
                (StatusCode::PAYLOAD_TOO_LARGE, Json(ErrorBody { error: msg, code: "payload_too_large".into() }))
                    .into_response()
            }
            Self::QuotaDetail(q) => {
                let body = serde_json::json!({
                    "error": format!("{} storage quota of {} bytes exceeded", q.scope, q.quota_bytes),
                    "code": "quota_exceeded",
                    "scope": q.scope,
                    "quota_bytes": q.quota_bytes,
                    "used_bytes": q.used_bytes,
                    "needed_bytes": q.needed_bytes,
                    "available_bytes": q.available_bytes(),
                });
                (StatusCode::INSUFFICIENT_STORAGE, Json(body)).into_response()
            }
            Self::QuotaExceeded(msg) => {
                (StatusCode::INSUFFICIENT_STORAGE, Json(ErrorBody { error: msg, code: "quota_exceeded".into() }))
                    .into_response()
            }
            Self::TooManyRequests => rate_limited_response("too many requests; retry shortly".into(), 1),
            Self::RateLimited { message, retry_after_secs } => rate_limited_response(message, retry_after_secs),
            Self::Coded { status, code, message, retry_after_secs } => {
                let mut body = serde_json::json!({ "error": message, "code": code });
                if let Some(secs) = retry_after_secs {
                    body["retry_after"] = secs.max(1).into();
                }
                let mut resp = (status, Json(body)).into_response();
                if let Some(secs) = retry_after_secs {
                    resp.headers_mut().insert(RETRY_AFTER, HeaderValue::from(secs.max(1)));
                }
                resp
            }
            Self::Internal(msg) => {
                tracing::error!(error = %msg, "request failed with internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorBody { error: "internal server error".into(), code: "internal".into() }),
                )
                    .into_response()
            }
        }
    }
}

/// Every 429 carries `Retry-After: <seconds>` (min 1) so clients can back off precisely.
fn rate_limited_response(message: String, retry_after_secs: u64) -> Response {
    let mut resp = (StatusCode::TOO_MANY_REQUESTS, Json(ErrorBody { error: message, code: "rate_limited".into() }))
        .into_response();
    resp.headers_mut().insert(RETRY_AFTER, HeaderValue::from(retry_after_secs.max(1)));
    resp
}

pub type AppResult<T> = Result<T, AppError>;

pub use baper_sync_proto::QuotaInfo;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_429_carries_retry_after() {
        let r = AppError::TooManyRequests.into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[RETRY_AFTER], "1");

        let r = AppError::RateLimited { message: "slow down".into(), retry_after_secs: 0 }.into_response();
        assert_eq!(r.headers()[RETRY_AFTER], "1");

        let r = AppError::RateLimited { message: "slow down".into(), retry_after_secs: 42 }.into_response();
        assert_eq!(r.headers()[RETRY_AFTER], "42");

        let r = crate::rate_limit::login_locked_error(std::time::Duration::from_secs(7)).into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[RETRY_AFTER], "7");
    }
}
