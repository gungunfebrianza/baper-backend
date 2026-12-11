use axum::http::StatusCode;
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
    #[error("rate limit exceeded")]
    TooManyRequests,
    #[error("internal server error: {0}")]
    Internal(String),
}

impl AppError {
    pub fn internal(e: impl std::fmt::Display) -> Self {
        Self::Internal(e.to_string())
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
            Self::QuotaExceeded(msg) => {
                (StatusCode::INSUFFICIENT_STORAGE, Json(ErrorBody { error: msg, code: "quota_exceeded".into() }))
                    .into_response()
            }
            Self::TooManyRequests => (
                StatusCode::TOO_MANY_REQUESTS,
                Json(ErrorBody { error: "too many requests; retry shortly".into(), code: "rate_limited".into() }),
            )
                .into_response(),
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

pub type AppResult<T> = Result<T, AppError>;
