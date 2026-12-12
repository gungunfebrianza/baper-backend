//! Error responses with protocol-2 codes that carry extra fields (`path_excluded`,
//! `offset_mismatch`), kept beside [`AppError`] so handlers can return either.

use crate::error::AppError;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

/// `{"error": message, "code": code, ...extra}` with a chosen status.
#[derive(Debug)]
pub struct CodedError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl CodedError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into(), extra: serde_json::Map::new() }
    }

    pub fn with(mut self, key: &str, value: impl Into<serde_json::Value>) -> Self {
        self.extra.insert(key.to_string(), value.into());
        self
    }

    /// 400 `path_excluded`: the path is in the set no client ever syncs.
    pub fn path_excluded(path: &str) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "path_excluded",
            format!("'{path}' is in a folder or file type that is never synced"),
        )
        .with("path", path)
    }

    /// 409 `offset_mismatch` carrying the server's current upload offset.
    pub fn offset_mismatch(current: i64) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "offset_mismatch",
            format!("upload offset mismatch; the server has {current} bytes"),
        )
        .with("offset", current)
    }
}

impl IntoResponse for CodedError {
    fn into_response(self) -> Response {
        let mut body = serde_json::Map::new();
        body.insert("error".into(), self.message.into());
        body.insert("code".into(), self.code.into());
        for (k, v) in self.extra {
            body.entry(k).or_insert(v);
        }
        (self.status, Json(serde_json::Value::Object(body))).into_response()
    }
}

/// Handler error: a regular [`AppError`] or a [`CodedError`].
#[derive(Debug)]
pub enum ApiError {
    App(AppError),
    Coded(CodedError),
}

impl From<AppError> for ApiError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl From<CodedError> for ApiError {
    fn from(e: CodedError) -> Self {
        Self::Coded(e)
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        Self::App(e.into())
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        Self::App(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::App(e) => e.into_response(),
            Self::Coded(e) => e.into_response(),
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
