//! The one error type of the server.
//!
//! Every failure becomes an [`AppError`]: a typed [`ErrorCode`] (the wire `code`), a message,
//! optional extra body fields, an optional `Retry-After`, and for server-side failures the
//! underlying cause. It renders as
//! `{"error": message, "code": code, "request_id": ..., "retry_after": ..., ...details}`.
//!
//! Internal errors never leak their message to clients (they read "internal server error");
//! the full cause chain is logged together with the request span (method, route, request id,
//! user) so a `request_id` from a user report finds the log line.

use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baper_sync_proto::ConflictDetail;
pub use baper_sync_proto::{ErrorCode, QuotaInfo};
use serde_json::{Map, Value};
use std::fmt;

/// Message clients see for [`ErrorCode::Internal`].
const INTERNAL_MESSAGE: &str = "internal server error";

/// A failed request or operation. Build one with the constructors (`AppError::not_found(..)`,
/// `AppError::new(ErrorCode::TotpRequired, ..)`) and refine it with the `with*` builders.
#[derive(Debug)]
pub struct AppError {
    code: ErrorCode,
    status: StatusCode,
    message: String,
    details: Map<String, Value>,
    retry_after: Option<u64>,
    source: Option<anyhow::Error>,
}

impl AppError {
    /// Error with `code`, its standard HTTP status and `message`.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let status = StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self { code, status, message: message.into(), details: Map::new(), retry_after: None, source: None }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::BadRequest, message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unauthorized, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Forbidden, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    /// 409 `conflict` with a plain message.
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Conflict, message)
    }

    /// 409 `conflict` of a sync commit, listing the files that have newer revisions.
    pub fn sync_conflict(conflicts: Vec<ConflictDetail>) -> Self {
        Self::new(ErrorCode::Conflict, "one or more files have newer revisions on the server")
            .with("conflicts", serde_json::to_value(conflicts).unwrap_or_default())
    }

    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PayloadTooLarge, message)
    }

    /// 507 `quota_exceeded` with a plain message.
    pub fn quota_exceeded(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::QuotaExceeded, message)
    }

    /// 507 `quota_exceeded` with the numbers a client needs to tell the user what to free.
    pub fn quota(q: QuotaInfo) -> Self {
        let available = q.available_bytes();
        Self::new(ErrorCode::QuotaExceeded, format!("{} storage quota of {} bytes exceeded", q.scope, q.quota_bytes))
            .with("scope", q.scope)
            .with("quota_bytes", q.quota_bytes)
            .with("used_bytes", q.used_bytes)
            .with("needed_bytes", q.needed_bytes)
            .with("available_bytes", available)
    }

    /// 429 `rate_limited` with an explicit `Retry-After` (seconds, at least 1).
    pub fn rate_limited(message: impl Into<String>, retry_after_secs: u64) -> Self {
        Self::new(ErrorCode::RateLimited, message).retry_after(retry_after_secs)
    }

    /// 429 `rate_limited` with a one-second `Retry-After`.
    pub fn too_many_requests() -> Self {
        Self::rate_limited("too many requests; retry shortly", 1)
    }

    /// 500 `internal` from anything printable (the text is logged, never sent).
    pub fn internal(e: impl fmt::Display) -> Self {
        Self::new(ErrorCode::Internal, e.to_string())
    }

    /// 500 `internal` described by `context`, keeping `source` as the cause.
    pub fn internal_source(context: impl Into<String>, source: impl Into<anyhow::Error>) -> Self {
        Self::internal(context.into()).with_source(source)
    }

    /// Add a field to the response body next to `error` and `code`.
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.details.insert(key.to_string(), value.into());
        self
    }

    /// Answer with `status` instead of the code's standard one.
    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }

    /// Send `Retry-After: secs` (min 1) and `retry_after` in the body.
    pub fn retry_after(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs.max(1));
        self
    }

    /// Keep `source` as the underlying cause (logged, never sent).
    pub fn with_source(mut self, source: impl Into<anyhow::Error>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// Describe what was being done when a server-side error happened
    /// (`"commit: insert revision: <cause>"`). Client errors (4xx) keep their message,
    /// which is shown to users.
    pub fn context(mut self, context: impl fmt::Display) -> Self {
        if self.status.is_server_error() {
            self.message = format!("{context}: {}", self.message);
        }
        self
    }

    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// Whether this error has `code`.
    pub fn is(&self, code: ErrorCode) -> bool {
        self.code == code
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn details(&self) -> &Map<String, Value> {
        &self.details
    }

    pub fn retry_after_secs(&self) -> Option<u64> {
        self.retry_after
    }

    /// The underlying cause, if any.
    pub fn cause(&self) -> Option<&anyhow::Error> {
        self.source.as_ref()
    }

    fn log(&self) {
        let cause = self.source.as_ref().map(|s| format!("{s:#}"));
        let cause = cause.as_deref().unwrap_or("");
        let status = self.status.as_u16();
        if self.code == ErrorCode::Internal || self.code == ErrorCode::Unknown {
            tracing::error!(code = %self.code, status, error = %self.message, cause, "request failed with internal error");
        } else if self.status.is_server_error() || self.source.is_some() {
            tracing::warn!(code = %self.code, status, error = %self.message, cause, "request failed");
        } else {
            tracing::debug!(code = %self.code, status, error = %self.message, "request rejected");
        }
    }
}

/// The message plus the cause chain (`"database error: UNIQUE constraint failed: ..."`).
impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if let Some(src) = &self.source {
            write!(f, ": {src:#}")?;
        }
        Ok(())
    }
}

/// `Display` already contains the cause chain, so `source()` stays `None` to keep reports
/// that walk the chain (e.g. `anyhow`'s `{:#}`) from printing it twice. Use
/// [`AppError::cause`] to inspect it.
impl std::error::Error for AppError {}

impl From<rusqlite::Error> for AppError {
    fn from(e: rusqlite::Error) -> Self {
        use rusqlite::ffi;
        let unique = matches!(
            &e,
            rusqlite::Error::SqliteFailure(f, _)
                if f.extended_code == ffi::SQLITE_CONSTRAINT_UNIQUE
                    || f.extended_code == ffi::SQLITE_CONSTRAINT_PRIMARYKEY
        );
        match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                crate::metrics::record_db_busy();
                Self::new(ErrorCode::DbBusy, "the database is busy; retry shortly").retry_after(1).with_source(e)
            }
            Some(rusqlite::ErrorCode::ConstraintViolation) if unique => {
                Self::conflict("the request conflicts with an existing record").with_source(e)
            }
            _ => Self::internal_source("database error", e),
        }
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        Self::internal_source("I/O error", e)
    }
}

impl From<tokio::task::JoinError> for AppError {
    fn from(e: tokio::task::JoinError) -> Self {
        let what = if e.is_panic() { "background task panicked" } else { "background task was cancelled" };
        Self::internal_source(what, e)
    }
}

impl From<serde_json::Error> for AppError {
    fn from(e: serde_json::Error) -> Self {
        Self::internal_source("JSON encoding error", e)
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        Self::internal_source("internal error", e)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        self.log();
        let mut body = Map::new();
        let message = if self.code == ErrorCode::Internal { INTERNAL_MESSAGE.to_string() } else { self.message };
        body.insert("error".into(), message.into());
        body.insert("code".into(), self.code.as_str().into());
        if let Some(secs) = self.retry_after {
            body.insert("retry_after".into(), secs.into());
        }
        if let Some(id) = crate::request_id::current() {
            body.insert("request_id".into(), id.into());
        }
        for (k, v) in self.details {
            body.entry(k).or_insert(v);
        }
        let mut resp = (self.status, Json(Value::Object(body))).into_response();
        if let Some(secs) = self.retry_after {
            resp.headers_mut().insert(RETRY_AFTER, HeaderValue::from(secs));
        }
        // Lets middleware (metrics, the JSON error normalizer) see the code.
        resp.extensions_mut().insert(self.code);
        resp
    }
}

pub type AppResult<T> = Result<T, AppError>;

/// `.context(..)` on any result whose error converts into [`AppError`].
pub trait ResultExt<T> {
    /// See [`AppError::context`].
    fn context(self, context: impl fmt::Display) -> AppResult<T>;
}

impl<T, E: Into<AppError>> ResultExt<T> for Result<T, E> {
    fn context(self, context: impl fmt::Display) -> AppResult<T> {
        self.map_err(|e| e.into().context(context))
    }
}

/// For best-effort steps whose failure must not fail the caller but must leave a trace
/// (instead of `let _ = ...`).
pub trait LogErr<T> {
    /// Log a failure at `warn` with `what` and turn the result into an `Option`.
    fn log_warn(self, what: &str) -> Option<T>;
    /// Log a failure at `error` with `what` and turn the result into an `Option`.
    fn log_error(self, what: &str) -> Option<T>;
}

impl<T, E: fmt::Display> LogErr<T> for Result<T, E> {
    fn log_warn(self, what: &str) -> Option<T> {
        self.map_err(|e| tracing::warn!(error = %e, "{what}")).ok()
    }

    fn log_error(self, what: &str) -> Option<T> {
        self.map_err(|e| tracing::error!(error = %e, "{what}")).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn body_json(r: Response) -> Value {
        serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    #[test]
    fn every_429_carries_retry_after() {
        let r = AppError::too_many_requests().into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[RETRY_AFTER], "1");

        let r = AppError::rate_limited("slow down", 0).into_response();
        assert_eq!(r.headers()[RETRY_AFTER], "1");

        let r = AppError::rate_limited("slow down", 42).into_response();
        assert_eq!(r.headers()[RETRY_AFTER], "42");

        let r = crate::rate_limit::login_locked_error(std::time::Duration::from_secs(7)).into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[RETRY_AFTER], "7");
    }

    #[tokio::test]
    async fn every_code_renders_its_status_and_wire_name() {
        for &code in ErrorCode::ALL {
            let r = AppError::new(code, "boom").into_response();
            assert_eq!(r.status().as_u16(), code.http_status(), "{code}");
            assert_eq!(r.extensions().get::<ErrorCode>(), Some(&code));
            let retry = r.headers().contains_key(RETRY_AFTER);
            let v = body_json(r).await;
            assert_eq!(v["code"], code.as_str());
            let body: baper_sync_proto::ErrorBody = serde_json::from_value(v.clone()).unwrap();
            assert_eq!(body.error_code(), code);
            assert_eq!(v.get("retry_after").is_some(), retry, "{code}");
        }
    }

    #[tokio::test]
    async fn internal_errors_hide_their_message_and_keep_the_cause() {
        let e = AppError::internal_source("loading vault", std::io::Error::other("disk on fire"));
        assert_eq!(e.to_string(), "loading vault: disk on fire");
        assert!(e.cause().is_some());
        let v = body_json(e.into_response()).await;
        assert_eq!(v["error"], INTERNAL_MESSAGE);
        assert_eq!(v["code"], "internal");
        assert!(!v.to_string().contains("disk on fire"));
    }

    #[tokio::test]
    async fn details_are_merged_but_cannot_override_error_or_code() {
        let e = AppError::new(ErrorCode::OffsetMismatch, "mismatch").with("offset", 5).with("code", "hijack");
        let v = body_json(e.into_response()).await;
        assert_eq!(v["code"], "offset_mismatch");
        assert_eq!(v["offset"], 5);
    }

    #[test]
    fn context_only_prefixes_server_errors() {
        let e = AppError::internal("boom").context("commit");
        assert_eq!(e.message(), "commit: boom");
        let e = AppError::bad_request("bad path").context("commit");
        assert_eq!(e.message(), "bad path");
        let r: AppResult<()> = Err(std::io::Error::other("x")).context("writing blob");
        assert_eq!(r.unwrap_err().message(), "writing blob: I/O error");
    }

    #[test]
    fn sqlite_errors_are_classified() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE t (k TEXT PRIMARY KEY, v TEXT UNIQUE)").unwrap();
        c.execute("INSERT INTO t VALUES ('a', 'x')", []).unwrap();
        let e: AppError = c.execute("INSERT INTO t VALUES ('a', 'y')", []).unwrap_err().into();
        assert!(e.is(ErrorCode::Conflict), "{e}");
        let e: AppError = c.execute("INSERT INTO t VALUES ('b', 'x')", []).unwrap_err().into();
        assert!(e.is(ErrorCode::Conflict), "{e}");
        let e: AppError = c.execute("INSERT INTO nope VALUES (1)", []).unwrap_err().into();
        assert!(e.is(ErrorCode::Internal), "{e}");
        assert!(e.to_string().contains("no such table"), "{e}");

        let busy = rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), None);
        let e: AppError = busy.into();
        assert!(e.is(ErrorCode::DbBusy));
        assert_eq!(e.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(e.retry_after_secs(), Some(1));
    }
}
