//! Per-request correlation ids.
//!
//! [`request_id_middleware`] takes a well-formed `X-Request-Id` from the client or proxy
//! (or generates one), stores it in the request extensions (for the trace span), echoes it on
//! the response, and keeps it in a task-local so [`AppError`](crate::error::AppError)
//! responses can repeat it as `request_id` in the body.

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Request};
use axum::middleware::Next;
use axum::response::Response;
use std::sync::Arc;

pub use baper_sync_proto::REQUEST_ID_HEADER;

/// Longest client-supplied id that is reused; longer or odd ones are replaced.
const MAX_ID_LEN: usize = 64;

/// The id of the request being handled (request extension and task-local).
#[derive(Debug, Clone)]
pub struct RequestId(pub Arc<str>);

impl RequestId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

tokio::task_local! {
    static CURRENT: RequestId;
}

/// Id of the request the current task is handling, if any.
pub fn current() -> Option<String> {
    CURRENT.try_with(|id| id.0.to_string()).ok()
}

/// Run `fut` as part of request `id` (used by the middleware and by tests).
pub async fn scope<F: std::future::Future>(id: RequestId, fut: F) -> F::Output {
    CURRENT.scope(id, fut).await
}

/// Short tokens of `[A-Za-z0-9._-]` only, so a client cannot inject text into the logs.
fn acceptable(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_LEN && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn generate() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

pub async fn request_id_middleware(mut req: Request<Body>, next: Next) -> Response {
    let header = HeaderName::from_static(REQUEST_ID_HEADER);
    let id = req
        .headers()
        .get(&header)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| acceptable(s))
        .map(str::to_string)
        .unwrap_or_else(generate);
    let rid = RequestId(Arc::from(id.as_str()));
    req.extensions_mut().insert(rid.clone());
    let mut resp = scope(rid, next.run(req)).await;
    if let Ok(v) = HeaderValue::from_str(&id) {
        resp.headers_mut().insert(header, v);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_short_plain_ids_are_reused() {
        assert!(acceptable("abc-123_X.y"));
        assert!(!acceptable(""));
        assert!(!acceptable("has space"));
        assert!(!acceptable("line\nbreak"));
        assert!(!acceptable(&"a".repeat(65)));
        assert_eq!(generate().len(), 32);
    }

    #[tokio::test]
    async fn current_is_set_only_inside_the_scope() {
        assert_eq!(current(), None);
        let got = scope(RequestId(Arc::from("r1")), async { current() }).await;
        assert_eq!(got.as_deref(), Some("r1"));
    }
}
