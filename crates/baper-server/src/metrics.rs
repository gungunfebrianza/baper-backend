//! Minimal Prometheus text exposition (`GET /metrics`) without extra dependencies.
//!
//! Disabled unless `BAPER_METRICS_TOKEN` / `metrics_token` is set; requests must carry
//! `Authorization: Bearer <token>`.

use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::body::{Body, HttpBody};
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

const METHODS: [&str; 8] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "OTHER"];
const CLASSES: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];

/// Process-wide counters. Cheap atomics; shared through `AppState`.
pub struct Metrics {
    requests: [[AtomicU64; 5]; 8],
    rate_limited: AtomicU64,
    login_failures: AtomicU64,
    login_lockouts: AtomicU64,
    login_blocked: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    started: Instant,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            requests: Default::default(),
            rate_limited: AtomicU64::new(0),
            login_failures: AtomicU64::new(0),
            login_lockouts: AtomicU64::new(0),
            login_blocked: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            started: Instant::now(),
        }
    }
}

fn method_idx(m: &Method) -> usize {
    METHODS.iter().position(|s| *s == m.as_str()).unwrap_or(METHODS.len() - 1)
}

impl Metrics {
    pub fn record_request(&self, method: &Method, status: StatusCode, bytes_in: u64, bytes_out: u64) {
        let class = (status.as_u16() / 100).clamp(1, 5) as usize - 1;
        self.requests[method_idx(method)][class].fetch_add(1, Ordering::Relaxed);
        if status == StatusCode::TOO_MANY_REQUESTS {
            self.rate_limited.fetch_add(1, Ordering::Relaxed);
        }
        self.bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
        self.bytes_out.fetch_add(bytes_out, Ordering::Relaxed);
    }

    pub fn login_failure(&self, new_lockouts: u32) {
        self.login_failures.fetch_add(1, Ordering::Relaxed);
        self.login_lockouts.fetch_add(u64::from(new_lockouts), Ordering::Relaxed);
    }

    pub fn login_blocked(&self) {
        self.login_blocked.fetch_add(1, Ordering::Relaxed);
    }

    /// Render the Prometheus text format (version 0.0.4).
    pub fn render(&self, ws_connections: usize) -> String {
        let mut out = String::with_capacity(4096);
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);

        out.push_str("# HELP baper_http_requests_total HTTP requests by method and status class.\n");
        out.push_str("# TYPE baper_http_requests_total counter\n");
        for (mi, m) in METHODS.iter().enumerate() {
            for (ci, c) in CLASSES.iter().enumerate() {
                let v = load(&self.requests[mi][ci]);
                if v > 0 {
                    let _ = writeln!(out, "baper_http_requests_total{{method=\"{m}\",status=\"{c}\"}} {v}");
                }
            }
        }
        let counters: [(&str, &str, &AtomicU64); 6] = [
            ("baper_http_rate_limited_total", "Responses with status 429.", &self.rate_limited),
            ("baper_http_request_bytes_total", "Request body bytes (from Content-Length).", &self.bytes_in),
            ("baper_http_response_bytes_total", "Response body bytes (when the size is known).", &self.bytes_out),
            ("baper_login_failures_total", "Failed sign-in / invite / password-check attempts.", &self.login_failures),
            ("baper_login_lockouts_total", "Sign-in lockouts started.", &self.login_lockouts),
            ("baper_login_blocked_total", "Sign-in attempts rejected while locked out.", &self.login_blocked),
        ];
        for (name, help, v) in counters {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} counter\n{name} {}", load(v));
        }
        let _ = writeln!(
            out,
            "# HELP baper_ws_connections Open WebSocket connections.\n# TYPE baper_ws_connections gauge\nbaper_ws_connections {ws_connections}"
        );
        let _ = writeln!(
            out,
            "# HELP baper_uptime_seconds Seconds since the server started.\n# TYPE baper_uptime_seconds gauge\nbaper_uptime_seconds {}",
            self.started.elapsed().as_secs()
        );
        let _ = writeln!(
            out,
            "# HELP baper_build_info Build information.\n# TYPE baper_build_info gauge\nbaper_build_info{{version=\"{}\",allocator=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION"),
            if cfg!(feature = "mimalloc") { "mimalloc" } else { "system" }
        );
        if let Some(rss) = process_rss_bytes() {
            let _ = writeln!(
                out,
                "# HELP process_resident_memory_bytes Resident memory size in bytes.\n# TYPE process_resident_memory_bytes gauge\nprocess_resident_memory_bytes {rss}"
            );
        }
        out
    }
}

/// Resident set size from `/proc/self/status` (Linux only).
pub fn process_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_vm_rss(&status)
}

fn parse_vm_rss(status: &str) -> Option<u64> {
    let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers.get(CONTENT_LENGTH)?.to_str().ok()?.trim().parse().ok()
}

/// Middleware counting every request (including ones rejected by the rate limiter).
pub async fn metrics_middleware(State(metrics): State<Arc<Metrics>>, req: Request<Body>, next: Next) -> Response {
    let method = req.method().clone();
    let bytes_in = content_length(req.headers()).unwrap_or(0);
    let resp = next.run(req).await;
    let bytes_out = content_length(resp.headers()).or_else(|| resp.body().size_hint().exact()).unwrap_or(0);
    metrics.record_request(&method, resp.status(), bytes_in, bytes_out);
    resp
}

/// Constant-time byte comparison so the token cannot be guessed via response timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `GET /metrics` — Prometheus exposition; 404 unless a metrics token is configured.
pub async fn metrics_handler(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Response> {
    let Some(expected) = state.config.metrics_token.as_deref().filter(|t| !t.is_empty()) else {
        return Err(AppError::NotFound("not found".into()));
    };
    let provided = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
        .map(str::trim)
        .unwrap_or("");
    if !ct_eq(provided.as_bytes(), expected.as_bytes()) {
        return Err(AppError::Unauthorized("invalid metrics token".into()));
    }
    let body = state.metrics.render(state.ws.total_subscribers());
    Ok(([(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")], body).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_counters_and_parses_rss() {
        let m = Metrics::default();
        m.record_request(&Method::GET, StatusCode::OK, 0, 10);
        m.record_request(&Method::POST, StatusCode::TOO_MANY_REQUESTS, 5, 0);
        m.login_failure(1);
        let text = m.render(3);
        assert!(text.contains("baper_http_requests_total{method=\"GET\",status=\"2xx\"} 1"));
        assert!(text.contains("baper_http_requests_total{method=\"POST\",status=\"4xx\"} 1"));
        assert!(text.contains("baper_http_rate_limited_total 1"));
        assert!(text.contains("baper_login_lockouts_total 1"));
        assert!(text.contains("baper_ws_connections 3"));
        assert!(text.contains("baper_http_response_bytes_total 10"));
        assert_eq!(parse_vm_rss("Name:\tx\nVmRSS:\t  6144 kB\n"), Some(6144 * 1024));
        assert!(ct_eq(b"abc", b"abc") && !ct_eq(b"abc", b"abd") && !ct_eq(b"abc", b"ab"));
    }
}

#[cfg(test)]
mod http_tests {
    use crate::config::ServerConfig;
    use crate::state::AppState;
    use axum::body::Body;
    use axum::http::header::AUTHORIZATION;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn get(uri: &str, auth: Option<&str>) -> Request<Body> {
        let mut b = Request::builder().uri(uri);
        if let Some(a) = auth {
            b = b.header(AUTHORIZATION, a);
        }
        b.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn metrics_endpoint_requires_configured_token() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ServerConfig { data_dir: dir.path().to_path_buf(), ..Default::default() };
        let router = crate::build_router(AppState::open(cfg).unwrap());
        assert_eq!(router.oneshot(get("/metrics", Some("Bearer x"))).await.unwrap().status(), StatusCode::NOT_FOUND);

        let dir = tempfile::tempdir().unwrap();
        let cfg = ServerConfig {
            data_dir: dir.path().to_path_buf(),
            metrics_token: Some("s3cret".into()),
            ..Default::default()
        };
        let router = crate::build_router(AppState::open(cfg).unwrap());
        assert_eq!(router.clone().oneshot(get("/metrics", None)).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            router.clone().oneshot(get("/metrics", Some("Bearer nope"))).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        router.clone().oneshot(get("/healthz", None)).await.unwrap();
        let resp = router.clone().oneshot(get("/metrics", Some("Bearer s3cret"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(text.contains("baper_http_requests_total{method=\"GET\",status=\"2xx\"} 1"), "{text}");
        assert!(text.contains("baper_http_requests_total{method=\"GET\",status=\"4xx\"} 2"), "{text}");
        assert!(text.contains("baper_ws_connections 0"));
    }
}
