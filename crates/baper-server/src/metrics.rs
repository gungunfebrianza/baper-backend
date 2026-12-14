//! Minimal Prometheus text exposition (`GET /metrics`) without extra dependencies.
//!
//! Access: `Authorization: Bearer <BAPER_METRICS_TOKEN>`, or a direct (non-proxied) request
//! from loopback or from a `BAPER_METRICS_ALLOW` CIDR. Otherwise 404 (no token configured)
//! or 401 (token configured but missing/wrong).

use crate::error::{AppError, AppResult};
use crate::rate_limit::FailureOutcome;
use crate::state::AppState;
use axum::body::{Body, HttpBody};
use axum::extract::{ConnectInfo, State};
use axum::http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

const METHODS: [&str; 8] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "OTHER"];
const CLASSES: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];
/// `reason` label values of `baper_login_failures_total`.
pub const LOGIN_FAILURE_REASONS: [&str; 5] = ["password", "totp", "invite", "reset_token", "other"];

/// Last backup outcome: -1 = no backup recorded by this process, 0 = failed, 1 = ok.
static BACKUP_LAST_STATUS: AtomicI64 = AtomicI64::new(-1);
/// Unix seconds of the last successful backup (0 = none yet).
static BACKUP_LAST_SUCCESS: AtomicU64 = AtomicU64::new(0);

/// Record the outcome of a backup run (scheduled or CLI) for `baper_backup_last_status` and
/// `baper_backup_last_success_timestamp`. Process-wide; safe to call from any thread.
pub fn record_backup_result(ok: bool) {
    BACKUP_LAST_STATUS.store(i64::from(ok), Ordering::Relaxed);
    if ok {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        BACKUP_LAST_SUCCESS.store(now, Ordering::Relaxed);
    }
}

/// Blob scrubber totals (process-wide, like the backup status).
static SCRUB_CHECKED: AtomicU64 = AtomicU64::new(0);
static SCRUB_CHECKED_BYTES: AtomicU64 = AtomicU64::new(0);
static SCRUB_CORRUPT: AtomicU64 = AtomicU64::new(0);
static SCRUB_MISSING: AtomicU64 = AtomicU64::new(0);

/// Add one scrub batch to `baper_blob_scrub_*` / `baper_blob_corrupt_total`.
pub fn record_scrub(r: &crate::scrub::ScrubReport) {
    SCRUB_CHECKED.fetch_add(r.checked as u64, Ordering::Relaxed);
    SCRUB_CHECKED_BYTES.fetch_add(r.checked_bytes, Ordering::Relaxed);
    SCRUB_CORRUPT.fetch_add(r.corrupt.len() as u64, Ordering::Relaxed);
    SCRUB_MISSING.fetch_add(r.missing.len() as u64, Ordering::Relaxed);
}

/// Process-wide counters. Cheap atomics; shared through `AppState`.
pub struct Metrics {
    requests: [[AtomicU64; 5]; 8],
    rate_limited: AtomicU64,
    login_failures: [AtomicU64; 5],
    login_lockouts: AtomicU64,
    login_blocked: AtomicU64,
    login_email_global_limited: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    started: Instant,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            requests: Default::default(),
            rate_limited: AtomicU64::new(0),
            login_failures: Default::default(),
            login_lockouts: AtomicU64::new(0),
            login_blocked: AtomicU64::new(0),
            login_email_global_limited: AtomicU64::new(0),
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

    /// A failed credential check; `reason` is one of [`LOGIN_FAILURE_REASONS`].
    pub fn login_failure(&self, reason: &str, outcome: FailureOutcome) {
        let idx = LOGIN_FAILURE_REASONS.iter().position(|r| *r == reason).unwrap_or(LOGIN_FAILURE_REASONS.len() - 1);
        self.login_failures[idx].fetch_add(1, Ordering::Relaxed);
        self.login_lockouts.fetch_add(u64::from(outcome.new_lockouts), Ordering::Relaxed);
    }

    /// An attempt refused with `login_locked`; `email_global` when the all-IP email lock applied.
    pub fn login_blocked(&self, email_global: bool) {
        self.login_blocked.fetch_add(1, Ordering::Relaxed);
        if email_global {
            self.login_email_global_limited.fetch_add(1, Ordering::Relaxed);
        }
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
        let counters: [(&str, &str, &AtomicU64); 12] = [
            ("baper_http_rate_limited_total", "Responses with status 429.", &self.rate_limited),
            ("baper_http_request_bytes_total", "Request body bytes (from Content-Length).", &self.bytes_in),
            ("baper_http_response_bytes_total", "Response body bytes (when the size is known).", &self.bytes_out),
            ("baper_login_lockouts_total", "Sign-in lockouts started.", &self.login_lockouts),
            ("baper_login_blocked_total", "Sign-in attempts rejected while locked out.", &self.login_blocked),
            ("baper_login_locked_total", "Sign-in attempts answered with login_locked (429).", &self.login_blocked),
            (
                "baper_login_email_global_limited_total",
                "Sign-in attempts refused by the global per-email lock (all IPs).",
                &self.login_email_global_limited,
            ),
            (
                "baper_backup_last_success_timestamp",
                "Unix time of the last successful backup (0 = none).",
                &BACKUP_LAST_SUCCESS,
            ),
            ("baper_blob_scrub_checked_total", "Blobs re-hashed by the scrubber.", &SCRUB_CHECKED),
            ("baper_blob_scrub_bytes_total", "Bytes re-hashed by the scrubber.", &SCRUB_CHECKED_BYTES),
            ("baper_blob_corrupt_total", "Blobs whose content failed the scrub (quarantined).", &SCRUB_CORRUPT),
            ("baper_blob_missing_total", "Blob rows whose file was missing during a scrub.", &SCRUB_MISSING),
        ];
        let _ = writeln!(
            out,
            "# HELP baper_login_failures_total Failed sign-in, 2FA, invite and reset-token checks by reason.\n# TYPE baper_login_failures_total counter"
        );
        for (i, reason) in LOGIN_FAILURE_REASONS.iter().enumerate() {
            let _ =
                writeln!(out, "baper_login_failures_total{{reason=\"{reason}\"}} {}", load(&self.login_failures[i]));
        }
        for (name, help, v) in counters {
            let kind = if name.ends_with("_timestamp") { "gauge" } else { "counter" };
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {}", load(v));
        }
        let backup_status = BACKUP_LAST_STATUS.load(Ordering::Relaxed);
        if backup_status >= 0 {
            let _ = writeln!(
                out,
                "# HELP baper_backup_last_status Outcome of the last backup (1 = ok, 0 = failed).\n# TYPE baper_backup_last_status gauge\nbaper_backup_last_status {backup_status}"
            );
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

/// Parse `a.b.c.d/n`, `v6::/n` or a single address (full-length prefix).
pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => (a.trim().parse::<IpAddr>().ok()?, Some(l.trim().parse::<u8>().ok()?)),
        None => (s.parse::<IpAddr>().ok()?, None),
    };
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let len = len.unwrap_or(max);
    (len <= max).then_some((addr.to_canonical(), len))
}

/// Whether `ip` lies inside `net/len` (IPv4-mapped IPv6 addresses compare as IPv4).
pub fn ip_in_cidr(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    match (ip.to_canonical(), net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len)) };
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// Network rule for `/metrics`: only direct requests (no proxy headers, so the TCP peer is
/// the real client) from loopback or an allowed CIDR. Requests relayed by a reverse proxy on
/// the same host always carry `X-Forwarded-For` and therefore need the token.
pub fn metrics_network_allowed(headers: &HeaderMap, peer: Option<SocketAddr>, allow: &str) -> bool {
    let proxied = ["x-forwarded-for", "forwarded", "x-real-ip"].iter().any(|h| headers.contains_key(*h));
    let Some(peer) = peer.filter(|_| !proxied) else {
        return false;
    };
    let ip = peer.ip().to_canonical();
    ip.is_loopback() || allow.split(',').filter_map(parse_cidr).any(|(net, len)| ip_in_cidr(ip, net, len))
}

/// `GET /metrics` — Prometheus exposition (see module docs for the access rules).
pub async fn metrics_handler(State(state): State<AppState>, req: Request<Body>) -> AppResult<Response> {
    let headers = req.headers();
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let expected = state.config.metrics_token.as_deref().filter(|t| !t.is_empty());
    let provided = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
        .map(str::trim)
        .unwrap_or("");
    let token_ok = expected.is_some_and(|e| ct_eq(provided.as_bytes(), e.as_bytes()));
    if !token_ok && !metrics_network_allowed(headers, peer, &state.config.metrics_allow) {
        return Err(match expected {
            Some(_) => AppError::Unauthorized("invalid metrics token".into()),
            None => AppError::NotFound("not found".into()),
        });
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
        m.login_failure("totp", FailureOutcome { new_lockouts: 1, email_locked: false });
        m.login_blocked(true);
        let text = m.render(3);
        assert!(text.contains("baper_login_failures_total{reason=\"totp\"} 1"), "{text}");
        assert!(text.contains("baper_login_failures_total{reason=\"password\"} 0"));
        assert!(text.contains("baper_login_locked_total 1"));
        assert!(text.contains("baper_login_email_global_limited_total 1"));
        assert!(text.contains("baper_backup_last_success_timestamp"));
        assert!(text.contains("baper_http_requests_total{method=\"GET\",status=\"2xx\"} 1"));
        assert!(text.contains("baper_http_requests_total{method=\"POST\",status=\"4xx\"} 1"));
        assert!(text.contains("baper_http_rate_limited_total 1"));
        assert!(text.contains("baper_login_lockouts_total 1"));
        assert!(text.contains("baper_ws_connections 3"));
        assert!(text.contains("baper_http_response_bytes_total 10"));
        assert_eq!(parse_vm_rss("Name:\tx\nVmRSS:\t  6144 kB\n"), Some(6144 * 1024));
        assert!(ct_eq(b"abc", b"abc") && !ct_eq(b"abc", b"abd") && !ct_eq(b"abc", b"ab"));
    }

    #[test]
    fn backup_result_is_rendered() {
        record_backup_result(true);
        let text = Metrics::default().render(0);
        // Other tests may record failures concurrently (process-wide state): check presence only.
        assert!(text.contains("baper_backup_last_status "), "{text}");
        assert!(!text.contains("baper_backup_last_success_timestamp 0\n"), "{text}");
    }

    #[test]
    fn cidr_matching() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (n, l) = parse_cidr("172.16.0.0/12").unwrap();
        assert!(ip_in_cidr(ip("172.17.0.1"), n, l));
        assert!(!ip_in_cidr(ip("172.32.0.1"), n, l));
        assert!(ip_in_cidr(ip("::ffff:172.20.1.2"), n, l));
        let (n, l) = parse_cidr("10.1.2.3").unwrap();
        assert_eq!(l, 32);
        assert!(ip_in_cidr(ip("10.1.2.3"), n, l) && !ip_in_cidr(ip("10.1.2.4"), n, l));
        let (n, l) = parse_cidr("fd00::/8").unwrap();
        assert!(ip_in_cidr(ip("fd12::1"), n, l) && !ip_in_cidr(ip("fe80::1"), n, l));
        assert!(parse_cidr("10.0.0.0/33").is_none() && parse_cidr("nope").is_none());
        let (n, l) = parse_cidr("0.0.0.0/0").unwrap();
        assert!(ip_in_cidr(ip("8.8.8.8"), n, l));

        let peer = |s: &str| Some(SocketAddr::new(ip(s), 5000));
        let empty = HeaderMap::new();
        assert!(metrics_network_allowed(&empty, peer("127.0.0.1"), ""));
        assert!(metrics_network_allowed(&empty, peer("::1"), ""));
        assert!(!metrics_network_allowed(&empty, peer("172.17.0.1"), ""));
        assert!(metrics_network_allowed(&empty, peer("172.17.0.1"), " 10.0.0.0/8 , 172.16.0.0/12"));
        assert!(!metrics_network_allowed(&empty, None, "0.0.0.0/0"));
        let mut proxied = HeaderMap::new();
        proxied.insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
        assert!(!metrics_network_allowed(&proxied, peer("127.0.0.1"), ""));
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
