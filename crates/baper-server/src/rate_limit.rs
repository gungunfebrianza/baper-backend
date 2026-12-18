use crate::error::{AppError, ErrorCode};
use crate::metrics::ip_in_cidr;
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::{HeaderMap, Request};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Entry count above which idle entries are pruned (both limiters).
const PRUNE_THRESHOLD: usize = 10_000;
/// Hard cap on tracked keys so an address-spraying attacker cannot grow memory without bound.
const HARD_CAP: usize = 100_000;

fn ceil_secs(d: Duration) -> u64 {
    let s = d.as_secs() + u64::from(d.subsec_nanos() > 0);
    s.max(1)
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

struct Buckets {
    map: HashMap<String, Bucket>,
    next_prune_at: usize,
}

/// Lightweight lock-bounded token-bucket rate limiter per client key.
#[derive(Clone)]
pub struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    buckets: Arc<Mutex<Buckets>>,
    trusted_proxies: Arc<Vec<(IpAddr, u8)>>,
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64, burst: f64) -> Self {
        Self::with_trusted_proxies(rate_per_sec, burst, Arc::new(Vec::new()))
    }

    pub fn with_trusted_proxies(rate_per_sec: f64, burst: f64, trusted_proxies: Arc<Vec<(IpAddr, u8)>>) -> Self {
        Self {
            rate_per_sec: rate_per_sec.max(0.1),
            burst: burst.max(1.0),
            buckets: Arc::new(Mutex::new(Buckets { map: HashMap::new(), next_prune_at: PRUNE_THRESHOLD })),
            trusted_proxies,
        }
    }

    pub fn allow(&self, key: &str) -> bool {
        self.check(key).is_ok()
    }

    /// Take one token for `key`; on exhaustion returns the wait until the next token is available.
    pub fn check(&self, key: &str) -> Result<(), Duration> {
        self.check_at(key, Instant::now())
    }

    fn check_at(&self, key: &str, now: Instant) -> Result<(), Duration> {
        let mut guard = self.buckets.lock().expect("rate limiter lock poisoned");
        let b = &mut *guard;
        if b.map.len() >= b.next_prune_at {
            // A bucket idle long enough to refill completely is equivalent to a fresh one.
            let full_after = self.burst / self.rate_per_sec + 1.0;
            b.map.retain(|_, v| now.duration_since(v.last).as_secs_f64() < full_after);
            if b.map.len() >= HARD_CAP {
                b.map.clear();
            }
            b.next_prune_at = (b.map.len() * 2).max(PRUNE_THRESHOLD);
        }
        let bucket = b.map.entry(key.to_string()).or_insert_with(|| Bucket { tokens: self.burst, last: now });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - bucket.tokens) / self.rate_per_sec))
        }
    }
}

fn ip_is_trusted(ip: IpAddr, trusted: &[(IpAddr, u8)]) -> bool {
    let ip = ip.to_canonical();
    trusted.iter().any(|&(net, len)| ip_in_cidr(ip, net, len))
}

/// Extract client IP while preventing `X-Forwarded-For` spoofing:
/// - If a TCP `peer` is present and NOT in `trusted_proxies`, ignore `X-Forwarded-For` and
///   return the peer's own IP (a direct client cannot forge a forwarded header).
/// - If `peer` is in `trusted_proxies` (or `None` in unit tests without `ConnectInfo`), walk
///   `X-Forwarded-For` right-to-left and pick the rightmost hop NOT in `trusted_proxies`
///   (defeating proxies like Caddy that append to a client-supplied header).
pub fn client_ip_from_trusted(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trusted: &[(IpAddr, u8)],
) -> Option<String> {
    if let Some(p) = peer {
        if !ip_is_trusted(p.ip(), trusted) {
            return Some(p.ip().to_canonical().to_string());
        }
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let hops: Vec<&str> = xff.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        for &hop in hops.iter().rev() {
            if let Ok(ip) = hop.parse::<IpAddr>() {
                if !ip_is_trusted(ip, trusted) {
                    return Some(ip.to_canonical().to_string());
                }
            } else {
                return Some(hop.chars().take(64).collect());
            }
        }
        if let Some(&first) = hops.first() {
            return Some(first.chars().take(64).collect());
        }
    }
    peer.map(|p| p.ip().to_canonical().to_string())
}

/// Best-effort client IP using loopback/private proxies as trusted (for tests & helpers).
pub fn client_ip_from(headers: &HeaderMap, peer: Option<SocketAddr>) -> Option<String> {
    client_ip_from_trusted(headers, peer, &[])
}

/// Extractor for the client IP used as a rate-limit key (`"unknown"` if not determinable).
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
        Ok(Self(
            client_ip_from_trusted(&parts.headers, peer, &state.trusted_proxies).unwrap_or_else(|| "unknown".into()),
        ))
    }
}

pub async fn rate_limit_middleware(State(limiter): State<RateLimiter>, req: Request<Body>, next: Next) -> Response {
    if matches!(req.uri().path(), "/healthz" | "/readyz") {
        return next.run(req).await;
    }

    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let key = client_ip_from_trusted(req.headers(), peer, &limiter.trusted_proxies)
        .map(|ip| format!("ip:{ip}"))
        .or_else(|| {
            req.headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(|a| format!("auth:{}", a.chars().take(24).collect::<String>()))
        })
        .unwrap_or_else(|| "global".to_string());

    if let Err(wait) = limiter.check(&key) {
        return AppError::rate_limited("too many requests; retry shortly", ceil_secs(wait)).into_response();
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// Sign-in brute-force protection
// ---------------------------------------------------------------------------

/// Thresholds for [`LoginGuard`].
#[derive(Debug, Clone)]
pub struct LoginGuardConfig {
    /// Failures per (email, ip) pair within `window` before the pair is locked.
    pub pair_max_failures: u32,
    /// Failures per ip (any email) within `window` before the ip is locked.
    pub ip_max_failures: u32,
    /// Failures per email (any ip) within `window` before the email is locked globally.
    pub email_max_failures: u32,
    pub window: Duration,
    /// First lockout; doubles with each consecutive lockout of the same key.
    pub base_lockout: Duration,
    pub max_lockout: Duration,
    /// How long a successful (email, ip) pair stays exempt from the global email lock.
    pub trusted_ttl: Duration,
}

impl Default for LoginGuardConfig {
    fn default() -> Self {
        Self {
            pair_max_failures: 5,
            ip_max_failures: 20,
            email_max_failures: 50,
            window: Duration::from_secs(15 * 60),
            base_lockout: Duration::from_secs(5 * 60),
            max_lockout: Duration::from_secs(3600),
            trusted_ttl: Duration::from_secs(30 * 24 * 3600),
        }
    }
}

impl LoginGuardConfig {
    pub fn from_server(cfg: &crate::config::ServerConfig) -> Self {
        let pair = cfg.login_max_failures.max(1);
        let base = Duration::from_secs(cfg.login_lockout_secs.max(1));
        Self {
            pair_max_failures: pair,
            ip_max_failures: cfg.login_ip_max_failures.max(pair),
            email_max_failures: cfg.login_email_max_failures.max(pair),
            window: Duration::from_secs(cfg.login_window_secs.max(1)),
            base_lockout: base,
            max_lockout: Duration::from_secs(cfg.login_max_lockout_secs).max(base),
            ..Self::default()
        }
    }
}

/// Lockout counters older than this (with no activity) are forgotten, resetting escalation.
const ESCALATION_MEMORY: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug)]
struct FailEntry {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
    lockouts: u32,
    last_event: Instant,
}

impl FailEntry {
    fn new(now: Instant) -> Self {
        Self { failures: 0, window_start: now, locked_until: None, lockouts: 0, last_event: now }
    }

    fn remaining_lock(&self, now: Instant) -> Option<Duration> {
        self.locked_until.filter(|u| *u > now).map(|u| u - now)
    }

    fn is_stale(&self, now: Instant, window: Duration) -> bool {
        let idle = now.saturating_duration_since(self.last_event);
        self.remaining_lock(now).is_none() && idle >= window && (self.lockouts == 0 || idle >= ESCALATION_MEMORY)
    }
}

struct GuardState {
    entries: HashMap<String, FailEntry>,
    trusted: HashMap<String, Instant>,
    next_prune_at: usize,
}

/// Outcome of recording a failed sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureOutcome {
    /// Number of keys (pair / ip / email) that became locked by this failure.
    pub new_lockouts: u32,
    /// The email became locked globally (for all IPs) by this failure.
    pub email_locked: bool,
}

/// Why a sign-in attempt is refused right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockInfo {
    pub retry_after: Duration,
    /// The global per-email lock (all IPs) is one of the active locks.
    pub email_global: bool,
}

/// In-memory, bounded failed-sign-in limiter keyed by (email, ip), ip, and email.
///
/// * (email, ip) pairs are locked strictly (default 5 failures / 15 min).
/// * A single ip trying many emails is locked at a higher threshold (default 20).
/// * An email is locked for *all* ips only at a much higher threshold (default 50), and
///   pairs that signed in successfully before are exempt so an attacker elsewhere cannot
///   trivially lock the real user out.
///
/// Lockouts escalate (base, 2x, 4x … up to max) and a successful sign-in resets the pair.
#[derive(Clone)]
pub struct LoginGuard {
    cfg: Arc<LoginGuardConfig>,
    state: Arc<Mutex<GuardState>>,
}

fn pair_key(email: &str, ip: &str) -> String {
    let email: String = email.chars().take(320).collect();
    format!("p:{email}|{ip}")
}

impl LoginGuard {
    pub fn new(cfg: LoginGuardConfig) -> Self {
        Self {
            cfg: Arc::new(cfg),
            state: Arc::new(Mutex::new(GuardState {
                entries: HashMap::new(),
                trusted: HashMap::new(),
                next_prune_at: PRUNE_THRESHOLD,
            })),
        }
    }

    fn keys(email: &str, ip: &str) -> [(String, KeyKind); 3] {
        let email_short: String = email.chars().take(320).collect();
        [
            (pair_key(email, ip), KeyKind::Pair),
            (format!("i:{ip}"), KeyKind::Ip),
            (format!("e:{email_short}"), KeyKind::Email),
        ]
    }

    fn threshold(&self, kind: KeyKind) -> u32 {
        match kind {
            KeyKind::Pair => self.cfg.pair_max_failures,
            KeyKind::Ip => self.cfg.ip_max_failures,
            KeyKind::Email => self.cfg.email_max_failures,
        }
    }

    /// `Err(retry_after)` when this (email, ip) may not attempt a sign-in right now.
    pub fn check(&self, email: &str, ip: &str) -> Result<(), Duration> {
        self.check_at(email, ip, Instant::now())
    }

    fn check_at(&self, email: &str, ip: &str, now: Instant) -> Result<(), Duration> {
        self.check_detail_at(email, ip, now).map_err(|l| l.retry_after)
    }

    /// Like [`LoginGuard::check`] but also reports whether the global email lock applies.
    pub fn check_detail(&self, email: &str, ip: &str) -> Result<(), LockInfo> {
        self.check_detail_at(email, ip, Instant::now())
    }

    fn check_detail_at(&self, email: &str, ip: &str, now: Instant) -> Result<(), LockInfo> {
        let st = self.state.lock().expect("login guard lock poisoned");
        let trusted = st.trusted.get(&pair_key(email, ip)).is_some_and(|until| *until > now);
        let mut wait: Option<Duration> = None;
        let mut email_global = false;
        for (key, kind) in Self::keys(email, ip) {
            if kind == KeyKind::Email && trusted {
                continue;
            }
            if let Some(rem) = st.entries.get(&key).and_then(|e| e.remaining_lock(now)) {
                wait = Some(wait.map_or(rem, |w| w.max(rem)));
                email_global |= kind == KeyKind::Email;
            }
        }
        wait.map_or(Ok(()), |retry_after| Err(LockInfo { retry_after, email_global }))
    }

    /// Record a failed attempt (wrong password, unknown email, bad invite, …).
    pub fn record_failure(&self, email: &str, ip: &str) -> FailureOutcome {
        self.record_failure_at(email, ip, Instant::now())
    }

    fn record_failure_at(&self, email: &str, ip: &str, now: Instant) -> FailureOutcome {
        let mut guard = self.state.lock().expect("login guard lock poisoned");
        self.maybe_prune(&mut guard, now);
        let mut new_lockouts = 0;
        let mut email_locked = false;
        for (key, kind) in Self::keys(email, ip) {
            let threshold = self.threshold(kind);
            let e = guard.entries.entry(key).or_insert_with(|| FailEntry::new(now));
            if now.saturating_duration_since(e.last_event) >= ESCALATION_MEMORY {
                e.lockouts = 0;
            }
            e.last_event = now;
            if e.remaining_lock(now).is_some() {
                continue;
            }
            if now.saturating_duration_since(e.window_start) >= self.cfg.window {
                e.failures = 0;
                e.window_start = now;
            }
            e.failures += 1;
            if e.failures >= threshold {
                e.lockouts = e.lockouts.saturating_add(1);
                let factor = 1u32 << (e.lockouts - 1).min(16);
                let dur = self.cfg.base_lockout.saturating_mul(factor).min(self.cfg.max_lockout);
                e.locked_until = Some(now + dur);
                e.failures = 0;
                e.window_start = now;
                new_lockouts += 1;
                email_locked |= kind == KeyKind::Email;
            }
        }
        FailureOutcome { new_lockouts, email_locked }
    }

    /// A successful sign-in clears the (email, ip) pair and marks it trusted so that a global
    /// lock on the email (from attacks elsewhere) does not affect this client.
    /// Per-ip and per-email counters are intentionally *not* reset: an attacker owning one valid
    /// account must not be able to launder failures against other accounts.
    pub fn record_success(&self, email: &str, ip: &str) {
        self.record_success_at(email, ip, Instant::now());
    }

    fn record_success_at(&self, email: &str, ip: &str, now: Instant) {
        let mut guard = self.state.lock().expect("login guard lock poisoned");
        self.maybe_prune(&mut guard, now);
        let key = pair_key(email, ip);
        guard.entries.remove(&key);
        guard.trusted.insert(key, now + self.cfg.trusted_ttl);
    }

    fn maybe_prune(&self, st: &mut GuardState, now: Instant) {
        if st.entries.len() + st.trusted.len() < st.next_prune_at {
            return;
        }
        let window = self.cfg.window;
        st.entries.retain(|_, e| !e.is_stale(now, window));
        st.trusted.retain(|_, until| *until > now);
        if st.entries.len() >= HARD_CAP {
            // Under a spraying attack keep only active locks.
            st.entries.retain(|_, e| e.remaining_lock(now).is_some());
            if st.entries.len() >= HARD_CAP {
                st.entries.clear();
            }
        }
        if st.trusted.len() >= HARD_CAP {
            st.trusted.clear();
        }
        st.next_prune_at = ((st.entries.len() + st.trusted.len()) * 2).max(PRUNE_THRESHOLD);
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.entries.len() + st.trusted.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Pair,
    Ip,
    Email,
}

/// Build the 429 returned while a sign-in key is locked:
/// `{"error", "code": "login_locked", "retry_after": secs}` + `Retry-After`.
pub fn login_locked_error(wait: Duration) -> AppError {
    let secs = ceil_secs(wait);
    AppError::new(ErrorCode::LoginLocked, format!("too many failed sign-in attempts; try again in {secs} s"))
        .retry_after(secs)
}

/// 429 `rate_limited` with `Retry-After` for a limiter wait.
pub fn rate_limited_error(message: &str, wait: Duration) -> AppError {
    AppError::rate_limited(message, ceil_secs(wait))
}

/// Limits for `POST /v1/auth/password-reset/request`: every request counts like a failure,
/// 3 per (email, ip), 10 per ip, 5 per email within 15 minutes.
pub fn password_reset_guard() -> LoginGuard {
    LoginGuard::new(LoginGuardConfig {
        pair_max_failures: 3,
        ip_max_failures: 10,
        email_max_failures: 5,
        window: Duration::from_secs(15 * 60),
        base_lockout: Duration::from_secs(15 * 60),
        max_lockout: Duration::from_secs(3600),
        trusted_ttl: Duration::from_secs(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_burst_limit_and_returns_false_when_exhausted() {
        let lim = RateLimiter::new(1.0, 3.0);
        assert!(lim.allow("ip:1.2.3.4"));
        assert!(lim.allow("ip:1.2.3.4"));
        assert!(lim.allow("ip:1.2.3.4"));
        assert!(!lim.allow("ip:1.2.3.4"));
        // Different client has its own bucket
        assert!(lim.allow("ip:5.6.7.8"));
    }

    #[test]
    fn rate_limiter_reports_time_until_next_token() {
        let lim = RateLimiter::new(0.5, 1.0);
        let now = Instant::now();
        assert!(lim.check_at("k", now).is_ok());
        let wait = lim.check_at("k", now).unwrap_err();
        assert!(wait > Duration::from_millis(1900) && wait <= Duration::from_secs(2), "{wait:?}");
        assert_eq!(ceil_secs(wait), 2);
        assert_eq!(ceil_secs(Duration::from_millis(10)), 1);
        assert!(lim.check_at("k", now + Duration::from_secs(2)).is_ok());
    }

    fn test_guard() -> LoginGuard {
        LoginGuard::new(LoginGuardConfig {
            pair_max_failures: 5,
            ip_max_failures: 20,
            email_max_failures: 50,
            window: Duration::from_secs(900),
            base_lockout: Duration::from_secs(300),
            max_lockout: Duration::from_secs(3600),
            trusted_ttl: Duration::from_secs(86_400),
        })
    }

    #[test]
    fn pair_locks_after_five_failures_and_escalates() {
        let g = test_guard();
        let t0 = Instant::now();
        for _ in 0..4 {
            assert_eq!(g.record_failure_at("a@x", "1.1.1.1", t0).new_lockouts, 0);
            assert!(g.check_at("a@x", "1.1.1.1", t0).is_ok());
        }
        assert_eq!(g.record_failure_at("a@x", "1.1.1.1", t0).new_lockouts, 1);
        let wait = g.check_at("a@x", "1.1.1.1", t0).unwrap_err();
        assert_eq!(wait, Duration::from_secs(300));
        // Other IP for the same email and other email from the same IP are unaffected.
        assert!(g.check_at("a@x", "2.2.2.2", t0).is_ok());
        assert!(g.check_at("b@x", "1.1.1.1", t0).is_ok());

        // Lock expires; another 5 failures → doubled lockout.
        let t1 = t0 + Duration::from_secs(301);
        assert!(g.check_at("a@x", "1.1.1.1", t1).is_ok());
        for _ in 0..5 {
            g.record_failure_at("a@x", "1.1.1.1", t1);
        }
        assert_eq!(g.check_at("a@x", "1.1.1.1", t1).unwrap_err(), Duration::from_secs(600));
    }

    #[test]
    fn success_resets_pair_counter() {
        let g = test_guard();
        let t0 = Instant::now();
        for _ in 0..4 {
            g.record_failure_at("a@x", "1.1.1.1", t0);
        }
        g.record_success_at("a@x", "1.1.1.1", t0);
        for _ in 0..4 {
            g.record_failure_at("a@x", "1.1.1.1", t0);
        }
        assert!(g.check_at("a@x", "1.1.1.1", t0).is_ok());
    }

    #[test]
    fn failures_outside_window_do_not_accumulate() {
        let g = test_guard();
        let t0 = Instant::now();
        for i in 0..20u64 {
            // One failure every 4 minutes: never 5 within 15 minutes.
            let t = t0 + Duration::from_secs(i * 240);
            g.record_failure_at("a@x", "1.1.1.1", t);
            assert!(g.check_at("a@x", "1.1.1.1", t).is_ok(), "locked at step {i}");
        }
    }

    #[test]
    fn ip_spraying_many_emails_is_locked() {
        let g = test_guard();
        let t0 = Instant::now();
        for i in 0..20 {
            g.record_failure_at(&format!("user{i}@x"), "6.6.6.6", t0);
        }
        assert!(g.check_at("fresh@x", "6.6.6.6", t0).is_err());
        assert!(g.check_at("fresh@x", "7.7.7.7", t0).is_ok());
    }

    #[test]
    fn global_email_lock_spares_trusted_pairs() {
        let g = test_guard();
        let t0 = Instant::now();
        // Real user signed in from home before.
        g.record_success_at("victim@x", "10.0.0.1", t0);
        // Distributed attack: 50 IPs, one failure each.
        for i in 0..50 {
            g.record_failure_at("victim@x", &format!("203.0.113.{i}"), t0);
        }
        // Fresh attacker IP is blocked by the global email lock …
        assert!(g.check_at("victim@x", "198.51.100.1", t0).is_err());
        // … but the real user's known (email, ip) pair is not.
        assert!(g.check_at("victim@x", "10.0.0.1", t0).is_ok());
        assert!(g.check_detail_at("victim@x", "198.51.100.1", t0).unwrap_err().email_global);
    }

    #[test]
    fn failure_outcome_reports_global_email_lock() {
        let g = test_guard();
        let t0 = Instant::now();
        for i in 0..49 {
            assert!(!g.record_failure_at("v@x", &format!("203.0.113.{i}"), t0).email_locked);
        }
        assert!(g.record_failure_at("v@x", "203.0.113.200", t0).email_locked);
    }

    #[test]
    fn memory_stays_bounded() {
        let g = test_guard();
        let t0 = Instant::now();
        for i in 0..(PRUNE_THRESHOLD as u64 * 3) {
            // Each key fails once and then goes idle beyond the window.
            let t = t0 + Duration::from_secs(i);
            g.record_failure_at(&format!("u{i}@x"), &format!("ip{i}"), t);
        }
        assert!(g.tracked() < PRUNE_THRESHOLD * 4, "tracked = {}", g.tracked());
    }
}

#[cfg(test)]
mod http_tests {
    use super::*;
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    #[tokio::test]
    async fn general_limiter_429_carries_retry_after() {
        let app = Router::new()
            .route("/x", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(RateLimiter::new(1.0, 2.0), rate_limit_middleware));
        let req = || Request::builder().uri("/x").header("x-forwarded-for", "203.0.113.9").body(Body::empty()).unwrap();
        assert_eq!(app.clone().oneshot(req()).await.unwrap().status(), 200);
        assert_eq!(app.clone().oneshot(req()).await.unwrap().status(), 200);
        let resp = app.clone().oneshot(req()).await.unwrap();
        assert_eq!(resp.status(), 429);
        assert_eq!(resp.headers()[axum::http::header::RETRY_AFTER], "1");
    }
}
