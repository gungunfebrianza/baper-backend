use crate::error::AppError;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::AUTHORIZATION;
use axum::http::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Lightweight lock-bounded token-bucket rate limiter per client key.
#[derive(Clone)]
pub struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    buckets: Arc<Mutex<HashMap<String, Bucket>>>,
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64, burst: f64) -> Self {
        Self {
            rate_per_sec: rate_per_sec.max(0.1),
            burst: burst.max(1.0),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().expect("rate limiter lock poisoned");
        if map.len() > 10_000 {
            map.retain(|_, b| now.duration_since(b.last).as_secs() < 300);
        }
        let b = map.entry(key.to_string()).or_insert_with(|| Bucket { tokens: self.burst, last: now });
        let elapsed = now.duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * self.rate_per_sec).min(self.burst);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub async fn rate_limit_middleware(State(limiter): State<RateLimiter>, req: Request<Body>, next: Next) -> Response {
    if req.uri().path() == "/healthz" {
        return next.run(req).await;
    }

    let key = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|ip| format!("ip:{ip}"))
        .or_else(|| {
            req.headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(|a| format!("auth:{}", &a[..a.len().min(24)]))
        })
        .unwrap_or_else(|| "global".to_string());

    if !limiter.allow(&key) {
        return AppError::TooManyRequests.into_response();
    }
    next.run(req).await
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
}
