//! Shared retry and backoff policy for Baper clients.
//!
//! Keeps retry decisions consistent across desktop/mobile/CLI clients:
//! - Only retryable [`ErrorCode`]s are retried (`RateLimited`, `LoginLocked`, `RetryUpload`,
//!   `DbBusy`, `ServiceUnavailable`, `RequestTimeout`).
//! - Server-supplied `Retry-After` (header or JSON `retry_after`) is always respected as a
//!   lower bound (capped by [`RetryPolicy::max_delay`]).
//! - Otherwise exponential backoff with deterministic caller-supplied jitter (`0.0..=1.0`)
//!   avoids thundering herds while remaining 100% deterministic in tests.

use crate::{ErrorCode, WS_CLOSE_SESSION_REVOKED, WS_CLOSE_TOKEN_EXPIRED};
use std::time::Duration;

/// Parameters controlling client retries for transient server errors.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetryPolicy {
    /// Maximum number of retries after the initial attempt (0 = never retry).
    pub max_retries: u32,
    /// Initial backoff delay before the first retry when the server sends no `Retry-After`.
    pub base_delay: Duration,
    /// Upper bound on any computed backoff delay (including `Retry-After` cap if desired).
    pub max_delay: Duration,
    /// Fraction of the computed delay replaced by jitter (`0.0` = no jitter, `0.25` = ±25%).
    pub jitter_fraction: f64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 4,
            base_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(30),
            jitter_fraction: 0.25,
        }
    }
}

/// Outcome of evaluating a failed request against a [`RetryPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    /// Wait this long and repeat the request.
    RetryAfter(Duration),
    /// Do not retry (either the code is permanent or retries are exhausted).
    GiveUp,
}

impl RetryDecision {
    pub fn delay(self) -> Option<Duration> {
        match self {
            Self::RetryAfter(d) => Some(d),
            Self::GiveUp => None,
        }
    }
}

impl RetryPolicy {
    /// Decide whether to retry after a failed attempt (`attempt` is 0-indexed: `0` = first failure).
    ///
    /// - `retry_after_secs`: server-provided `Retry-After` header or JSON `retry_after` field.
    /// - `unit_random`: caller-supplied value in `[0.0, 1.0]` used to compute jitter.
    pub fn decide(
        &self,
        code: ErrorCode,
        retry_after_secs: Option<u64>,
        attempt: u32,
        unit_random: f64,
    ) -> RetryDecision {
        // `LoginLocked` is retryable in principle after the lockout expires, but clients
        // should surface the countdown to the user instead of silently spinning in a retry loop.
        if !code.is_retryable() || code == ErrorCode::LoginLocked || attempt >= self.max_retries {
            return RetryDecision::GiveUp;
        }
        let mult = 1u64.checked_shl(attempt.min(30)).unwrap_or(u64::MAX);
        let exp_ms = (self.base_delay.as_millis() as u64).saturating_mul(mult);
        let max_ms = self.max_delay.as_millis() as u64;
        let base_ms = exp_ms.min(max_ms);

        let jitter = self.jitter_fraction.clamp(0.0, 1.0);
        let r = unit_random.clamp(0.0, 1.0);
        // Scale around `base_ms` in `[1 - jitter, 1 + jitter]`, clamped to `max_ms`.
        let factor = 1.0 + jitter * (2.0 * r - 1.0);
        let jittered_ms = ((base_ms as f64) * factor).round().max(0.0) as u64;

        let chosen_ms = match retry_after_secs {
            Some(secs) => secs.saturating_mul(1000).max(jittered_ms).min(max_ms.max(secs.saturating_mul(1000))),
            None => jittered_ms.min(max_ms),
        };
        RetryDecision::RetryAfter(Duration::from_millis(chosen_ms))
    }
}

/// Parse an HTTP `Retry-After` header value in delta-seconds form (`"42"` -> `Some(42)`).
pub fn parse_retry_after(header_value: &str) -> Option<u64> {
    header_value.trim().parse::<u64>().ok()
}

/// Recommended delay before reconnecting a closed WebSocket, preventing rolling-deploy
/// thundering herds.
///
/// - [`WS_CLOSE_SESSION_REVOKED`] (`4001`): returns `None` (caller must sign out, not reconnect).
/// - [`WS_CLOSE_TOKEN_EXPIRED`] (`4002`): returns `Some(Duration::ZERO)` (refresh access token, then reconnect).
/// - [`WS_CLOSE_GOING_AWAY`] (`1001`) or unexpected disconnects: jittered exponential backoff
///   starting at 500 ms (capped at 30 s) using caller-supplied `unit_random` in `[0.0, 1.0]`.
pub fn ws_reconnect_delay(close_code: u16, attempt: u32, unit_random: f64) -> Option<Duration> {
    match close_code {
        WS_CLOSE_SESSION_REVOKED => None,
        WS_CLOSE_TOKEN_EXPIRED => Some(Duration::ZERO),
        // `WS_CLOSE_GOING_AWAY` (1001) and unexpected closes use jittered exponential backoff.
        _ => {
            let mult = 1u64.checked_shl(attempt.min(6)).unwrap_or(64);
            let base_ms = 500u64.saturating_mul(mult).min(30_000);
            let r = unit_random.clamp(0.0, 1.0);
            // Spread across [0.5x, 1.5x] so thousands of sockets don't reconnect in lockstep.
            let ms = ((base_ms as f64) * (0.5 + r)).round().clamp(100.0, 30_000.0) as u64;
            Some(Duration::from_millis(ms))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permanent_errors_never_retry() {
        let p = RetryPolicy::default();
        for code in [
            ErrorCode::BadRequest,
            ErrorCode::InvalidBody,
            ErrorCode::Unauthorized,
            ErrorCode::Forbidden,
            ErrorCode::NotFound,
            ErrorCode::Conflict,
            ErrorCode::PayloadTooLarge,
            ErrorCode::QuotaExceeded,
            ErrorCode::Internal,
            ErrorCode::LoginLocked,
            ErrorCode::Unknown,
        ] {
            assert_eq!(p.decide(code, Some(1), 0, 0.5), RetryDecision::GiveUp, "{code}");
        }
    }

    #[test]
    fn retryable_errors_backoff_and_respect_retry_after() {
        let p = RetryPolicy {
            max_retries: 3,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(10),
            jitter_fraction: 0.0,
        };
        assert_eq!(p.decide(ErrorCode::DbBusy, None, 0, 0.5), RetryDecision::RetryAfter(Duration::from_millis(200)));
        assert_eq!(p.decide(ErrorCode::DbBusy, None, 1, 0.5), RetryDecision::RetryAfter(Duration::from_millis(400)));
        assert_eq!(p.decide(ErrorCode::DbBusy, None, 2, 0.5), RetryDecision::RetryAfter(Duration::from_millis(800)));
        assert_eq!(p.decide(ErrorCode::DbBusy, None, 3, 0.5), RetryDecision::GiveUp);

        // Server `Retry-After: 5` overrides smaller exponential backoff.
        assert_eq!(
            p.decide(ErrorCode::RateLimited, Some(5), 0, 0.5),
            RetryDecision::RetryAfter(Duration::from_secs(5))
        );
        assert_eq!(
            p.decide(ErrorCode::RequestTimeout, None, 0, 0.5),
            RetryDecision::RetryAfter(Duration::from_millis(200))
        );
        assert_eq!(
            p.decide(ErrorCode::RetryUpload, Some(1), 0, 0.5),
            RetryDecision::RetryAfter(Duration::from_secs(1))
        );
    }

    #[test]
    fn jitter_scales_delay_within_bounds_and_parses_header() {
        let p = RetryPolicy {
            max_retries: 2,
            base_delay: Duration::from_millis(1000),
            max_delay: Duration::from_secs(10),
            jitter_fraction: 0.25,
        };
        assert_eq!(p.decide(ErrorCode::ServiceUnavailable, None, 0, 0.0).delay(), Some(Duration::from_millis(750)));
        assert_eq!(p.decide(ErrorCode::ServiceUnavailable, None, 0, 0.5).delay(), Some(Duration::from_millis(1000)));
        assert_eq!(p.decide(ErrorCode::ServiceUnavailable, None, 0, 1.0).delay(), Some(Duration::from_millis(1250)));
        assert_eq!(parse_retry_after(" 12 "), Some(12));
        assert_eq!(parse_retry_after("not-a-number"), None);
    }

    #[test]
    fn ws_reconnect_handles_revoked_expired_and_going_away() {
        use crate::WS_CLOSE_GOING_AWAY;
        assert_eq!(ws_reconnect_delay(WS_CLOSE_SESSION_REVOKED, 0, 0.5), None);
        assert_eq!(ws_reconnect_delay(WS_CLOSE_TOKEN_EXPIRED, 0, 0.5), Some(Duration::ZERO));
        assert_eq!(ws_reconnect_delay(WS_CLOSE_GOING_AWAY, 0, 0.0), Some(Duration::from_millis(250)));
        assert_eq!(ws_reconnect_delay(WS_CLOSE_GOING_AWAY, 0, 1.0), Some(Duration::from_millis(750)));
        assert_eq!(ws_reconnect_delay(WS_CLOSE_GOING_AWAY, 10, 1.0), Some(Duration::from_secs(30)));
    }
}
