//! Per-vault HMAC-SHA256 signed webhooks with strict SSRF IP-blocklist protection.

use crate::db::{now_ms, Db};
use crate::error::{AppError, AppResult};
use hmac::{Hmac, Mac};
use rusqlite::params;
use serde::Serialize;
use sha2::Sha256;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Returns true if `ip` is loopback, private (RFC 1918), link-local (169.254.0.0/16 cloud
/// metadata), CGNAT, multicast, unspecified, or IPv6 ULA/link-local.
pub fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
                || o[0] == 0
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// Validate a user-supplied webhook URL: must be `http(s)://`, have a non-empty host, and
/// not target localhost/private/metadata IP ranges (SSRF protection).
pub fn validate_webhook_url(raw: &str) -> AppResult<String> {
    let url = raw.trim();
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| AppError::bad_request("webhook URL must start with https:// or http://"))?;
    if url.len() > 1024 || url.chars().any(char::is_control) {
        return Err(AppError::bad_request("invalid webhook URL"));
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port.trim_start_matches('[').split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let host_low = host.trim().to_ascii_lowercase();
    if host_low.is_empty()
        || host_low == "localhost"
        || host_low.ends_with(".localhost")
        || host_low.ends_with(".internal")
        || host_low.ends_with(".local")
    {
        return Err(AppError::bad_request("webhook URL must not target local or internal hosts"));
    }
    if let Ok(ip) = host_low.parse::<IpAddr>() {
        if is_blocked_ssrf_ip(ip) {
            return Err(AppError::bad_request("webhook URL must not target private, loopback, or metadata IPs"));
        }
    }
    Ok(url.to_string())
}

/// Resolve host right before dispatch to defeat DNS rebinding into private/metadata IPs.
fn verify_resolved_ips(url: &str) -> Result<(), String> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).ok_or("invalid scheme")?;
    let is_https = url.starts_with("https://");
    let authority = rest.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let addr_str = if host_port.contains(':') && !host_port.ends_with(']') {
        host_port.to_string()
    } else {
        format!("{host_port}:{}", if is_https { 443 } else { 80 })
    };
    let addrs = addr_str.to_socket_addrs().map_err(|e| format!("DNS resolution failed: {e}"))?;
    let mut count = 0usize;
    for sa in addrs {
        count += 1;
        if is_blocked_ssrf_ip(sa.ip()) {
            return Err(format!("SSRF blocked: resolved IP {} is private/loopback", sa.ip()));
        }
    }
    if count == 0 {
        return Err("DNS returned no addresses".into());
    }
    Ok(())
}

/// Compute `sha256=<hex>` HMAC signature over `body` with `secret`.
pub fn sign_payload(secret: &str, body: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookPayload {
    pub event: String,
    pub vault_id: String,
    pub seq: i64,
    pub paths: Vec<String>,
    pub timestamp_ms: i64,
}

/// Fire-and-forget dispatch of matching enabled webhooks for `vault_id`.
pub fn dispatch_vault_webhooks(db: Db, vault_id: String, event: &'static str, seq: i64, paths: Vec<String>) {
    tokio::spawn(async move {
        let hooks: Vec<(String, String, String, String, Option<String>)> = match db
            .run_read({
                let vid = vault_id.clone();
                move |conn| {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, url, secret, events, path_prefix
                         FROM vault_webhooks
                         WHERE vault_id = ?1 AND enabled = 1",
                    )?;
                    let rows = stmt
                        .query_map([&vid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(rows)
                }
            })
            .await
        {
            Ok(h) => h,
            Err(_) => return,
        };
        if hooks.is_empty() {
            return;
        }
        let ts = now_ms();
        for (id, url, secret, events_csv, path_prefix) in hooks {
            if !events_csv.split(',').any(|e| e.trim() == event || e.trim() == "*") {
                continue;
            }
            let matched_paths: Vec<String> = match path_prefix.as_deref().filter(|p| !p.is_empty()) {
                Some(pref) => paths.iter().filter(|p| p.starts_with(pref)).cloned().collect(),
                None => paths.clone(),
            };
            if matched_paths.is_empty() {
                continue;
            }
            let payload = WebhookPayload {
                event: event.to_string(),
                vault_id: vault_id.clone(),
                seq,
                paths: matched_paths,
                timestamp_ms: ts,
            };
            let Ok(body) = serde_json::to_vec(&payload) else { continue };
            let sig = sign_payload(&secret, &body);
            let res = deliver_once(&url, &sig, event, &body).await;
            let now = now_ms();
            let _ = db
                .run(move |conn| {
                    match res {
                        Ok(()) => {
                            conn.execute(
                                "UPDATE vault_webhooks SET failure_count = 0, last_error = NULL, last_delivered_at = ?1 WHERE id = ?2",
                                params![now, &id],
                            )?;
                        }
                        Err(err) => {
                            conn.execute(
                                "UPDATE vault_webhooks SET failure_count = failure_count + 1, last_error = ?1 WHERE id = ?2",
                                params![err.chars().take(500).collect::<String>(), &id],
                            )?;
                        }
                    }
                    Ok(())
                })
                .await;
        }
    });
}

async fn deliver_once(url: &str, sig: &str, event: &str, body: &[u8]) -> Result<(), String> {
    let url_owned = url.to_string();
    tokio::task::spawn_blocking(move || verify_resolved_ips(&url_owned))
        .await
        .map_err(|e| format!("dns task failed: {e}"))??;

    let mut cmd = tokio::process::Command::new("curl");
    cmd.args([
        "-fsS",
        "-m",
        "10",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "-H",
        &format!("X-Baper-Event: {event}"),
        "-H",
        &format!("X-Baper-Signature-256: {sig}"),
        "--data-binary",
        "@-",
        url,
    ])
    .stdin(std::process::Stdio::piped())
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::piped())
    .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| format!("cannot run curl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(body).await;
    }
    match tokio::time::timeout(WEBHOOK_TIMEOUT, child.wait_with_output()).await {
        Err(_) => Err("webhook timed out".into()),
        Ok(Err(e)) => Err(format!("curl failed: {e}")),
        Ok(Ok(out)) if out.status.success() => Ok(()),
        Ok(Ok(out)) => Err(format!("HTTP/curl failed ({}): {}", out.status, String::from_utf8_lossy(&out.stderr).trim())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_guard_blocks_private_and_metadata_targets() {
        assert!(validate_webhook_url("https://hooks.example.com/baper").is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:8080/hook").is_err());
        assert!(validate_webhook_url("http://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_webhook_url("http://10.0.0.5/internal").is_err());
        assert!(validate_webhook_url("http://192.168.1.1/admin").is_err());
        assert!(validate_webhook_url("http://localhost:9000/x").is_err());
        assert!(validate_webhook_url("http://[::1]/x").is_err());
        assert!(validate_webhook_url("ftp://example.com/file").is_err());
    }

    #[test]
    fn hmac_signature_is_deterministic() {
        let s1 = sign_payload("top-secret", br#"{"event":"commit"}"#);
        let s2 = sign_payload("top-secret", br#"{"event":"commit"}"#);
        assert!(s1.starts_with("sha256="));
        assert_eq!(s1.len(), 7 + 64);
        assert_eq!(s1, s2);
        assert_ne!(s1, sign_payload("other-secret", br#"{"event":"commit"}"#));
    }
}
