//! TOTP two-factor authentication (RFC 6238 / RFC 4226): HMAC-SHA1, 6 digits, 30 s steps,
//! accepting the previous, current and next step. Plus RFC 4648 base32 and recovery codes.

use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use sha1::Sha1;

/// Time step in seconds.
pub const STEP_SECS: u64 = 30;
/// Code length.
pub const DIGITS: u32 = 6;
/// Secret length in bytes (160 bits, as recommended by RFC 4226).
pub const SECRET_BYTES: usize = 20;
/// Number of recovery codes issued when 2FA is enabled.
pub const RECOVERY_CODES: usize = 10;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Recovery code alphabet: lowercase, no `0/o/1/l/i` look-alikes (31 symbols, ~39.6 bits per code).
const RECOVERY_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

/// RFC 4648 base32 without padding.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Decode RFC 4648 base32 (case-insensitive, ignores spaces, `-` and `=` padding).
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        if matches!(c, b' ' | b'-' | b'=') {
            continue;
        }
        let v = BASE32.iter().position(|&x| x == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// HOTP value (RFC 4226) for `counter` with `digits` digits.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = (u32::from(h[off] & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    bin % 10u32.pow(digits)
}

/// TOTP code string (zero-padded) for unix time `unix_secs`.
pub fn totp_at(secret: &[u8], unix_secs: u64, digits: u32) -> String {
    let code = hotp(secret, unix_secs / STEP_SECS, digits);
    format!("{code:0width$}", width = digits as usize)
}

/// Generate a new random secret, base32 encoded.
pub fn generate_secret() -> String {
    let mut bytes = [0u8; SECRET_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

/// Normalize user input for a TOTP code: digits only (spaces removed). `None` if not 6 digits.
pub fn normalize_code(input: &str) -> Option<String> {
    let s: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    (s.len() == DIGITS as usize && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Verify `code` against `secret_b32` at `unix_secs` with a ±1 step window.
///
/// Returns the matched time step, which must be greater than `last_step` (replay protection).
pub fn verify(secret_b32: &str, code: &str, unix_secs: u64, last_step: Option<i64>) -> Option<i64> {
    let secret = base32_decode(secret_b32)?;
    let code = normalize_code(code)?;
    let now_step = (unix_secs / STEP_SECS) as i64;
    let mut matched = None;
    // Check every candidate (no early exit) so timing does not reveal which step matched.
    for step in [now_step - 1, now_step, now_step + 1] {
        if step < 0 {
            continue;
        }
        let expected = format!("{:06}", hotp(&secret, step as u64, DIGITS));
        if ct_eq(expected.as_bytes(), code.as_bytes()) && last_step.is_none_or(|l| step > l) {
            matched = Some(step);
        }
    }
    matched
}

/// `otpauth://totp/Baper:<email>?secret=...&issuer=Baper` for authenticator apps.
pub fn otpauth_url(email: &str, secret_b32: &str) -> String {
    format!("otpauth://totp/Baper:{}?secret={secret_b32}&issuer=Baper", url_encode(email))
}

/// Percent-encode everything except RFC 3986 unreserved characters and `@`.
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'@') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Generate `RECOVERY_CODES` recovery codes formatted `xxxx-xxxx`.
pub fn generate_recovery_codes() -> Vec<String> {
    let mut rng = rand::rngs::OsRng;
    (0..RECOVERY_CODES)
        .map(|_| {
            let mut s = String::with_capacity(9);
            for i in 0..8 {
                if i == 4 {
                    s.push('-');
                }
                s.push(RECOVERY_ALPHABET[rng.gen_range(0..RECOVERY_ALPHABET.len())] as char);
            }
            s
        })
        .collect()
}

/// Canonical form of a recovery code as typed by a user (lowercase, no separators/spaces).
pub fn normalize_recovery_code(input: &str) -> Option<String> {
    let s: String = input.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect();
    (s.len() == 8).then_some(s)
}

/// Salted hash stored for a recovery code.
pub fn hash_recovery_code(user_id: &str, normalized: &str) -> String {
    baper_sync_proto::sha256_hex(format!("baper-recovery:{user_id}:{normalized}").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B (SHA1 seed "12345678901234567890", 8 digits).
    #[test]
    fn rfc6238_sha1_test_vectors() {
        let secret = b"12345678901234567890";
        let cases: [(u64, &str); 6] = [
            (59, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ];
        for (t, want) in cases {
            assert_eq!(totp_at(secret, t, 8), want, "t={t}");
        }
    }

    /// RFC 4226 Appendix D HOTP values (6 digits).
    #[test]
    fn rfc4226_hotp_test_vectors() {
        let secret = b"12345678901234567890";
        let want = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(hotp(secret, i as u64, 6), *w);
        }
    }

    #[test]
    fn base32_round_trip_and_known_value() {
        assert_eq!(base32_encode(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("mzxw 6ytb-oi======").unwrap(), b"foobar");
        assert!(base32_decode("not base32!").is_none());
        let s = generate_secret();
        assert_eq!(s.len(), 32);
        assert_eq!(base32_decode(&s).unwrap().len(), SECRET_BYTES);
    }

    #[test]
    fn verify_accepts_window_and_rejects_replay() {
        let secret = base32_encode(b"12345678901234567890");
        let t = 1_111_111_111u64;
        let step = (t / STEP_SECS) as i64;
        let cur = totp_at(b"12345678901234567890", t, 6);
        assert_eq!(verify(&secret, &cur, t, None), Some(step));
        // Spaces are tolerated.
        let spaced = format!("{} {}", &cur[..3], &cur[3..]);
        assert_eq!(verify(&secret, &spaced, t, None), Some(step));
        // Previous / next steps accepted, two steps away rejected.
        let prev = totp_at(b"12345678901234567890", t - 30, 6);
        assert_eq!(verify(&secret, &prev, t, None), Some(step - 1));
        let next = totp_at(b"12345678901234567890", t + 30, 6);
        assert_eq!(verify(&secret, &next, t, None), Some(step + 1));
        let old = totp_at(b"12345678901234567890", t - 90, 6);
        assert_eq!(verify(&secret, &old, t, None), None);
        // Replay of an already used step is refused.
        assert_eq!(verify(&secret, &cur, t, Some(step)), None);
        assert_eq!(verify(&secret, "12345", t, None), None);
    }

    #[test]
    fn recovery_codes_format_and_hash() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        for c in &codes {
            assert_eq!(c.len(), 9);
            assert_eq!(&c[4..5], "-");
            assert!(normalize_recovery_code(c).is_some());
        }
        assert_eq!(normalize_recovery_code(" ABCD-efgh ").as_deref(), Some("abcdefgh"));
        assert_ne!(hash_recovery_code("u1", "abcdefgh"), hash_recovery_code("u2", "abcdefgh"));
    }

    #[test]
    fn otpauth_url_shape() {
        assert_eq!(otpauth_url("a+b@x.io", "ABC"), "otpauth://totp/Baper:a%2Bb@x.io?secret=ABC&issuer=Baper");
    }
}
