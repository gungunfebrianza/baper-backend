//! Rolling O(1) per-vault cryptographic state commitment (`X-Vault-State-Hash`).
//!
//! Shared by both Baper clients and `baper-backend` so both sides compute the exact same
//! 256-bit state digest over every live (`deleted = 0`) file in a vault:
//!
//! `vault_state_hash = XOR of SHA-256("baper-state-v1:" || path || "\0" || rev_le64 || "\0" || hash)`
//!
//! Because XOR is associative, commutative, and self-inverse, updating a single file mutates
//! the vault root in O(1) time without scanning the vault, allowing instant silent-drift detection.

use sha2::{Digest, Sha256};

/// All-zero 256-bit state root of an empty vault.
pub const EMPTY_ROOT: [u8; 32] = [0u8; 32];

/// Contribution of one live file entry to the vault's rolling state hash.
pub fn file_digest(path: &str, rev: i64, hash: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"baper-state-v1:");
    h.update(path.as_bytes());
    h.update(b"\0");
    h.update(rev.to_le_bytes());
    h.update(b"\0");
    h.update(hash.as_bytes());
    h.finalize().into()
}

/// Decode a 64-char hex state root (falling back to [`EMPTY_ROOT`] if empty/malformed).
pub fn decode_root(hex_str: &str) -> [u8; 32] {
    if hex_str.len() == 64 {
        if let Ok(bytes) = hex::decode(hex_str) {
            if bytes.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(&bytes);
                return out;
            }
        }
    }
    EMPTY_ROOT
}

/// Encode a 32-byte state root as lowercase 64-char hex.
pub fn encode_root(root: &[u8; 32]) -> String {
    hex::encode(root)
}

/// XOR `delta` into `acc` in place.
pub fn xor_in_place(acc: &mut [u8; 32], delta: &[u8; 32]) {
    for (a, b) in acc.iter_mut().zip(delta.iter()) {
        *a ^= *b;
    }
}

/// Apply one live-file transition (`old_live` -> `new_live`) to `root` in O(1).
pub fn apply_transition(root: &mut [u8; 32], path: &str, old_live: Option<(i64, &str)>, new_live: Option<(i64, &str)>) {
    if let Some((rev, hash)) = old_live {
        xor_in_place(root, &file_digest(path, rev, hash));
    }
    if let Some((rev, hash)) = new_live {
        xor_in_place(root, &file_digest(path, rev, hash));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_xor_is_order_independent_and_reversible() {
        let mut r1 = EMPTY_ROOT;
        apply_transition(&mut r1, "a.md", None, Some((1, "aaa")));
        apply_transition(&mut r1, "b.md", None, Some((1, "bbb")));

        let mut r2 = EMPTY_ROOT;
        apply_transition(&mut r2, "b.md", None, Some((1, "bbb")));
        apply_transition(&mut r2, "a.md", None, Some((1, "aaa")));
        assert_eq!(r1, r2);

        apply_transition(&mut r1, "a.md", Some((1, "aaa")), Some((2, "aaa2")));
        apply_transition(&mut r1, "b.md", Some((1, "bbb")), None);

        let mut expected = EMPTY_ROOT;
        apply_transition(&mut expected, "a.md", None, Some((2, "aaa2")));
        assert_eq!(r1, expected);
        assert_eq!(decode_root(&encode_root(&r1)), r1);
    }
}
