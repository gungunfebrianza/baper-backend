//! Rolling O(1) per-vault cryptographic state commitment (`X-Vault-State-Hash`).
//!
//! Defined as the bitwise XOR of `SHA-256("baper-state-v1:" || path || "\0" || rev || "\0" || hash)`
//! over every live (`deleted = 0`) file in the vault. Because XOR is associative, commutative,
//! and self-inverse, updating a single file mutates the vault root in O(1) time without
//! scanning the vault, while clients can compute the exact same digest locally to detect
//! any silent divergence in milliseconds.

use crate::error::AppResult;
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

const EMPTY_ROOT: [u8; 32] = [0u8; 32];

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

pub fn encode_root(root: &[u8; 32]) -> String {
    hex::encode(root)
}

pub fn xor_in_place(acc: &mut [u8; 32], delta: &[u8; 32]) {
    for (a, b) in acc.iter_mut().zip(delta.iter()) {
        *a ^= *b;
    }
}

/// Apply one live-file transition (`old_live` -> `new_live`) to `root` in O(1).
pub fn apply_transition(
    root: &mut [u8; 32],
    path: &str,
    old_live: Option<(i64, &str)>,
    new_live: Option<(i64, &str)>,
) {
    if let Some((rev, hash)) = old_live {
        xor_in_place(root, &file_digest(path, rev, hash));
    }
    if let Some((rev, hash)) = new_live {
        xor_in_place(root, &file_digest(path, rev, hash));
    }
}

/// Recompute the exact state hash for `vault_id` from all live rows in `files` (used for
/// verification and repair during GC).
pub fn recompute_vault_state_hash(conn: &Connection, vault_id: &str) -> AppResult<String> {
    let mut stmt = conn.prepare_cached(
        "SELECT path, rev, hash FROM files WHERE vault_id = ?1 AND deleted = 0",
    )?;
    let mut acc = EMPTY_ROOT;
    for row in stmt.query_map([vault_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?))
    })? {
        let (path, rev, hash) = row?;
        xor_in_place(&mut acc, &file_digest(&path, rev, &hash));
    }
    Ok(encode_root(&acc))
}

/// Persist a new `state_hash` onto `vaults`.
pub fn save_vault_state_hash(conn: &Connection, vault_id: &str, root: &[u8; 32]) -> AppResult<String> {
    let encoded = encode_root(root);
    conn.execute("UPDATE vaults SET state_hash = ?1 WHERE id = ?2", params![&encoded, vault_id])?;
    Ok(encoded)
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

        // Update a.md -> rev 2, then delete b.md.
        apply_transition(&mut r1, "a.md", Some((1, "aaa")), Some((2, "aaa2")));
        apply_transition(&mut r1, "b.md", Some((1, "bbb")), None);

        let mut expected = EMPTY_ROOT;
        apply_transition(&mut expected, "a.md", None, Some((2, "aaa2")));
        assert_eq!(r1, expected);
    }
}
