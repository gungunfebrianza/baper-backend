//! Server-side SQLite persistence wrappers around [`baper_sync_proto::state_hash`].

use crate::error::AppResult;
use rusqlite::{params, Connection};

pub use baper_sync_proto::state_hash::{
    apply_transition, decode_root, encode_root, file_digest, xor_in_place, EMPTY_ROOT,
};

/// Recompute the exact state hash for `vault_id` from all live rows in `files` (used for
/// verification and repair during GC).
pub fn recompute_vault_state_hash(conn: &Connection, vault_id: &str) -> AppResult<String> {
    let mut stmt = conn.prepare_cached("SELECT path, rev, hash FROM files WHERE vault_id = ?1 AND deleted = 0")?;
    let mut acc = EMPTY_ROOT;
    for row in
        stmt.query_map([vault_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)))?
    {
        let (path, rev, hash) = row?;
        xor_in_place(&mut acc, &file_digest(&path, rev, &hash));
    }
    Ok(encode_root(&acc))
}

/// Compute the hash of every vault that has none yet. Migration 010 added the column empty, and
/// a commit on top of an empty value would publish a hash that does not describe the vault.
pub fn backfill_missing_state_hashes(conn: &mut Connection) -> AppResult<()> {
    let missing = "SELECT id FROM vaults WHERE state_hash = ''";
    // Opening the store must not take the write lock when there is nothing to do.
    if !conn.prepare(missing)?.exists([])? {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let ids = tx.prepare(missing)?.query_map([], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
    for id in ids {
        let hash = recompute_vault_state_hash(&tx, &id)?;
        tx.execute("UPDATE vaults SET state_hash = ?1 WHERE id = ?2", params![hash, id])?;
    }
    tx.commit()?;
    Ok(())
}

/// Persist a new `state_hash` onto `vaults`.
pub fn save_vault_state_hash(conn: &Connection, vault_id: &str, root: &[u8; 32]) -> AppResult<String> {
    let encoded = encode_root(root);
    conn.execute("UPDATE vaults SET state_hash = ?1 WHERE id = ?2", params![&encoded, vault_id])?;
    Ok(encoded)
}
