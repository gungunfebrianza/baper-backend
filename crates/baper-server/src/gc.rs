use crate::blobs::BlobStore;
use crate::db::{now_ms, Db};
use crate::error::{AppResult, LogErr};
use crate::routes::uploads::UPLOAD_IDLE_MS;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize)]
pub struct GcReport {
    pub dry_run: bool,
    pub pruned_revisions: usize,
    pub pruned_tombstones: usize,
    pub compacted_changes: usize,
    pub pruned_blobs: usize,
    pub freed_bytes: i64,
    /// Vault visibility rows dropped for blobs the vault no longer references.
    pub pruned_visibility: usize,
    /// Resumable uploads idle for more than 24 h (plus stray partial files) removed.
    pub pruned_uploads: usize,
    /// Leftover `.tmp/` files (crashed or killed uploads) older than one hour removed.
    pub pruned_tmp_files: usize,
    pub freed_tmp_bytes: u64,
    /// Vaults whose `live_bytes` / `live_files` counters had drifted and were repaired.
    pub recounted_vaults: usize,
    /// Chunk recipes (`blob_chunks`) dropped because their vault no longer sees the blob.
    pub pruned_recipes: usize,
    /// Blob files that could not be removed from disk (their DB rows were kept for retry).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub delete_failures: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Orphan blobs deleted per writer-lock acquisition (keeps commit latency flat).
const ORPHAN_BATCH: i64 = 500;
/// Grace window before an unreferenced blob (or a stray file) may be removed.
const BLOB_GRACE_MS: i64 = 3600 * 1000;
/// `.tmp/` files untouched this long are leftovers (active uploads write continuously).
pub const TMP_GRACE: std::time::Duration = std::time::Duration::from_secs(3600);

/// Blob not referenced by any file, kept revision or snapshot, nor a chunk of a live per-vault
/// or global virtual (`BVIR`) recipe (`?1` = hash). Protecting global `virtual_blob_chunks`
/// prevents cross-vault dedup from losing chunks when the originating vault drops its recipe.
const UNREFERENCED: &str = "NOT EXISTS (SELECT 1 FROM files f WHERE f.hash = ?1)
     AND NOT EXISTS (SELECT 1 FROM revisions r WHERE r.hash = ?1)
     AND NOT EXISTS (SELECT 1 FROM vault_snapshots s WHERE s.blob_hash = ?1)
     AND NOT EXISTS (SELECT 1 FROM blob_chunks bc WHERE bc.chunk_hash = ?1
       AND (EXISTS (SELECT 1 FROM files f WHERE f.vault_id = bc.vault_id AND f.hash = bc.hash)
         OR EXISTS (SELECT 1 FROM revisions r WHERE r.vault_id = bc.vault_id AND r.hash = bc.hash)
         OR EXISTS (SELECT 1 FROM vault_snapshots s WHERE s.vault_id = bc.vault_id AND s.blob_hash = bc.hash)))
     AND NOT EXISTS (SELECT 1 FROM virtual_blob_chunks vbc WHERE vbc.chunk_hash = ?1
       AND (EXISTS (SELECT 1 FROM files f WHERE f.hash = vbc.hash)
         OR EXISTS (SELECT 1 FROM revisions r WHERE r.hash = vbc.hash)
         OR EXISTS (SELECT 1 FROM vault_snapshots s WHERE s.blob_hash = vbc.hash)))";

/// `blob_chunks bc` rows whose composed blob is still referenced by the recipe's vault (a
/// live file, kept revision or snapshot): their chunks stay stored and visible.
const LIVE_RECIPE: &str = "(EXISTS (SELECT 1 FROM files f WHERE f.vault_id = bc.vault_id AND f.hash = bc.hash)
      OR EXISTS (SELECT 1 FROM revisions r WHERE r.vault_id = bc.vault_id AND r.hash = bc.hash)
      OR EXISTS (SELECT 1 FROM vault_snapshots s WHERE s.vault_id = bc.vault_id AND s.blob_hash = bc.hash))";

fn is_unreferenced(conn: &rusqlite::Connection, hash: &str) -> AppResult<bool> {
    Ok(conn.query_row(&format!("SELECT {UNREFERENCED}"), [hash], |r| r.get(0))?)
}

fn count(conn: &rusqlite::Connection, sql: &str, p: impl rusqlite::Params) -> AppResult<usize> {
    Ok(conn.query_row(sql, p, |r| r.get::<_, i64>(0))? as usize)
}

/// Garbage-collect expired revisions, expired soft-deleted file tombstones, and
/// unreferenced CAS blobs older than `retention_days`.
///
/// Runs in phases so the single writer lock is only held for short database work:
/// 1. metadata pruning (revisions, tombstones, change log, visibility, stale uploads,
///    counter repair) in one write transaction;
/// 2. unreferenced blobs, found with indexed anti-joins on a reader and deleted in
///    batches of [`ORPHAN_BATCH`]: each candidate is re-checked and its file removed
///    *while the writer is held*, so no upload or commit can start using a blob between
///    its row being deleted and its file being removed (uploads re-check the file under
///    the writer in `record_blob`);
/// 3. stray files on disk without a row, walked shard by shard (memory stays at one
///    shard's worth of hashes instead of the whole store);
/// 4. partial upload files and `.tmp/` leftovers.
pub fn run_gc(db: &Db, blobs: &BlobStore, retention_days: u64, dry_run: bool) -> AppResult<GcReport> {
    run_gc_with_s3(db, blobs, None, retention_days, dry_run)
}

/// Garbage-collect expired revisions, tombstones, unreferenced local blobs, and (when `s3` is
/// configured) asynchronously delete unreferenced `s3_synced` objects from S3/R2 cold storage.
pub fn run_gc_with_s3(
    db: &Db,
    blobs: &BlobStore,
    s3: Option<&crate::s3::S3Config>,
    retention_days: u64,
    dry_run: bool,
) -> AppResult<GcReport> {
    // Never delete blobs while a backup (in this process or another) is between its DB copy and blob copy.
    let lock_dir = db.path().parent().unwrap_or_else(|| blobs.root());
    let _guard = crate::backup::maintenance_lock_dir(lock_dir);
    let now = now_ms();
    let cutoff = now - (retention_days as i64) * 24 * 3600 * 1000;
    let no_grace = retention_days == 0;
    let blob_grace = now - BLOB_GRACE_MS;
    let vis_cutoff = if no_grace { i64::MAX } else { blob_grace };
    let upload_cutoff = now - UPLOAD_IDLE_MS;
    let mut report = GcReport { dry_run, ..Default::default() };

    // --- Phase 1: metadata -------------------------------------------------------------
    // 1. Revisions beyond retention. Kept: the live revision of every file, and each path's
    //    newest revision from before the cutoff (its state when the retention window
    //    opens), so `manifest?at=` and restores are complete for any time in the window.
    //    Pre-cutoff deletions go: "no revision" already means "absent" at that time.
    let revs_where = "created_at < ?1
           AND NOT EXISTS (
             SELECT 1 FROM files f
             WHERE f.vault_id = revisions.vault_id AND f.path = revisions.path AND f.rev = revisions.rev AND f.deleted = 0
           )
           AND (
             deleted = 1
             OR EXISTS (
               SELECT 1 FROM revisions r2
               WHERE r2.vault_id = revisions.vault_id AND r2.path = revisions.path AND r2.created_at < ?1
                 AND (r2.rev > revisions.rev OR (r2.rev = revisions.rev AND r2.id > revisions.id))
             )
           )";
    // 2. Tombstones beyond retention (the change log keeps their last seq for catch-up, and
    //    commits continue the path's revision numbering from it).
    let tombs_where = "deleted = 1 AND deleted_at IS NOT NULL AND deleted_at < ?1";
    // 2b. Superseded change-log rows beyond retention (the latest per path is kept).
    let changes_where = "created_at < ?1
           AND EXISTS (
             SELECT 1 FROM changes c2
             WHERE c2.vault_id = changes.vault_id AND c2.path = changes.path AND c2.seq > changes.seq
           )";
    // 3. Vault visibility of blobs the vault itself no longer references (after the grace
    //    window). Storage stays while any other vault references it. Chunks of a live
    //    recipe stay visible, so clients can download them by hash.
    let vis_where = format!(
        "vault_blobs.created_at < ?1
           AND NOT EXISTS (SELECT 1 FROM files f WHERE f.vault_id = vault_blobs.vault_id AND f.hash = vault_blobs.hash)
           AND NOT EXISTS (SELECT 1 FROM revisions r WHERE r.vault_id = vault_blobs.vault_id AND r.hash = vault_blobs.hash)
           AND NOT EXISTS (SELECT 1 FROM vault_snapshots s
                           WHERE s.vault_id = vault_blobs.vault_id AND s.blob_hash = vault_blobs.hash)
           AND NOT EXISTS (SELECT 1 FROM blob_chunks bc
                           WHERE bc.vault_id = vault_blobs.vault_id AND bc.chunk_hash = vault_blobs.hash
                             AND {LIVE_RECIPE})"
    );
    let drift_where =
        "live_bytes != (SELECT COALESCE(SUM(size), 0) FROM files f WHERE f.vault_id = vaults.id AND f.deleted = 0)
            OR live_files != (SELECT COUNT(*) FROM files f WHERE f.vault_id = vaults.id AND f.deleted = 0)";

    let stale_uploads: Vec<String> = if dry_run {
        db.with_read_conn(|c| {
            report.pruned_revisions =
                count(c, &format!("SELECT COUNT(*) FROM revisions WHERE {revs_where}"), [cutoff])?;
            report.pruned_tombstones = count(c, &format!("SELECT COUNT(*) FROM files WHERE {tombs_where}"), [cutoff])?;
            report.compacted_changes =
                count(c, &format!("SELECT COUNT(*) FROM changes WHERE {changes_where}"), [cutoff])?;
            report.pruned_visibility =
                count(c, &format!("SELECT COUNT(*) FROM vault_blobs WHERE {vis_where}"), [vis_cutoff])?;
            // Recipes whose blob the vault would no longer see.
            report.pruned_recipes = count(
                c,
                &format!(
                    "SELECT COUNT(*) FROM (SELECT DISTINCT bc.vault_id, bc.hash FROM blob_chunks bc
                     WHERE NOT EXISTS (SELECT 1 FROM vault_blobs WHERE vault_blobs.vault_id = bc.vault_id
                                       AND vault_blobs.hash = bc.hash AND NOT ({vis_where})))"
                ),
                [vis_cutoff],
            )?;
            report.recounted_vaults = count(c, &format!("SELECT COUNT(*) FROM vaults WHERE {drift_where}"), [])?;
            let mut s = c.prepare("SELECT id FROM uploads WHERE updated_at < ?1")?;
            let ids = s.query_map([upload_cutoff], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
            Ok(ids)
        })?
    } else {
        db.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            report.pruned_revisions = tx.execute(&format!("DELETE FROM revisions WHERE {revs_where}"), [cutoff])?;
            report.pruned_tombstones = tx.execute(&format!("DELETE FROM files WHERE {tombs_where}"), [cutoff])?;
            report.compacted_changes = tx.execute(&format!("DELETE FROM changes WHERE {changes_where}"), [cutoff])?;
            report.pruned_visibility = tx.execute(&format!("DELETE FROM vault_blobs WHERE {vis_where}"), [vis_cutoff])?;
            // Triggers keep the counters exact; this repairs drift from anything outside them.
            report.recounted_vaults = tx.execute(
                &format!(
                    "UPDATE vaults SET
                        live_bytes = (SELECT COALESCE(SUM(size), 0) FROM files f WHERE f.vault_id = vaults.id AND f.deleted = 0),
                        live_files = (SELECT COUNT(*) FROM files f WHERE f.vault_id = vaults.id AND f.deleted = 0)
                     WHERE {drift_where}"
                ),
                [],
            )?;
            let ids: Vec<String> = {
                let mut s = tx.prepare("SELECT id FROM uploads WHERE updated_at < ?1")?;
                let rows = s.query_map([upload_cutoff], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
                rows
            };
            tx.execute("DELETE FROM uploads WHERE updated_at < ?1", [upload_cutoff])?;
            tx.commit()?;
            Ok(ids)
        })?
    };
    if report.recounted_vaults > 0 && !dry_run {
        tracing::warn!(vaults = report.recounted_vaults, "gc repaired drifted vault storage counters");
    }

    // --- Phase 2: unreferenced blobs, in batches ---------------------------------------------
    let mut s3_to_delete: Vec<String> = Vec::new();
    let mut after = String::new();
    loop {
        let page: Vec<(String, i64, String, i64)> = db.with_read_conn(|c| {
            let mut s = c.prepare(&format!(
                "SELECT b.hash, b.stored_size, b.storage, b.s3_synced FROM blobs b
                 WHERE b.hash > ?2 AND (?3 OR b.created_at < ?4) AND {}
                 ORDER BY b.hash LIMIT ?5",
                UNREFERENCED.replace("?1", "b.hash")
            ))?;
            let rows = s
                .query_map(rusqlite::params![0, after, no_grace, blob_grace, ORPHAN_BATCH], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })?;
        let Some((last, _, _, _)) = page.last() else { break };
        after = last.clone();
        let full_page = page.len() as i64 == ORPHAN_BATCH;

        if dry_run {
            report.pruned_blobs += page.len();
            report.freed_bytes += page.iter().map(|(_, s, _, _)| s).sum::<i64>();
        } else {
            let (n, freed, failed, s3_batch) = db.with_conn(|conn| {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let mut gone = 0usize;
                let mut freed = 0i64;
                let mut failed = 0usize;
                let mut s3_gone = Vec::new();
                for (hash, stored_size, storage, s3_synced) in &page {
                    let still: bool = tx.query_row(
                        &format!("SELECT EXISTS(SELECT 1 FROM blobs WHERE hash = ?1 AND (?2 OR created_at < ?3)) AND {UNREFERENCED}"),
                        rusqlite::params![hash, no_grace, blob_grace],
                        |r| r.get(0),
                    )?;
                    if !still {
                        continue;
                    }
                    // Inline blobs have no file on disk; delete disk file for file/virtual blobs.
                    if storage != "inline" {
                        if let Err(e) = blobs.delete(hash) {
                            tracing::error!(%hash, error = %e, "gc failed to delete blob file; keeping row for retry");
                            failed += 1;
                            continue;
                        }
                    }
                    tx.execute("DELETE FROM blobs WHERE hash = ?1", [hash])?;
                    tx.execute("DELETE FROM vault_blobs WHERE hash = ?1", [hash])?;
                    if *s3_synced != 0 {
                        s3_gone.push(hash.clone());
                    }
                    gone += 1;
                    freed += stored_size;
                }
                tx.commit()?;
                Ok((gone, freed, failed, s3_gone))
            })?;
            report.pruned_blobs += n;
            report.freed_bytes += freed;
            report.delete_failures += failed;
            s3_to_delete.extend(s3_batch);
        }
        if !full_page {
            break;
        }
    }

    if !dry_run && !s3_to_delete.is_empty() {
        if let Some(s3_cfg) = s3 {
            let s3_c = s3_cfg.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    for hash in s3_to_delete {
                        let key = s3_c.object_key(&hash);
                        if let Err(e) = s3_c.delete_object(&key).await {
                            tracing::warn!(%hash, error = %e, "gc failed to delete S3 cold-tier object");
                        }
                    }
                });
            }
        }
    }

    // Recipes of blobs their vault can no longer see (visibility pruned or blob collected).
    if !dry_run {
        report.pruned_recipes = db.with_conn(|conn| {
            let before: i64 =
                conn.query_row("SELECT COUNT(*) FROM (SELECT DISTINCT vault_id, hash FROM blob_chunks)", [], |r| r.get(0))?;
            conn.execute(
                "DELETE FROM blob_chunks WHERE NOT EXISTS (
                     SELECT 1 FROM vault_blobs vb WHERE vb.vault_id = blob_chunks.vault_id AND vb.hash = blob_chunks.hash
                 )",
                [],
            )?;
            let after: i64 =
                conn.query_row("SELECT COUNT(*) FROM (SELECT DISTINCT vault_id, hash FROM blob_chunks)", [], |r| r.get(0))?;
            Ok((before - after) as usize)
        })?;
    }

    // --- Phase 3: stray disk files without a row, one shard at a time -----------------------
    for shard in blobs.shard_names()? {
        let on_disk = blobs.list_shard(&shard)?;
        if on_disk.is_empty() {
            continue;
        }
        let upper = format!("{shard}g"); // 'g' sorts after every hex digit
        let known: HashSet<String> = db.with_read_conn(|c| {
            let mut s = c.prepare("SELECT hash FROM blobs WHERE hash >= ?1 AND hash < ?2")?;
            let rows = s.query_map([&shard, &upper], |r| r.get::<_, String>(0))?.collect::<Result<HashSet<_>, _>>()?;
            Ok(rows)
        })?;
        let candidates: Vec<String> = on_disk
            .into_iter()
            .filter(|h| !known.contains(h))
            .filter(|h| no_grace || blobs.modified_ms(h).is_some_and(|m| m < blob_grace))
            .collect();
        if candidates.is_empty() {
            continue;
        }
        if dry_run {
            report.pruned_blobs += db.with_read_conn(|c| {
                let mut n = 0;
                for h in &candidates {
                    if is_unreferenced(c, h)? {
                        n += 1;
                    }
                }
                Ok(n)
            })?;
            continue;
        }
        report.pruned_blobs += db.with_conn(|conn| {
            let c = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut n = 0;
            for h in &candidates {
                let in_db: bool =
                    c.query_row("SELECT EXISTS(SELECT 1 FROM blobs WHERE hash = ?1)", [h], |r| r.get(0))?;
                if !in_db && is_unreferenced(&c, h)? && blobs.delete(h).unwrap_or(false) {
                    n += 1;
                }
            }
            c.commit()?;
            Ok(n)
        })?;
    }

    // --- Phase 4: partial upload files and `.tmp/` leftovers ---------------------------------
    let live_uploads: HashSet<String> = db.with_read_conn(|c| {
        let mut s = c.prepare("SELECT id FROM uploads")?;
        let rows = s.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<HashSet<_>, _>>()?;
        Ok(rows)
    })?;
    let stale: HashSet<&str> = stale_uploads.iter().map(String::as_str).collect();
    let mut pruned_uploads = stale_uploads.len();
    if let Ok(entries) = std::fs::read_dir(blobs.uploads_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(id) = name.strip_suffix(".part") else { continue };
            let is_stale = stale.contains(id);
            let unknown = !is_stale && !live_uploads.contains(id) && {
                let mtime = entry.metadata().ok().and_then(|m| m.modified().ok());
                mtime.is_some_and(|t| {
                    let ms = t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
                    ms < blob_grace
                })
            };
            if unknown {
                pruned_uploads += 1;
            }
            if (is_stale || unknown) && !dry_run {
                if let Err(e) = std::fs::remove_file(entry.path()) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        tracing::warn!(path = %entry.path().display(), error = %e, "gc failed to remove stale upload file");
                    }
                }
            }
        }
    }
    report.pruned_uploads = pruned_uploads;
    if !dry_run {
        db.with_conn(|c| {
            crate::idempotency::prune_expired(c, now)?;
            let now_s = crate::db::now_secs();
            c.execute("DELETE FROM device_pairings WHERE expires_at < ?1", [now_s])?;
            c.execute("DELETE FROM webauthn_challenges WHERE expires_at < ?1", [now_s])?;
            let audit_cutoff = now - 180 * 24 * 3600 * 1000;
            c.execute(
                "DELETE FROM admin_audit_log WHERE created_at < ?1
                 OR id NOT IN (SELECT id FROM admin_audit_log ORDER BY id DESC LIMIT 10000)",
                [audit_cutoff],
            )?;
            // Verify & repair any drifted vault rolling state hashes.
            let vault_ids: Vec<(String, String)> = {
                let mut s = c.prepare("SELECT id, state_hash FROM vaults")?;
                let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
                rows
            };
            for (vid, cur_sh) in vault_ids {
                if let Ok(recomputed) = crate::state_hash::recompute_vault_state_hash(c, &vid) {
                    if recomputed != cur_sh {
                        let _ = c.execute(
                            "UPDATE vaults SET state_hash = ?1 WHERE id = ?2",
                            rusqlite::params![recomputed, vid],
                        );
                    }
                }
            }
            c.execute_batch("PRAGMA wal_checkpoint(PASSIVE); PRAGMA optimize;")?;
            Ok(())
        })
        .log_warn("gc failed post-run idempotency prune / WAL checkpoint");
    }
    let (tmp_n, tmp_bytes) = blobs.sweep_tmp(TMP_GRACE, dry_run);
    report.pruned_tmp_files = tmp_n;
    report.freed_tmp_bytes = tmp_bytes;

    Ok(report)
}

/// Create an atomic online SQLite backup, blob copies and a JSON manifest inside `out_dir`
/// (see [`crate::backup::run_backup`]). Returns the number of blobs listed.
pub fn run_backup(db: &Db, blobs: &BlobStore, out_dir: &Path) -> AppResult<usize> {
    Ok(crate::backup::run_backup(db, blobs, out_dir, &crate::backup::BackupOptions::default())?.blob_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use baper_sync_proto::sha256_hex;
    use rusqlite::params;

    #[tokio::test]
    async fn gc_prunes_unreferenced_blobs_and_backup_writes_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("baper.db")).unwrap();
        let blobs = BlobStore::open(&dir.path().join("blobs"), 1024 * 1024, 3).unwrap();

        let data = b"orphaned blob data".to_vec();
        let hash = sha256_hex(&data);
        let stored = blobs.put_bytes(&hash, bytes::Bytes::from(data)).await.unwrap();
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO blobs (hash, raw_size, stored_size, compressed, created_at) VALUES (?1, ?2, ?3, 1, 0)",
                params![hash, stored.raw_size, stored.stored_size],
            )?;
            Ok(())
        })
        .unwrap();

        // Backup writes db + manifest
        let bak_dir = dir.path().join("backups");
        let n = run_backup(&db, &blobs, &bak_dir).unwrap();
        assert_eq!(n, 1);

        // Dry run detects 1 orphan blob without deleting
        let dry = run_gc(&db, &blobs, 0, true).unwrap();
        assert_eq!(dry.pruned_blobs, 1);
        assert!(blobs.exists(&hash));

        // Real GC deletes the orphan blob from DB and disk
        let real = run_gc(&db, &blobs, 0, false).unwrap();
        assert_eq!(real.pruned_blobs, 1);
        assert!(!blobs.exists(&hash));
    }
}
