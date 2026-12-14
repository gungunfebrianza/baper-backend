use crate::blobs::BlobStore;
use crate::db::{now_ms, Db};
use crate::error::AppResult;
use crate::routes::uploads::UPLOAD_IDLE_MS;
use rusqlite::params;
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
    /// Chunk recipes (`blob_chunks`) dropped because their vault no longer sees the blob.
    pub pruned_recipes: usize,
}

/// `blob_chunks` rows whose composed blob is still referenced by the recipe's vault (a live
/// file, kept revision or snapshot): their chunks stay stored and visible.
const LIVE_RECIPE: &str = "(EXISTS (SELECT 1 FROM files f WHERE f.vault_id = bc.vault_id AND f.hash = bc.hash)
      OR EXISTS (SELECT 1 FROM revisions r WHERE r.vault_id = bc.vault_id AND r.hash = bc.hash)
      OR EXISTS (SELECT 1 FROM vault_snapshots s WHERE s.vault_id = bc.vault_id AND s.blob_hash = bc.hash))";

/// Garbage-collect expired revisions, expired soft-deleted file tombstones, and
/// unreferenced CAS blobs older than `retention_days`.
pub fn run_gc(db: &Db, blobs: &BlobStore, retention_days: u64, dry_run: bool) -> AppResult<GcReport> {
    // Never delete blobs while a backup of this process is between its DB copy and blob copy.
    let _guard = crate::backup::maintenance_lock();
    let cutoff = now_ms() - (retention_days as i64) * 24 * 3600 * 1000;
    let mut report = GcReport { dry_run, ..Default::default() };

    let (orphan_hashes, freed_bytes, upload_files) = db.with_conn(|conn| {
        let tx = conn.transaction()?;

        // 1. Prune old revisions beyond retention window, keeping at least the latest revision of every live file.
        let pruned_revs = if dry_run {
            tx.query_row(
                "SELECT COUNT(*) FROM revisions r
                 WHERE r.created_at < ?1
                   AND NOT EXISTS (
                     SELECT 1 FROM files f
                     WHERE f.vault_id = r.vault_id AND f.path = r.path AND f.rev = r.rev AND f.deleted = 0
                   )",
                [cutoff],
                |r| r.get::<_, i64>(0),
            )? as usize
        } else {
            tx.execute(
                "DELETE FROM revisions
                 WHERE created_at < ?1
                   AND NOT EXISTS (
                     SELECT 1 FROM files f
                     WHERE f.vault_id = revisions.vault_id AND f.path = revisions.path AND f.rev = revisions.rev AND f.deleted = 0
                   )",
                [cutoff],
            )?
        };
        report.pruned_revisions = pruned_revs;

        // 2. Prune soft-deleted tombstones older than cutoff (changes log still carries seq for catch-up).
        let pruned_tombs = if dry_run {
            tx.query_row(
                "SELECT COUNT(*) FROM files WHERE deleted = 1 AND deleted_at IS NOT NULL AND deleted_at < ?1",
                [cutoff],
                |r| r.get::<_, i64>(0),
            )? as usize
        } else {
            tx.execute(
                "DELETE FROM files WHERE deleted = 1 AND deleted_at IS NOT NULL AND deleted_at < ?1",
                [cutoff],
            )?
        };
        report.pruned_tombstones = pruned_tombs;

        // 2b. Compact redundant superseded change-log rows older than cutoff
        // (keeps the latest seq per (vault_id, path) so lagging devices still catch up).
        let compacted = if dry_run {
            tx.query_row(
                "SELECT COUNT(*) FROM changes c
                 WHERE c.created_at < ?1
                   AND EXISTS (
                     SELECT 1 FROM changes c2
                     WHERE c2.vault_id = c.vault_id AND c2.path = c.path AND c2.seq > c.seq
                   )",
                [cutoff],
                |r| r.get::<_, i64>(0),
            )? as usize
        } else {
            tx.execute(
                "DELETE FROM changes
                 WHERE created_at < ?1
                   AND EXISTS (
                     SELECT 1 FROM changes c2
                     WHERE c2.vault_id = changes.vault_id AND c2.path = changes.path AND c2.seq > changes.seq
                   )",
                [cutoff],
            )?
        };
        report.compacted_changes = compacted;

        // 3. Collect all hashes still referenced by any live file, kept revision, or snapshot.
        let mut referenced = HashSet::new();
        {
            let mut s1 = tx.prepare("SELECT DISTINCT hash FROM files WHERE hash != ''")?;
            for h in s1.query_map([], |r| r.get::<_, String>(0))? {
                referenced.insert(h?);
            }
            let mut s2 = tx.prepare("SELECT DISTINCT hash FROM revisions WHERE hash != ''")?;
            for h in s2.query_map([], |r| r.get::<_, String>(0))? {
                referenced.insert(h?);
            }
            let mut s3 = tx.prepare("SELECT DISTINCT blob_hash FROM vault_snapshots WHERE blob_hash != ''")?;
            for h in s3.query_map([], |r| r.get::<_, String>(0))? {
                referenced.insert(h?);
            }
            // Chunks named by the recipe of a blob its vault still references.
            let mut s4 = tx.prepare(&format!("SELECT DISTINCT bc.chunk_hash FROM blob_chunks bc WHERE {LIVE_RECIPE}"))?;
            for h in s4.query_map([], |r| r.get::<_, String>(0))? {
                referenced.insert(h?);
            }
        }

        // 4. Find DB blobs not referenced anywhere and older than 1 hour (grace window for in-flight uploads).
        let blob_grace = now_ms() - 3600 * 1000;

        // 3b. Drop vault visibility of blobs the vault itself no longer references
        // (uploaded but never committed, or whose revisions were pruned above), after
        // the same grace window. Storage stays while any other vault references it. Chunks
        // of a live recipe stay visible so clients can download them by hash.
        let vis_sql_where = format!(
            "vault_blobs.created_at < ?1
               AND NOT EXISTS (SELECT 1 FROM files f WHERE f.vault_id = vault_blobs.vault_id AND f.hash = vault_blobs.hash)
               AND NOT EXISTS (SELECT 1 FROM revisions r WHERE r.vault_id = vault_blobs.vault_id AND r.hash = vault_blobs.hash)
               AND NOT EXISTS (SELECT 1 FROM vault_snapshots s
                               WHERE s.vault_id = vault_blobs.vault_id AND s.blob_hash = vault_blobs.hash)
               AND NOT EXISTS (SELECT 1 FROM blob_chunks bc
                               WHERE bc.vault_id = vault_blobs.vault_id AND bc.chunk_hash = vault_blobs.hash
                                 AND {LIVE_RECIPE})"
        );
        let vis_cutoff = if retention_days == 0 { i64::MAX } else { blob_grace };
        report.pruned_visibility = if dry_run {
            tx.query_row(&format!("SELECT COUNT(*) FROM vault_blobs WHERE {vis_sql_where}"), [vis_cutoff], |r| {
                r.get::<_, i64>(0)
            })? as usize
        } else {
            tx.execute(&format!("DELETE FROM vault_blobs WHERE {vis_sql_where}"), [vis_cutoff])?
        };

        let mut orphans = Vec::new();
        let mut freed: i64 = 0;
        {
            let mut sb = tx.prepare("SELECT hash, stored_size, created_at FROM blobs")?;
            let rows = sb.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))?;
            for row in rows {
                let (hash, stored_size, created_at) = row?;
                if !referenced.contains(&hash) && (retention_days == 0 || created_at < blob_grace) {
                    orphans.push(hash);
                    freed += stored_size;
                }
            }
        }

        if !dry_run {
            for h in &orphans {
                tx.execute("DELETE FROM blobs WHERE hash = ?1", [h])?;
                tx.execute("DELETE FROM vault_blobs WHERE hash = ?1", [h])?;
            }
        }

        // 4b. Recipes of blobs their vault can no longer see (visibility pruned or blob
        // collected above). In a dry run this counts recipes whose visibility row or blob
        // would go.
        report.pruned_recipes = if dry_run {
            let orphan_set: HashSet<&String> = orphans.iter().collect();
            let recipes: Vec<(String, String)> = {
                let mut s = tx.prepare("SELECT DISTINCT vault_id, hash FROM blob_chunks")?;
                let rows = s
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };
            let mut survives = tx.prepare(&format!(
                "SELECT EXISTS(SELECT 1 FROM vault_blobs WHERE vault_id = ?2 AND hash = ?3 AND NOT ({vis_sql_where}))"
            ))?;
            let mut n = 0;
            for (v, h) in &recipes {
                let visible: bool = survives.query_row(params![vis_cutoff, v, h], |r| r.get(0))?;
                if !visible || orphan_set.contains(h) {
                    n += 1;
                }
            }
            n
        } else {
            let before: i64 =
                tx.query_row("SELECT COUNT(*) FROM (SELECT DISTINCT vault_id, hash FROM blob_chunks)", [], |r| r.get(0))?;
            tx.execute(
                "DELETE FROM blob_chunks WHERE NOT EXISTS (
                     SELECT 1 FROM vault_blobs vb WHERE vb.vault_id = blob_chunks.vault_id AND vb.hash = blob_chunks.hash
                 )",
                [],
            )?;
            let after: i64 =
                tx.query_row("SELECT COUNT(*) FROM (SELECT DISTINCT vault_id, hash FROM blob_chunks)", [], |r| r.get(0))?;
            (before - after) as usize
        };

        // 5. Resumable uploads idle for more than 24 h.
        let upload_cutoff = now_ms() - UPLOAD_IDLE_MS;
        let stale_uploads: Vec<String> = {
            let mut s = tx.prepare("SELECT id FROM uploads WHERE updated_at < ?1")?;
            let rows = s.query_map([upload_cutoff], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
            rows
        };
        if !dry_run {
            tx.execute("DELETE FROM uploads WHERE updated_at < ?1", [upload_cutoff])?;
        }
        let live_uploads: HashSet<String> = {
            let mut s = tx.prepare("SELECT id FROM uploads")?;
            let rows = s.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<HashSet<_>, _>>()?;
            rows
        };

        if !dry_run {
            tx.commit()?;
        } else {
            drop(tx);
        }

        // Also catch stray disk blobs missing from DB (older than the grace window, so a
        // blob whose upload is just being recorded is never removed).
        for disk_hash in blobs.list_hashes()? {
            if !referenced.contains(&disk_hash) && !orphans.contains(&disk_hash) {
                let in_db: bool =
                    conn.query_row("SELECT EXISTS(SELECT 1 FROM blobs WHERE hash = ?1)", [&disk_hash], |r| r.get(0))?;
                if !in_db && (retention_days == 0 || blobs.modified_ms(&disk_hash).is_some_and(|m| m < blob_grace)) {
                    orphans.push(disk_hash);
                }
            }
        }

        // Partial upload files: those of stale uploads, plus files without a row.
        let mut upload_files = Vec::new();
        let mut pruned_uploads = stale_uploads.len();
        if let Ok(entries) = std::fs::read_dir(blobs.uploads_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let Some(id) = name.strip_suffix(".part") else { continue };
                let stale = stale_uploads.iter().any(|s| s == id);
                let unknown = !stale && !live_uploads.contains(id) && {
                    let mtime = entry.metadata().ok().and_then(|m| m.modified().ok());
                    mtime.is_some_and(|t| {
                        let ms = t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
                        ms < blob_grace
                    })
                };
                if unknown {
                    pruned_uploads += 1;
                }
                if stale || unknown {
                    upload_files.push(entry.path());
                }
            }
        }
        report.pruned_uploads = pruned_uploads;

        Ok((orphans, freed, upload_files))
    })?;

    report.pruned_blobs = orphan_hashes.len();
    report.freed_bytes = freed_bytes;

    if !dry_run {
        for h in &orphan_hashes {
            let _ = blobs.delete(h);
        }
        for f in &upload_files {
            let _ = std::fs::remove_file(f);
        }
    }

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
