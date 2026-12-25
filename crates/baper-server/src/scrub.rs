//! Continuous blob scrubbing: re-hash a rotating slice of the blob store so bit rot or a
//! torn write is found long before a restore needs the file.
//!
//! A blob whose content no longer matches its SHA-256 (or its recorded size) is moved to
//! `<blobs>/.quarantine/`. It then counts as missing, so `POST .../blobs/missing` asks
//! clients to upload it again, and the next upload of the same content heals the store.
//! Read errors are only reported (they may be transient); nothing is quarantined for them.

use crate::blobs::{hash_blob_file, BlobStore};
use crate::db::Db;
use crate::error::AppResult;
use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScrubReport {
    pub checked: usize,
    pub checked_bytes: u64,
    /// Content did not match the hash or size: quarantined (unless `dry_run`).
    pub corrupt: Vec<String>,
    /// Row exists but the file is gone.
    pub missing: Vec<String>,
    /// Could not be read (I/O error); left in place.
    pub unreadable: Vec<String>,
    /// Corrupt blobs whose quarantine move failed (still in place on disk).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantine_failed: Vec<String>,
    /// The rotation reached the end of the store and starts over next time.
    pub wrapped: bool,
}

/// Find all vaults (and their member user IDs) that reference any blob in `hashes`, then
/// push `WsEvent::RepairRequested` to online devices so healthy clients automatically
/// re-upload quarantined/missing blobs in the background (`ws_repair`).
pub fn broadcast_repair_requests(db: &Db, ws: &crate::ws_hub::WsHub, hashes: &[String]) -> usize {
    if hashes.is_empty() {
        return 0;
    }
    let Ok(hashes_json) = serde_json::to_string(hashes) else {
        return 0;
    };
    let Ok(vault_map) = db.with_read_conn(|conn| {
        let mut by_vault: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
        let mut stmt = conn.prepare_cached(
            "SELECT DISTINCT vb.vault_id, vb.hash
             FROM json_each(?1) je
             JOIN vault_blobs vb ON vb.hash = je.value",
        )?;
        for row in stmt.query_map([&hashes_json], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (vid, h) = row?;
            by_vault.entry(vid).or_default().push(h);
        }
        let mut out = Vec::with_capacity(by_vault.len());
        for (vid, hs) in by_vault {
            let members = crate::auth::vault_member_user_ids(conn, &vid)?;
            out.push((vid, hs, members));
        }
        Ok(out)
    }) else {
        return 0;
    };
    let mut notified = 0usize;
    for (vault_id, repair_hashes, members) in vault_map {
        let ev = baper_sync_proto::WsEvent::RepairRequested { vault_id, hashes: repair_hashes };
        for uid in members {
            ws.publish(&uid, ev.clone());
            notified += 1;
        }
    }
    notified
}

/// Verify up to `limit` blobs after `cursor` (hash order), advancing `cursor`; an empty
/// cursor starts from the beginning. With `quarantine`, corrupt files are moved away.
pub fn scrub_batch(
    db: &Db,
    blobs: &BlobStore,
    cursor: &mut String,
    limit: usize,
    quarantine: bool,
) -> AppResult<ScrubReport> {
    let after = cursor.clone();
    let rows: Vec<(String, i64, String, bool)> = db.with_read_conn(|c| {
        let mut s =
            c.prepare("SELECT hash, raw_size, storage, s3_synced FROM blobs WHERE hash > ?1 ORDER BY hash LIMIT ?2")?;
        let rows = s
            .query_map(rusqlite::params![after, limit as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? != 0))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    let mut report = ScrubReport { wrapped: rows.len() < limit, ..Default::default() };
    *cursor = if report.wrapped { String::new() } else { rows.last().map(|r| r.0.clone()).unwrap_or_default() };

    // A row GC removed after the listing above is not "missing"; re-check before reporting.
    let still_recorded = |hash: &str| -> bool {
        db.with_read_conn(|c| {
            Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM blobs WHERE hash = ?1)", [hash], |r| r.get(0))?)
        })
        .unwrap_or(true)
    };
    for (hash, raw_size, storage, s3_synced) in rows {
        if storage == "inline" {
            let inline_bytes: Option<Vec<u8>> = db
                .with_read_conn(|c| {
                    Ok(rusqlite::OptionalExtension::optional(c.query_row(
                        "SELECT data FROM blob_inline WHERE hash = ?1",
                        [&hash],
                        |r| r.get(0),
                    ))?)
                })
                .unwrap_or(None);
            match inline_bytes {
                Some(data) => {
                    report.checked += 1;
                    report.checked_bytes += data.len() as u64;
                    let actual = baper_sync_proto::sha256_hex(&data);
                    if actual != hash || data.len() as i64 != raw_size {
                        tracing::error!(%hash, %actual, len = data.len(), raw_size, "inline blob failed scrub");
                        if quarantine {
                            let _ = db.with_conn(|c| {
                                c.execute("DELETE FROM blob_inline WHERE hash = ?1", [&hash])?;
                                Ok(())
                            });
                        }
                        report.corrupt.push(hash);
                    }
                }
                None => {
                    if still_recorded(&hash) {
                        report.missing.push(hash);
                    }
                }
            }
            continue;
        }
        let path = blobs.blob_path(&hash)?;
        if !path.is_file() {
            // Locally evicted blobs intentionally tiered to S3 cold storage are not missing.
            if !s3_synced && still_recorded(&hash) {
                report.missing.push(hash);
            }
            continue;
        }
        match hash_blob_file(&path) {
            Ok((actual, len)) => {
                report.checked += 1;
                report.checked_bytes += len;
                if actual != hash || len as i64 != raw_size {
                    tracing::error!(%hash, %actual, len, raw_size, "blob failed scrub: content does not match");
                    if quarantine {
                        match blobs.quarantine(&hash) {
                            Ok(dest) => tracing::warn!(%hash, dest = %dest.display(), "corrupt blob quarantined"),
                            Err(e) => {
                                tracing::error!(%hash, error = %e, "could not quarantine corrupt blob");
                                report.quarantine_failed.push(hash.clone());
                            }
                        }
                    }
                    report.corrupt.push(hash);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if still_recorded(&hash) {
                    report.missing.push(hash);
                }
            }
            Err(e) => {
                // zstd frame errors surface as InvalidData/Other: the stored file is damaged.
                if matches!(e.kind(), std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof) {
                    tracing::error!(%hash, error = %e, "blob failed scrub: cannot be decoded");
                    if quarantine {
                        match blobs.quarantine(&hash) {
                            Ok(dest) => tracing::warn!(%hash, dest = %dest.display(), "corrupt blob quarantined"),
                            Err(e) => {
                                tracing::error!(%hash, error = %e, "could not quarantine corrupt blob");
                                report.quarantine_failed.push(hash.clone());
                            }
                        }
                    }
                    report.corrupt.push(hash);
                } else {
                    tracing::warn!(%hash, error = %e, "blob could not be read during scrub");
                    report.unreadable.push(hash);
                }
            }
        }
    }
    crate::metrics::record_scrub(&report);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use baper_sync_proto::sha256_hex;
    use rusqlite::params;

    #[tokio::test]
    async fn detects_and_quarantines_corrupt_blobs_and_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("baper.db")).unwrap();
        let blobs = BlobStore::open(&dir.path().join("blobs"), 1 << 20, 3).unwrap();
        let mut hashes = Vec::new();
        for i in 0..3 {
            let data = format!("blob number {i} with some text in it").into_bytes();
            let h = sha256_hex(&data);
            let st = blobs.put_bytes(&h, bytes::Bytes::from(data)).await.unwrap();
            db.with_conn(|c| {
                c.execute(
                    "INSERT INTO blobs (hash, raw_size, stored_size, compressed, created_at) VALUES (?1, ?2, ?3, 0, 0)",
                    params![h, st.raw_size, st.stored_size],
                )?;
                Ok(())
            })
            .unwrap();
            hashes.push(h);
        }
        hashes.sort();
        // Flip a byte in the middle blob (stored raw: BRAW header + bytes).
        let victim = hashes[1].clone();
        let p = blobs.blob_path(&victim).unwrap();
        let mut bytes = std::fs::read(&p).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&p, bytes).unwrap();

        let mut cursor = String::new();
        let first = scrub_batch(&db, &blobs, &mut cursor, 2, true).unwrap();
        assert_eq!(first.checked, 2);
        assert_eq!(first.corrupt, vec![victim.clone()]);
        assert!(!first.wrapped);
        assert!(!blobs.exists(&victim), "corrupt blob moved out of the store");
        assert_eq!(std::fs::read_dir(blobs.root().join(".quarantine")).unwrap().count(), 1);

        let second = scrub_batch(&db, &blobs, &mut cursor, 2, true).unwrap();
        assert_eq!(second.checked, 1);
        assert!(second.wrapped && cursor.is_empty());

        // Next rotation reports the quarantined blob as missing (clients will re-upload it).
        let third = scrub_batch(&db, &blobs, &mut cursor, 10, true).unwrap();
        assert_eq!(third.missing, vec![victim]);
        assert!(third.corrupt.is_empty());
    }
}
