//! Backups with an integrity check and incremental, content-addressed blob copies, plus the
//! restore drill that proves a backup can be restored.
//!
//! Layout of a backup directory:
//!
//! ```text
//! <out>/baper-<stamp>.db         online SQLite copy (checked with PRAGMA integrity_check)
//! <out>/manifest-<stamp>.json    what the backup holds (blob hashes, integrity result)
//! <out>/blobs/<aa>/<hash>.zst    blob files, shared by every backup in <out>
//! ```
//!
//! Blob files are content-addressed and immutable, so each backup copies only the blobs
//! not already in `<out>/blobs/` (or whose stored size changed, e.g. after
//! `blobs downgrade-raw`). The directory is therefore cheap to sync offsite with tools that
//! skip existing files (`rclone copy`, `restic backup`): only new blobs and the new DB move.
//! A DB that fails the integrity check is kept as `baper-<stamp>.db.corrupt` (never pruned as
//! a backup, never picked as the latest) and the backup fails.

use crate::blobs::{hash_blob_file, BlobStore};
use crate::db::{now_ms, Db};
use crate::error::{AppError, AppResult};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

/// Serialises GC and backups both inside one process and across processes (e.g. a CLI `gc`
/// running beside a live `serve` backup) via an advisory lock file `<data_dir>/.maintenance.lock`.
static MAINTENANCE: Mutex<()> = Mutex::new(());

pub(crate) struct MaintenanceGuard {
    _in_proc: MutexGuard<'static, ()>,
    lock_path: Option<PathBuf>,
}

impl Drop for MaintenanceGuard {
    fn drop(&mut self) {
        if let Some(p) = &self.lock_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Acquire both the in-process mutex and a cross-process lock file in `data_dir` (waiting up
/// to 30 seconds for another process, and reclaiming stale locks older than 6 hours).
pub(crate) fn maintenance_lock_dir(data_dir: &Path) -> MaintenanceGuard {
    let in_proc = MAINTENANCE.lock().unwrap_or_else(|e| e.into_inner());
    let lock_path = data_dir.join(".maintenance.lock");
    let _ = std::fs::create_dir_all(data_dir);
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut acquired = false;
    loop {
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&lock_path) {
            Ok(mut f) => {
                use std::io::Write;
                let _ = writeln!(f, "pid={}", std::process::id());
                acquired = true;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Reclaim stale lock left by a hard-killed process (> 6 hours old).
                let stale = std::fs::metadata(&lock_path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|m| SystemTime::now().duration_since(m).ok())
                    .is_some_and(|age| age > Duration::from_secs(6 * 3600));
                if stale {
                    let _ = std::fs::remove_file(&lock_path);
                    continue;
                }
                if std::time::Instant::now() >= deadline {
                    tracing::warn!(path = %lock_path.display(), "proceeding after waiting 30 s for cross-process maintenance lock");
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }
    MaintenanceGuard { _in_proc: in_proc, lock_path: acquired.then_some(lock_path) }
}

/// Name of the shared blob folder inside a backup directory.
pub const BACKUP_BLOBS_DIR: &str = "blobs";
/// Blob files younger than this are never pruned from a backup directory (a concurrent
/// backup may be copying blobs whose manifest is not written yet).
const PRUNE_GRACE: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, Clone)]
pub struct BackupOptions {
    /// Copy blob files into `<out>/blobs/` (incremental).
    pub copy_blobs: bool,
    /// Only report what would be copied; write nothing.
    pub dry_run: bool,
}

impl Default for BackupOptions {
    fn default() -> Self {
        Self { copy_blobs: true, dry_run: false }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BackupReport {
    pub dry_run: bool,
    pub db_file: Option<PathBuf>,
    pub manifest_file: Option<PathBuf>,
    pub db_bytes: u64,
    /// `ok`, or the integrity check's first messages.
    pub integrity: String,
    /// Blobs in the store when the backup ran (all listed in the manifest).
    pub blob_count: usize,
    /// Blobs copied (or, in a dry run, that would be copied) and their stored bytes.
    pub blobs_copied: usize,
    pub blobs_copied_bytes: u64,
    /// Blobs already in `<out>/blobs/` with the same size.
    pub blobs_present: usize,
    /// Blobs that disappeared between listing and copying (deleted by GC meanwhile).
    pub blobs_vanished: usize,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupManifest {
    created_at: i64,
    db_file: String,
    blob_count: usize,
    blobs: Vec<String>,
    /// 2 = blobs are copied into `blobs_dir`; absent (1) = hashes only.
    #[serde(default)]
    format: u32,
    #[serde(default)]
    blobs_dir: Option<String>,
    #[serde(default)]
    integrity: Option<String>,
}

/// Run `PRAGMA integrity_check` on the SQLite file at `path` (opened read-only).
/// Returns `"ok"` or the first problems it reported.
pub fn integrity_check_file(path: &Path) -> AppResult<String> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    integrity_check(&conn)
}

fn integrity_check(conn: &Connection) -> AppResult<String> {
    let mut stmt = conn.prepare("PRAGMA integrity_check(20)")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
    Ok(if rows.len() == 1 && rows[0] == "ok" { "ok".into() } else { rows.join("; ") })
}

fn blob_rel_path(hash: &str) -> PathBuf {
    Path::new(&hash[..2]).join(format!("{hash}.zst"))
}

/// Create a backup in `out_dir`: online DB copy, integrity check, incremental blob copy,
/// manifest. Fails (after keeping the bad copy as `*.db.corrupt`) when the check fails.
pub fn run_backup(db: &Db, blobs: &BlobStore, out_dir: &Path, opts: &BackupOptions) -> AppResult<BackupReport> {
    let lock_dir = db.path().parent().unwrap_or_else(|| blobs.root());
    let _guard = maintenance_lock_dir(lock_dir);
    let mut report = BackupReport { dry_run: opts.dry_run, ..Default::default() };
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let db_name = format!("baper-{stamp}.db");
    let db_dest = out_dir.join(&db_name);
    let manifest_path = out_dir.join(format!("manifest-{stamp}.json"));

    let mut pending_db_tmp: Option<PathBuf> = None;
    if !opts.dry_run {
        std::fs::create_dir_all(out_dir)?;
        if db_dest.exists() {
            return Err(AppError::conflict(format!("{} already exists; retry in a second", db_dest.display())));
        }
        // Written under a temporary name so `latest_backup` never sees a partial or incomplete copy.
        let tmp = out_dir.join(format!(".{db_name}.partial"));
        let _ = std::fs::remove_file(&tmp);
        db.backup_to(&tmp)?;
        let integrity = integrity_check_file(&tmp).unwrap_or_else(|e| format!("cannot be checked: {e}"));
        if integrity != "ok" {
            let corrupt = out_dir.join(format!("{db_name}.corrupt"));
            let _ = std::fs::rename(&tmp, &corrupt);
            return Err(AppError::internal(format!(
                "backup integrity_check failed ({integrity}); copy kept as {}",
                corrupt.display()
            )));
        }
        report.integrity = integrity;
        pending_db_tmp = Some(tmp);
    } else {
        report.integrity = "not checked (dry run)".into();
    }

    // Collect hashes referenced by the backed-up DB snapshot (excluding diskless `inline` blobs)
    // so we guarantee every referenced disk blob is copied and fail loudly if any is missing.
    let required_disk: BTreeSet<String>;
    let collect_required = |conn: &Connection| -> AppResult<BTreeSet<String>> {
        let mut set = BTreeSet::new();
        for sql in [
            "SELECT DISTINCT hash FROM files WHERE hash != ''",
            "SELECT DISTINCT hash FROM revisions WHERE hash != ''",
            "SELECT DISTINCT blob_hash FROM vault_snapshots WHERE blob_hash != ''",
            "SELECT DISTINCT chunk_hash FROM blob_chunks WHERE chunk_hash != ''",
            "SELECT DISTINCT chunk_hash FROM virtual_blob_chunks WHERE chunk_hash != ''",
        ] {
            if let Ok(mut s) = conn.prepare(sql) {
                for h in s.query_map([], |r| r.get::<_, String>(0))? {
                    set.insert(h?);
                }
            }
        }
        // Inline micro-blobs live inside SQLite itself (`blob_inline`), not as files in `blobs/`.
        let inline: HashSet<String> = conn
            .prepare("SELECT hash FROM blobs WHERE storage = 'inline'")
            .ok()
            .and_then(|mut s| s.query_map([], |r| r.get::<_, String>(0)).ok().map(|it| it.flatten().collect()))
            .unwrap_or_default();
        set.retain(|h| !inline.contains(h));
        Ok(set)
    };
    if let Some(ref tmp_db) = pending_db_tmp {
        let snap_conn =
            Connection::open_with_flags(tmp_db, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        required_disk = collect_required(&snap_conn)?;
    } else {
        required_disk = db.with_read_conn(collect_required)?;
    }

    let mut hash_set: BTreeSet<String> = blobs.list_hashes()?.into_iter().collect();
    hash_set.extend(required_disk.iter().cloned());
    let hashes: Vec<String> = hash_set.into_iter().collect();
    report.blob_count = hashes.len();
    let mut missing_required: Vec<String> = Vec::new();
    if opts.copy_blobs {
        let dest_root = out_dir.join(BACKUP_BLOBS_DIR);
        for hash in &hashes {
            let src = blobs.blob_path(hash)?;
            let src_len = match std::fs::metadata(&src) {
                Ok(m) => m.len(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    report.blobs_vanished += 1;
                    if required_disk.contains(hash) {
                        missing_required.push(hash.clone());
                    }
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let dst = dest_root.join(blob_rel_path(hash));
            if std::fs::metadata(&dst).is_ok_and(|m| m.len() == src_len) {
                report.blobs_present += 1;
                continue;
            }
            report.blobs_copied += 1;
            report.blobs_copied_bytes += src_len;
            if opts.dry_run {
                continue;
            }
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let tmp = dst.with_extension("zst.partial");
            match std::fs::copy(&src, &tmp) {
                Ok(_) => std::fs::rename(&tmp, &dst)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !src.exists() => {
                    let _ = std::fs::remove_file(&tmp);
                    report.blobs_copied -= 1;
                    report.blobs_copied_bytes -= src_len;
                    report.blobs_vanished += 1;
                    if required_disk.contains(hash) {
                        missing_required.push(hash.clone());
                    }
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e.into());
                }
            }
        }
    }
    if !missing_required.is_empty() && !opts.dry_run {
        // Delete the staged partial DB so an incomplete backup is never published as latest.
        if let Some(tmp_db) = pending_db_tmp {
            let _ = std::fs::remove_file(tmp_db);
        }
        return Err(AppError::internal(format!(
            "backup is incomplete: {} referenced blob(s) missing from store (e.g. {})",
            missing_required.len(),
            missing_required.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
        )));
    }

    if !opts.dry_run {
        if let Some(tmp_db) = pending_db_tmp {
            std::fs::rename(&tmp_db, &db_dest)?;
            report.db_bytes = std::fs::metadata(&db_dest)?.len();
            report.db_file = Some(db_dest);
        }
        let manifest = BackupManifest {
            created_at: now_ms(),
            db_file: db_name,
            blob_count: hashes.len(),
            blobs: hashes,
            format: 2,
            blobs_dir: opts.copy_blobs.then(|| BACKUP_BLOBS_DIR.to_string()),
            integrity: Some(report.integrity.clone()),
        };
        let json = serde_json::to_vec_pretty(&manifest)?;
        std::fs::write(&manifest_path, json)?;
        report.manifest_file = Some(manifest_path);
    }
    Ok(report)
}

/// Remove blob files from `<dir>/blobs/` that no remaining manifest lists (run after
/// `ops::prune_backups`). Skips pruning entirely when a manifest cannot be read or none is
/// left, and never removes files younger than a day. Returns the number of files removed.
pub fn prune_backup_blobs(dir: &Path) -> AppResult<usize> {
    let blobs_root = dir.join(BACKUP_BLOBS_DIR);
    if !blobs_root.is_dir() {
        return Ok(0);
    }
    let mut keep: HashSet<String> = HashSet::new();
    let mut manifests = 0;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("manifest-") && name.ends_with(".json")) {
            continue;
        }
        let raw = std::fs::read(entry.path())?;
        let manifest: BackupManifest = serde_json::from_slice(&raw)
            .map_err(|e| AppError::internal_source(format!("cannot read {name}; not pruning backup blobs"), e))?;
        keep.extend(manifest.blobs);
        manifests += 1;
    }
    if manifests == 0 {
        return Ok(0);
    }
    let cutoff = SystemTime::now() - PRUNE_GRACE;
    let mut removed = 0;
    for shard in std::fs::read_dir(&blobs_root)? {
        let shard = shard?;
        if !shard.file_type()?.is_dir() {
            continue;
        }
        for f in std::fs::read_dir(shard.path())? {
            let f = f?;
            let name = f.file_name().to_string_lossy().into_owned();
            let Some(hash) = name.strip_suffix(".zst") else { continue };
            if keep.contains(hash) {
                continue;
            }
            let old = f.metadata()?.modified().is_ok_and(|m| m < cutoff);
            if old && std::fs::remove_file(f.path()).is_ok() {
                removed += 1;
            }
        }
    }
    Ok(removed)
}

// ---------------------------------------------------------------------------
// Restore drill
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct DrillOptions {
    /// Decompress every referenced blob and check its SHA-256 (otherwise presence only).
    pub verify_blobs: bool,
    /// Blob folder to check (default: `blobs/` next to the backup DB).
    pub blobs_dir: Option<PathBuf>,
    /// Where the temporary restore goes (default: the system temp folder). Removed after.
    pub work_dir: Option<PathBuf>,
    /// Restore for real into this (new or empty) data directory and keep it.
    pub into: Option<PathBuf>,
}

/// Most hashes listed per category in a report.
const LIST_MAX: usize = 20;

#[derive(Debug, Clone, Default, Serialize)]
pub struct DrillReport {
    pub ok: bool,
    pub backup_db: PathBuf,
    pub manifest: Option<PathBuf>,
    pub restored_to: PathBuf,
    pub kept: bool,
    pub integrity: String,
    pub foreign_key_violations: usize,
    pub migrations: Vec<String>,
    pub users: i64,
    pub vaults: i64,
    pub live_files: i64,
    pub revisions: i64,
    pub blobs_dir: Option<PathBuf>,
    pub referenced_blobs: usize,
    pub blobs_present: usize,
    pub blobs_verified: usize,
    pub missing_blobs: usize,
    pub corrupt_blobs: usize,
    /// Up to 20 hashes of missing / corrupt blobs.
    pub missing_examples: Vec<String>,
    pub corrupt_examples: Vec<String>,
    pub problems: Vec<String>,
}

/// Resolve `--from`: a backup `.db` file, or a directory (its newest backup).
fn resolve_backup(from: &Path) -> AppResult<(PathBuf, Option<PathBuf>)> {
    if from.is_dir() {
        return crate::ops::latest_backup(from)?
            .ok_or_else(|| AppError::not_found(format!("no baper-<stamp>.db backup in {}", from.display())));
    }
    if !from.is_file() {
        return Err(AppError::not_found(format!("{} not found", from.display())));
    }
    let manifest = from
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("baper-"))
        .and_then(|n| n.strip_suffix(".db"))
        .map(|stamp| from.with_file_name(format!("manifest-{stamp}.json")))
        .filter(|m| m.is_file());
    Ok((from.to_path_buf(), manifest))
}

fn copy_tree(src: &Path, dst: &Path) -> AppResult<u64> {
    let mut n = 0;
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            n += copy_tree(&entry.path(), &target)?;
        } else if !entry.file_name().to_string_lossy().ends_with(".partial") {
            std::fs::copy(entry.path(), &target)?;
            n += 1;
        }
    }
    Ok(n)
}

fn count(conn: &Connection, sql: &str) -> AppResult<i64> {
    Ok(conn.query_row(sql, [], |r| r.get(0))?)
}

/// Restore the backup at `from` into a scratch directory (or `opts.into`), open it like the
/// server does (migrations included), run `PRAGMA integrity_check` and `foreign_key_check`,
/// and check that every blob the DB references is in the backup (with `verify_blobs`, that
/// its content matches its hash). `report.ok` is false when anything is wrong.
pub fn restore_drill(from: &Path, opts: &DrillOptions) -> AppResult<DrillReport> {
    let (backup_db, manifest) = resolve_backup(from)?;
    let backup_dir = backup_db.parent().map(Path::to_path_buf).unwrap_or_default();
    let mut report = DrillReport { backup_db: backup_db.clone(), manifest: manifest.clone(), ..Default::default() };

    let blobs_dir = opts.blobs_dir.clone().or_else(|| Some(backup_dir.join(BACKUP_BLOBS_DIR)).filter(|d| d.is_dir()));
    report.blobs_dir = blobs_dir.clone();

    let (restore_root, keep) = match &opts.into {
        Some(dir) => {
            if dir.join("baper.db").exists() {
                return Err(AppError::conflict(format!(
                    "{} already holds a baper.db; restore into an empty directory",
                    dir.display()
                )));
            }
            (dir.clone(), true)
        }
        None => {
            let base = opts.work_dir.clone().unwrap_or_else(std::env::temp_dir);
            (base.join(format!("baper-restore-drill-{}", uuid::Uuid::new_v4())), false)
        }
    };
    report.restored_to = restore_root.clone();
    report.kept = keep;

    let result = drill_in(&backup_db, blobs_dir.as_deref(), &restore_root, keep, opts.verify_blobs, &mut report);
    if !keep {
        let _ = std::fs::remove_dir_all(&restore_root);
    }
    result?;

    if let Some(m) = &manifest {
        match std::fs::read(m).ok().and_then(|raw| serde_json::from_slice::<BackupManifest>(&raw).ok()) {
            Some(man) => {
                let name = backup_db.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                if man.db_file != name {
                    report.problems.push(format!("manifest names {} but the backup is {name}", man.db_file));
                }
                if man.integrity.as_deref().is_some_and(|i| i != "ok") {
                    report.problems.push(format!("manifest records a failed integrity check: {:?}", man.integrity));
                }
            }
            None => report.problems.push(format!("manifest {} cannot be read", m.display())),
        }
    }
    report.ok = report.problems.is_empty();
    Ok(report)
}

fn drill_in(
    backup_db: &Path,
    blobs_dir: Option<&Path>,
    root: &Path,
    restore_blobs: bool,
    verify: bool,
    report: &mut DrillReport,
) -> AppResult<()> {
    std::fs::create_dir_all(root)?;
    let db_path = root.join("baper.db");
    std::fs::copy(backup_db, &db_path)?;

    // Integrity of the file as backed up, before anything writes to it.
    report.integrity = integrity_check_file(&db_path).unwrap_or_else(|e| format!("cannot be checked: {e}"));
    if report.integrity != "ok" {
        report.problems.push(format!("integrity_check: {}", report.integrity));
        return Ok(());
    }

    // Open it as the server would (runs pending migrations on the copy).
    let db = match Db::open_with_readers(&db_path, 1) {
        Ok(db) => db,
        Err(e) => {
            report.problems.push(format!("the server cannot open the restored DB: {e}"));
            return Ok(());
        }
    };
    let referenced: BTreeSet<String> = db.with_conn(|conn| {
        let fk = {
            let mut s = conn.prepare("PRAGMA foreign_key_check")?;
            let n = s.query_map([], |_| Ok(()))?.count();
            n
        };
        report.foreign_key_violations = fk;
        let mut s = conn.prepare("SELECT version FROM schema_migrations ORDER BY version")?;
        report.migrations = s.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
        report.users = count(conn, "SELECT COUNT(*) FROM users")?;
        report.vaults = count(conn, "SELECT COUNT(*) FROM vaults")?;
        report.live_files = count(conn, "SELECT COUNT(*) FROM files WHERE deleted = 0")?;
        report.revisions = count(conn, "SELECT COUNT(*) FROM revisions")?;
        let mut set = BTreeSet::new();
        for sql in [
            "SELECT DISTINCT hash FROM files WHERE hash != ''",
            "SELECT DISTINCT hash FROM revisions WHERE hash != ''",
            "SELECT DISTINCT blob_hash FROM vault_snapshots WHERE blob_hash != ''",
            "SELECT DISTINCT chunk_hash FROM blob_chunks WHERE chunk_hash != ''",
            "SELECT DISTINCT chunk_hash FROM virtual_blob_chunks WHERE chunk_hash != ''",
        ] {
            let mut s = conn.prepare(sql)?;
            for h in s.query_map([], |r| r.get::<_, String>(0))? {
                set.insert(h?);
            }
        }
        Ok(set)
    })?;
    if report.foreign_key_violations > 0 {
        report.problems.push(format!("{} foreign key violation(s)", report.foreign_key_violations));
    }
    report.referenced_blobs = referenced.len();

    // Separate diskless SQLite-inline blobs from disk-backed CAS blobs.
    let inline_set: HashSet<String> = db.with_conn(|c| {
        let mut s = c.prepare("SELECT hash FROM blobs WHERE storage = 'inline'")?;
        let rows = s.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<HashSet<_>, _>>()?;
        Ok(rows)
    })?;
    for hash in referenced.iter().filter(|h| inline_set.contains(*h)) {
        let row: Option<(Vec<u8>, i64)> = db.with_conn(|c| {
            Ok(c.query_row(
                "SELECT bi.data, b.raw_size FROM blob_inline bi JOIN blobs b ON b.hash = bi.hash WHERE bi.hash = ?1",
                [hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
        })?;
        match row {
            Some((data, expected_size)) => {
                report.blobs_present += 1;
                if verify {
                    if baper_sync_proto::sha256_hex(&data) == *hash && data.len() as i64 == expected_size {
                        report.blobs_verified += 1;
                    } else {
                        report.corrupt_blobs += 1;
                        if report.corrupt_examples.len() < LIST_MAX {
                            report.corrupt_examples.push(hash.clone());
                        }
                    }
                }
            }
            None => {
                report.missing_blobs += 1;
                if report.missing_examples.len() < LIST_MAX {
                    report.missing_examples.push(hash.clone());
                }
            }
        }
    }

    let disk_referenced: Vec<&String> = referenced.iter().filter(|h| !inline_set.contains(*h)).collect();
    let Some(blobs_dir) = blobs_dir else {
        if !disk_referenced.is_empty() {
            report.problems.push(format!(
                "the DB references {} blob(s) but the backup has no blobs/ folder (pass --blobs-dir)",
                disk_referenced.len()
            ));
        }
        return Ok(());
    };
    if restore_blobs {
        copy_tree(blobs_dir, &root.join("blobs"))?;
    }
    let check_root = if restore_blobs { root.join("blobs") } else { blobs_dir.to_path_buf() };

    for hash in disk_referenced {
        if !baper_sync_proto::is_valid_sha256(hash) {
            report.problems.push(format!("invalid hash in DB: {hash:?}"));
            continue;
        }
        let path = check_root.join(blob_rel_path(hash));
        if !path.is_file() {
            report.missing_blobs += 1;
            if report.missing_examples.len() < LIST_MAX {
                report.missing_examples.push(hash.clone());
            }
            continue;
        }
        report.blobs_present += 1;
        if verify {
            let expected_size: Option<i64> = db.with_conn(|c| {
                Ok(c.query_row("SELECT raw_size FROM blobs WHERE hash = ?1", [hash], |r| r.get(0)).optional()?)
            })?;
            let good = match hash_blob_file(&path) {
                Ok((h, size)) => h == *hash && expected_size.is_none_or(|s| s == size as i64),
                Err(_) => false,
            };
            if good {
                report.blobs_verified += 1;
            } else {
                report.corrupt_blobs += 1;
                if report.corrupt_examples.len() < LIST_MAX {
                    report.corrupt_examples.push(hash.clone());
                }
            }
        }
    }
    if report.missing_blobs > 0 {
        report.problems.push(format!("{} referenced blob(s) missing", report.missing_blobs));
    }
    if report.corrupt_blobs > 0 {
        report.problems.push(format!("{} blob(s) do not match their hash", report.corrupt_blobs));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use baper_sync_proto::sha256_hex;
    use rusqlite::params;

    async fn put(db: &Db, blobs: &BlobStore, data: &[u8]) -> String {
        let hash = sha256_hex(data);
        let stored = blobs.put_bytes(&hash, bytes::Bytes::copy_from_slice(data)).await.unwrap();
        db.with_conn(|c| {
            c.execute(
                "INSERT OR IGNORE INTO blobs (hash, raw_size, stored_size, compressed, created_at) VALUES (?1, ?2, ?3, 1, 0)",
                params![hash, stored.raw_size, stored.stored_size],
            )?;
            Ok(())
        })
        .unwrap();
        hash
    }

    #[tokio::test]
    async fn second_backup_copies_only_new_blobs_and_prune_keeps_referenced_ones() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("baper.db")).unwrap();
        let blobs = BlobStore::open(&dir.path().join("blobs"), 1 << 20, 3).unwrap();
        let out = dir.path().join("backups");
        let a = put(&db, &blobs, b"first blob").await;

        let dry = run_backup(&db, &blobs, &out, &BackupOptions { dry_run: true, ..Default::default() }).unwrap();
        assert_eq!((dry.blobs_copied, dry.blob_count), (1, 1));
        assert!(!out.exists(), "dry run wrote files");

        let first = run_backup(&db, &blobs, &out, &BackupOptions::default()).unwrap();
        assert_eq!(first.integrity, "ok");
        assert_eq!((first.blobs_copied, first.blobs_present), (1, 0));
        assert!(out.join("blobs").join(&a[..2]).join(format!("{a}.zst")).is_file());

        std::thread::sleep(Duration::from_millis(1100)); // new stamp
        let b = put(&db, &blobs, b"second blob").await;
        let second = run_backup(&db, &blobs, &out, &BackupOptions::default()).unwrap();
        assert_eq!((second.blobs_copied, second.blobs_present, second.blob_count), (1, 1, 2));

        // Nothing is pruned while a manifest lists the blob (or while it is young).
        assert_eq!(prune_backup_blobs(&out).unwrap(), 0);
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(second.manifest_file.as_ref().unwrap()).unwrap()).unwrap();
        assert_eq!(manifest["format"], 2);
        let mut listed = vec![a.clone(), b.clone()];
        listed.sort();
        assert_eq!(manifest["blobs"], serde_json::json!(listed));
        let latest = crate::ops::latest_backup(&out).unwrap().unwrap();
        assert_eq!(Some(latest.0), second.db_file);
    }

    #[tokio::test]
    async fn drill_passes_on_a_good_backup_and_reports_missing_and_corrupt_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("baper.db")).unwrap();
        let blobs = BlobStore::open(&dir.path().join("blobs"), 1 << 20, 3).unwrap();
        let h1 = put(&db, &blobs, &b"compressible text ".repeat(500)).await;
        let h2 = put(&db, &blobs, b"tiny").await;
        db.with_conn(|c| {
            c.execute_batch(
                "INSERT INTO users (id, email, password_hash, quota_bytes, created_at, updated_at) VALUES ('u1', 'a@b.c', 'x', NULL, 0, 0);
                 INSERT INTO vaults (id, user_id, name, created_at, updated_at) VALUES ('v1', 'u1', 'V', 0, 0);",
            )?;
            for (p, h) in [("a.md", &h1), ("b.md", &h2)] {
                c.execute("INSERT INTO files VALUES ('v1', ?1, ?1, 1, ?2, 1, 0, 0, NULL, NULL, 0, NULL)", params![p, h])?;
            }
            Ok(())
        })
        .unwrap();
        let out = dir.path().join("backups");
        let rep = run_backup(&db, &blobs, &out, &BackupOptions::default()).unwrap();

        let work = dir.path().join("work");
        let opts = DrillOptions { verify_blobs: true, work_dir: Some(work.clone()), ..Default::default() };
        let drill = restore_drill(&out, &opts).unwrap();
        assert!(drill.ok, "{drill:?}");
        assert_eq!((drill.referenced_blobs, drill.blobs_verified, drill.live_files), (2, 2, 2));
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0, "scratch restore not removed");

        // Restore for real into a new data dir: DB + blobs, usable by the server.
        let into = dir.path().join("restored");
        let real =
            restore_drill(rep.db_file.as_ref().unwrap(), &DrillOptions { into: Some(into.clone()), ..opts.clone() })
                .unwrap();
        assert!(real.ok && real.kept, "{real:?}");
        let restored = BlobStore::open(&into.join("blobs"), 1 << 20, 3).unwrap();
        assert_eq!(restored.get_bytes(&h2).await.unwrap(), b"tiny");
        assert!(restore_drill(&out, &DrillOptions { into: Some(into), ..Default::default() }).is_err());

        // A corrupt blob is only caught with verify; a missing one always.
        let bpath = out.join("blobs").join(&h1[..2]).join(format!("{h1}.zst"));
        std::fs::write(&bpath, b"BRAWnot the content").unwrap();
        let quick = restore_drill(&out, &DrillOptions { work_dir: Some(work.clone()), ..Default::default() }).unwrap();
        assert!(quick.ok, "{quick:?}");
        let full = restore_drill(&out, &opts).unwrap();
        assert!(!full.ok && full.corrupt_blobs == 1 && full.corrupt_examples == vec![h1.clone()], "{full:?}");
        std::fs::remove_file(&bpath).unwrap();
        let missing = restore_drill(&out, &DrillOptions { work_dir: Some(work), ..Default::default() }).unwrap();
        assert!(!missing.ok && missing.missing_blobs == 1, "{missing:?}");
    }

    #[test]
    fn corrupt_database_fails_the_drill_and_integrity_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("baper-20261201-000000.db");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch("PRAGMA page_size = 1024; CREATE TABLE t (x TEXT); CREATE INDEX t_x ON t(x);").unwrap();
            for i in 0..2000 {
                c.execute("INSERT INTO t VALUES (?1)", [format!("row {i} {}", "x".repeat(50))]).unwrap();
            }
        }
        assert_eq!(integrity_check_file(&path).unwrap(), "ok");
        // Scribble over pages in the middle of the file (not the header).
        let mut bytes = std::fs::read(&path).unwrap();
        let mid = bytes.len() / 2;
        for b in &mut bytes[mid..mid + 4096] {
            *b = 0x5A;
        }
        std::fs::write(&path, bytes).unwrap();
        let check = integrity_check_file(&path);
        assert!(check.as_ref().map_or(true, |s| s != "ok"), "{check:?}");
        let drill = restore_drill(&path, &DrillOptions { work_dir: Some(dir.path().join("w")), ..Default::default() });
        assert!(drill.as_ref().map_or(true, |r| !r.ok), "{drill:?}");
    }
}
