//! Operator helpers used by the CLI and the `serve` schedulers: account deletion,
//! backup retention and the post-backup hook, alert webhooks, the `BRAW` blob downgrade
//! for rollbacks, and purging always-excluded paths.

use crate::blobs::BlobStore;
use crate::db::{now_ms, Db};
use crate::error::{AppError, AppResult};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::Duration;

// ---------------------------------------------------------------------------
// User deletion
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OwnedVault {
    pub id: String,
    pub name: String,
    /// Another member with role `owner` who inherits the vault, if any.
    pub transfer_to: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeleteUserReport {
    pub user_id: String,
    pub email: String,
    pub applied: bool,
    /// Vaults owned by the user (co-owned ones are transferred, sole-owned ones purged).
    pub owned_vaults: Vec<OwnedVault>,
    /// Shared vaults where the user is only a member (membership removed).
    pub memberships: usize,
    pub active_devices: usize,
}

impl DeleteUserReport {
    pub fn sole_owned(&self) -> impl Iterator<Item = &OwnedVault> {
        self.owned_vaults.iter().filter(|v| v.transfer_to.is_none())
    }
}

/// Delete a user account.
///
/// * Vaults the user owns that have another `owner` member are transferred to that member.
/// * Vaults the user solely owns are refused unless `purge_vaults` (then deleted with all
///   files, history and snapshots; blob storage is reclaimed by the next `gc`).
/// * Devices are revoked and removed, memberships removed, then the user row is deleted.
///
/// With `apply = false` nothing is changed and the report describes what would happen.
pub fn delete_user(db: &Db, email: &str, purge_vaults: bool, apply: bool) -> AppResult<DeleteUserReport> {
    let email = email.trim().to_lowercase();
    db.with_conn(|conn| {
        let tx = conn.transaction()?;
        let user: Option<(String, String)> = tx
            .query_row("SELECT id, email FROM users WHERE email = ?1", [&email], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let Some((user_id, email_db)) = user else {
            return Err(AppError::not_found(format!("user {email} not found")));
        };

        let mut stmt = tx.prepare(
            "SELECT v.id, v.name,
                    (SELECT m.user_id FROM vault_members m
                      WHERE m.vault_id = v.id AND m.role = 'owner' AND m.user_id != v.user_id
                      ORDER BY m.added_at ASC LIMIT 1)
             FROM vaults v WHERE v.user_id = ?1 ORDER BY v.created_at ASC",
        )?;
        let owned_vaults = stmt
            .query_map([&user_id], |r| Ok(OwnedVault { id: r.get(0)?, name: r.get(1)?, transfer_to: r.get(2)? }))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        let memberships: i64 = tx.query_row(
            "SELECT COUNT(*) FROM vault_members m JOIN vaults v ON v.id = m.vault_id
             WHERE m.user_id = ?1 AND v.user_id != ?1",
            [&user_id],
            |r| r.get(0),
        )?;
        let active_devices: i64 =
            tx.query_row("SELECT COUNT(*) FROM devices WHERE user_id = ?1 AND revoked_at IS NULL", [&user_id], |r| {
                r.get(0)
            })?;

        let report = DeleteUserReport {
            user_id: user_id.clone(),
            email: email_db,
            applied: apply,
            owned_vaults,
            memberships: memberships as usize,
            active_devices: active_devices as usize,
        };

        let sole: Vec<&OwnedVault> = report.sole_owned().collect();
        if !sole.is_empty() && !purge_vaults {
            let names: Vec<String> = sole.iter().map(|v| format!("{} ({})", v.name, v.id)).collect();
            return Err(AppError::conflict(format!(
                "user {} solely owns {} vault(s): {}; re-run with --purge-vaults to delete them",
                report.email,
                sole.len(),
                names.join(", ")
            )));
        }
        if !apply {
            return Ok(report);
        }

        let now = now_ms();
        for v in &report.owned_vaults {
            match &v.transfer_to {
                Some(new_owner) => {
                    tx.execute(
                        "UPDATE vaults SET user_id = ?1, updated_at = ?2 WHERE id = ?3",
                        params![new_owner, now, &v.id],
                    )?;
                }
                None => {
                    tx.execute("DELETE FROM vaults WHERE id = ?1", [&v.id])?;
                }
            }
        }
        // Explicit (not only FK-cascade) so all active sessions, PATs, pairings, and resets are revoked.
        let _ = crate::security::revoke_all_user_credentials(&tx, &user_id, now)?;
        tx.execute("DELETE FROM devices WHERE user_id = ?1", [&user_id])?;
        tx.execute("DELETE FROM vault_members WHERE user_id = ?1", [&user_id])?;
        tx.execute("DELETE FROM handoff_state WHERE user_id = ?1", [&user_id])?;
        tx.execute("DELETE FROM profile_settings WHERE user_id = ?1", [&user_id])?;
        tx.execute("DELETE FROM users WHERE id = ?1", [&user_id])?;
        tx.commit()?;
        Ok(report)
    })
}

// ---------------------------------------------------------------------------
// Backups
// ---------------------------------------------------------------------------

/// Backup timestamp of a file written by `gc::run_backup` (`baper-<stamp>.db` / `manifest-<stamp>.json`).
fn backup_stamp(name: &str) -> Option<(&str, bool)> {
    let (stamp, is_db) = match name.strip_prefix("baper-").and_then(|s| s.strip_suffix(".db")) {
        Some(s) => (s, true),
        None => (name.strip_prefix("manifest-")?.strip_suffix(".json")?, false),
    };
    // `%Y%m%d-%H%M%S`
    let valid = stamp.len() == 15
        && stamp.as_bytes()[8] == b'-'
        && stamp.bytes().enumerate().all(|(i, b)| i == 8 || b.is_ascii_digit());
    valid.then_some((stamp, is_db))
}

/// Newest backup DB file and its manifest (if present) in `dir`.
pub fn latest_backup(dir: &Path) -> std::io::Result<Option<(PathBuf, Option<PathBuf>)>> {
    let mut newest: Option<String> = None;
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if let Some((stamp, true)) = backup_stamp(&name) {
            if newest.as_deref().is_none_or(|n| stamp > n) {
                newest = Some(stamp.to_string());
            }
        }
    }
    Ok(newest.map(|stamp| {
        let manifest = dir.join(format!("manifest-{stamp}.json"));
        (dir.join(format!("baper-{stamp}.db")), manifest.exists().then_some(manifest))
    }))
}

/// Wait before the first scheduled run after a start, so maintenance does not compete with boot.
const FIRST_RUN_MIN_DELAY: Duration = Duration::from_secs(60);

/// Time from a server start to the first scheduled run of a job that last ran `since_last` ago
/// (`None` = never or unknown). Restarts therefore do not postpone a job that is due.
pub fn first_run_delay(every: Duration, since_last: Option<Duration>) -> Duration {
    every.saturating_sub(since_last.unwrap_or(every)).max(FIRST_RUN_MIN_DELAY)
}

/// Timer for a maintenance job: first tick after [`first_run_delay`], then once per `every`.
pub fn maintenance_interval(every: Duration, since_last: Option<Duration>) -> tokio::time::Interval {
    tokio::time::interval_at(tokio::time::Instant::now() + first_run_delay(every, since_last), every)
}

fn file_age(path: &Path) -> Option<Duration> {
    std::time::SystemTime::now().duration_since(std::fs::metadata(path).ok()?.modified().ok()?).ok()
}

/// Age of the newest backup in `dir`.
pub fn latest_backup_age(dir: &Path) -> Option<Duration> {
    file_age(&latest_backup(dir).ok()??.0)
}

/// Its modification time is the time of the last successful scheduled GC.
const LAST_GC_FILE: &str = ".last-gc";

pub fn last_gc_age(data_dir: &Path) -> Option<Duration> {
    file_age(&data_dir.join(LAST_GC_FILE))
}

pub fn record_gc_run(data_dir: &Path) {
    if let Err(e) = std::fs::write(data_dir.join(LAST_GC_FILE), now_ms().to_string()) {
        tracing::warn!(error = %e, "could not record the gc time; gc will run again after a restart");
    }
}

/// Delete all but the newest `keep` backups (DB + manifest) in `dir`. `keep == 0` keeps all.
/// Only files matching the backup naming scheme are touched. Returns the number of files removed.
pub fn prune_backups(dir: &Path, keep: usize) -> std::io::Result<usize> {
    if keep == 0 {
        return Ok(0);
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some((stamp, _)) = backup_stamp(&name) {
            files.push((stamp.to_string(), entry.path()));
        }
    }
    let mut stamps: Vec<&str> = files.iter().map(|(s, _)| s.as_str()).collect();
    stamps.sort_unstable_by(|a, b| b.cmp(a));
    stamps.dedup();
    let keep_set: std::collections::HashSet<String> = stamps.iter().take(keep).map(|s| s.to_string()).collect();
    let mut removed = 0;
    for (stamp, path) in &files {
        if !keep_set.contains(stamp) {
            match std::fs::remove_file(path) {
                Ok(()) => removed += 1,
                Err(e) => tracing::warn!(path = %path.display(), error = %e, "failed to remove old backup"),
            }
        }
    }
    Ok(removed)
}

/// Build the shell invocation for the post-backup hook. The DB path is `$1` and the manifest
/// `$2`; if the command does not reference them, they are appended as arguments.
fn hook_command(cmd: &str, db_file: &Path, manifest: Option<&Path>) -> tokio::process::Command {
    let refs_args =
        ["$1", "$2", "$@", "${1", "${2", "BAPER_BACKUP_FILE", "BAPER_BACKUP_MANIFEST"].iter().any(|p| cmd.contains(p));
    let manifest_s = manifest.map(|m| m.display().to_string()).unwrap_or_default();
    let db_s = db_file.display().to_string();

    #[cfg(unix)]
    let mut c = {
        let script = if refs_args { cmd.to_string() } else { format!("{cmd} \"$@\"") };
        let mut c = tokio::process::Command::new("/bin/sh");
        c.arg("-c").arg(script).arg("baper-backup").arg(&db_s);
        if manifest.is_some() {
            c.arg(&manifest_s);
        }
        c
    };
    #[cfg(not(unix))]
    let mut c = {
        let script = if refs_args { cmd.to_string() } else { format!("{cmd} \"{db_s}\" \"{manifest_s}\"") };
        let mut c = tokio::process::Command::new("cmd");
        // cmd.exe does its own quote parsing; pass the script verbatim.
        c.arg("/C").raw_arg(script);
        c
    };
    c.env("BAPER_BACKUP_FILE", &db_s).env("BAPER_BACKUP_MANIFEST", &manifest_s);
    // Incremental blob copies shared by all backups in the folder (see `backup.rs`).
    if let Some(dir) = db_file.parent() {
        c.env("BAPER_BACKUP_BLOBS_DIR", dir.join(crate::backup::BACKUP_BLOBS_DIR));
    }
    c.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    c
}

fn tail(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    let s = s.trim();
    let start = s.char_indices().rev().nth(1999).map_or(0, |(i, _)| i);
    s[start..].to_string()
}

/// Run the configured post-backup hook (e.g. an rclone upload). Never panics; returns a
/// description of the failure so the caller can log it.
pub async fn run_backup_hook(
    cmd: &str,
    db_file: &Path,
    manifest: Option<&Path>,
    timeout: Duration,
) -> Result<(), String> {
    let child = hook_command(cmd, db_file, manifest).spawn().map_err(|e| format!("failed to start: {e}"))?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Err(_) => Err(format!("timed out after {} s (killed)", timeout.as_secs())),
        Ok(Err(e)) => Err(format!("wait failed: {e}")),
        Ok(Ok(out)) if out.status.success() => Ok(()),
        Ok(Ok(out)) => Err(format!("exited with {}: {}", out.status, tail(&out.stderr))),
    }
}

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------

/// POST a JSON alert to `webhook` (`BAPER_ALERT_WEBHOOK`) with `curl` (shipped in the image;
/// no HTTP client in the binary). The body carries `event`, `message`, `host`, `time`, and
/// the same line as `text` (Slack, Mattermost) and `content` (Discord).
pub async fn send_alert(webhook: &str, event: &str, message: &str) -> Result<(), String> {
    let url = webhook.trim();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("alert webhook must be an http(s) URL".into());
    }
    let host = std::env::var("HOSTNAME").unwrap_or_default();
    let line = format!(
        "[baper-backend{}] {event}: {message}",
        if host.is_empty() { String::new() } else { format!(" @{host}") }
    );
    let body = serde_json::json!({
        "service": "baper-backend",
        "event": event,
        "message": message,
        "host": host,
        "time": chrono::Utc::now().to_rfc3339(),
        "text": line,
        "content": line,
    })
    .to_string();
    let mut cmd = tokio::process::Command::new("curl");
    cmd.args(["-fsS", "-m", "20", "-X", "POST", "-H", "Content-Type: application/json", "--data-binary", "@-", url])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| format!("cannot run curl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        stdin.write_all(body.as_bytes()).await.map_err(|e| format!("curl stdin: {e}"))?;
    }
    match tokio::time::timeout(Duration::from_secs(30), child.wait_with_output()).await {
        Err(_) => Err("alert webhook timed out".into()),
        Ok(Err(e)) => Err(format!("curl failed: {e}")),
        Ok(Ok(out)) if out.status.success() => Ok(()),
        Ok(Ok(out)) => Err(format!("curl exited with {}: {}", out.status, tail(&out.stderr))),
    }
}

/// [`send_alert`] when a webhook is configured; failures are logged, never returned.
pub async fn alert_if_configured(webhook: Option<&str>, event: &str, message: &str) {
    if let Some(url) = webhook {
        if let Err(e) = send_alert(url, event, message).await {
            tracing::error!(error = %e, event, "alert webhook failed");
        }
    }
}

// ---------------------------------------------------------------------------
// Rollback support: BRAW blobs back to zstd
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct DowngradeReport {
    pub applied: bool,
    pub scanned: usize,
    /// Blobs stored in the `BRAW` raw format (unreadable for servers before protocol 2).
    pub raw: usize,
    pub raw_bytes: u64,
    pub rewritten: usize,
    pub rewritten_bytes: u64,
    /// `hash: error` for blobs that could not be read or rewritten.
    pub failed: Vec<String>,
}

/// Find `BRAW` blobs and, with `apply`, rewrite each as a plain zstd stream (content
/// verified against its hash, file replaced atomically) and update its `blobs` row. The
/// server reads both formats, so this is safe while it runs; it only matters before
/// rolling back to a binary older than protocol 2, which cannot read `BRAW` files.
pub fn downgrade_raw_blobs(db: &Db, blobs: &BlobStore, apply: bool) -> AppResult<DowngradeReport> {
    let mut report = DowngradeReport { applied: apply, ..Default::default() };
    for hash in blobs.list_hashes()? {
        report.scanned += 1;
        let path = blobs.blob_path(&hash)?;
        let non_zstd = match (crate::blobs::blob_file_is_raw(&path), crate::blobs::blob_file_is_virtual(&path)) {
            (Ok(r), Ok(v)) => r || v,
            (Err(e), _) | (_, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => continue, // GC'd meanwhile
            (Err(e), _) | (_, Err(e)) => {
                report.failed.push(format!("{hash}: {e}"));
                continue;
            }
        };
        if !non_zstd {
            continue;
        }
        report.raw += 1;
        report.raw_bytes += std::fs::metadata(&path).map_or(0, |m| m.len());
        if !apply {
            continue;
        }
        match blobs.rewrite_raw_as_zstd(&hash) {
            Ok(Some(size)) => {
                report.rewritten += 1;
                report.rewritten_bytes += size;
                db.with_conn(|c| {
                    c.execute(
                        "UPDATE blobs SET stored_size = ?1, compressed = 1, storage = 'file' WHERE hash = ?2",
                        params![size as i64, &hash],
                    )?;
                    c.execute("DELETE FROM virtual_blob_chunks WHERE hash = ?1", [&hash])?;
                    Ok(())
                })?;
            }
            Ok(None) => {}
            Err(e) => report.failed.push(format!("{hash}: {e}")),
        }
    }
    Ok(report)
}

/// Summary of `baper-backend blobs materialize-virtual` (prepares the blob store for
/// rolling back to binaries predating `BVIR` virtual recipes, inline SQLite micro-blobs, or S3 tiering).
#[derive(Debug, Clone, Default, Serialize)]
pub struct MaterializeReport {
    pub applied: bool,
    pub scanned: usize,
    /// `BVIR` virtual-composed recipe blobs found on disk.
    pub virtual_blobs: usize,
    /// Micro-blobs stored exclusively in SQLite `blob_inline`.
    pub inline_blobs: usize,
    /// Blobs recorded in SQLite as S3-only (`storage = 's3'`) and absent from local disk.
    pub s3_only_blobs: usize,
    pub materialized_virtual: usize,
    pub materialized_inline: usize,
    pub rewritten_bytes: u64,
    pub failed: Vec<String>,
}

/// Materialize `BVIR` virtual-composed recipes and diskless `blob_inline` rows into standard
/// zstd CAS files on disk so older binaries can read every blob after a rollback.
pub fn materialize_virtual_blobs(
    db: &Db,
    blobs: &BlobStore,
    s3: Option<&crate::s3::S3Config>,
    apply: bool,
) -> AppResult<MaterializeReport> {
    let mut report = MaterializeReport { applied: apply, ..Default::default() };

    // 1. Scan local CAS files for `BVIR` virtual recipes.
    for hash in blobs.list_hashes()? {
        report.scanned += 1;
        let path = blobs.blob_path(&hash)?;
        let is_virtual = match crate::blobs::blob_file_is_virtual(&path) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                report.failed.push(format!("{hash}: {e}"));
                continue;
            }
        };
        if !is_virtual {
            continue;
        }
        report.virtual_blobs += 1;
        if !apply {
            continue;
        }
        // Hydrate any missing constituent chunks from S3 before materializing.
        let _ = crate::blobs::resolve_blob_for_read_blocking(db, blobs, s3, &hash);
        match blobs.rewrite_raw_as_zstd(&hash) {
            Ok(Some(size)) => {
                report.materialized_virtual += 1;
                report.rewritten_bytes += size;
                db.with_conn(|c| {
                    c.execute(
                        "UPDATE blobs SET stored_size = ?1, compressed = 1, storage = 'file' WHERE hash = ?2",
                        params![size as i64, &hash],
                    )?;
                    c.execute("DELETE FROM virtual_blob_chunks WHERE hash = ?1", [&hash])?;
                    Ok(())
                })?;
            }
            Ok(None) => {}
            Err(e) => report.failed.push(format!("{hash}: {e}")),
        }
    }

    // 2. Scan SQLite `blob_inline` micro-blobs.
    let inline_rows: Vec<(String, Vec<u8>)> = db.with_read_conn(|c| {
        let mut stmt = c.prepare("SELECT hash, data FROM blob_inline")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    report.inline_blobs = inline_rows.len();
    if apply {
        for (hash, data) in inline_rows {
            match blobs.write_zstd_bytes(&hash, &data) {
                Ok(size) => {
                    report.materialized_inline += 1;
                    report.rewritten_bytes += size;
                    db.with_conn(|c| {
                        c.execute(
                            "UPDATE blobs SET stored_size = ?1, compressed = 1, storage = 'file' WHERE hash = ?2",
                            params![size as i64, &hash],
                        )?;
                        c.execute("DELETE FROM blob_inline WHERE hash = ?1", [&hash])?;
                        Ok(())
                    })?;
                }
                Err(e) => report.failed.push(format!("{hash}: {e}")),
            }
        }
    }

    // 3. Report any blobs marked `storage = 's3'` that are absent locally.
    let s3_hashes: Vec<String> = db.with_read_conn(|c| {
        let mut stmt = c.prepare("SELECT hash FROM blobs WHERE storage = 's3'")?;
        let rows = stmt.query_map([], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    for h in s3_hashes {
        if !blobs.exists(&h) {
            report.s3_only_blobs += 1;
        }
    }

    Ok(report)
}

// ---------------------------------------------------------------------------
// Purge always-excluded paths
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct PurgedVault {
    pub id: String,
    pub name: String,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PurgeReport {
    pub dry_run: bool,
    pub vaults_scanned: usize,
    /// End-to-end encrypted vaults (paths are cipher text and cannot be checked).
    pub e2ee_skipped: usize,
    pub tombstoned: usize,
    /// Vaults with at least one always-excluded live path.
    pub vaults: Vec<PurgedVault>,
}

/// Tombstone live files whose path is in the always-excluded set
/// ([`baper_sync_proto::rules::is_always_excluded`]: `.git/`, `node_modules/`,
/// `.baper/cache/`, temp files, OS junk…) in non-E2EE vaults, e.g. ones uploaded by old
/// clients before the server refused them. Each gets a deletion revision and a change row
/// without a device (visible in the vault's activity and history, restorable from the trash
/// until GC); clients never sync these paths, so nothing is deleted on any computer.
pub fn purge_excluded(db: &Db, vault: Option<&str>, dry_run: bool) -> AppResult<PurgeReport> {
    use baper_sync_proto::rules::is_always_excluded;
    let mut report = PurgeReport { dry_run, ..Default::default() };
    db.with_conn(|conn| {
        let tx = conn.transaction()?;
        let vaults: Vec<(String, String, bool, i64, String)> = {
            let mut s = tx.prepare(
                "SELECT id, name, e2ee, latest_seq, state_hash FROM vaults WHERE (?1 IS NULL OR id = ?1) ORDER BY created_at",
            )?;
            let rows = s
                .query_map([vault], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0, r.get(3)?, r.get(4)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        if let (Some(id), true) = (vault, vaults.is_empty()) {
            return Err(AppError::not_found(format!("vault {id} not found")));
        }
        let now = now_ms();
        for (id, name, e2ee, mut seq, cur_state_hex) in vaults {
            report.vaults_scanned += 1;
            if e2ee {
                report.e2ee_skipped += 1;
                continue;
            }
            let hits: Vec<(String, i64, String)> = {
                let mut s = tx.prepare("SELECT path, rev, hash FROM files WHERE vault_id = ?1 AND deleted = 0 ORDER BY path")?;
                let rows = s
                    .query_map([&id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows.into_iter().filter(|(p, _, _)| is_always_excluded(p)).collect()
            };
            if hits.is_empty() {
                continue;
            }
            if !dry_run {
                let mut state_root = crate::state_hash::decode_root(&cur_state_hex);
                for (path, rev, hash) in &hits {
                    seq += 1;
                    let next = rev + 1;
                    crate::state_hash::apply_transition(&mut state_root, path, Some((*rev, hash.as_str())), None);
                    tx.execute(
                        "UPDATE files SET rev = ?3, hash = '', size = 0, mtime_ms = ?4, deleted = 1, deleted_at = ?4,
                                          updated_by = NULL, updated_at = ?4
                         WHERE vault_id = ?1 AND path = ?2",
                        params![&id, path, next, now],
                    )?;
                    tx.execute(
                        "INSERT INTO changes (vault_id, seq, path, rev, hash, size, mtime_ms, deleted, device_id, created_at)
                         VALUES (?1, ?2, ?3, ?4, '', 0, ?5, 1, NULL, ?5)",
                        params![&id, seq, path, next, now],
                    )?;
                    tx.execute(
                        "INSERT INTO revisions (vault_id, path, rev, hash, size, mtime_ms, deleted, device_id, created_at)
                         VALUES (?1, ?2, ?3, ?4, 0, ?5, 1, NULL, ?5)",
                        params![&id, path, next, hash, now],
                    )?;
                }
                tx.execute(
                    "UPDATE vaults SET latest_seq = ?1, state_hash = ?2, updated_at = ?3 WHERE id = ?4",
                    params![seq, crate::state_hash::encode_root(&state_root), now, &id],
                )?;
            }
            report.tombstoned += hits.len();
            report.vaults.push(PurgedVault { id, name, paths: hits.into_iter().map(|(p, _, _)| p).collect() });
        }
        if dry_run {
            drop(tx);
        } else {
            tx.commit()?;
        }
        Ok(())
    })?;
    Ok(report)
}

/// Output of `baper-backend doctor`: single-command health and integrity audit of the
/// data directory, SQLite database (WAL, quick_check, foreign keys, migrations), blob store,
/// and optional backup directory.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub db_path: String,
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub journal_mode: String,
    pub quick_check: String,
    pub foreign_key_violations: usize,
    pub migrations: Vec<String>,
    pub blobs_writable: bool,
    pub tmp_files: usize,
    pub active_uploads: usize,
    pub quarantined_blobs: usize,
    pub latest_backup_age_secs: Option<u64>,
    pub warnings: Vec<String>,
    pub problems: Vec<String>,
}

fn dir_entry_count(dir: &Path) -> usize {
    std::fs::read_dir(dir).map(|it| it.flatten().count()).unwrap_or(0)
}

fn latest_backup_age_secs(backup_dir: &Path) -> Option<u64> {
    latest_backup_age(backup_dir).map(|d| d.as_secs())
}

/// Inspect the local database, blob store, and optional backup directory without mutating data.
pub fn run_doctor(db: &Db, blobs: &BlobStore, backup_dir: Option<&Path>) -> AppResult<DoctorReport> {
    let db_path = db.path().to_path_buf();
    let db_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_bytes = std::fs::metadata(Path::new(&wal_os)).map(|m| m.len()).unwrap_or(0);

    let (journal_mode, quick_check, fk_violations, migrations) = db.with_read_conn(|conn| {
        let jm: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        let qc: Vec<String> = conn
            .prepare("PRAGMA quick_check")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let qc_str = if qc.len() == 1 && qc[0].eq_ignore_ascii_case("ok") { "ok".to_string() } else { qc.join("; ") };
        let fk: usize = conn.prepare("PRAGMA foreign_key_check")?.query_map([], |_| Ok(()))?.count();
        let migs: Vec<String> = conn
            .prepare("SELECT version FROM schema_migrations ORDER BY version")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok((jm, qc_str, fk, migs))
    })?;

    let blobs_writable = blobs.is_writable();
    let tmp_files = dir_entry_count(&blobs.root().join(".tmp"));
    let active_uploads = dir_entry_count(&blobs.uploads_dir());
    let quarantined_blobs = dir_entry_count(&blobs.root().join(".quarantine"));

    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    if quick_check != "ok" {
        problems.push(format!("SQLite quick_check failed: {quick_check}"));
    }
    if fk_violations > 0 {
        problems.push(format!("{fk_violations} foreign key violation(s) in SQLite"));
    }
    if !blobs_writable {
        problems.push(format!("blob directory {} is not writable", blobs.root().display()));
    }
    if !journal_mode.eq_ignore_ascii_case("wal") {
        warnings.push(format!("SQLite journal_mode is '{journal_mode}' instead of 'wal'"));
    }
    if wal_bytes > 256 * 1024 * 1024 {
        warnings
            .push(format!("SQLite WAL file is large ({} MiB); check for stalled readers", wal_bytes / (1024 * 1024)));
    }
    if quarantined_blobs > 0 {
        warnings.push(format!("{quarantined_blobs} corrupt blob(s) present in .quarantine/"));
    }

    let backup_age = backup_dir.and_then(|dir| {
        if !dir.is_dir() {
            return None;
        }
        let age = latest_backup_age_secs(dir);
        match age {
            None => warnings.push(format!("backup directory {} contains no baper-*.db backup", dir.display())),
            Some(secs) if secs > 48 * 3600 => {
                warnings.push(format!("latest backup in {} is {} h old", dir.display(), secs / 3600))
            }
            Some(_) => {}
        }
        age
    });

    Ok(DoctorReport {
        ok: problems.is_empty(),
        db_path: db_path.display().to_string(),
        db_bytes,
        wal_bytes,
        journal_mode,
        quick_check,
        foreign_key_violations: fk_violations,
        migrations,
        blobs_writable,
        tmp_files,
        active_uploads,
        quarantined_blobs,
        latest_backup_age_secs: backup_age,
        warnings,
        problems,
    })
}

/// Output of `baper-backend status`: read-only operational snapshot for SSH triage.
#[derive(Debug, Clone, Serialize)]
pub struct StatusReport {
    pub version: String,
    pub db_path: String,
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub users: i64,
    pub active_devices: i64,
    pub vaults: i64,
    pub live_files: i64,
    pub live_bytes: i64,
    pub blobs_count: i64,
    pub blobs_stored_bytes: i64,
    pub orphan_blobs: i64,
    pub active_uploads: i64,
    pub quarantined_blobs: usize,
    pub security_events_24h: i64,
    pub latest_backup_age_secs: Option<u64>,
}

/// Collect a read-only operational snapshot of the server's data directory.
pub fn run_status(db: &Db, blobs: &BlobStore, backup_dir: Option<&Path>) -> AppResult<StatusReport> {
    let db_path = db.path().to_path_buf();
    let db_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_bytes = std::fs::metadata(Path::new(&wal_os)).map(|m| m.len()).unwrap_or(0);
    let cutoff_24h = now_ms() - 24 * 3600 * 1000;

    let (
        users,
        active_devices,
        vaults,
        live_files,
        live_bytes,
        blobs_count,
        blobs_stored_bytes,
        orphan_blobs,
        active_uploads,
        security_events_24h,
    ) = db.with_read_conn(|c| {
        let users: i64 = c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        let active_devices: i64 =
            c.query_row("SELECT COUNT(*) FROM devices WHERE revoked_at IS NULL", [], |r| r.get(0))?;
        let vaults: i64 = c.query_row("SELECT COUNT(*) FROM vaults WHERE archived = 0", [], |r| r.get(0))?;
        let (live_files, live_bytes): (i64, i64) =
            c.query_row("SELECT COALESCE(SUM(live_files), 0), COALESCE(SUM(live_bytes), 0) FROM vaults", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        let (blobs_count, blobs_stored_bytes): (i64, i64) =
            c.query_row("SELECT COUNT(*), COALESCE(SUM(stored_size), 0) FROM blobs", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        let orphan_blobs: i64 = c.query_row(
            "SELECT COUNT(*) FROM blobs b
                 WHERE NOT EXISTS (SELECT 1 FROM files f WHERE f.hash = b.hash)
                   AND NOT EXISTS (SELECT 1 FROM revisions r WHERE r.hash = b.hash)
                   AND NOT EXISTS (SELECT 1 FROM vault_snapshots s WHERE s.blob_hash = b.hash)
                   AND NOT EXISTS (SELECT 1 FROM blob_chunks bc WHERE bc.chunk_hash = b.hash)
                   AND NOT EXISTS (SELECT 1 FROM virtual_blob_chunks vbc WHERE vbc.chunk_hash = b.hash
                     AND (EXISTS (SELECT 1 FROM files f WHERE f.hash = vbc.hash)
                       OR EXISTS (SELECT 1 FROM revisions r WHERE r.hash = vbc.hash)
                       OR EXISTS (SELECT 1 FROM vault_snapshots s WHERE s.blob_hash = vbc.hash)))",
            [],
            |r| r.get(0),
        )?;
        let active_uploads: i64 = c.query_row("SELECT COUNT(*) FROM uploads", [], |r| r.get(0))?;
        let security_events_24h: i64 =
            c.query_row("SELECT COUNT(*) FROM security_events WHERE created_at >= ?1", [cutoff_24h], |r| r.get(0))?;
        Ok((
            users,
            active_devices,
            vaults,
            live_files,
            live_bytes,
            blobs_count,
            blobs_stored_bytes,
            orphan_blobs,
            active_uploads,
            security_events_24h,
        ))
    })?;

    Ok(StatusReport {
        version: env!("CARGO_PKG_VERSION").into(),
        db_path: db_path.display().to_string(),
        db_bytes,
        wal_bytes,
        users,
        active_devices,
        vaults,
        live_files,
        live_bytes,
        blobs_count,
        blobs_stored_bytes,
        orphan_blobs,
        active_uploads,
        quarantined_blobs: dir_entry_count(&blobs.root().join(".quarantine")),
        security_events_24h,
        latest_backup_age_secs: backup_dir.filter(|d| d.is_dir()).and_then(latest_backup_age_secs),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{create_user_sync, issue_device_sync};
    use crate::error::ErrorCode;

    fn add_vault(db: &Db, id: &str, owner: &str) {
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO vaults (id, user_id, name, created_at, updated_at) VALUES (?1, ?2, ?1, 0, 0)",
                params![id, owner],
            )?;
            c.execute(
                "INSERT INTO vault_members (vault_id, user_id, role, added_at) VALUES (?1, ?2, 'owner', 0)",
                params![id, owner],
            )?;
            Ok(())
        })
        .unwrap();
    }

    fn add_member(db: &Db, vault: &str, user: &str, role: &str) {
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO vault_members (vault_id, user_id, role, added_at) VALUES (?1, ?2, ?3, 1)",
                params![vault, user, role],
            )?;
            Ok(())
        })
        .unwrap();
    }

    fn count(db: &Db, sql: &str, arg: &str) -> i64 {
        db.with_conn(|c| Ok(c.query_row(sql, [arg], |r| r.get(0))?)).unwrap()
    }

    #[test]
    fn delete_user_refuses_sole_owned_vaults_then_purges_and_transfers() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("baper.db")).unwrap();
        let alice = create_user_sync(&db, "alice@x.io", "password-alice", None).unwrap();
        let bob = create_user_sync(&db, "bob@x.io", "password-bob1", None).unwrap();
        issue_device_sync(&db, &alice, "pc", "linux", 60, 120).unwrap();
        add_vault(&db, "solo", &alice);
        add_vault(&db, "shared", &alice);
        add_member(&db, "shared", &bob, "owner");
        add_vault(&db, "bobs", &bob);
        add_member(&db, "bobs", &alice, "editor");

        // Refused without --purge-vaults.
        let err = delete_user(&db, "Alice@X.io", false, true).unwrap_err();
        assert!(err.is(ErrorCode::Conflict) && err.message().contains("solo"), "{err:?}");
        assert_eq!(count(&db, "SELECT COUNT(*) FROM users WHERE id = ?1", &alice), 1);

        // Dry run describes the plan without changing anything.
        let plan = delete_user(&db, "alice@x.io", true, false).unwrap();
        assert!(!plan.applied);
        assert_eq!(plan.owned_vaults.len(), 2);
        assert_eq!(plan.sole_owned().count(), 1);
        assert_eq!(plan.memberships, 1);
        assert_eq!(plan.active_devices, 1);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM vaults WHERE id = ?1", "solo"), 1);

        let done = delete_user(&db, "alice@x.io", true, true).unwrap();
        assert!(done.applied);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM users WHERE id = ?1", &alice), 0);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM devices WHERE user_id = ?1", &alice), 0);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM vault_members WHERE user_id = ?1", &alice), 0);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM vaults WHERE id = ?1", "solo"), 0);
        // Co-owned vault survives and now belongs to bob; bob's own vault is untouched.
        assert_eq!(count(&db, "SELECT COUNT(*) FROM vaults WHERE id = 'shared' AND user_id = ?1", &bob), 1);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM vaults WHERE user_id = ?1", &bob), 2);

        assert!(matches!(delete_user(&db, "alice@x.io", true, true), Err(e) if e.is(ErrorCode::NotFound)));
    }

    #[test]
    fn purge_excluded_tombstones_only_hard_excluded_paths_of_plain_vaults() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("baper.db")).unwrap();
        let alice = create_user_sync(&db, "alice@x.io", "password-alice", None).unwrap();
        add_vault(&db, "plain", &alice);
        add_vault(&db, "secret", &alice);
        let h = "a".repeat(64);
        db.with_conn(|c| {
            c.execute("UPDATE vaults SET e2ee = 1 WHERE id = 'secret'", [])?;
            for (v, p) in [
                ("plain", "notes/a.md"),
                ("plain", ".git/config"),
                ("plain", ".baper/cache/sync.json"),
                ("plain", "img/Thumbs.db"),
                ("plain", ".baper/ai/chats/c.json"),
                ("secret", ".git/config"),
            ] {
                c.execute(
                    "INSERT INTO files VALUES (?1, ?2, lower(?2), 3, ?3, 5, 0, 0, NULL, NULL, 0, NULL)",
                    params![v, p, &h],
                )?;
            }
            c.execute("UPDATE vaults SET latest_seq = 10 WHERE id = 'plain'", [])?;
            Ok(())
        })
        .unwrap();

        let dry = purge_excluded(&db, None, true).unwrap();
        assert_eq!((dry.vaults_scanned, dry.e2ee_skipped, dry.tombstoned), (2, 1, 3));
        assert_eq!(dry.vaults[0].paths, vec![".baper/cache/sync.json", ".git/config", "img/Thumbs.db"]);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM files WHERE vault_id = ?1 AND deleted = 1", "plain"), 0);

        assert!(matches!(purge_excluded(&db, Some("nope"), true), Err(e) if e.is(ErrorCode::NotFound)));
        let done = purge_excluded(&db, Some("plain"), false).unwrap();
        assert_eq!(done.tombstoned, 3);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM files WHERE vault_id = ?1 AND deleted = 1", "plain"), 3);
        assert_eq!(count(&db, "SELECT latest_seq FROM vaults WHERE id = ?1", "plain"), 13);
        // Activity (changes without a device) and restorable deletion revisions (rev 4, old hash).
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM changes WHERE vault_id = ?1 AND device_id IS NULL AND deleted = 1 AND rev = 4",
                "plain"
            ),
            3
        );
        assert_eq!(count(&db, "SELECT COUNT(*) FROM revisions WHERE deleted = 1 AND hash = ?1", &h), 3);
        // Untouched: normal and opt-in paths, and the E2EE vault.
        assert_eq!(count(&db, "SELECT COUNT(*) FROM files WHERE vault_id = ?1 AND deleted = 0", "plain"), 2);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM files WHERE vault_id = ?1 AND deleted = 0", "secret"), 1);
        assert_eq!(purge_excluded(&db, None, false).unwrap().tombstoned, 0);
    }

    #[tokio::test]
    async fn downgrade_raw_rewrites_braw_blobs_readable_by_old_servers() {
        use baper_sync_proto::sha256_hex;
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("baper.db")).unwrap();
        let store = BlobStore::open(&dir.path().join("blobs"), 64 << 20, 3).unwrap();
        let text = b"compressible line of text\n".repeat(5000);
        let mut x: u32 = 7;
        let random: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 8) as u8
            })
            .collect();
        let tiny = b"tiny".to_vec();
        let mut hashes = Vec::new();
        for data in [&text, &random, &tiny] {
            let h = sha256_hex(data);
            let s = store.put_bytes(&h, bytes::Bytes::from(data.clone())).await.unwrap();
            db.with_conn(|c| {
                c.execute(
                    "INSERT INTO blobs (hash, raw_size, stored_size, compressed, created_at) VALUES (?1, ?2, ?3, ?4, 0)",
                    params![&h, s.raw_size, s.stored_size, s.compressed],
                )?;
                Ok(())
            })
            .unwrap();
            hashes.push(h);
        }
        let is_raw = |h: &str| crate::blobs::blob_file_is_raw(&store.blob_path(h).unwrap()).unwrap();
        assert!(!is_raw(&hashes[0]) && is_raw(&hashes[1]) && is_raw(&hashes[2]));

        let dry = downgrade_raw_blobs(&db, &store, false).unwrap();
        assert_eq!((dry.scanned, dry.raw, dry.rewritten), (3, 2, 0));
        assert!(is_raw(&hashes[1]), "dry run changed a file");

        let done = downgrade_raw_blobs(&db, &store, true).unwrap();
        assert_eq!((done.raw, done.rewritten), (2, 2));
        assert!(done.failed.is_empty(), "{:?}", done.failed);
        for (h, data) in hashes.iter().zip([&text, &random, &tiny]) {
            assert!(!is_raw(h));
            // What a pre-protocol-2 server does: plain zstd decode of the whole file.
            let file = std::fs::read(store.blob_path(h).unwrap()).unwrap();
            assert_eq!(&zstd::decode_all(file.as_slice()).unwrap(), data);
            assert_eq!(&store.get_bytes(h).await.unwrap(), data);
            let (stored, compressed): (i64, bool) = db
                .with_conn(|c| {
                    Ok(c.query_row("SELECT stored_size, compressed FROM blobs WHERE hash = ?1", [h], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })?)
                })
                .unwrap();
            assert_eq!(stored as usize, file.len());
            assert!(compressed);
        }
        assert_eq!(downgrade_raw_blobs(&db, &store, true).unwrap().raw, 0);

        // A corrupt raw blob is reported, not rewritten.
        let bad = sha256_hex(b"expected content");
        let p = store.blob_path(&bad).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"BRAWsomething else").unwrap();
        let rep = downgrade_raw_blobs(&db, &store, true).unwrap();
        assert_eq!((rep.raw, rep.rewritten, rep.failed.len()), (1, 0, 1));
        assert!(is_raw(&bad));
    }

    #[tokio::test]
    async fn alert_webhook_posts_json_with_curl() {
        assert!(send_alert("file:///etc/passwd", "x", "y").await.is_err());
        if std::process::Command::new("curl").arg("--version").output().is_err() {
            eprintln!("curl not installed; skipping webhook delivery check");
            return;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = sock.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf);
                if let Some(i) = text.find("\r\n\r\n") {
                    let len: usize = text
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    if buf.len() >= i + 4 + len {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await.unwrap();
            String::from_utf8(buf).unwrap()
        });
        send_alert(&url, "backup_failed", "integrity_check: page 7 is never used").await.unwrap();
        let request = server.await.unwrap();
        assert!(request.starts_with("POST /hook"), "{request}");
        let body: serde_json::Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["event"], "backup_failed");
        assert!(body["text"].as_str().unwrap().contains("page 7"));
    }

    #[test]
    fn restarts_do_not_postpone_maintenance() {
        let hour = Duration::from_secs(3600);
        let day = 24 * hour;
        assert_eq!(first_run_delay(day, Some(hour)), 23 * hour);
        for due in [None, Some(day), Some(30 * day), Some(day - Duration::from_secs(5))] {
            assert_eq!(first_run_delay(day, due), FIRST_RUN_MIN_DELAY);
        }
        let dir = tempfile::tempdir().unwrap();
        assert_eq!((last_gc_age(dir.path()), latest_backup_age(dir.path())), (None, None));
        record_gc_run(dir.path());
        std::fs::write(dir.path().join("baper-20260101-000000.db"), b"x").unwrap();
        assert!(last_gc_age(dir.path()).unwrap() < hour);
        assert!(latest_backup_age(dir.path()).unwrap() < hour);
    }

    /// EXT-011: a daily job on a server that restarts every 10 hours never ran.
    #[test]
    fn daily_job_runs_although_the_server_restarts_every_ten_hours() {
        let hours = |h: u64| Duration::from_secs(h * 3600);
        let (mut last, mut runs) = (hours(0), Vec::new());
        for start in (0..12).map(|n| hours(10 * n)) {
            let mut next = start + first_run_delay(hours(24), Some(start - last));
            while next < start + hours(10) {
                last = next;
                runs.push(next.as_secs() / 3600);
                next += hours(24);
            }
        }
        assert_eq!(runs, [24, 48, 72, 96]);
    }

    #[test]
    fn prune_keeps_newest_backups_only() {
        let dir = tempfile::tempdir().unwrap();
        let stamps = ["20261201-000000", "20261202-000000", "20261203-000000", "20261204-000000"];
        for s in stamps {
            std::fs::write(dir.path().join(format!("baper-{s}.db")), b"x").unwrap();
            std::fs::write(dir.path().join(format!("manifest-{s}.json")), b"{}").unwrap();
        }
        std::fs::write(dir.path().join("notes.txt"), b"keep me").unwrap();
        std::fs::write(dir.path().join("baper-custom.db"), b"keep me").unwrap();

        let (latest, manifest) = latest_backup(dir.path()).unwrap().unwrap();
        assert!(latest.ends_with("baper-20261204-000000.db"));
        assert!(manifest.unwrap().ends_with("manifest-20261204-000000.json"));

        assert_eq!(prune_backups(dir.path(), 0).unwrap(), 0);
        assert_eq!(prune_backups(dir.path(), 2).unwrap(), 4);
        let mut left: Vec<String> =
            std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        left.sort();
        assert_eq!(
            left,
            vec![
                "baper-20261203-000000.db",
                "baper-20261204-000000.db",
                "baper-custom.db",
                "manifest-20261203-000000.json",
                "manifest-20261204-000000.json",
                "notes.txt"
            ]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn backup_hook_gets_path_and_failures_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let db_file = dir.path().join("baper-20261204-000000.db");
        std::fs::write(&db_file, b"x").unwrap();
        let out = dir.path().join("hook.out");
        let cmd = format!("cp \"$1\" {}", out.display());
        run_backup_hook(&cmd, &db_file, None, Duration::from_secs(10)).await.unwrap();
        assert!(out.exists());

        let err = run_backup_hook(": \"$1\"; echo boom >&2; exit 3", &db_file, None, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert!(err.contains("boom"), "{err}");
        let err = run_backup_hook(": \"$1\"; sleep 5", &db_file, None, Duration::from_millis(100)).await.unwrap_err();
        assert!(err.contains("timed out"), "{err}");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn backup_hook_reports_failure_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let db_file = dir.path().join("baper-20261204-000000.db");
        std::fs::write(&db_file, b"x").unwrap();
        run_backup_hook("exit 0", &db_file, None, Duration::from_secs(10)).await.unwrap();
        let err = run_backup_hook("exit 3", &db_file, None, Duration::from_secs(10)).await.unwrap_err();
        assert!(err.contains("exited"), "{err}");
    }
}
