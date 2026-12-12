//! Operator helpers used by the CLI and the `serve` schedulers: account deletion,
//! backup retention and the post-backup hook.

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
            return Err(AppError::NotFound(format!("user {email} not found")));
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
            return Err(AppError::SimpleConflict(format!(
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
        // Explicit (not only FK-cascade) so the account is fully signed out and detached.
        tx.execute(
            "UPDATE devices SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
            params![now, &user_id],
        )?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{create_user_sync, issue_device_sync};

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
        assert!(matches!(err, AppError::SimpleConflict(ref m) if m.contains("solo")), "{err:?}");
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

        assert!(matches!(delete_user(&db, "alice@x.io", true, true), Err(AppError::NotFound(_))));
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

        let err = run_backup_hook("echo boom >&2; exit 3", &db_file, None, Duration::from_secs(10)).await.unwrap_err();
        assert!(err.contains("boom"), "{err}");
        let err = run_backup_hook("sleep 5", &db_file, None, Duration::from_millis(100)).await.unwrap_err();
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
