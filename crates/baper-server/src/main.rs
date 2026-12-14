use baper_server::auth::{create_invite_sync, create_user_sync, hash_password};
use baper_server::backup::{self, BackupOptions, DrillOptions};
use baper_server::config::ServerConfig;
use baper_server::db::now_ms;
use baper_server::gc::run_gc;
use baper_server::security;
use baper_server::state::AppState;
use baper_server::{metrics, ops};
use clap::{Parser, Subcommand};
use rusqlite::params;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

/// mimalloc returns freed memory to the OS; glibc malloc kept ~300 MB of arenas after uploads.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Post-backup hook timeout (large offsite uploads over slow links).
const BACKUP_HOOK_TIMEOUT: Duration = Duration::from_secs(6 * 3600);

#[derive(Parser)]
#[command(name = "baper-backend", version, about = "Self-hosted cloud sync server for Baper")]
struct Cli {
    /// Path to TOML configuration file
    #[arg(short, long, env = "BAPER_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the HTTP + WebSocket sync server (with optional background GC & backup)
    Serve,
    /// Manage user accounts via SSH
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Manage one-time registration invite tokens
    Invite {
        #[command(subcommand)]
        action: InviteAction,
    },
    /// Garbage-collect expired revisions, tombstones, compacted changes, and unreferenced blobs
    Gc {
        /// Override retention window in days
        #[arg(long)]
        retention_days: Option<u64>,
        /// Report what would be pruned without deleting anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Create an online SQLite backup (integrity-checked), copy new blobs into <out>/blobs/
    /// and write a manifest. Exits non-zero when the check fails.
    Backup {
        /// Output directory for backup files
        #[arg(short, long)]
        out: PathBuf,
        /// Afterwards keep only the newest N backups in the output directory
        #[arg(long)]
        keep: Option<usize>,
        /// Report what would be copied without writing anything
        #[arg(long)]
        dry_run: bool,
        /// Do not copy blob files (DB + manifest only, as before)
        #[arg(long)]
        no_blobs: bool,
        /// Afterwards run the configured offsite hook (BAPER_BACKUP_COMMAND)
        #[arg(long)]
        hook: bool,
    },
    /// Restore a backup into a scratch directory and check it: integrity_check, foreign keys,
    /// every referenced blob present (and intact with --verify-blobs). Non-zero exit on failure.
    RestoreDrill {
        /// Backup directory (its newest backup) or a baper-<stamp>.db file
        #[arg(long)]
        from: PathBuf,
        /// Decompress every referenced blob and check its SHA-256
        #[arg(long)]
        verify_blobs: bool,
        /// Blob folder to check instead of <backup dir>/blobs
        #[arg(long)]
        blobs_dir: Option<PathBuf>,
        /// Folder for the scratch restore (default: system temp; removed afterwards)
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Restore for real into this new data directory (DB + blobs) and keep it
        #[arg(long)]
        into: Option<PathBuf>,
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Blob store maintenance
    Blobs {
        #[command(subcommand)]
        action: BlobsAction,
    },
    /// Tombstone always-excluded paths (.git/, node_modules/, .baper/cache/, temp files, OS junk)
    /// in non-E2EE vaults, server-side only
    PurgeExcluded {
        /// Only this vault id
        #[arg(long)]
        vault: Option<String>,
        /// Report without changing anything
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum BlobsAction {
    /// Rewrite BRAW (raw) blobs as zstd so a server binary older than protocol 2 can read them
    /// (needed before rolling back to such a binary)
    #[command(group(clap::ArgGroup::new("mode").required(true).args(["dry_run", "apply"])))]
    DowngradeRaw {
        /// Only count the raw blobs
        #[arg(long)]
        dry_run: bool,
        /// Rewrite them
        #[arg(long)]
        apply: bool,
    },
    /// Re-hash stored blobs against their SHA-256 and recorded size; corrupt ones are moved
    /// to `<blobs>/.quarantine/` (clients then re-upload them) unless --dry-run
    Scrub {
        /// Only report corrupt blobs; move nothing
        #[arg(long)]
        dry_run: bool,
        /// Stop after this many blobs (default: all)
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Subcommand)]
enum UserAction {
    /// Create a new user account
    Add {
        email: String,
        #[arg(short, long)]
        password: String,
        /// Optional storage quota in MiB
        #[arg(long)]
        quota_mb: Option<i64>,
    },
    /// Update a user's password
    Passwd {
        email: String,
        #[arg(short, long)]
        password: String,
    },
    /// Revoke all active device tokens for a user
    Revoke { email: String },
    /// List registered users
    List,
    /// Delete a user: revokes devices, removes memberships, transfers co-owned vaults.
    /// Without --yes only prints what would happen.
    Delete {
        email: String,
        /// Actually delete (otherwise dry run)
        #[arg(long)]
        yes: bool,
        /// Also delete vaults the user solely owns (files, history, snapshots)
        #[arg(long)]
        purge_vaults: bool,
    },
    /// Print a one-time password reset token (valid 30 minutes) for the user to enter in
    /// the app ("Forgot password"). Use when no mail transport is configured.
    ResetPassword { email: String },
    /// Turn off two-factor authentication for a user who lost their authenticator and
    /// recovery codes.
    Disable2fa { email: String },
}

#[derive(Subcommand)]
enum InviteAction {
    /// Create a one-time invite token for registering a new account
    Create {
        /// Optionally bind the invite to one specific email address
        #[arg(long)]
        email: Option<String>,
        /// Optional account storage quota in MiB
        #[arg(long)]
        quota_mb: Option<i64>,
        /// Invite lifetime in hours (default: 72)
        #[arg(long, default_value_t = 72)]
        expires_hours: i64,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let cfg = ServerConfig::load(cli.config.as_deref()).map_err(|e| format!("config error: {e}"))?;
    // Bounded blocking pool: each blocking thread costs stack + allocator caches, and the
    // container has a 512 MB limit. Excess blocking work queues instead of spawning threads.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(cfg.max_blocking_threads)
        .build()?;
    runtime.block_on(run(cli.command.unwrap_or(Command::Serve), cfg))
}

async fn run(command: Command, cfg: ServerConfig) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Command::Serve => {
            init_tracing(cfg.log_json);
            let bind = cfg.bind.clone();
            let auto_gc_hours = cfg.auto_gc_hours;
            let auto_backup_hours = cfg.auto_backup_hours;
            let retention_days = cfg.retention_days;
            let backup_dir = cfg.resolved_backup_dir();
            let backup_keep = cfg.backup_keep;
            let backup_command = cfg.backup_command.clone();
            let backup_blobs = cfg.backup_blobs;
            let alert_webhook = cfg.alert_webhook.clone();
            let max_blocking_threads = cfg.max_blocking_threads;
            let metrics_enabled = cfg.metrics_token.is_some();

            let scrub_per_hour = cfg.scrub_blobs_per_hour;
            let state = AppState::open(cfg)?;

            // Uploads in flight when the previous process died left files in `.tmp/`.
            let (swept, swept_bytes) = state.blobs.sweep_tmp(Duration::from_secs(300), false);
            if swept > 0 {
                tracing::info!(files = swept, bytes = swept_bytes, "removed leftover temp files");
            }

            // Background blob scrubber: a rotating slice every 5 minutes.
            if scrub_per_hour > 0 {
                let db = state.db.clone();
                let blobs = state.blobs.clone();
                let webhook = alert_webhook.clone();
                let per_tick = scrub_per_hour.div_ceil(12).max(1) as usize;
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(300));
                    interval.tick().await;
                    let mut cursor = String::new();
                    loop {
                        interval.tick().await;
                        let (db_c, blobs_c, mut cur) = (db.clone(), blobs.clone(), std::mem::take(&mut cursor));
                        let res = tokio::task::spawn_blocking(move || {
                            baper_server::scrub::scrub_batch(&db_c, &blobs_c, &mut cur, per_tick, true)
                                .map(|r| (r, cur))
                        })
                        .await;
                        match res {
                            Ok(Ok((rep, cur))) => {
                                cursor = cur;
                                if !rep.corrupt.is_empty() || !rep.missing.is_empty() {
                                    let msg = format!(
                                        "blob scrub found {} corrupt (quarantined) and {} missing blob(s): {}",
                                        rep.corrupt.len(),
                                        rep.missing.len(),
                                        rep.corrupt
                                            .iter()
                                            .chain(&rep.missing)
                                            .take(10)
                                            .cloned()
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    );
                                    tracing::error!("{msg}");
                                    ops::alert_if_configured(webhook.as_deref(), "blob_corrupt", &msg).await;
                                }
                            }
                            Ok(Err(e)) => tracing::error!(error = %e, "blob scrub failed"),
                            Err(e) => tracing::error!(error = %e, "blob scrub join error"),
                        }
                    }
                });
            }

            // Scheduled background GC task
            if auto_gc_hours > 0 {
                let db = state.db.clone();
                let blobs = state.blobs.clone();
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(auto_gc_hours * 3600));
                    interval.tick().await; // skip immediate tick at boot
                    loop {
                        interval.tick().await;
                        let db_c = db.clone();
                        let blobs_c = blobs.clone();
                        match tokio::task::spawn_blocking(move || run_gc(&db_c, &blobs_c, retention_days, false)).await
                        {
                            Ok(Ok(rep)) => tracing::info!(?rep, "scheduled gc finished"),
                            Ok(Err(e)) => tracing::error!(error = %e, "scheduled gc failed"),
                            Err(e) => tracing::error!(error = %e, "scheduled gc join error"),
                        }
                    }
                });
            }

            // Scheduled background online SQLite backup task
            if auto_backup_hours > 0 {
                let db = state.db.clone();
                let blobs = state.blobs.clone();
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(auto_backup_hours * 3600));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let db_c = db.clone();
                        let blobs_c = blobs.clone();
                        let out_c = backup_dir.clone();
                        let opts = BackupOptions { copy_blobs: backup_blobs, dry_run: false };
                        let res =
                            tokio::task::spawn_blocking(move || backup::run_backup(&db_c, &blobs_c, &out_c, &opts))
                                .await
                                .map_err(|e| format!("join error: {e}"))
                                .and_then(|r| r.map_err(|e| e.to_string()));
                        match res {
                            Ok(rep) => {
                                metrics::record_backup_result(true);
                                tracing::info!(
                                    blobs = rep.blob_count,
                                    blobs_copied = rep.blobs_copied,
                                    copied_bytes = rep.blobs_copied_bytes,
                                    out = %backup_dir.display(),
                                    "scheduled backup finished"
                                );
                                after_backup(&backup_dir, backup_command.as_deref(), backup_keep).await;
                            }
                            Err(e) => {
                                metrics::record_backup_result(false);
                                tracing::error!(error = %e, "scheduled backup failed");
                                ops::alert_if_configured(alert_webhook.as_deref(), "backup_failed", &e).await;
                            }
                        }
                    }
                });
            }

            let app = baper_server::build_router(state);
            let listener = tokio::net::TcpListener::bind(&bind).await?;
            tracing::info!(
                %bind,
                auto_gc_hours,
                auto_backup_hours,
                backup_keep,
                max_blocking_threads,
                metrics_enabled,
                allocator = if cfg!(feature = "mimalloc") { "mimalloc" } else { "system" },
                "baper-backend listening"
            );
            // Connect info gives the rate limiters a peer-address fallback when no proxy sets X-Forwarded-For.
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(shutdown_signal())
                .await?;
        }
        Command::User { action } => {
            let state = AppState::open(cfg)?;
            match action {
                UserAction::Add { email, password, quota_mb } => {
                    let quota_bytes = quota_mb.map(|mb| mb * 1024 * 1024);
                    let id = create_user_sync(&state.db, &email, &password, quota_bytes)?;
                    println!("Created user {email} (id: {id})");
                }
                UserAction::Passwd { email, password } => {
                    let email_norm = email.trim().to_lowercase();
                    let hash = hash_password(&password)?;
                    let now = now_ms();
                    let updated = state.db.with_conn(|conn| {
                        Ok(conn.execute(
                            "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE email = ?3",
                            params![hash, now, email_norm],
                        )?)
                    })?;
                    if updated == 0 {
                        return Err(format!("user {email_norm} not found").into());
                    }
                    println!("Updated password for {email_norm}");
                }
                UserAction::Revoke { email } => {
                    let email_norm = email.trim().to_lowercase();
                    let now = now_ms();
                    let revoked = state.db.with_conn(|conn| {
                        Ok(conn.execute(
                            "UPDATE devices SET revoked_at = ?1
                             WHERE revoked_at IS NULL
                               AND user_id = (SELECT id FROM users WHERE email = ?2)",
                            params![now, email_norm],
                        )?)
                    })?;
                    println!("Revoked {revoked} active device(s) for {email_norm}");
                }
                UserAction::List => {
                    let rows: Vec<(String, String, Option<i64>, i64)> = state.db.with_conn(|conn| {
                        let mut stmt = conn.prepare(
                            "SELECT u.id, u.email, u.quota_bytes,
                                    (SELECT COUNT(*) FROM vaults v WHERE v.user_id = u.id)
                             FROM users u ORDER BY u.created_at ASC",
                        )?;
                        let list = stmt
                            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                            .collect::<Result<Vec<_>, _>>()?;
                        Ok(list)
                    })?;
                    for (id, email, quota, vaults) in rows {
                        let q = quota.map_or_else(|| "unlimited".into(), |b| format!("{} MiB", b / (1024 * 1024)));
                        println!("{id}  {email}  vaults={vaults}  quota={q}");
                    }
                }
                UserAction::ResetPassword { email } => {
                    let (token, exp) =
                        state.db.with_conn(|conn| security::create_reset_token_for_email(conn, &email))?;
                    println!("Password reset token: {token}");
                    println!("Expires (unix): {exp} (single use; confirming it signs out all devices)");
                }
                UserAction::Disable2fa { email } => {
                    let email_norm = email.trim().to_lowercase();
                    let changed = state.db.with_conn(|conn| {
                        let uid: String = conn
                            .query_row("SELECT id FROM users WHERE email = ?1", [&email_norm], |r| r.get(0))
                            .map_err(|_| {
                                baper_server::error::AppError::NotFound(format!("user {email_norm} not found"))
                            })?;
                        security::disable_totp_sync(conn, &uid)
                    })?;
                    if changed {
                        println!("Two-factor authentication disabled for {email_norm}");
                    } else {
                        println!("Two-factor authentication was not enabled for {email_norm}");
                    }
                }
                UserAction::Delete { email, yes, purge_vaults } => {
                    let report = ops::delete_user(&state.db, &email, purge_vaults, yes).map_err(|e| e.to_string())?;
                    let verb = if yes { "Deleted" } else { "Would delete" };
                    println!(
                        "{verb} user {} ({}): {} active device(s), {} shared-vault membership(s)",
                        report.email, report.user_id, report.active_devices, report.memberships
                    );
                    for v in &report.owned_vaults {
                        match &v.transfer_to {
                            Some(to) => println!("  vault {} ({}): ownership -> {to}", v.name, v.id),
                            None => println!("  vault {} ({}): DELETED with all files and history", v.name, v.id),
                        }
                    }
                    if yes {
                        if report.sole_owned().next().is_some() {
                            println!("Run `baper-backend gc` to reclaim blob storage.");
                        }
                    } else {
                        println!("Dry run only; re-run with --yes to apply.");
                    }
                }
            }
        }
        Command::Invite { action } => {
            let state = AppState::open(cfg)?;
            match action {
                InviteAction::Create { email, quota_mb, expires_hours } => {
                    let quota_bytes = quota_mb.map(|mb| mb * 1024 * 1024);
                    let (token, exp) =
                        create_invite_sync(&state.db, email.as_deref(), quota_bytes, expires_hours, Some("cli"))?;
                    println!("Invite token: {token}");
                    println!("Expires (unix): {exp}");
                }
            }
        }
        Command::Gc { retention_days, dry_run } => {
            let days = retention_days.unwrap_or(cfg.retention_days);
            let state = AppState::open(cfg)?;
            let report = run_gc(&state.db, &state.blobs, days, dry_run)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Backup { out, keep, dry_run, no_blobs, hook } => {
            let webhook = cfg.alert_webhook.clone();
            let command = cfg.backup_command.clone();
            let copy_blobs = cfg.backup_blobs && !no_blobs;
            let state = AppState::open(cfg)?;
            let opts = BackupOptions { copy_blobs, dry_run };
            let report = match backup::run_backup(&state.db, &state.blobs, &out, &opts) {
                Ok(r) => r,
                Err(e) => {
                    metrics::record_backup_result(false);
                    ops::alert_if_configured(webhook.as_deref(), "backup_failed", &e.to_string()).await;
                    return Err(format!("backup failed: {e}").into());
                }
            };
            if dry_run {
                println!(
                    "Dry run: would write a backup to {} and copy {} of {} blob(s) ({} bytes); {} already there",
                    out.display(),
                    report.blobs_copied,
                    report.blob_count,
                    report.blobs_copied_bytes,
                    report.blobs_present
                );
                return Ok(());
            }
            metrics::record_backup_result(true);
            println!(
                "Backup written to {} (integrity ok, {} blobs indexed, {} copied / {} bytes, {} already present)",
                report.db_file.as_deref().unwrap_or(&out).display(),
                report.blob_count,
                report.blobs_copied,
                report.blobs_copied_bytes,
                report.blobs_present
            );
            if report.blobs_vanished > 0 {
                println!("{} blob(s) were deleted by GC during the backup (not copied)", report.blobs_vanished);
            }
            if hook {
                match command.as_deref() {
                    Some(cmd) => {
                        let db_file = report.db_file.clone().unwrap_or_default();
                        ops::run_backup_hook(cmd, &db_file, report.manifest_file.as_deref(), BACKUP_HOOK_TIMEOUT)
                            .await
                            .map_err(|e| format!("backup hook failed: {e}"))?;
                        println!("Backup hook finished");
                    }
                    None => println!("--hook given but BAPER_BACKUP_COMMAND is not set; skipped"),
                }
            }
            if let Some(keep) = keep {
                let removed = ops::prune_backups(&out, keep)?;
                println!("Removed {removed} old backup file(s) (keeping newest {keep})");
                let blobs_removed = backup::prune_backup_blobs(&out)?;
                if blobs_removed > 0 {
                    println!("Removed {blobs_removed} blob file(s) no kept backup lists");
                }
            }
        }
        Command::RestoreDrill { from, verify_blobs, blobs_dir, work_dir, into, json } => {
            let opts = DrillOptions { verify_blobs, blobs_dir, work_dir, into };
            let report = match tokio::task::spawn_blocking(move || backup::restore_drill(&from, &opts)).await? {
                Ok(r) => r,
                Err(e) => {
                    ops::alert_if_configured(cfg.alert_webhook.as_deref(), "restore_drill_failed", &e.to_string())
                        .await;
                    return Err(format!("restore drill failed: {e}").into());
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_drill(&report);
            }
            if !report.ok {
                ops::alert_if_configured(
                    cfg.alert_webhook.as_deref(),
                    "restore_drill_failed",
                    &format!("{}: {}", report.backup_db.display(), report.problems.join("; ")),
                )
                .await;
                return Err("restore drill FAILED".into());
            }
        }
        Command::Blobs { action: BlobsAction::DowngradeRaw { dry_run: _, apply } } => {
            let state = AppState::open(cfg)?;
            let report = ops::downgrade_raw_blobs(&state.db, &state.blobs, apply)?;
            println!(
                "{} blob(s) scanned, {} stored raw (BRAW, {} bytes)",
                report.scanned, report.raw, report.raw_bytes
            );
            if apply {
                println!("Rewrote {} as zstd ({} bytes now)", report.rewritten, report.rewritten_bytes);
            } else if report.raw > 0 {
                println!("Dry run only; re-run with --apply to rewrite them before rolling back.");
            }
            for f in &report.failed {
                eprintln!("FAILED {f}");
            }
            if !report.failed.is_empty() {
                return Err(format!("{} blob(s) could not be read or rewritten", report.failed.len()).into());
            }
        }
        Command::Blobs { action: BlobsAction::Scrub { dry_run, limit } } => {
            let state = AppState::open(cfg)?;
            let (mut cursor, mut left) = (String::new(), limit.unwrap_or(usize::MAX));
            let (mut checked, mut bytes) = (0usize, 0u64);
            let (mut corrupt, mut missing, mut unreadable) = (Vec::new(), Vec::new(), Vec::new());
            while left > 0 {
                let batch = left.min(500);
                let r = baper_server::scrub::scrub_batch(&state.db, &state.blobs, &mut cursor, batch, !dry_run)?;
                checked += r.checked;
                bytes += r.checked_bytes;
                left -= batch.min(left);
                corrupt.extend(r.corrupt);
                missing.extend(r.missing);
                unreadable.extend(r.unreadable);
                if r.wrapped {
                    break;
                }
            }
            println!("{checked} blob(s) verified ({bytes} bytes)");
            for h in &corrupt {
                println!("CORRUPT {h}{}", if dry_run { "" } else { " (quarantined)" });
            }
            for h in &missing {
                println!("MISSING {h}");
            }
            for h in &unreadable {
                println!("UNREADABLE {h}");
            }
            if !corrupt.is_empty() || !missing.is_empty() {
                return Err(format!("{} corrupt and {} missing blob(s)", corrupt.len(), missing.len()).into());
            }
        }
        Command::PurgeExcluded { vault, dry_run } => {
            let state = AppState::open(cfg)?;
            let report = ops::purge_excluded(&state.db, vault.as_deref(), dry_run).map_err(|e| e.to_string())?;
            let verb = if dry_run { "Would tombstone" } else { "Tombstoned" };
            for v in &report.vaults {
                println!("vault {} ({}): {} path(s)", v.name, v.id, v.paths.len());
                for p in &v.paths {
                    println!("  {p}");
                }
            }
            println!(
                "{verb} {} always-excluded path(s) in {} vault(s); {} vault(s) scanned, {} E2EE vault(s) skipped",
                report.tombstoned,
                report.vaults.len(),
                report.vaults_scanned,
                report.e2ee_skipped
            );
            if !dry_run && report.tombstoned > 0 {
                println!("They stay in history and the trash until `gc` removes them after the retention period.");
            }
        }
    }
    Ok(())
}

/// Post-backup steps for the scheduler: optional offsite hook, then retention. Never fails.
async fn after_backup(dir: &Path, command: Option<&str>, keep: usize) {
    if let Some(cmd) = command {
        match ops::latest_backup(dir) {
            Ok(Some((db_file, manifest))) => {
                match ops::run_backup_hook(cmd, &db_file, manifest.as_deref(), BACKUP_HOOK_TIMEOUT).await {
                    Ok(()) => tracing::info!(file = %db_file.display(), "backup hook finished"),
                    Err(e) => tracing::error!(file = %db_file.display(), error = %e, "backup hook failed"),
                }
            }
            Ok(None) => tracing::error!(dir = %dir.display(), "backup hook skipped: no backup file found"),
            Err(e) => tracing::error!(dir = %dir.display(), error = %e, "backup hook skipped: cannot list backups"),
        }
    }
    match ops::prune_backups(dir, keep) {
        Ok(0) => {}
        Ok(n) => tracing::info!(removed_files = n, keep, "pruned old backups"),
        Err(e) => tracing::error!(dir = %dir.display(), error = %e, "backup retention failed"),
    }
    if keep > 0 {
        match backup::prune_backup_blobs(dir) {
            Ok(0) => {}
            Ok(n) => tracing::info!(removed_blobs = n, "pruned backup blobs no kept backup lists"),
            Err(e) => tracing::error!(dir = %dir.display(), error = %e, "backup blob retention failed"),
        }
    }
}

fn print_drill(r: &backup::DrillReport) {
    println!("Restore drill of {}", r.backup_db.display());
    if let Some(m) = &r.manifest {
        println!("  manifest:      {}", m.display());
    }
    println!("  restored to:   {}{}", r.restored_to.display(), if r.kept { "" } else { " (removed)" });
    println!("  integrity:     {}", r.integrity);
    println!("  foreign keys:  {} violation(s)", r.foreign_key_violations);
    println!("  migrations:    {}", r.migrations.join(", "));
    println!("  users {} / vaults {} / live files {} / revisions {}", r.users, r.vaults, r.live_files, r.revisions);
    match &r.blobs_dir {
        Some(d) => println!(
            "  blobs:         {} referenced, {} present in {}",
            r.referenced_blobs,
            r.blobs_present,
            d.display()
        ),
        None => println!("  blobs:         {} referenced, no blob folder", r.referenced_blobs),
    }
    if r.blobs_verified > 0 || r.corrupt_blobs > 0 {
        println!("  verified:      {} ok, {} corrupt", r.blobs_verified, r.corrupt_blobs);
    }
    for h in &r.missing_examples {
        println!("  missing blob   {h}");
    }
    for h in &r.corrupt_examples {
        println!("  corrupt blob   {h}");
    }
    for p in &r.problems {
        println!("  PROBLEM: {p}");
    }
    println!("{}", if r.ok { "RESULT: OK" } else { "RESULT: FAILED" });
}

fn init_tracing(json: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,baper_server=debug"));
    if json {
        tracing_subscriber::fmt().with_env_filter(filter).json().init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received");
}
