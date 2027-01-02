use anyhow::{anyhow, Context};
use baper_server::auth::{create_invite_sync, create_user_sync, flush_last_seen, hash_password};
use baper_server::backup::{self, BackupOptions, DrillOptions};
use baper_server::config::ServerConfig;
use baper_server::db::now_ms;
use baper_server::gc::run_gc_with_s3;
use baper_server::security;
use baper_server::state::AppState;
use baper_server::ws_hub::WsHub;
use baper_server::{metrics, ops};
use baper_sync_proto::WS_CLOSE_GOING_AWAY;
use clap::{Parser, Subcommand};
use rusqlite::params;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

/// Distinct exit codes for ops scripts (`deploy/*.sh`):
/// - `0`: success
/// - `1`: runtime, database or I/O error
/// - `2`: invalid CLI usage (clap) or configuration error
/// - `3`: integrity or verification failure (`restore-drill`, `blobs scrub`, `blobs downgrade-raw`)
/// - `4`: post-backup hook failed (the local backup itself succeeded)
#[derive(Debug, Clone, Copy)]
enum CliExit {
    Runtime = 1,
    Config = 2,
    Integrity = 3,
    Hook = 4,
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct CodedCliError {
    exit: CliExit,
    message: String,
    #[source]
    source: Option<anyhow::Error>,
}

impl CodedCliError {
    fn err(exit: CliExit, message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self { exit, message: message.into(), source: None })
    }

    fn with_source(exit: CliExit, message: impl Into<String>, source: impl Into<anyhow::Error>) -> anyhow::Error {
        anyhow::Error::new(Self { exit, message: message.into(), source: Some(source.into()) })
    }
}

fn exit_code_for(err: &anyhow::Error) -> ExitCode {
    let code =
        err.chain().find_map(|cause| cause.downcast_ref::<CodedCliError>().map(|e| e.exit)).unwrap_or(CliExit::Runtime);
    ExitCode::from(code as u8)
}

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
    /// Audit config, SQLite integrity/WAL/foreign keys, migrations, and blob store health.
    /// Exits 0 when healthy, 3 when integrity/writability checks fail.
    Doctor {
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Read-only operational snapshot (users, vaults, live/orphan blobs, DB/WAL size, backups).
    Status {
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Encrypt legacy plaintext / enc1 secrets and rotate enc2 secrets (TOTP, vault webhooks)
    /// to the active BAPER_SECRET_KEY (decrypting old keys via BAPER_PREVIOUS_SECRET_KEYS).
    RekeySecrets {
        /// Report how many rows would be re-encrypted without writing to the database
        #[arg(long)]
        dry_run: bool,
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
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
    /// Materialize `BVIR` virtual-composed recipes and `blob_inline` SQLite rows into standard
    /// zstd files on disk (needed before rolling back to binaries predating virtual/inline blobs)
    #[command(group(clap::ArgGroup::new("mode").required(true).args(["dry_run", "apply"])))]
    MaterializeVirtual {
        /// Only count virtual, inline, and S3-only blobs
        #[arg(long)]
        dry_run: bool,
        /// Materialize virtual and inline blobs to disk as zstd
        #[arg(long)]
        apply: bool,
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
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
        /// Visible in the process list and shell history; leave it out to read the password
        /// from the first line of standard input
        #[arg(short, long)]
        password: Option<String>,
        /// Optional storage quota in MiB
        #[arg(long)]
        quota_mb: Option<i64>,
    },
    /// Update a user's password
    Passwd {
        email: String,
        /// Visible in the process list and shell history; leave it out to read the password
        /// from the first line of standard input
        #[arg(short, long)]
        password: Option<String>,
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
    /// Update an account's storage quota (`--quota-mb N`, or omit for unlimited).
    Quota {
        email: String,
        #[arg(long)]
        quota_mb: Option<i64>,
    },
    /// Temporarily suspend a user account and revoke all active sessions.
    Suspend { email: String },
    /// Lift a suspension on a user account.
    Unsuspend { email: String },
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            exit_code_for(&err)
        }
    }
}

fn dispatch(cli: Cli) -> anyhow::Result<()> {
    let cfg = ServerConfig::load(cli.config.as_deref())
        .map_err(|e| CodedCliError::with_source(CliExit::Config, "invalid server configuration", anyhow!("{e}")))?;
    // Bounded blocking pool: each blocking thread costs stack + allocator caches, and the
    // container has a 512 MB limit. Excess blocking work queues instead of spawning threads.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(cfg.max_blocking_threads)
        .build()
        .context("building tokio runtime")?;
    runtime.block_on(run(cli.command.unwrap_or(Command::Serve), cfg))
}

fn open_state(cfg: ServerConfig) -> anyhow::Result<AppState> {
    let data_dir = cfg.data_dir.clone();
    AppState::open(cfg).with_context(|| format!("opening server state in {}", data_dir.display()))
}

async fn run(command: Command, cfg: ServerConfig) -> anyhow::Result<()> {
    match command {
        Command::Serve => {
            init_tracing(cfg.log_json);
            warn_insecure_config(&cfg);
            let bind = cfg.bind.clone();
            let auto_gc_hours = cfg.auto_gc_hours;
            let auto_backup_hours = cfg.auto_backup_hours;
            let retention_days = cfg.retention_days;
            let data_dir = cfg.data_dir.clone();
            let backup_dir = cfg.resolved_backup_dir();
            let backup_keep = cfg.backup_keep;
            let backup_command = cfg.backup_command.clone();
            let backup_blobs = cfg.backup_blobs;
            let alert_webhook = cfg.alert_webhook.clone();
            let max_blocking_threads = cfg.max_blocking_threads;
            let metrics_enabled = cfg.metrics_token.is_some();

            let scrub_per_hour = cfg.scrub_blobs_per_hour;
            let state = open_state(cfg)?;

            // Uploads in flight when the previous process died left files in `.tmp/`.
            let (swept, swept_bytes) = state.blobs.sweep_tmp(Duration::from_secs(300), false);
            if swept > 0 {
                tracing::info!(files = swept, bytes = swept_bytes, "removed leftover temp files");
            }

            // Coordinated shutdown channel for background maintenance tasks.
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let mut bg_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();

            // Periodic batched flush of `devices.last_seen_at` and persisted `LoginGuard` state.
            {
                let db = state.db.clone();
                let login_guard = state.login_guard.clone();
                let mut rx = shutdown_rx.clone();
                bg_tasks.push(tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(20));
                    interval.tick().await;
                    let mut ticks = 0u64;
                    loop {
                        tokio::select! {
                            _ = interval.tick() => {
                                if let Err(e) = flush_last_seen(&db).await {
                                    tracing::warn!(error = %e, "failed to flush batched device last_seen_at");
                                }
                                ticks += 1;
                                if ticks.is_multiple_of(6) {
                                    let (db_c, lg) = (db.clone(), login_guard.clone());
                                    let _ = tokio::task::spawn_blocking(move || lg.persist_to_db(&db_c)).await;
                                }
                            }
                            _ = rx.changed() => {
                                if let Err(e) = flush_last_seen(&db).await {
                                    tracing::warn!(error = %e, "failed to flush device last_seen_at on shutdown");
                                }
                                let (db_c, lg) = (db.clone(), login_guard.clone());
                                let _ = tokio::task::spawn_blocking(move || lg.persist_to_db(&db_c)).await;
                                break;
                            }
                        }
                    }
                }));
            }

            // Background blob scrubber: a rotating slice every 5 minutes.
            if scrub_per_hour > 0 {
                let db = state.db.clone();
                let blobs = state.blobs.clone();
                let ws_scrub = state.ws.clone();
                let webhook = alert_webhook.clone();
                let mut rx = shutdown_rx.clone();
                let per_tick = scrub_per_hour.div_ceil(12).max(1) as usize;
                bg_tasks.push(tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(300));
                    interval.tick().await;
                    let mut cursor = String::new();
                    loop {
                        tokio::select! {
                            _ = interval.tick() => {}
                            _ = rx.changed() => break,
                        }
                        let (db_c, blobs_c, mut cur) = (db.clone(), blobs.clone(), std::mem::take(&mut cursor));
                        let res = tokio::task::spawn_blocking(move || {
                            baper_server::scrub::scrub_batch(&db_c, &blobs_c, &mut cur, per_tick, true)
                                .map(|r| (r, cur))
                        })
                        .await;
                        match res {
                            Ok(Ok((rep, cur))) => {
                                cursor = cur;
                                if !rep.corrupt.is_empty()
                                    || !rep.missing.is_empty()
                                    || !rep.quarantine_failed.is_empty()
                                {
                                    let broken: Vec<String> =
                                        rep.corrupt.iter().chain(&rep.missing).cloned().collect();
                                    let notified =
                                        baper_server::scrub::broadcast_repair_requests(&db, &ws_scrub, &broken);
                                    let msg = format!(
                                        "blob scrub found {} corrupt ({} quarantine failed) and {} missing blob(s) (repair requested on {} member channel(s)): {}",
                                        rep.corrupt.len(),
                                        rep.quarantine_failed.len(),
                                        rep.missing.len(),
                                        notified,
                                        broken.iter().take(10).cloned().collect::<Vec<_>>().join(", ")
                                    );
                                    tracing::error!("{msg}");
                                    ops::alert_if_configured(webhook.as_deref(), "blob_corrupt", &msg).await;
                                }
                            }
                            Ok(Err(e)) => {
                                tracing::error!(error = %e, "blob scrub failed");
                                ops::alert_if_configured(webhook.as_deref(), "scrub_failed", &e.to_string()).await;
                            }
                            Err(e) => tracing::error!(error = %e, "blob scrub join error"),
                        }
                    }
                }));
            }

            // Scheduled background GC task
            if auto_gc_hours > 0 {
                let db = state.db.clone();
                let blobs = state.blobs.clone();
                let s3_gc = state.s3.clone();
                let webhook = alert_webhook.clone();
                let mut rx = shutdown_rx.clone();
                bg_tasks.push(tokio::spawn(async move {
                    let every = Duration::from_secs(auto_gc_hours.saturating_mul(3600));
                    let mut interval = ops::maintenance_interval(every, ops::last_gc_age(&data_dir));
                    loop {
                        tokio::select! {
                            _ = interval.tick() => {}
                            _ = rx.changed() => break,
                        }
                        let db_c = db.clone();
                        let blobs_c = blobs.clone();
                        let s3_c = s3_gc.clone();
                        match tokio::task::spawn_blocking(move || {
                            run_gc_with_s3(&db_c, &blobs_c, s3_c.as_deref(), retention_days, false)
                        })
                        .await
                        {
                            Ok(Ok(rep)) => {
                                metrics::record_gc_result(true, rep.delete_failures);
                                ops::record_gc_run(&data_dir);
                                if rep.delete_failures > 0 {
                                    let msg = format!(
                                        "scheduled gc could not remove {} blob file(s) from disk",
                                        rep.delete_failures
                                    );
                                    tracing::error!(?rep, "{msg}");
                                    ops::alert_if_configured(webhook.as_deref(), "gc_delete_failed", &msg).await;
                                } else {
                                    tracing::info!(?rep, "scheduled gc finished");
                                }
                                let db_ckpt = db.clone();
                                if let Ok(Ok((busy, log_f, ckpt_f))) =
                                    tokio::task::spawn_blocking(move || db_ckpt.checkpoint_truncate()).await
                                {
                                    tracing::info!(
                                        busy,
                                        log_frames = log_f,
                                        checkpointed_frames = ckpt_f,
                                        "wal checkpoint after gc"
                                    );
                                }
                            }
                            Ok(Err(e)) => {
                                metrics::record_gc_result(false, 0);
                                tracing::error!(error = %e, "scheduled gc failed");
                                ops::alert_if_configured(webhook.as_deref(), "gc_failed", &e.to_string()).await;
                            }
                            Err(e) => {
                                metrics::record_gc_result(false, 0);
                                tracing::error!(error = %e, "scheduled gc join error");
                            }
                        }
                    }
                }));
            }

            // Scheduled background online SQLite backup task
            if auto_backup_hours > 0 {
                let db = state.db.clone();
                let blobs = state.blobs.clone();
                let webhook = alert_webhook.clone();
                let mut rx = shutdown_rx.clone();
                bg_tasks.push(tokio::spawn(async move {
                    let every = Duration::from_secs(auto_backup_hours.saturating_mul(3600));
                    let mut interval = ops::maintenance_interval(every, ops::latest_backup_age(&backup_dir));
                    loop {
                        tokio::select! {
                            _ = interval.tick() => {}
                            _ = rx.changed() => break,
                        }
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
                                let db_ckpt = db.clone();
                                if let Ok(Ok((busy, log_f, ckpt_f))) =
                                    tokio::task::spawn_blocking(move || db_ckpt.checkpoint_truncate()).await
                                {
                                    tracing::info!(
                                        busy,
                                        log_frames = log_f,
                                        checkpointed_frames = ckpt_f,
                                        "wal checkpoint after backup"
                                    );
                                }
                            }
                            Err(e) => {
                                metrics::record_backup_result(false);
                                tracing::error!(error = %e, "scheduled backup failed");
                                ops::alert_if_configured(webhook.as_deref(), "backup_failed", &e).await;
                            }
                        }
                    }
                }));
            }

            let ws_hub = state.ws.clone();
            let shutting_down = state.shutting_down.clone();
            let app = baper_server::build_router(state);
            let listener = tokio::net::TcpListener::bind(&bind)
                .await
                .with_context(|| format!("binding HTTP listener on {bind}"))?;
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
                .with_graceful_shutdown(shutdown_signal(ws_hub, shutting_down))
                .await
                .context("HTTP server exited with error")?;

            // Stop background loops and allow any active backup/GC/scrub tick to finish cleanly.
            let _ = shutdown_tx.send(true);
            let drain = async {
                for handle in bg_tasks {
                    let _ = handle.await;
                }
            };
            if tokio::time::timeout(Duration::from_secs(15), drain).await.is_err() {
                tracing::warn!("background tasks did not finish within 15 s shutdown drain");
            }
        }
        Command::User { action } => {
            let state = open_state(cfg)?;
            match action {
                UserAction::Add { email, password, quota_mb } => {
                    let password = password_or_stdin(password)?;
                    let quota_bytes = quota_mb.map(|mb| mb * 1024 * 1024);
                    let id = create_user_sync(&state.db, &email, &password, quota_bytes)
                        .with_context(|| format!("creating user {email}"))?;
                    println!("Created user {email} (id: {id})");
                }
                UserAction::Passwd { email, password } => {
                    let password = password_or_stdin(password)?;
                    let email_norm = email.trim().to_lowercase();
                    let hash = hash_password(&password)?;
                    let now = now_ms();
                    let revoked = state.db.with_conn(|conn| {
                        let tx = conn.transaction()?;
                        let uid: Option<String> = rusqlite::OptionalExtension::optional(tx.query_row(
                            "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE email = ?3 RETURNING id",
                            params![hash, now, email_norm],
                            |r| r.get(0),
                        ))?;
                        let Some(uid) = uid else { return Ok(None) };
                        let r = security::revoke_all_user_credentials(&tx, &uid, now)?;
                        let passkeys = security::remove_passkeys(&tx, &uid)?;
                        let shares = security::revoke_share_links(&tx, &uid, now)?;
                        tx.commit()?;
                        Ok(Some((r, passkeys, shares)))
                    })?;
                    let Some((r, passkeys, shares)) = revoked else {
                        return Err(anyhow!("user {email_norm} not found"));
                    };
                    println!(
                        "Updated password for {email_norm}; revoked {} device(s), {} API token(s) and {shares} share link(s), removed {passkeys} passkey(s)",
                        r.devices, r.api_tokens
                    );
                }
                UserAction::Revoke { email } => {
                    let email_norm = email.trim().to_lowercase();
                    let now = now_ms();
                    let revoked = state.db.with_conn(|conn| {
                        let tx = conn.transaction()?;
                        let uid: Option<String> = rusqlite::OptionalExtension::optional(tx.query_row(
                            "SELECT id FROM users WHERE email = ?1",
                            [&email_norm],
                            |r| r.get(0),
                        ))?;
                        let Some(uid) = uid else {
                            return Ok(security::RevokedCredentials::default());
                        };
                        let r = security::revoke_all_user_credentials(&tx, &uid, now)?;
                        tx.commit()?;
                        Ok(r)
                    })?;
                    println!(
                        "Revoked {} active device(s), {} API token(s), and {} pairing(s) for {email_norm}",
                        revoked.devices, revoked.api_tokens, revoked.pairings
                    );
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
                                baper_server::error::AppError::not_found(format!("user {email_norm} not found"))
                            })?;
                        security::disable_totp_sync(conn, &uid)
                    })?;
                    if changed {
                        println!("Two-factor authentication disabled for {email_norm}");
                    } else {
                        println!("Two-factor authentication was not enabled for {email_norm}");
                    }
                }
                UserAction::Quota { email, quota_mb } => {
                    let email_norm = email.trim().to_lowercase();
                    let quota_bytes = quota_mb.map(|mb| mb.max(0) * 1024 * 1024);
                    let now = now_ms();
                    let n = state.db.with_conn(|conn| {
                        Ok(conn.execute(
                            "UPDATE users SET quota_bytes = ?1, updated_at = ?2 WHERE email = ?3",
                            params![quota_bytes, now, &email_norm],
                        )?)
                    })?;
                    if n == 0 {
                        return Err(anyhow!("user {email_norm} not found"));
                    }
                    match quota_mb {
                        Some(mb) => println!("Updated quota for {email_norm} to {mb} MiB"),
                        None => println!("Updated quota for {email_norm} to unlimited"),
                    }
                }
                UserAction::Suspend { email } => {
                    let email_norm = email.trim().to_lowercase();
                    let now = now_ms();
                    let revoked = state.db.with_conn(|conn| {
                        let tx = conn.transaction()?;
                        let uid: Option<String> = rusqlite::OptionalExtension::optional(tx.query_row(
                            "SELECT id FROM users WHERE email = ?1",
                            [&email_norm],
                            |r| r.get(0),
                        ))?;
                        let Some(uid) = uid else {
                            return Err(baper_server::error::AppError::not_found(format!(
                                "user {email_norm} not found"
                            )));
                        };
                        tx.execute(
                            "UPDATE users SET suspended_at = ?1, updated_at = ?1 WHERE id = ?2",
                            params![now, &uid],
                        )?;
                        let r = security::revoke_all_user_credentials(&tx, &uid, now)?;
                        tx.commit()?;
                        Ok(r)
                    })?;
                    println!(
                        "Suspended {email_norm} and revoked {} active device(s), {} API token(s), and {} pairing(s)",
                        revoked.devices, revoked.api_tokens, revoked.pairings
                    );
                }
                UserAction::Unsuspend { email } => {
                    let email_norm = email.trim().to_lowercase();
                    let now = now_ms();
                    let n = state.db.with_conn(|conn| {
                        Ok(conn.execute(
                            "UPDATE users SET suspended_at = NULL, updated_at = ?1 WHERE email = ?2",
                            params![now, &email_norm],
                        )?)
                    })?;
                    if n == 0 {
                        return Err(anyhow!("user {email_norm} not found"));
                    }
                    println!("Unsuspended {email_norm}");
                }
                UserAction::Delete { email, yes, purge_vaults } => {
                    let report = ops::delete_user(&state.db, &email, purge_vaults, yes)
                        .with_context(|| format!("deleting user {email}"))?;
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
            let state = open_state(cfg)?;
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
            let state = open_state(cfg)?;
            let report = run_gc_with_s3(&state.db, &state.blobs, state.s3.as_deref(), days, dry_run)
                .context("running garbage collection")?;
            if !dry_run {
                let _ = state.db.checkpoint_truncate();
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.delete_failures > 0 {
                return Err(anyhow!("{} blob file(s) could not be deleted from disk", report.delete_failures));
            }
        }
        Command::Backup { out, keep, dry_run, no_blobs, hook } => {
            let webhook = cfg.alert_webhook.clone();
            let command = cfg.backup_command.clone();
            let copy_blobs = cfg.backup_blobs && !no_blobs;
            let state = open_state(cfg)?;
            let opts = BackupOptions { copy_blobs, dry_run };
            let report = match backup::run_backup(&state.db, &state.blobs, &out, &opts) {
                Ok(r) => r,
                Err(e) => {
                    metrics::record_backup_result(false);
                    ops::alert_if_configured(webhook.as_deref(), "backup_failed", &e.to_string()).await;
                    return Err(anyhow::Error::new(e).context(format!("writing backup to {}", out.display())));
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
                            .map_err(|e| {
                                CodedCliError::with_source(CliExit::Hook, "backup hook failed", anyhow!("{e}"))
                            })?;
                        println!("Backup hook finished");
                    }
                    None => println!("--hook given but BAPER_BACKUP_COMMAND is not set; skipped"),
                }
            }
            if let Some(keep) = keep {
                let removed = ops::prune_backups(&out, keep)
                    .with_context(|| format!("pruning old backups in {}", out.display()))?;
                println!("Removed {removed} old backup file(s) (keeping newest {keep})");
                let blobs_removed = backup::prune_backup_blobs(&out)
                    .with_context(|| format!("pruning unreferenced backup blobs in {}", out.display()))?;
                if blobs_removed > 0 {
                    println!("Removed {blobs_removed} blob file(s) no kept backup lists");
                }
            }
        }
        Command::RestoreDrill { from, verify_blobs, blobs_dir, work_dir, into, json } => {
            let opts = DrillOptions { verify_blobs, blobs_dir, work_dir, into };
            let from_display = from.display().to_string();
            let report = match tokio::task::spawn_blocking(move || backup::restore_drill(&from, &opts))
                .await
                .context("restore drill task failed")?
            {
                Ok(r) => r,
                Err(e) => {
                    ops::alert_if_configured(cfg.alert_webhook.as_deref(), "restore_drill_failed", &e.to_string())
                        .await;
                    return Err(anyhow::Error::new(e).context(format!("restore drill of {from_display}")));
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
                return Err(CodedCliError::err(CliExit::Integrity, "restore drill FAILED"));
            }
        }
        Command::Blobs { action: BlobsAction::DowngradeRaw { dry_run: _, apply } } => {
            let state = open_state(cfg)?;
            let report = ops::downgrade_raw_blobs(&state.db, &state.blobs, apply).context("downgrading raw blobs")?;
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
                return Err(CodedCliError::err(
                    CliExit::Integrity,
                    format!("{} blob(s) could not be read or rewritten", report.failed.len()),
                ));
            }
        }
        Command::Blobs { action: BlobsAction::MaterializeVirtual { dry_run: _, apply, json } } => {
            let state = open_state(cfg)?;
            let report = ops::materialize_virtual_blobs(&state.db, &state.blobs, state.s3.as_deref(), apply)
                .context("materializing virtual and inline blobs")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "{} blob(s) scanned: {} virtual (BVIR), {} inline (SQLite), {} S3-only",
                    report.scanned, report.virtual_blobs, report.inline_blobs, report.s3_only_blobs
                );
                if apply {
                    println!(
                        "Materialized {} virtual + {} inline blob(s) as zstd ({} bytes)",
                        report.materialized_virtual, report.materialized_inline, report.rewritten_bytes
                    );
                } else if report.virtual_blobs > 0 || report.inline_blobs > 0 {
                    println!("Dry run only; re-run with --apply before rolling back to older binaries.");
                }
                for f in &report.failed {
                    eprintln!("FAILED {f}");
                }
            }
            if !report.failed.is_empty() {
                return Err(CodedCliError::err(
                    CliExit::Integrity,
                    format!("{} blob(s) could not be materialized", report.failed.len()),
                ));
            }
        }
        Command::Blobs { action: BlobsAction::Scrub { dry_run, limit } } => {
            let state = open_state(cfg)?;
            let (mut cursor, mut left) = (String::new(), limit.unwrap_or(usize::MAX));
            let (mut checked, mut bytes) = (0usize, 0u64);
            let (mut corrupt, mut missing, mut unreadable, mut quarantine_failed) =
                (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            while left > 0 {
                let batch = left.min(500);
                let r = baper_server::scrub::scrub_batch(&state.db, &state.blobs, &mut cursor, batch, !dry_run)
                    .context("scrubbing blob batch")?;
                checked += r.checked;
                bytes += r.checked_bytes;
                left -= batch.min(left);
                corrupt.extend(r.corrupt);
                missing.extend(r.missing);
                unreadable.extend(r.unreadable);
                quarantine_failed.extend(r.quarantine_failed);
                if r.wrapped {
                    break;
                }
            }
            println!("{checked} blob(s) verified ({bytes} bytes)");
            for h in &corrupt {
                let suffix = if dry_run {
                    ""
                } else if quarantine_failed.contains(h) {
                    " (quarantine FAILED)"
                } else {
                    " (quarantined)"
                };
                println!("CORRUPT {h}{suffix}");
            }
            for h in &missing {
                println!("MISSING {h}");
            }
            for h in &unreadable {
                println!("UNREADABLE {h}");
            }
            if !corrupt.is_empty() || !missing.is_empty() {
                return Err(CodedCliError::err(
                    CliExit::Integrity,
                    format!("{} corrupt and {} missing blob(s)", corrupt.len(), missing.len()),
                ));
            }
        }
        Command::PurgeExcluded { vault, dry_run } => {
            let state = open_state(cfg)?;
            let report = ops::purge_excluded(&state.db, vault.as_deref(), dry_run).context("purging excluded paths")?;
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
        Command::Doctor { json } => {
            let backup_dir = cfg.resolved_backup_dir();
            let state = open_state(cfg)?;
            let report =
                ops::run_doctor(&state.db, &state.blobs, Some(&backup_dir)).context("running doctor diagnostics")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Doctor check for {}", report.db_path);
                println!(
                    "  database:       {} bytes (WAL {} bytes, mode {})",
                    report.db_bytes, report.wal_bytes, report.journal_mode
                );
                println!("  quick_check:    {}", report.quick_check);
                println!("  foreign keys:   {} violation(s)", report.foreign_key_violations);
                println!("  migrations:     {}", report.migrations.join(", "));
                println!("  blobs writable: {}", report.blobs_writable);
                println!(
                    "  staging:        {} .tmp file(s), {} active upload(s), {} quarantined",
                    report.tmp_files, report.active_uploads, report.quarantined_blobs
                );
                if let Some(age) = report.latest_backup_age_secs {
                    println!("  latest backup:  {} h ago", age / 3600);
                }
                for w in &report.warnings {
                    println!("  WARNING: {w}");
                }
                for p in &report.problems {
                    println!("  PROBLEM: {p}");
                }
                println!("{}", if report.ok { "RESULT: OK" } else { "RESULT: FAILED" });
            }
            if !report.ok {
                return Err(CodedCliError::err(
                    CliExit::Integrity,
                    format!("doctor found {} problem(s): {}", report.problems.len(), report.problems.join("; ")),
                ));
            }
        }
        Command::Status { json } => {
            let backup_dir = cfg.resolved_backup_dir();
            let state = open_state(cfg)?;
            let report =
                ops::run_status(&state.db, &state.blobs, Some(&backup_dir)).context("collecting server status")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("baper-backend {} ({})", report.version, report.db_path);
                println!("  database:        {} bytes (WAL {} bytes)", report.db_bytes, report.wal_bytes);
                println!("  accounts:        {} user(s), {} active device(s)", report.users, report.active_devices);
                println!(
                    "  vaults:          {} active, {} live file(s) ({} bytes)",
                    report.vaults, report.live_files, report.live_bytes
                );
                println!(
                    "  blobs:           {} stored ({} bytes), {} orphan(s), {} quarantined",
                    report.blobs_count, report.blobs_stored_bytes, report.orphan_blobs, report.quarantined_blobs
                );
                println!(
                    "  activity:        {} active upload(s), {} security event(s) in last 24 h",
                    report.active_uploads, report.security_events_24h
                );
                match report.latest_backup_age_secs {
                    Some(age) => println!("  latest backup:   {} h ago", age / 3600),
                    None => println!("  latest backup:   none found in {}", backup_dir.display()),
                }
            }
        }
        Command::RekeySecrets { dry_run, json } => {
            let state = open_state(cfg)?;
            if state.secret_keys.primary.is_none() {
                return Err(CodedCliError::err(
                    CliExit::Config,
                    "BAPER_SECRET_KEY must be configured before running `rekey-secrets`",
                ));
            }
            let report = security::rekey_secrets_at_rest(&state.db, &state.secret_keys, dry_run)
                .context("re-encrypting at-rest secrets")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let verb = if dry_run { "Would re-encrypt" } else { "Re-encrypted" };
                println!(
                    "{verb} secrets to key id {} (totp={}, totp_pending={}, webhooks={}, already_current={})",
                    report.target_kid,
                    report.totp_rekeyed,
                    report.totp_pending_rekeyed,
                    report.webhooks_rekeyed,
                    report.already_current
                );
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

/// The `--password` value, or the first line of standard input when the option is absent.
fn password_or_stdin(arg: Option<String>) -> anyhow::Result<String> {
    use std::io::{BufRead, IsTerminal};
    if let Some(p) = arg {
        return Ok(p);
    }
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprintln!("New password (shown while you type), then Enter:");
    }
    let mut line = String::new();
    stdin.lock().read_line(&mut line).context("reading the password from standard input")?;
    let password = line.trim_end_matches(['\r', '\n']);
    anyhow::ensure!(!password.is_empty(), "no password given: use standard input or --password");
    Ok(password.to_string())
}

fn warn_insecure_config(cfg: &ServerConfig) {
    if cfg.secret_key.is_none() {
        tracing::warn!(
            "secret_key is not set: 2FA and webhook secrets are stored unencrypted in the database and its backups; \
             set BAPER_SECRET_KEY, then run `baper-backend rekey-secrets`"
        );
    }
    if cfg.cors_origins.trim() == "*" {
        tracing::warn!("cors_origins is '*' (allows any browser origin); restrict to explicit origins in production");
    }
    if cfg.metrics_token.as_deref().is_some_and(|t| t.len() < 16) {
        tracing::warn!("metrics_token is shorter than 16 characters; use a long random token");
    }
    if cfg.request_timeout_secs == 0 {
        tracing::warn!("request_timeout_secs is 0 (JSON API request timeouts disabled)");
    }
    if cfg.trusted_proxies.trim().is_empty() && !cfg.bind.starts_with("127.0.0.1:") && !cfg.bind.starts_with("[::1]:") {
        tracing::warn!("trusted_proxies is empty; X-Forwarded-For will be ignored from all peers");
    }
}

async fn shutdown_signal(ws: WsHub, shutting_down: Arc<AtomicBool>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("SIGINT received; shutting down"),
        _ = terminate => tracing::info!("SIGTERM received; shutting down"),
    }
    // Flip /readyz to 503 immediately so proxies stop routing new traffic during drain.
    shutting_down.store(true, Ordering::Relaxed);
    let closed = ws.disconnect_all(WS_CLOSE_GOING_AWAY, "server_restarting");
    if closed > 0 {
        tracing::info!(ws_connections = closed, "sent 1001 Going Away to open WebSocket clients");
    }
}
