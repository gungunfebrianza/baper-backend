use baper_server::auth::{create_user_sync, hash_password};
use baper_server::config::ServerConfig;
use baper_server::db::now_ms;
use baper_server::gc::{run_backup, run_gc};
use baper_server::state::AppState;
use clap::{Parser, Subcommand};
use rusqlite::params;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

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
    /// Run the HTTP + WebSocket sync server
    Serve,
    /// Manage user accounts via SSH (no open signup page required)
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Garbage-collect expired revisions, tombstones, and unreferenced blobs
    Gc {
        /// Override retention window in days
        #[arg(long)]
        retention_days: Option<u64>,
        /// Report what would be pruned without deleting anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Create an atomic online SQLite backup and blob manifest snapshot
    Backup {
        /// Output directory for backup files
        #[arg(short, long)]
        out: PathBuf,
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
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let cfg = ServerConfig::load(cli.config.as_deref()).map_err(|e| format!("config error: {e}"))?;

    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => {
            init_tracing(cfg.log_json);
            let bind = cfg.bind.clone();
            let state = AppState::open(cfg)?;
            let app = baper_server::build_router(state);
            let listener = tokio::net::TcpListener::bind(&bind).await?;
            tracing::info!(%bind, "baper-backend listening");
            axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await?;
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
            }
        }
        Command::Gc { retention_days, dry_run } => {
            let days = retention_days.unwrap_or(cfg.retention_days);
            let state = AppState::open(cfg)?;
            let report = run_gc(&state.db, &state.blobs, days, dry_run)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Backup { out } => {
            let state = AppState::open(cfg)?;
            let count = run_backup(&state.db, &state.blobs, &out)?;
            println!("Backup written to {} ({count} blobs indexed)", out.display());
        }
    }
    Ok(())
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
