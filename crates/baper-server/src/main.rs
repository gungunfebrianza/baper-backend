use baper_server::config::ServerConfig;
use baper_server::state::AppState;
use clap::{Parser, Subcommand};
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
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let cfg = ServerConfig::load(cli.config.as_deref()).map_err(|e| format!("config error: {e}"))?;
    init_tracing(cfg.log_json);

    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => {
            let bind = cfg.bind.clone();
            let state = AppState::open(cfg)?;
            let app = baper_server::build_router(state);
            let listener = tokio::net::TcpListener::bind(&bind).await?;
            tracing::info!(%bind, "baper-backend listening");
            axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await?;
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
