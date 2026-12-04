//! The daemon: one process that owns the encrypted store, the model router and the local web app.
#![forbid(unsafe_code)]

mod config;
mod secrets;

use std::{process::ExitCode, sync::Arc};

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use core_api::{AccessPolicy, AppState, DeviceService, PairingConfig, RelayClient};
use core_router::ModelRouter;
use core_store::SqliteStore;
use core_types::{env_var_name, BrandInfo, APP_NAME, DAEMON_NAME, TAGLINE};
use tokio::net::TcpListener;
use tracing::{info, level_filters::LevelFilter};
use tracing_subscriber::{filter::Targets, prelude::*};

use config::{check_master_key, Config, Overrides};

#[derive(Parser)]
#[command(name = DAEMON_NAME, about = TAGLINE, version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the daemon until it is interrupted.
    Serve(ServeArgs),
    /// Print the product's names as JSON.
    PrintBrand,
    /// Check the configuration without changing or starting anything.
    CheckConfig(Overrides),
}

#[derive(Args)]
struct ServeArgs {
    #[command(flatten)]
    overrides: Overrides,
    /// Also run a relay on this machine and use it for pairing, for testing without a hosted one.
    #[arg(long)]
    local_relay: bool,
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Serve(args) => serve(&args),
        Command::PrintBrand => print_brand(),
        Command::CheckConfig(overrides) => check_config(&overrides),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{DAEMON_NAME}: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn print_brand() -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(&BrandInfo::current())?);
    Ok(())
}

fn check_config(overrides: &Overrides) -> anyhow::Result<()> {
    let config = Config::load(overrides)?;
    let key_file = config.master_key_file();
    let key = if check_master_key(&key_file)? {
        "present"
    } else {
        "will be created on first start"
    };
    println!("Configuration is valid.");
    println!("  listen      {}", config.bind);
    println!("  database    {}", config.database().display());
    println!("  master key  {} ({key})", key_file.display());
    println!("  local model {}", config.router.local.model);
    let cloud = config.router.cloud.as_ref();
    println!("  cloud model {}", cloud.map_or("none", |c| &c.model));
    println!(
        "  relay       {}",
        config.app.relay_url.as_deref().unwrap_or("none")
    );
    Ok(())
}

#[tokio::main]
async fn serve(args: &ServeArgs) -> anyhow::Result<()> {
    init_logging()?;
    let config = Config::load(&args.overrides)?;

    // First of all, so that a second instance fails here and leaves the first one's files alone.
    let listener = TcpListener::bind(config.bind)
        .await
        .with_context(|| format!("cannot listen on {}", config.bind))?;
    let addr = listener.local_addr()?;

    let key = secrets::open_master_key(&config.master_key_file(), &config.database())?;
    let store = Arc::new(SqliteStore::open(config.database(), key).context("cannot open database")?);

    let relay = if args.local_relay {
        Some(relayd::spawn_local().await.context("cannot start relay")?)
    } else {
        None
    };
    let relay_url = relay
        .as_ref()
        .map(relayd::RelayHandle::ws_url)
        .or_else(|| config.app.relay_url.clone());
    let devices = DeviceService::load(
        Arc::clone(&store),
        PairingConfig {
            app_url: config.daemon.app_url.clone(),
            relay_url,
        },
    )
    .await
    .context("cannot load paired devices")?;

    let policy = core_api::load_policy(&store)
        .await
        .context("cannot read the saved privacy policy")?
        .unwrap_or_else(|| config.app.privacy.clone());
    let cloud_model = config.router.cloud.as_ref().map(|c| c.model.clone());
    let router = ModelRouter::new(
        config.router.clone(),
        policy,
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )?;

    let (token, token_source) = match &config.token {
        Some(token) => (token.clone(), "as configured".to_owned()),
        None => {
            let (token, file) = (secrets::random_secret(), config.generated_token_file());
            secrets::replace_secret(&file, &token)?;
            (token, format!("in {}", file.display()))
        }
    };
    let access = AccessPolicy::new(&token, addr)?;
    let state = AppState::new(
        Arc::clone(&store),
        Arc::new(router),
        Arc::new(devices),
        access,
        cloud_model,
    );

    let remote = RelayClient::spawn(state.clone());

    // The token itself stays out of terminals, scrollback and service logs.
    println!("{APP_NAME} is running at http://{addr} (access token [redacted], {token_source})");
    tokio::select! {
        served = async { axum::serve(listener, core_api::app(state)).await } => served?,
        stopped = stop_requested() => stopped?,
    }
    info!("stopping");
    if let Some(remote) = remote {
        remote.shutdown().await;
    }
    drop(relay);
    store.checkpoint_wal().await?;
    Ok(())
}

/// Only the project's own crates may log. HTTP and WebSocket libraries print headers and payloads at
/// their verbose levels.
fn init_logging() -> anyhow::Result<()> {
    let variable = env_var_name("LOG");
    let level: LevelFilter = match std::env::var(&variable) {
        Ok(level) => level
            .parse()
            .with_context(|| format!("{variable} must be off, error, warn, info, debug or trace"))?,
        Err(_) => LevelFilter::INFO,
    };
    let targets = [
        module_path!(),
        "core_api",
        "core_router",
        "core_store",
        "relayd",
    ];
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .with(Targets::new().with_targets(targets.map(|target| (target, level))))
        .init();
    Ok(())
}

#[cfg(unix)]
async fn stop_requested() -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};

    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        interrupted = tokio::signal::ctrl_c() => interrupted,
        _ = terminate.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn stop_requested() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
}
