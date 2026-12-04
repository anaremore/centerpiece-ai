use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use anyhow::Context;
use clap::Parser;
use relayd::RelayConfig;
use tokio::net::TcpListener;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::{filter::Targets, prelude::*};

/// Stateless zero-knowledge WebSocket relay. Run it behind a TLS terminator.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Address to listen on (plaintext WebSocket).
    #[arg(long, env = "RELAYD_LISTEN", default_value = "127.0.0.1:8787")]
    listen: SocketAddr,
    /// Reverse proxy whose X-Forwarded-For header is trusted. Repeatable, or comma-separated.
    #[arg(long, env = "RELAYD_TRUSTED_PROXIES", value_delimiter = ',')]
    trusted_proxy: Vec<IpAddr>,
    #[arg(long, env = "RELAYD_MAX_CONNECTIONS", default_value_t = RelayConfig::default().max_connections)]
    max_connections: usize,
    #[arg(long, env = "RELAYD_MAX_CONNECTIONS_PER_IP", default_value_t = RelayConfig::default().max_connections_per_ip)]
    max_connections_per_ip: usize,
    #[arg(long, env = "RELAYD_MAX_ROOMS_PER_IP", default_value_t = RelayConfig::default().max_rooms_per_ip)]
    max_rooms_per_ip: usize,
    #[arg(long, env = "RELAYD_BYTES_PER_SEC_PER_IP", default_value_t = RelayConfig::default().bytes_per_sec_per_ip)]
    bytes_per_sec_per_ip: u32,
    #[arg(long, env = "RELAYD_IDLE_TIMEOUT_SECS", default_value_t = 90, value_parser = clap::value_parser!(u64).range(3..))]
    idle_timeout_secs: u64,
    /// off, error, warn, info, debug or trace. Applies to the relay's own messages only.
    #[arg(long, env = "RELAYD_LOG", default_value = "info")]
    log: LevelFilter,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    // Only this crate may log: at trace level the WebSocket library would print whole frames.
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .with(Targets::new().with_target("relayd", args.log))
        .init();

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("cannot listen on {}", args.listen))?;
    let relay = relayd::spawn(
        listener,
        RelayConfig {
            max_connections: args.max_connections,
            max_connections_per_ip: args.max_connections_per_ip,
            max_rooms_per_ip: args.max_rooms_per_ip,
            bytes_per_sec_per_ip: args.bytes_per_sec_per_ip,
            idle_timeout: Duration::from_secs(args.idle_timeout_secs),
            trusted_proxies: args.trusted_proxy,
            ..RelayConfig::default()
        },
    )?;
    tokio::signal::ctrl_c().await?;
    drop(relay);
    Ok(())
}
