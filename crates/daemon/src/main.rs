//! The daemon: one process that owns the encrypted store, the model router and the local web app.
#![forbid(unsafe_code)]

mod background;
mod config;
mod doctor;
mod integrations;
mod keystore;
mod launch;
mod pdf_worker;
mod satellites;
mod secrets;
mod spotify_bridge;
mod voice;

use std::{
    future::{Future, IntoFuture},
    io::Read,
    net::{Ipv4Addr, Ipv6Addr},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use anyhow::{ensure, Context};
use clap::{Args, Parser, Subcommand};
use core_api::{
    AccessPolicy, AppState, AudioFactory, AudioMemoService, DetectedVoice, DeviceService,
    DiscoveryTargets, HttpsSimplefinClaimer, LiveConnectorTester, LiveSource, PairingConfig,
    SetupOptions, TtsService, VoiceCandidates, VoiceSource,
};
use core_audio::{AudioPipelineConfig, LocalHttpAsrEngine, LocalHttpTtsEngine};
use core_connectors::{IngestSink, WebhookIngestEngine};
use core_router::{
    CloudDispatcher, FailoverCloudDispatcher, ModelRouter, SubscriptionCliCloudDispatcher,
    SubscriptionCliConfig, SubscriptionCliProvider, VaultCooldownStore,
};
use core_store::SqliteStore;
use core_types::{env_var_name, BrandInfo, APP_NAME, DAEMON_NAME, TAGLINE};
use tokio::net::TcpListener;
use tracing::{info, level_filters::LevelFilter, warn};
use tracing_subscriber::{filter::Targets, prelude::*};

use background::{Background, PullPollers};
use config::{
    check_local_model, AudioSettings, CloudCli, Config, LocalModelCheck,
    Overrides,
};
use launch::LocalClient;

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
    /// Run a read-only security and privacy self-audit without modifying any files.
    Doctor(DoctorArgs),
    /// Open the web app of the running daemon in the browser, signed in, with a one-time link.
    Open(OpenArgs),
    /// Start pairing a device with the running daemon, for machines without a browser.
    Pair(PairArgs),
    /// Seal the master key under a new recovery code into `<data_dir>/recovery_kit.enc` and print
    /// the code once. Keep the code apart from the data.
    RecoveryKit(RecoveryKitArgs),
    /// Put the master key back from the recovery kit, reading the recovery code from standard input.
    Recover(RecoverArgs),
    /// The managed local voice sidecar, started by `serve` (Issue #35a). Not for direct use.
    #[command(hide = true)]
    VoiceServe(VoiceServeArgs),
    /// The disposable PDF worker, started by `serve` once per PDF (Issue #77b). Reads one request
    /// on standard input and answers on standard output. Not for direct use.
    #[command(hide = true, name = core_connectors::pdf_sandbox::PDF_WORKER_SUBCOMMAND)]
    ExtractPdf,
}

#[derive(Args)]
struct VoiceServeArgs {
    /// `<data_dir>/voice`, where the installer put the runtime and the models.
    #[arg(long)]
    voice_dir: std::path::PathBuf,
    /// A loopback address; port 0 picks a free one, printed on the `READY` line.
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: std::net::SocketAddr,
    /// Also stop when standard input is closed, as when the daemon goes away.
    #[arg(long)]
    stop_on_stdin_close: bool,
}

#[derive(Args)]
struct RecoveryKitArgs {
    #[command(flatten)]
    overrides: Overrides,
    /// Replace an existing recovery kit; its code stops working.
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct RecoverArgs {
    #[command(flatten)]
    overrides: Overrides,
    /// Recovery kit to read, if not `<data_dir>/recovery_kit.enc`.
    #[arg(long)]
    kit: Option<std::path::PathBuf>,
    /// Replace a different master key that is already in place.
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct DoctorArgs {
    #[command(flatten)]
    overrides: Overrides,
    /// Emit the audit report as JSON on stdout (nothing else on stdout).
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct OpenArgs {
    #[command(flatten)]
    overrides: Overrides,
    /// Print the one-time link (valid for 60 seconds) instead of opening it, for example to open it
    /// on another machine through an SSH port forward.
    #[arg(long)]
    print_url: bool,
}

#[derive(Args)]
struct PairArgs {
    #[command(flatten)]
    overrides: Overrides,
    /// Print a pairing link for the device to open or scan (the default).
    #[arg(long, conflicts_with = "pin")]
    qr: bool,
    /// Print a short code to type on the device instead.
    #[arg(long)]
    pin: bool,
}

#[derive(Args)]
struct ServeArgs {
    #[command(flatten)]
    overrides: Overrides,
    /// Also run a relay on this machine and use it for pairing, for testing without a hosted one.
    #[arg(long)]
    local_relay: bool,
    /// Also stop when standard input is closed, for a parent process that cannot send signals.
    #[arg(long)]
    stop_on_stdin_close: bool,
    /// Do not open the web app in the browser at start.
    #[arg(long)]
    no_open: bool,
    /// Replace the generated access token in `<data_dir>/bootstrap.token` and sign out every browser.
    #[arg(long)]
    rotate_token: bool,
    /// Log at debug level (the default is info). `<ENV_PREFIX>_LOG` can still ask for more.
    #[arg(short, long)]
    verbose: bool,
}

fn main() -> ExitCode {
    let command = Cli::parse().command;
    // Issue #77b: the PDF worker touches nothing of the daemon's, not even its log.
    if matches!(command, Command::ExtractPdf) {
        return pdf_worker::serve_worker();
    }
    if let Command::Doctor(args) = command {
        return run_doctor_cli(&args);
    }
    let result = match command {
        Command::ExtractPdf | Command::Doctor(_) => Ok(()),
        Command::Serve(args) => run(serve(&args)),
        Command::PrintBrand => print_brand(),
        Command::CheckConfig(overrides) => check_config(&overrides),
        Command::Open(args) => run(open_app(&args)),
        Command::Pair(args) => run(pair(&args)),
        Command::RecoveryKit(args) => recovery_kit(&args),
        Command::Recover(args) => recover(&args),
        Command::VoiceServe(args) => run(voice_serve(args)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{DAEMON_NAME}: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(serve: impl Future<Output = anyhow::Result<()>>) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(serve);
    // Reading a large folder, for example, cannot be cancelled and is not worth waiting for.
    runtime.shutdown_timeout(Duration::from_secs(2));
    result
}

fn run_doctor_cli(args: &DoctorArgs) -> ExitCode {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("{DAEMON_NAME}: {err:#}");
            return ExitCode::from(2);
        }
    };
    let result = runtime.block_on(doctor::run_cli_doctor(&args.overrides, true));
    runtime.shutdown_timeout(Duration::from_secs(2));
    match result {
        Ok(report) => {
            if args.json {
                match serde_json::to_string_pretty(&report) {
                    Ok(json) => println!("{json}"),
                    Err(err) => {
                        eprintln!("{DAEMON_NAME}: {err:#}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                print!("{}", doctor::format_human_report(&report));
            }
            ExitCode::from(report.summary.overall.exit_code())
        }
        Err(err) => {
            eprintln!("{DAEMON_NAME}: {err:#}");
            ExitCode::from(2)
        }
    }
}

/// The sidecar logs to standard error only; standard output carries the `READY` line.
async fn voice_serve(args: VoiceServeArgs) -> anyhow::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(LevelFilter::INFO)
        .try_init();
    core_voice::serve_voice(args.voice_dir, args.bind, args.stop_on_stdin_close)
        .await
        .context("the voice sidecar stopped")
}

fn recovery_kit(args: &RecoveryKitArgs) -> anyhow::Result<()> {
    let config = Config::load(&args.overrides)?;
    let key = keystore::load_master_key(&config.master_key_location())?
        .context("there is no master key yet; start the daemon once first")?;
    let path = config.recovery_kit_file();
    let code = core_store::RecoveryCode::generate();
    let kit = core_store::seal_recovery_kit(&key, &code)?;
    secrets::write_new_file(&path, &kit, args.force)?;
    println!("Recovery kit written to {}.", path.display());
    println!();
    println!("  Recovery code: {}", *code.grouped());
    println!();
    println!("Write the code down and keep it apart from this computer. It is shown only once.");
    println!("With the kit and the code, `{DAEMON_NAME} recover` restores the key on a new machine.");
    Ok(())
}

fn recover(args: &RecoverArgs) -> anyhow::Result<()> {
    use std::io::BufRead as _;

    let config = Config::load(&args.overrides)?;
    let path = args.kit.clone().unwrap_or_else(|| config.recovery_kit_file());
    let kit = std::fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
    // From standard input, never the command line, which other processes and the history can see.
    eprintln!("Recovery code:");
    let mut line = zeroize::Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut line)?;
    let code = core_store::RecoveryCode::parse(&line)?;
    let key = core_store::open_recovery_kit(&kit, &code)
        .context("the recovery code does not open this kit")?;
    keystore::store_master_key(&config.master_key_location(), &key, args.force)?;
    println!("The master key is restored. Start the daemon as usual.");
    Ok(())
}

fn print_brand() -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(&BrandInfo::current())?);
    Ok(())
}

fn check_config(overrides: &Overrides) -> anyhow::Result<()> {
    let config = Config::load(overrides)?;
    let key_file = match config.master_key_location() {
        keystore::KeyLocation::File(file) => file.display().to_string(),
        keystore::KeyLocation::Keyring { file, required, .. } => format!(
            "OS credential store{}, else {}",
            if required { " (required)" } else { "" },
            file.display()
        ),
    };
    // Reads, never creates or moves anything.
    let key = match keystore::load_master_key(&config.master_key_location())? {
        Some(_) => "present",
        None => "will be created on first start",
    };
    println!("Configuration is valid.");
    println!("  listen      {}", config.bind);
    println!("  database    {}", config.database().display());
    println!("  master key  {key_file} ({key})");
    println!("  local model {}", config.router.local.model);
    // Read-only, loopback only, 3 s. An offline server never makes the check fail.
    let local = tokio::runtime::Runtime::new()?.block_on(check_local_model(
        &config.router.local,
        config.local_model_explicit,
    ));
    match local {
        LocalModelCheck::Installed => println!("              installed on the local server"),
        LocalModelCheck::Unreachable => {
            println!("              local server not reachable; model not checked");
        }
        LocalModelCheck::Replaced { picked } => println!(
            "              not installed; {picked} will be used at start \
             (set local_llm_model to choose)"
        ),
        LocalModelCheck::Missing { installed } if installed.is_empty() => {
            println!("warning: the local server has no usable models installed")
        }
        LocalModelCheck::Missing { installed } => println!(
            "warning: local model {} is not installed on the local server. Installed: {}",
            config.router.local.model,
            installed.join(", ")
        ),
    }
    let api = config.router.cloud.as_ref().map(|c| c.model.as_str());
    let cloud = match &config.cloud_cli {
        CloudCli::Off => api.unwrap_or("none").to_owned(),
        CloudCli::Fixed(cli) => {
            let info = cli.info();
            format!("{} ({})", info.model, info.provider_kind)
        }
        CloudCli::Auto => format!(
            "the first CLI installed at start, or else {}",
            api.unwrap_or("none")
        ),
        CloudCli::Vault(_) => "the CLI profiles saved in the web app".to_owned(),
        CloudCli::Profiles(profiles) => {
            let list: Vec<String> = profiles
                .iter()
                .map(|profile| {
                    let info = profile.info();
                    format!(
                        "{} ({}, {})",
                        profile.label(),
                        info.model,
                        info.provider_kind
                    )
                })
                .collect();
            format!(
                "{} subscription CLI profile(s) in failover order: {}",
                profiles.len(),
                list.join(", ")
            )
        }
    };
    println!("  cloud model {cloud}");
    if config.daemon.allow_paid_api_fallback {
        println!("              paid API fallback on, within monthly_cloud_budget_usd");
    }
    println!(
        "  relay       {}",
        config.app.relay_url.as_deref().unwrap_or("none")
    );
    let integrations = &config.integrations;
    println!("  webhooks    {}", integrations.webhooks.len());
    println!("  folders     {}", integrations.drop_folders.len());
    println!("  local repos {}", integrations.local_repos.len());
    println!("  caldav      {}", integrations.caldav.len());
    println!("  simplefin   {}", integrations.simplefin.len());
    println!("  jmap        {}", integrations.jmap.len());
    println!("  imap        {}", integrations.imap.len());
    println!("  MCP servers {}", integrations.mcp_servers.len());
    let stt = match &config.audio {
        Some(audio) => format!(
            "configured ({}, model {})",
            audio.asr.base_url, audio.asr.model
        ),
        None => "off".to_owned(),
    };
    println!("  audio STT   {stt}");
    // The topic is all that protects a topic on a public server, so it is not printed.
    let push = match &config.push {
        Some(push) if push.trusted_local_sink => {
            format!(
                "configured ({}, trusted local sink, unredacted)",
                push.base_url
            )
        }
        Some(push) => format!(
            "configured ({}, redacted unless the privacy policy clears it)",
            push.base_url
        ),
        None => "off".to_owned(),
    };
    println!("  push        {push}");
    let token = match &config.token {
        Some(_) => "as configured".to_owned(),
        None => format!("{}", config.generated_token_file().display()),
    };
    println!("  token       {token}");
    Ok(())
}

/// The bootstrap token for talking to the running daemon. Never created here: only `serve` does.
fn client_token(config: &Config) -> anyhow::Result<zeroize::Zeroizing<String>> {
    match &config.token {
        Some(token) => Ok(token.clone()),
        None => secrets::read_secret(&config.generated_token_file())
            .context("no access token yet; start the daemon with `serve` first"),
    }
}

async fn open_app(args: &OpenArgs) -> anyhow::Result<()> {
    let config = Config::load(&args.overrides)?;
    let client = LocalClient::new(config.bind, client_token(&config)?)?;
    let url = client.launch_url(config.bind.port()).await?;
    if args.print_url {
        // Deliberately on stdout: the user asked for it. It works once, for 60 seconds.
        println!("{}", url.as_str());
        return Ok(());
    }
    // `main` prints the error once; it never contains the link.
    launch::open_browser(&url)
        .with_context(|| format!("run `{DAEMON_NAME} open --print-url` to get a link instead"))?;
    println!("Opened {APP_NAME} in the browser.");
    Ok(())
}

async fn pair(args: &PairArgs) -> anyhow::Result<()> {
    let config = Config::load(&args.overrides)?;
    let client = LocalClient::new(config.bind, client_token(&config)?)?;
    if args.pin {
        let offer = client.post("/api/v1/devices/pair/pin").await?;
        let code = offer["code"].as_str().context("the daemon sent no code")?;
        println!("Pairing code: {code}");
        println!(
            "Type it on the device. Valid until {}.",
            text(&offer["expires_at"])
        );
    } else {
        let offer = client.post("/api/v1/devices/pair/qr").await?;
        let url = offer["url"].as_str().context("the daemon sent no link")?;
        println!("Pairing link (open it on the device, or turn it into a QR code to scan):");
        println!("{url}");
        println!("Valid until {}.", text(&offer["expires_at"]));
    }
    Ok(())
}

fn text(value: &serde_json::Value) -> &str {
    value.as_str().unwrap_or("unknown")
}

/// Finds the CLI to use as the cloud model. Nothing is sent to a model for that.
async fn cloud_cli(choice: CloudCli) -> anyhow::Result<Option<Arc<dyn CloudDispatcher>>> {
    let (cli, version) = match choice {
        CloudCli::Off => return Ok(None),
        CloudCli::Vault(dispatcher) => {
            info!(
                models = dispatcher.models().len(),
                "using the CLI profiles saved in the web app"
            );
            return Ok(Some(dispatcher));
        }
        CloudCli::Profiles(profiles) => {
            // In parallel: each probe may take seconds on a cold start.
            let mut probes = tokio::task::JoinSet::new();
            for profile in profiles.iter().cloned() {
                probes.spawn(async move {
                    let version = profile.probe_available().await;
                    (profile, version)
                });
            }
            // A probe that panicked or was cancelled stops only its own report, not the others'.
            while let Some(joined) = probes.join_next().await {
                let (profile, version) = match joined {
                    Ok(probed) => probed,
                    Err(err) => {
                        warn!(error = %err, "a CLI profile probe did not finish");
                        continue;
                    }
                };
                let kind = profile.info().provider_kind;
                let label = profile.label();
                match version {
                    Ok(version) => info!(%label, %kind, %version, "subscription CLI profile ready"),
                    Err(err) => warn!(%label, %kind, error = %err, "a CLI profile does not answer"),
                }
            }
            let failover = FailoverCloudDispatcher::new(profiles)?;
            return Ok(Some(Arc::new(failover)));
        }
        CloudCli::Fixed(cli) => {
            let version = cli.probe_available().await;
            (*cli, version)
        }
        CloudCli::Auto => {
            let new = |provider| {
                SubscriptionCliCloudDispatcher::new(SubscriptionCliConfig::new(provider))
            };
            let claude = new(SubscriptionCliProvider::Claude)?;
            let codex = new(SubscriptionCliProvider::Codex)?;
            let gemini = new(SubscriptionCliProvider::Gemini)?;
            let versions = tokio::join!(
                claude.probe_available(),
                codex.probe_available(),
                gemini.probe_available()
            );
            let found = [
                (claude, versions.0),
                (codex, versions.1),
                (gemini, versions.2),
            ]
            .into_iter()
            .find(|(_, version)| version.is_ok());
            let Some(found) = found else {
                warn!("no subscription CLI is installed");
                return Ok(None);
            };
            found
        }
    };
    let kind = cli.info().provider_kind;
    match version {
        Ok(version) => info!(%kind, %version, "using a subscription CLI as cloud model"),
        Err(err) => warn!(%kind, error = %err, "the configured CLI does not answer"),
    }
    // A single CLI is a failover of one: it gets cooldowns, their persistence and the paid
    // fallback like several profiles do.
    Ok(Some(Arc::new(FailoverCloudDispatcher::new(vec![cli])?)))
}

async fn serve(args: &ServeArgs) -> anyhow::Result<()> {
    // The configuration names the data directory, and with it the log file, so it is read first.
    // When it cannot be read, the log goes where the data directory would be by default.
    let config = Config::load(&args.overrides);
    let data_dir = match &config {
        Ok(config) => config.data_dir.clone(),
        Err(_) => args
            .overrides
            .data_dir
            .clone()
            .unwrap_or_else(core_types::data_dir),
    };
    init_logging(&data_dir, args.verbose)?;
    // Issue #77b: before anything can read a PDF, every PDF goes to a memory-limited worker.
    pdf_worker::install_sandbox();
    // A parent process such as the desktop agent discards standard error, so a fatal error must
    // also reach the log file.
    let result = match config {
        Ok(config) => serve_with(args, config).await,
        Err(err) => Err(err),
    };
    if let Err(err) = &result {
        tracing::error!("{DAEMON_NAME} stopped: {err:#}");
    }
    result
}

async fn serve_with(args: &ServeArgs, mut config: Config) -> anyhow::Result<()> {

    // First of all, so that a second instance fails here and leaves the first one's files alone.
    let listener = TcpListener::bind(config.bind)
        .await
        .with_context(|| format!("cannot listen on {}", config.bind))?;
    let addr = listener.local_addr()?;
    // Browsers may try `localhost` on `::1` first. Without a listener there, they wait for a timeout
    // before falling back to `127.0.0.1` on some systems.
    let listener_v6 = if addr.ip() == Ipv4Addr::LOCALHOST {
        bind_ipv6_loopback(addr.port()).await?
    } else {
        None
    };

    let key = keystore::open_master_key(&config.master_key_location(), &config.database())?;
    let store =
        Arc::new(SqliteStore::open(config.database(), key).context("cannot open database")?);

    // ADR-014 layer 2: what the web app saved, under everything `config.toml` pins.
    let vault = core_api::load_vault_settings(&store)
        .await
        .context("cannot read the saved settings")?;
    let voice_from_file = config.voice_from_file();
    if let Some(vault) = &vault {
        for skipped in config.apply_vault(vault) {
            warn!(%skipped, "a saved setting is not usable and is left out");
        }
    }
    // ADR-014 layer 3 for voice (Issue #16b): a speech server already running on loopback is used
    // for whatever neither `config.toml` nor the web app sets. Bounded, and silent when none runs.
    let detected_voice = if config.voice_unset() {
        core_api::detect_voice(&VoiceCandidates::standard()).await
    } else {
        DetectedVoice::default()
    };
    let (active_voice, skipped) = config.apply_detected_voice(&detected_voice, voice_from_file);
    for skipped in skipped {
        warn!(%skipped, "a detected speech server is not usable and is left out");
    }
    for (role, endpoint) in [
        ("speech-to-text", &active_voice.stt),
        ("text-to-speech", &active_voice.tts),
    ] {
        if let Some(endpoint) = endpoint
            .as_ref()
            .filter(|e| e.source == VoiceSource::AutoDetected)
        {
            info!(
                endpoint = %endpoint.base_url,
                server = endpoint.server.unwrap_or("unknown"),
                "auto-detected a local {role} server"
            );
        }
    }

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

    // Without `local_llm_model` in the file, a default that is not installed gives way to one that
    // is. Nothing is downloaded.
    match check_local_model(&config.router.local, config.local_model_explicit).await {
        LocalModelCheck::Replaced { picked } => {
            info!(
                configured = %config.router.local.model,
                picked = %picked,
                "the default local model is not installed; using an installed one"
            );
            config.router.local.model = picked;
        }
        LocalModelCheck::Missing { installed } => warn!(
            model = %config.router.local.model,
            installed = installed.len(),
            "the local model is not installed on the local server"
        ),
        LocalModelCheck::Installed | LocalModelCheck::Unreachable => {}
    }
    // Issue #74: Ollama's native `/api/chat` honours `num_ctx`. Without `local_num_ctx` in the
    // file, it is sized once to the GPU (best effort, bounded); it stays constant afterwards, as a
    // change would reload the model.
    if config.daemon.local_num_ctx.is_none() {
        let hardware = core_api::probe_hardware().await;
        let usable = core_api::usable_model_memory_gib(&hardware);
        config.router.local.ollama_num_ctx = core_router::ollama_num_ctx_for_memory(usable);
        info!(
            usable_gib = ?usable,
            num_ctx = config.router.local.ollama_num_ctx,
            "sized the Ollama context to the GPU"
        );
    }

    let policy = core_api::initial_policy(&store, &config.app, config.managed.privacy)
        .await
        .context("cannot load the privacy policy")?;
    let cli = cloud_cli(std::mem::replace(&mut config.cloud_cli, CloudCli::Off)).await?;
    // With a CLI, the API-key provider is used only as the opt-in paid fallback (ADR-012).
    let paid_api = if cli.is_some() {
        config
            .router
            .cloud
            .take()
            .filter(|_| config.daemon.allow_paid_api_fallback)
    } else {
        None
    };
    let mut router = ModelRouter::new(
        config.router.clone(),
        policy,
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )?
    // Cooldowns survive a restart, encrypted in the vault (`cloud_cooldowns_v1`).
    .with_cooldown_store(Arc::new(VaultCooldownStore::new(Arc::clone(&store))));
    if let Some(paid_api) = paid_api {
        info!(model = %paid_api.model, "paid API fallback enabled within the monthly budget");
        router = router.with_paid_api_fallback(paid_api)?;
    }
    if cli.is_some() {
        router.install_cloud_dispatcher(cli).await?;
    }

    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let mut webhooks = WebhookIngestEngine::new(Arc::clone(&sink));
    let mut integrations = std::mem::take(&mut config.integrations);
    // Zone 1 knows what the OS is connected to, coarsely (Issue #12d). Vault connectors add their
    // domains live, as they start and stop (Issue #13a).
    router.set_os_topology(integrations.topology());
    let config_connectors = integrations.configured_connectors();
    for source in std::mem::take(&mut integrations.webhooks) {
        webhooks.register_source(source)?;
    }

    ensure!(
        !(args.rotate_token && config.token.is_some()),
        "--rotate-token only replaces the generated token; this one comes from the configuration"
    );
    let (token, token_source) = match &config.token {
        Some(token) => (token.clone(), "as configured".to_owned()),
        None => {
            let file = config.generated_token_file();
            let (token, _) = secrets::open_bootstrap_token(&file, args.rotate_token)?;
            (token, format!("in {}", file.display()))
        }
    };
    // Whoever had an earlier token may have started browser sessions with it, whether the token was
    // rotated, replaced in the file or the environment, or its file deleted.
    let revoked = secrets::revoke_sessions_of_other_tokens(&*store, &token).await?;
    if revoked > 0 {
        info!(
            revoked,
            "the access token changed; every browser has to sign in again"
        );
    }
    let access = AccessPolicy::new(&token, addr)?;
    let voice_dir = config.data_dir.join("voice");
    let voice_pack_ids =
        core_voice::installed_voice_pack_ids(&core_voice::VoiceLayout::new(&voice_dir));
    let saved_tts_voice = (!config.managed.audio)
        .then(|| {
            vault
                .as_ref()
                .and_then(|v| v.tts_voice.as_deref())
                .map(str::trim)
                .filter(|id| {
                    core_voice::validate_kokoro_voice_id(id, voice_pack_ids.as_deref()).is_ok()
                })
                .map(str::to_owned)
        })
        .flatten();
    let saved_tts_speed = (!config.managed.audio)
        .then(|| {
            vault
                .as_ref()
                .and_then(|v| v.tts_speed)
                .filter(|&speed| core_voice::validate_kokoro_speed(speed).is_ok())
        })
        .flatten();
    let voice_sidecar = match voice::SidecarCommand::voice_serve(&voice_dir) {
        Ok(command) => Some(Arc::new(voice::VoiceSidecarSupervisor::new(command))),
        Err(err) => {
            warn!(error = %err, "the managed local voice cannot start: no path to this program");
            None
        }
    };
    let state = AppState::new(
        Arc::clone(&store),
        Arc::new(router),
        Arc::new(devices),
        access,
    )
    .with_doctor_context(doctor::build_live_doctor_context(&config, addr))
    .with_embedding_model(config.daemon.local_embedding_model.clone())
    // Issue #97b: a self-hosted SearXNG for `web__search`, if `config.toml` names one.
    .with_searxng_url(config.daemon.web_search.searxng_url.clone())
    // Issue #80 (ADR-050): local-only, idle-only, opt-in.
    .with_contradiction_judge(config.daemon.enable_contradiction_judge)
    // Issue #99 (ADR-060): Stage 3 on the loopback Ollama server only.
    .with_intent_router(
        config.daemon.intent_router_model.clone(),
        config.daemon.intent_router_cpu_only,
    )
    .with_webhooks(webhooks)
    .with_setup(SetupOptions {
        // `--local-relay` pins the relay like `relay_url` in the file (Issue #42).
        managed: core_api::ManagedByConfig {
            relay: config.managed.relay || args.local_relay,
            ..config.managed
        },
        pinned_policy: config.managed.privacy.then(|| config.app.privacy.clone()),
        taken_slugs: integrations.slugs.clone(),
        config_connectors,
        connector_tester: Arc::new(LiveConnectorTester),
        targets: DiscoveryTargets::default(),
        audio_factory: Some(audio_factory(&config, &store)),
        voice: active_voice,
        simplefin: Arc::new(HttpsSimplefinClaimer),
        // The managed local voice (Issue #35a): installed only when the owner asks, started only
        // when installed, not turned off and not overridden by `[daemon.audio]`.
        voice_dir: Some(voice_dir),
        voice_sidecar: voice_sidecar.map(|sidecar| sidecar as Arc<dyn core_api::ManagedVoiceControl>),
        voice_managed_enabled: vault
            .as_ref()
            .and_then(|vault| vault.voice_managed_enabled)
            != Some(false),
        tts_voice: saved_tts_voice,
        tts_speed: saved_tts_speed,
        ..SetupOptions::default()
    });
    // Issue #63a: the owner's `quota_probe_cmd`, only if configured. Without it nothing is spawned.
    let state = match config.quota_probe.take() {
        Some(command) => state.with_quota_probe(command),
        None => state,
    };
    // Before anything else takes a copy of the state: it replaces the heartbeat.
    let state = match config.push.take() {
        Some(push) => {
            let trusted = push.trusted_local_sink;
            let state = state
                .with_push(push)
                .context("cannot set up push notifications")?;
            info!(
                trusted_local_sink = trusted,
                "push notifications for new insights are on"
            );
            if config.notify_on_cloud_exhausted {
                info!("a push is also sent when every cloud profile is cooling down");
                state.with_cloud_exhaustion_alert()
            } else {
                state
            }
        }
        None => state,
    };
    // Lane-2 voice memos need a local speech-to-text server that the owner runs (ADR-006: weights
    // are provisioned by the owner, never downloaded). Without `[daemon.audio]` they answer
    // `503 audio_unavailable`. Lane-1 dictation through the phone keyboard works regardless.
    let state = match &config.audio {
        Some(audio) => {
            let service = audio_service(audio, &store)?;
            info!(
                endpoint = %audio.asr.base_url,
                model = %audio.asr.model,
                "voice memos are transcribed by the local speech-to-text server"
            );
            state.with_audio(service)
        }
        None => {
            info!(
                "voice memo transcription is off: no local speech-to-text server is set or running"
            );
            state
        }
    };
    // Spoken replies (Issue #11b) need a local text-to-speech server the owner runs. Without one
    // `/audio/tts` answers `503 tts_unavailable`.
    let state = match &config.tts {
        Some(tts) => {
            let engine = LocalHttpTtsEngine::new(tts).context("cannot start text-to-speech")?;
            info!(
                endpoint = %tts.base_url,
                model = %tts.model,
                "spoken replies use the local text-to-speech server"
            );
            state.with_tts(TtsService::new(engine))
        }
        None => state,
    };
    for server in &integrations.mcp_servers {
        server.register(state.mcp())?;
    }
    // In the background: the roles are taken over when the sidecar prints `READY`.
    core_api::start_managed_voice(&state).await;
    // Built-in tasks, notes and reminders (Issue #29a). After the servers of `config.toml`, so
    // that one of them named `personal` is left alone.
    core_api::start_personal_tools(&state).await;
    // Issue #115a (`ADR-063`): idempotent startup backfill of legacy `raw_captures` into the
    // first-class encrypted `emails` and `calendar_events` tables so upgraded vaults see synced
    // mail and calendar events immediately without waiting for a resync.
    match store.backfill_email_and_calendar_from_raw_captures().await {
        Ok(counts)
            if counts.emails_backfilled > 0
                || counts.calendar_events_backfilled > 0
                || counts.calendar_tombstones_applied > 0 =>
        {
            info!(
                emails = counts.emails_backfilled,
                calendar_events = counts.calendar_events_backfilled,
                calendar_tombstones = counts.calendar_tombstones_applied,
                "backfilled synced emails and calendar events into encrypted tables"
            );
        }
        Ok(_) => {}
        Err(err) => {
            warn!(error = %err, "email/calendar raw_captures backfill failed");
        }
    }
    // Issue #101 (`ADR-062`): schedules in chat (reminders, local reports, timed tool calls). Also
    // after `config.toml`, so a configured server named `schedules` is left alone.
    core_api::start_schedule_tools(&state).await;
    // Issue #115a (`ADR-063`): built-in ReadOnly local `calendar__list_events` and
    // `email__search_messages` query tools. Also after `config.toml`.
    core_api::start_mail_calendar_tools(&state).await;
    // Issue #105 (`ADR-071`): built-in ReadOnly local `data__inspect`, `data__query`, and
    // `data__read_buffer` tools backed by ephemeral `:memory:` SQLite and RAM-only turn buffers.
    core_api::start_data_tools(&state).await;
    // Web image search (Issue #39a): the remote, `public`, read-only `web__search_images` tool.
    // Also after `config.toml`, so a configured server named `web` is left alone.
    core_api::start_web_tools(&state).await;
    // Zero-key local weather (Issue #109): the remote, `public`, read-only `weather__get_forecast`
    // tool via Open-Meteo. Also after `config.toml`, so a server named `weather` is left alone.
    core_api::start_weather_tools(&state).await;
    // Mailboxes, calendars and bank feeds added in the web app (Issue #13a). Started, replaced and
    // stopped live by the connector routes from here on.
    state.connectors().enable_polling(Arc::clone(&sink));
    let vault_connectors = core_api::load_vault_connectors(&store, &integrations.slugs)
        .await
        .context("cannot read the connectors saved in the web app")?;
    for source in vault_connectors {
        let slug = source.slug().to_owned();
        if let Err(err) = state.connectors().start(source) {
            warn!(%slug, reason = core_api::poll_error_kind(&err), "a vault connector cannot start");
        }
    }
    // Google Workspace pull sync of connected Google accounts (Issue #13c), one poller per granted
    // service. The OAuth callback and `DELETE /connectors/google/:slug` start and stop them live.
    core_api::start_google_accounts(&state)
        .await
        .context("cannot read the connected Google accounts")?;
    // Philips Hue bridges paired in the web app (Issue #25a): their live state over the LAN only.
    // `POST /connectors/hue/pair` and `DELETE /connectors/hue/:slug` start and stop them live.
    core_api::start_hue_bridges(&state)
        .await
        .context("cannot read the paired Hue bridges")?;
    // Voice satellites paired in the web app (Issue #92 / #116): one LAN-only supervisor each,
    // every turn on this machine, plus optional local `librespot` Spotify Connect bridge.
    satellites::start(&state, &config.daemon.satellites).await?;
    // Spotify accounts connected in the web app (Issue #26b): their listening-history pollers and
    // the built-in `spotify` tools. The OAuth callback and disconnect start and stop them live.
    core_api::start_spotify_accounts(&state)
        .await
        .context("cannot read the connected Spotify accounts")?;

    // The pull connectors of `config.toml` run under the same supervisor, so that every source
    // reports its live sync state and can be synced now (Issue #24). They keep their own periods.
    start_config_pull_connectors(&state, &mut integrations)?;

    let background = Background::spawn(
        &state,
        sink,
        integrations.drop_folders,
        integrations.local_repos,
        PullPollers {
            caldav: Vec::new(),
            simplefin: Vec::new(),
            jmap: Vec::new(),
            imap: Vec::new(),
        },
        integrations.mcp_servers,
        &config.periods(),
    )?;
    // Under a supervisor: Settings → Devices restarts or stops it live (Issue #42).
    core_api::start_relay(&state).await;
    // Issue #86 (ADR-052): opt-in LAN-direct. A failure leaves the relay path untouched.
    if config.daemon.lan.enabled {
        match core_api::start_lan(&state, config.daemon.lan.port).await {
            Ok(lan) => info!(port = lan.port, "paired devices at home can connect directly"),
            Err(err) => warn!(error = %err, "LAN-direct is off; devices use the relay"),
        }
    }
    let stopping = state.clone();

    // The token itself stays out of terminals, scrollback and service logs.
    let port = addr.port();
    println!(
        "{APP_NAME} is running at http://localhost:{port} (API on http://{addr}, access token \
         [redacted], {token_source})"
    );
    if !args.no_open && launch::interactive_desktop() {
        let ticket = state.mint_launch_ticket();
        match launch::LaunchUrl::new(port, &ticket).map(|url| launch::open_browser(&url)) {
            Some(Ok(())) => info!("opened the web app in the browser"),
            Some(Err(err)) => warn!(error = %err, "use `open --print-url` instead"),
            None => warn!("cannot build the launch link"),
        }
    }
    let app = core_api::app(state);
    let served = async {
        match listener_v6 {
            Some(listener_v6) => tokio::try_join!(
                axum::serve(
                    listener,
                    app.clone()
                        .into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .into_future(),
                axum::serve(
                    listener_v6,
                    app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .into_future(),
            )
            .map(|_| ()),
            None => {
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .await
            }
        }
    };
    tokio::select! {
        served = served => served?,
        stopped = stop_requested() => stopped?,
        () = stdin_closed(), if args.stop_on_stdin_close => {}
    }
    info!("stopping");
    // Closes its standard input; killed if it is not gone within 1.5 s.
    core_api::stop_managed_voice(&stopping).await;
    stopping.connectors().shutdown().await;
    stopping.hue().shutdown().await;
    satellites::stop(&stopping).await;
    background.shutdown().await;
    core_api::stop_lan(&stopping).await;
    core_api::stop_relay(&stopping).await;
    drop(relay);
    store.checkpoint_wal().await?;
    Ok(())
}

/// Starts the enabled `config.toml` pull connectors (CalDAV, SimpleFIN, JMAP, IMAP) under the
/// connector supervisor, each with its configured period. One that cannot start stops the daemon,
/// as before. Moves the configurations out of `integrations`.
fn start_config_pull_connectors(
    state: &AppState,
    integrations: &mut integrations::Integrations,
) -> anyhow::Result<()> {
    fn run<T>(
        state: &AppState,
        pulls: Vec<integrations::ScheduledPull<T>>,
        enabled: impl Fn(&T) -> bool,
        live: impl Fn(T) -> LiveSource,
    ) -> anyhow::Result<()> {
        for pull in pulls.into_iter().filter(|pull| enabled(&pull.config)) {
            let source = live(pull.config);
            let slug = source.slug().to_owned();
            state
                .connectors()
                .start_every(source, Duration::from_secs(pull.poll_secs))
                .map_err(|err| {
                    anyhow::anyhow!(
                        "cannot start the pull connector {slug} ({})",
                        core_api::poll_error_kind(&err)
                    )
                })?;
        }
        Ok(())
    }
    let caldav = std::mem::take(&mut integrations.caldav);
    run(state, caldav, |c| c.source.enabled, LiveSource::Caldav)?;
    let simplefin = std::mem::take(&mut integrations.simplefin);
    run(state, simplefin, |c| c.source.enabled, LiveSource::Simplefin)?;
    let jmap = std::mem::take(&mut integrations.jmap);
    run(state, jmap, |c| c.source.enabled, LiveSource::Jmap)?;
    let imap = std::mem::take(&mut integrations.imap);
    run(state, imap, |c| c.source.enabled, LiveSource::Imap)?;
    Ok(())
}

/// The `[::1]` twin of the `127.0.0.1` listener, or `None` where this machine has no IPv6 loopback.
///
/// Any other failure stops the start. If something else held `[::1]:<port>`, browsers would send
/// `http://localhost:<port>`, and with it launch tickets and session cookies, to that process.
async fn bind_ipv6_loopback(port: u16) -> anyhow::Result<Option<TcpListener>> {
    match TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
        Ok(listener) => Ok(Some(listener)),
        Err(err) if ipv6_unavailable(&err) => {
            info!(error = %err, "IPv6 loopback is unavailable; listening on IPv4 only");
            Ok(None)
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "cannot listen on [::1]:{port}; another program may be using it, and browsers \
                 would reach it at http://localhost:{port}"
            )
        }),
    }
}

/// Whether a bind error means that the machine has no IPv6 loopback, as opposed to the address
/// being taken or forbidden.
fn ipv6_unavailable(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;

    if matches!(
        err.kind(),
        ErrorKind::AddrNotAvailable | ErrorKind::Unsupported
    ) {
        return true;
    }
    // EAFNOSUPPORT / EPROTONOSUPPORT (Linux 97 / 93, BSD and macOS 47 / 43) and their Winsock
    // counterparts WSAEAFNOSUPPORT / WSAEPROTONOSUPPORT.
    let codes: &[i32] = if cfg!(windows) {
        &[10047, 10043]
    } else if cfg!(target_os = "linux") {
        &[97, 93]
    } else {
        &[47, 43]
    };
    err.raw_os_error().is_some_and(|code| codes.contains(&code))
}

/// Starts speech-to-text for a server chosen in the web app, with this daemon's defaults.
fn audio_factory(config: &Config, store: &Arc<SqliteStore>) -> AudioFactory {
    let ttl_hours = config.app.raw_capture_ttl_hours;
    let store = Arc::clone(store);
    Arc::new(move |base_url: &str| {
        let settings =
            config::stt_settings(base_url, ttl_hours).map_err(|err| format!("{err:#}"))?;
        audio_service(&settings, &store).map_err(|err| format!("{err:#}"))
    })
}

/// Voice memos through `EnergyVad` and the configured loopback speech-to-text server. Nothing is
/// sent until a memo arrives.
fn audio_service(
    audio: &AudioSettings,
    store: &Arc<SqliteStore>,
) -> anyhow::Result<AudioMemoService> {
    let asr = LocalHttpAsrEngine::new(&audio.asr).context("cannot start speech-to-text")?;
    let pipeline = AudioPipelineConfig {
        capture_ttl: chrono::Duration::hours(i64::from(audio.capture_ttl_hours)),
        ..AudioPipelineConfig::default()
    };
    Ok(AudioMemoService::new(
        pipeline,
        audio.vad.clone(),
        Arc::new(asr),
        Arc::clone(store) as _,
        None,
    )?)
}

/// Only the project's own crates may log. HTTP and WebSocket libraries print headers and payloads at
/// their verbose levels.
///
/// Events go to standard error and to `<data_dir>/logs/<daemon_name>.log` (rotating, see
/// [`core_types::RotatingLogFile`]). A log file that cannot be opened is reported on standard error
/// and startup goes on without it.
fn init_logging(data_dir: &std::path::Path, verbose: bool) -> anyhow::Result<()> {
    let variable = env_var_name("LOG");
    let from_env = match std::env::var(&variable) {
        Ok(level) => Some(level.parse().with_context(|| {
            format!("{variable} must be off, error, warn, info, debug or trace")
        })?),
        Err(_) => None,
    };
    let level = log_level(from_env, verbose);
    let file = match core_types::RotatingLogFile::open(
        &core_types::log_dir(data_dir),
        &format!("{DAEMON_NAME}.log"),
    ) {
        Ok(file) => Some(file),
        Err(err) => {
            eprintln!(
                "{DAEMON_NAME}: cannot open the log file in {}: {err}; logging to standard error only",
                core_types::log_dir(data_dir).display()
            );
            None
        }
    };
    let file_layer = file.map(|file| {
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(file))
    });
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .with(file_layer)
        .with(log_targets(level))
        .init();
    Ok(())
}

/// `--verbose` raises the default `info` to `debug`; a more verbose `<ENV_PREFIX>_LOG` still wins.
fn log_level(from_env: Option<LevelFilter>, verbose: bool) -> LevelFilter {
    let base = from_env.unwrap_or(LevelFilter::INFO);
    if verbose {
        base.max(LevelFilter::DEBUG)
    } else {
        base
    }
}

fn log_targets(level: LevelFilter) -> Targets {
    let targets = [
        module_path!(),
        "core_api",
        "core_audio",
        "core_connectors",
        "core_heartbeat",
        "core_mcp",
        "core_router",
        "core_store",
        "relayd",
    ];
    Targets::new().with_targets(targets.map(|target| (target, level)))
}

/// Reads on a thread of its own, because a blocked read would keep the runtime from shutting down.
async fn stdin_closed() {
    let (closed, wait) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let mut buffer = [0; 256];
        let mut stdin = std::io::stdin().lock();
        while !matches!(stdin.read(&mut buffer), Ok(0) | Err(_)) {}
        drop(closed);
    });
    let _ = wait.await;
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

#[cfg(test)]
mod tests {
    use tracing::Level;

    use super::*;

    #[test]
    fn only_a_missing_ipv6_loopback_allows_ipv4_only() {
        use std::io::{Error, ErrorKind};

        for missing in [
            Error::from(ErrorKind::AddrNotAvailable),
            Error::from(ErrorKind::Unsupported),
            Error::from_raw_os_error(if cfg!(windows) {
                10047
            } else if cfg!(target_os = "linux") {
                97
            } else {
                47
            }),
        ] {
            assert!(ipv6_unavailable(&missing), "{missing}");
        }
        for fatal in [
            Error::from(ErrorKind::AddrInUse),
            Error::from(ErrorKind::PermissionDenied),
            Error::from(ErrorKind::Other),
        ] {
            assert!(!ipv6_unavailable(&fatal), "{fatal}");
        }
    }

    #[test]
    fn verbose_flag_parses_on_serve() {
        for flag in ["--verbose", "-v"] {
            let cli = Cli::try_parse_from([DAEMON_NAME, "serve", flag]).expect(flag);
            let Command::Serve(args) = cli.command else {
                panic!("expected serve");
            };
            assert!(args.verbose, "{flag}");
        }
        let cli = Cli::try_parse_from([DAEMON_NAME, "serve"]).unwrap();
        let Command::Serve(args) = cli.command else {
            panic!("expected serve");
        };
        assert!(!args.verbose);
    }

    #[test]
    fn verbose_raises_default_level_to_debug() {
        assert_eq!(log_level(None, false), LevelFilter::INFO);
        assert_eq!(log_level(None, true), LevelFilter::DEBUG);
        assert_eq!(log_level(Some(LevelFilter::TRACE), true), LevelFilter::TRACE);
        assert_eq!(log_level(Some(LevelFilter::WARN), false), LevelFilter::WARN);
        assert_eq!(log_level(Some(LevelFilter::WARN), true), LevelFilter::DEBUG);
        let targets = log_targets(log_level(None, true));
        assert!(targets.would_enable("core_router::cloud", &Level::DEBUG));
        assert!(!targets.would_enable("hyper::proto", &Level::ERROR));
    }

    #[test]
    fn only_own_crates_may_log() {
        let targets = log_targets(LevelFilter::INFO);
        for own in [
            concat!(module_path!(), "::background"),
            "core_heartbeat::scheduler",
            "core_audio::engine",
            "core_connectors::webhook",
            "core_mcp::gate",
        ] {
            assert!(targets.would_enable(own, &Level::INFO), "{own}");
            assert!(!targets.would_enable(own, &Level::DEBUG), "{own}");
        }
        assert!(!targets.would_enable("hyper::proto", &Level::ERROR));
    }
}
