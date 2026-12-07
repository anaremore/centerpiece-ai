//! `eval-harness replay` / `eval-harness live`. See the library docs.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};
use eval_harness::live::{self, LiveBackend, LiveOptions};
use eval_harness::{replay, report};

#[derive(Parser)]
#[command(about = "Local AI evals: deterministic replay gate and live local-model baseline")]
struct Cli {
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Subcommand)]
enum Mode {
    /// Deterministic, offline, $0: privacy canaries, routing, tool offers, prefix stability.
    /// Exits non-zero when any gate fails.
    Replay {
        /// Report directory (default `target/eval/<timestamp>`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Only cases whose id contains one of these.
        #[arg(long = "case")]
        only: Vec<String>,
    },
    /// Real local model(s) on loopback; the cloud stays a recording fake ($0).
    Live {
        #[arg(long, value_enum, default_value = "ollama")]
        backend: LiveBackend,
        /// Default: `http://127.0.0.1:11434` (Ollama) or `http://127.0.0.1:8080` (llama-server).
        #[arg(long)]
        base_url: Option<String>,
        /// Comma-separated installed model tags. Never pulled.
        #[arg(long, value_delimiter = ',', required = true)]
        models: Vec<String>,
        #[arg(long, default_value_t = 3)]
        reps: u32,
        /// Ollama `options.num_ctx`, constant for every request.
        #[arg(long, default_value_t = 8192)]
        num_ctx: u32,
        /// Ollama `keep_alive` (expires on its own by default, so the model does not stay pinned).
        #[arg(long, default_value = "10m")]
        keep_alive: String,
        /// Ollama `think`: `on`, `off`, or `default` (the model's own).
        #[arg(long, default_value = "default")]
        think: String,
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
        #[arg(long = "case")]
        only: Vec<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    match Cli::parse().mode {
        Mode::Replay { out, only } => {
            let cases: Vec<_> = replay::cases()
                .into_iter()
                .filter(|c| only.is_empty() || only.iter().any(|o| c.id.contains(o.as_str())))
                .collect();
            let result = replay::run(&cases).await;
            let markdown = report::replay_markdown(&result);
            let dir = out.unwrap_or_else(report::default_out_dir);
            let (json, md) = report::write(&dir, &result, &markdown)?;
            println!("{markdown}");
            println!("wrote {} and {}", json.display(), md.display());
            Ok(if result.summary.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Mode::Live {
            backend,
            base_url,
            models,
            reps,
            num_ctx,
            keep_alive,
            think,
            timeout_secs,
            only,
            out,
        } => {
            let think = match think.as_str() {
                "on" | "true" => Some(true),
                "off" | "false" => Some(false),
                "default" => None,
                other => anyhow::bail!("--think must be on, off or default, not {other}"),
            };
            let options = LiveOptions {
                backend,
                base_url: base_url
                    .unwrap_or_else(|| backend.default_url().to_owned())
                    .trim_end_matches('/')
                    .to_owned(),
                models,
                reps: reps.max(1),
                num_ctx,
                keep_alive,
                think,
                timeout_secs,
                only,
            };
            let result = live::run(options).await?;
            let markdown = report::live_markdown(&result);
            let dir = out.unwrap_or_else(report::default_out_dir);
            let (json, md) = report::write(&dir, &result, &markdown)?;
            println!("{markdown}");
            println!("wrote {} and {}", json.display(), md.display());
            Ok(ExitCode::SUCCESS)
        }
    }
}
