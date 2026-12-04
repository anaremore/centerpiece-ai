//! Kept in its own binary with a single test, because it changes the process environment.

mod support;

use core_router::SubscriptionCliProvider;
use core_types::ENV_PREFIX;
use serde_json::json;
use support::{collect, scratch_dir, FakeCli, ALL_PROVIDERS};

#[test]
fn the_cli_gets_an_empty_directory_and_none_of_the_daemon_secrets() {
    let db_key = format!("{ENV_PREFIX}_DB_KEY");
    let secrets = [
        db_key.as_str(),
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GITHUB_TOKEN",
        "APP_SECRET",
        "DATABASE_URL",
        "NODE_OPTIONS",
    ];
    // No other thread exists yet, so nothing can be reading the environment.
    for name in secrets {
        std::env::set_var(name, "leaked-secret");
    }

    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    for provider in ALL_PROVIDERS {
        let cli = FakeCli::new(provider, "reply");
        let collected = runtime.block_on(async { collect(cli.send("hi").await).await });
        collected.result.expect("turn succeeds");
        let record = cli.record();

        let env = record["env"].as_object().expect("env");
        for name in secrets {
            assert!(!env.contains_key(name), "{provider:?} inherited {name}");
        }
        assert!(!record.to_string().contains("leaked-secret"));
        // What the CLI needs to find its own sign-in is still there.
        let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        if let Ok(expected) = std::env::var(home) {
            assert_eq!(env[home], json!(expected));
        }

        assert_eq!(record["cwd_entries"], json!([]), "{provider:?}");
        if provider == SubscriptionCliProvider::Gemini {
            assert_eq!(record["scratch_files"][".env"], "");
            assert_eq!(env["GEMINI_TELEMETRY_ENABLED"], "false");
            assert_eq!(env["GEMINI_TELEMETRY_LOG_PROMPTS"], "false");
        }
        let cwd = record["cwd"].as_str().expect("cwd");
        assert_ne!(
            std::path::Path::new(cwd),
            std::env::current_dir().expect("cwd")
        );
        assert!(!scratch_dir(&record).exists(), "{provider:?} left files");
    }
}
