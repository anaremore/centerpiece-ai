//! Adversarial tests for the subscription CLI backends, run against a real child process.

mod support;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::routing::post;
use axum::Router;
use chrono::Utc;
use core_router::{
    CloudDispatcher, CloudProviderConfig, CloudProviderKind, FailoverCloudDispatcher,
    LocalProviderConfig, ModelRouter, ResponseFormat, RetrievedContext, RouteRequest, RouteTarget,
    RouterConfig, RouterError, SelectedBackend, StreamChunk, SubscriptionCliCloudDispatcher,
    SubscriptionCliConfig, SubscriptionCliProvider, ToolDefinition,
};
use core_store::{AuditFilter, AuditStore, SqliteStore, StoreKey, ThreadStore};
use core_types::{ChatThread, DomainTag, PrivacyPolicy, TrustTaint};
use futures_util::StreamExt;
use serde_json::{json, Value};
use support::{clear, cleared, collect, prepared, scratch_dir, wait_until, FakeCli, ALL_PROVIDERS};
use tempfile::TempDir;
use uuid::Uuid;

use SubscriptionCliProvider::{Claude, Codex, Gemini};

// --- Privacy boundary -----------------------------------------------------------------------

struct Harness {
    _dir: TempDir,
    store: Arc<SqliteStore>,
    router: ModelRouter,
}

impl Harness {
    /// A router with a working local model, and the fake CLI as its cloud backend. The HTTP cloud
    /// provider is configured too, but points at a closed port: using it would be an error.
    async fn new(cli: &FakeCli) -> Self {
        let reply = "data: {\"choices\":[{\"delta\":{\"content\":\"local\"}}]}\n\ndata: [DONE]\n\n";
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move || async move { ([("content-type", "text/event-stream")], reply) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local model");
        let base_url = format!("http://{}", listener.local_addr().expect("local addr"));
        tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });

        let dir = TempDir::new().expect("store dir");
        let store = SqliteStore::open(dir.path().join("t.db"), StoreKey::from_bytes([7; 32]))
            .expect("open store");
        let store = Arc::new(store);
        let config = RouterConfig {
            local: LocalProviderConfig {
                base_url,
                ..Default::default()
            },
            cloud: Some(CloudProviderConfig::new(
                CloudProviderKind::OpenAiCompatible,
                "http://127.0.0.1:1",
                "http-model",
                "unused",
            )),
            ..Default::default()
        };
        let router = ModelRouter::new(
            config,
            PrivacyPolicy::default(),
            store.clone(),
            store.clone(),
        )
        .expect("router")
        .with_cloud_dispatcher(Arc::new(cli.dispatcher()));
        Self {
            _dir: dir,
            store,
            router,
        }
    }

    async fn request(&self, domain: DomainTag, target: RouteTarget) -> RouteRequest {
        let now = Utc::now();
        let thread = ChatThread {
            id: Uuid::new_v4(),
            title: "t".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
        };
        self.store
            .create_thread(&thread)
            .await
            .expect("create thread");
        let mut request = RouteRequest::new(thread.id, "hello", [domain], TrustTaint::TrustedUser);
        request.target = target;
        request
    }
}

#[tokio::test]
async fn local_only_data_never_spawns_the_cli() {
    let cli = FakeCli::new(Claude, "reply");
    let harness = Harness::new(&cli).await;

    for domain in [DomainTag::Health, DomainTag::Finance, DomainTag::Audio] {
        let request = harness.request(domain, RouteTarget::Auto).await;
        let turn = harness
            .router
            .route_stream(request)
            .await
            .expect("falls back to local")
            .collect_and_persist()
            .await
            .expect("local reply");
        assert_eq!(turn.decision.backend, SelectedBackend::Local);

        let request = harness.request(domain, RouteTarget::ForceCloud).await;
        assert!(matches!(
            harness.router.route_stream(request).await,
            Err(RouterError::PrivacyBlocked { .. })
        ));
    }

    // Public question, but a retrieved memory is LocalOnly.
    let mut request = harness
        .request(DomainTag::Public, RouteTarget::ForceCloud)
        .await;
    request.retrieved_memories.push(RetrievedContext {
        content: "blood pressure 120/80".to_owned(),
        domain: DomainTag::Health,
        trust: TrustTaint::TrustedUser,
        source_ref: None,
    });
    assert!(matches!(
        harness.router.route_stream(request).await,
        Err(RouterError::PrivacyBlocked { .. })
    ));

    // AskBeforeCloud without consent.
    let request = harness
        .request(DomainTag::Email, RouteTarget::ForceCloud)
        .await;
    assert!(matches!(
        harness.router.route_stream(request).await,
        Err(RouterError::ConsentRequired { est_cost_usd, .. }) if est_cost_usd == 0.0
    ));

    assert_eq!(cli.spawn_count(), 0, "the CLI must never have started");

    // Control: the same setup does start the CLI for data that is allowed to leave.
    let mut request = harness.request(DomainTag::Public, RouteTarget::Auto).await;
    request.tools.push(ToolDefinition {
        name: "lookup".to_owned(),
        description: "d".to_owned(),
        parameters: json!({}),
    });
    let turn = harness
        .router
        .route_stream(request)
        .await
        .expect("routed to the CLI")
        .collect_and_persist()
        .await
        .expect("CLI reply");
    assert_eq!(turn.decision.backend, SelectedBackend::Cloud);
    assert_eq!(turn.decision.model, "claude-cli-default");
    assert_eq!(turn.content, "Hello from the CLI");
    assert_eq!(turn.usage.prompt_tokens, Some(11));
    assert_eq!(cli.spawn_count(), 1);

    let events = harness
        .store
        .query_audit_events(&AuditFilter::default())
        .await
        .expect("audit events");
    let cloud: Vec<Value> = events
        .iter()
        .filter(|event| event.outcome == "routed_cloud")
        .map(|event| serde_json::from_str(&event.detail_json).expect("detail JSON"))
        .collect();
    assert_eq!(cloud.len(), 1);
    assert_eq!(cloud[0]["provider_kind"], "claude_cli");
}

#[tokio::test]
async fn secrets_are_scrubbed_before_the_cli_sees_them() {
    // Assembled at run time, so that no secret scanner mistakes this file for a leak.
    let key_body = "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0LzXcVbNm12";
    let cli = FakeCli::new(Claude, "reply");
    let harness = Harness::new(&cli).await;

    let mut request = harness.request(DomainTag::Public, RouteTarget::Auto).await;
    request.user_message = format!("Use sk-proj-{key_body} and card 4111111111111111");
    request.response_format = ResponseFormat::JsonSchema {
        name: "reply".to_owned(),
        schema: json!({"description": format!("ghp_{key_body}")}),
    };
    let turn = harness
        .router
        .route_stream(request)
        .await
        .expect("routed to the CLI")
        .collect_and_persist()
        .await
        .expect("CLI reply");
    assert_eq!(turn.decision.backend, SelectedBackend::Cloud);

    let record = cli.record().to_string();
    assert!(record.contains("Use [REDACTED:API_KEY] and card [REDACTED:CARD_NUMBER]"));
    assert!(!record.contains(key_body) && !record.contains("4111111111111111"));

    let events = harness
        .store
        .query_audit_events(&AuditFilter::default())
        .await
        .expect("audit events");
    assert_eq!(events.len(), 1);
    let detail: Value = serde_json::from_str(&events[0].detail_json).expect("detail JSON");
    assert_eq!(
        detail["redactions"],
        json!({"count": 3, "kinds": {"api_key": 2, "card_number": 1}})
    );
    assert!(!events[0].detail_json.contains(key_body));
}

#[tokio::test]
async fn a_cli_called_without_the_router_gets_no_secrets_either() {
    let key_body = "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0LzXcVbNm12";
    for provider in ALL_PROVIDERS {
        let cli = FakeCli::new(provider, "reply");
        let mut request = prepared(&format!("Use sk-proj-{key_body}"));
        request.system_prompt = "Card 4111111111111111".to_owned();
        let stream = cli
            .dispatcher()
            .dispatch(clear(request))
            .await
            .expect("start turn");
        assert!(collect(stream).await.result.is_ok());

        let record = cli.record().to_string();
        assert!(record.contains("Use [REDACTED:API_KEY]"));
        assert!(record.contains("Card [REDACTED:CARD_NUMBER]"));
        assert!(!record.contains(key_body) && !record.contains("4111111111111111"));
    }
}

#[tokio::test]
async fn missing_cli_fails_before_the_turn_is_persisted() {
    let cli = FakeCli::new(Claude, "reply");
    let harness = Harness::new(&cli).await;
    std::fs::remove_file(cli.executable()).expect("uninstall");

    let request = harness.request(DomainTag::Public, RouteTarget::Auto).await;
    let thread_id = request.thread_id;
    assert!(matches!(
        harness.router.route_stream(request).await,
        Err(RouterError::SubscriptionCli(_))
    ));
    let messages = harness
        .store
        .list_messages(thread_id, None)
        .await
        .expect("messages");
    assert!(messages.is_empty());
}

// --- Argument and prompt injection ----------------------------------------------------------

#[tokio::test]
async fn hostile_prompts_travel_over_stdin_and_never_reach_argv() {
    let hostile =
        "--dangerously-skip-permissions\0\n--yolo\r\n/init @~/.ssh/id_rsa $skill \"& calc.exe";

    for provider in ALL_PROVIDERS {
        let run = |prompt: &'static str| async move {
            let cli = FakeCli::new(provider, "reply");
            let collected = collect(cli.send(prompt).await).await;
            collected.result.expect("turn succeeds");
            cli.record()
        };
        let record = run(hostile).await;
        let stdin = record["stdin"].as_str().expect("stdin");

        // Delivered in full, and in a form the CLIs' own mention syntax does not recognize.
        let delivered = stdin
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|turn| turn == json!({"role": "user", "content": hostile}));
        assert!(delivered, "{provider:?}: prompt missing from stdin");
        assert!(!stdin.contains(['@', '$', '\0']), "{provider:?}");

        // The argv is the same whatever the prompt says, apart from the random scratch path.
        let normalized = |record: &Value| {
            let scratch = scratch_dir(record);
            let random_name = scratch.file_name().expect("name").to_string_lossy();
            record["args"].to_string().replace(&*random_name, "")
        };
        let benign = run("hi").await;
        assert_eq!(normalized(&record), normalized(&benign), "{provider:?}");
        assert!(!record["args"].to_string().contains("dangerously"));
    }
}

#[tokio::test]
async fn flag_like_models_are_rejected_before_anything_is_spawned() {
    let cli = FakeCli::new(Claude, "reply");
    for model in [
        "--dangerously-skip-permissions",
        "-p",
        "opus --yolo",
        "a\nb",
    ] {
        assert!(matches!(
            SubscriptionCliCloudDispatcher::new(cli.config().with_model(model)),
            Err(RouterError::InvalidCliConfig(_))
        ));
    }
    assert_eq!(cli.spawn_count(), 0);

    let dispatcher = SubscriptionCliCloudDispatcher::new(cli.config().with_model("opus[1m]"))
        .expect("valid model");
    let stream = dispatcher.dispatch(cleared("hi")).await.expect("start");
    collect(stream).await.result.expect("turn succeeds");
    let args = cli.record()["args"].to_string();
    assert!(args.contains(r#""--model","opus[1m]""#), "{args}");
}

#[tokio::test]
async fn requests_with_tools_are_refused_before_anything_is_spawned() {
    let cli = FakeCli::new(Codex, "reply");
    let mut request = prepared("hi");
    request.tools.push(ToolDefinition {
        name: "t".to_owned(),
        description: "d".to_owned(),
        parameters: json!({}),
    });
    assert!(matches!(
        cli.dispatcher().dispatch(clear(request)).await,
        Err(RouterError::SubscriptionCli(_))
    ));
    assert_eq!(cli.spawn_count(), 0);
}

#[tokio::test]
async fn a_session_with_tools_is_stopped_before_any_text_is_shown() {
    let cli = FakeCli::new(Claude, "tools-enabled");
    let started = Instant::now();
    let collected = collect(cli.send("hi").await).await;
    assert!(collected.error().contains("tools"));
    assert!(collected.deltas.is_empty());
    assert!(started.elapsed() < Duration::from_secs(20));
}

// --- Streaming and exit handling ------------------------------------------------------------

#[tokio::test]
async fn every_provider_streams_chunks_then_usage_then_done() {
    for (provider, expected) in [
        (Claude, ["Hello ", "from ", "the CLI"]),
        (Codex, ["Hello ", "\n\nfrom ", "\n\nthe CLI"]),
        (Gemini, ["Hello ", "from ", "the CLI"]),
    ] {
        let cli = FakeCli::new(provider, "reply");
        let collected = collect(cli.send("hi").await).await;
        collected.result.expect("turn succeeds");
        assert_eq!(collected.deltas, expected, "{provider:?}");
        let usage = collected.usage.expect("usage");
        assert_eq!(usage.prompt_tokens, Some(11));
        assert_eq!(usage.completion_tokens, Some(5));
        assert_eq!(cli.spawn_count(), 1);
    }
}

#[tokio::test]
async fn a_cli_that_lingers_after_finishing_is_stopped_and_the_reply_kept() {
    let cli = FakeCli::new(Claude, "linger");
    let started = Instant::now();
    let collected = collect(cli.send("hi").await).await;
    collected.result.expect("turn succeeds");
    assert_eq!(collected.deltas, ["done"]);
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[tokio::test]
async fn incomplete_or_failed_turns_never_end_in_done() {
    for provider in ALL_PROVIDERS {
        for scenario in ["truncated", "early-failure", "late-failure"] {
            // Covered by the next test.
            if provider == Gemini && scenario == "late-failure" {
                continue;
            }
            let cli = FakeCli::new(provider, scenario);
            let collected = collect(cli.send("hi").await).await;
            assert!(collected.result.is_err(), "{provider:?} {scenario}");
        }
    }
}

#[tokio::test]
async fn gemini_may_crash_after_reporting_success_but_not_before() {
    let cli = FakeCli::new(Gemini, "late-failure");
    let collected = collect(cli.send("hi").await).await;
    collected.result.expect("the reply was complete");
    assert_eq!(collected.deltas, ["done"]);
    assert_eq!(collected.usage.expect("usage").completion_tokens, Some(5));

    let cli = FakeCli::new(Gemini, "early-failure");
    let error = collect(cli.send("hi").await).await.error();
    assert!(error.contains("before completing its reply"), "{error}");
}

#[tokio::test]
async fn codex_always_runs_a_named_model_from_a_catalog_without_tools() {
    for (configured, expected) in [(None, "gpt-6.1-sol"), (Some("gpt-5.5"), "gpt-5.5")] {
        let cli = FakeCli::new(Codex, "reply");
        let mut config = cli.config();
        if let Some(model) = configured {
            config = config.with_model(model);
        }
        let dispatcher = SubscriptionCliCloudDispatcher::new(config).expect("valid config");
        assert_eq!(dispatcher.info().model, expected);
        let stream = dispatcher.dispatch(cleared("hi")).await.expect("start");
        collect(stream).await.result.expect("turn succeeds");

        let record = cli.record();
        let args: Vec<&str> = record["args"]
            .as_array()
            .expect("args")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let has_pair = |pair: [&str; 2]| args.windows(2).any(|found| found == pair);
        assert!(has_pair(["--model", expected]));
        assert!(has_pair(["--disable", "multi_agent_v2"]));

        // As the child saw it: present next to an empty working directory.
        let catalog = record["scratch_files"]["models.json"]
            .as_str()
            .expect("catalog");
        let catalog: Value = serde_json::from_str(catalog).expect("catalog JSON");
        assert_eq!(catalog["models"][0]["slug"], expected);
        assert_eq!(catalog["models"][0]["shell_type"], "disabled");
        assert_eq!(record["cwd_entries"], json!([]));
    }
}

#[tokio::test]
async fn a_reply_to_a_prompt_that_was_not_read_is_rejected() {
    let cli = FakeCli::new(Claude, "deaf");
    // Larger than any pipe buffer, so that delivery cannot complete unread.
    let collected = collect(cli.send(&"x".repeat(900 * 1024)).await).await;
    assert!(collected.result.is_err());
}

#[tokio::test]
async fn errors_never_quote_the_prompt_the_cli_echoes() {
    let cli = FakeCli::new(Claude, "echo-error");
    let collected = collect(cli.send("PROMPT_SENTINEL").await).await;
    let error = format!("{} {:?}", collected.error(), collected.result);
    assert!(!error.contains("PROMPT_SENTINEL"), "{error}");
    assert!(error.contains('3'), "exit status expected in {error}");

    let cli = FakeCli::new(Gemini, "not-signed-in");
    let error = collect(cli.send("hi").await).await.error();
    assert!(error.contains("may not be signed in"), "{error}");
}

#[tokio::test]
async fn an_endless_line_is_cut_off() {
    let cli = FakeCli::new(Claude, "endless-line");
    let started = Instant::now();
    let collected = collect(cli.send("hi").await).await;
    assert!(collected.error().contains("too large"));
    assert!(started.elapsed() < Duration::from_secs(20));
}

// --- Timeout and drop -----------------------------------------------------------------------

#[tokio::test]
async fn a_hanging_cli_and_its_children_are_killed_at_the_deadline() {
    let cli = FakeCli::new(Claude, "hang");
    let config = cli.config().with_timeout(Duration::from_secs(3));
    let dispatcher = SubscriptionCliCloudDispatcher::new(config).expect("valid config");
    let started = Instant::now();
    let stream = dispatcher.dispatch(cleared("hi")).await.expect("start");
    cli.wait_for_grandchild().await;

    let collected = collect(stream).await;
    assert!(collected.error().contains("timed out"));
    assert_eq!(collected.deltas, ["partial"]);
    assert!(started.elapsed() < Duration::from_secs(20));
    cli.assert_tree_dies().await;
    assert!(!scratch_dir(&cli.record()).exists());
}

#[tokio::test]
async fn the_deadline_holds_even_if_the_stream_is_never_polled() {
    let cli = FakeCli::new(Claude, "hang");
    let config = cli.config().with_timeout(Duration::from_secs(3));
    let dispatcher = SubscriptionCliCloudDispatcher::new(config).expect("valid config");
    let _stream = dispatcher.dispatch(cleared("hi")).await.expect("start");
    cli.wait_for_grandchild().await;
    cli.assert_tree_dies().await;
}

#[tokio::test]
async fn dropping_the_stream_kills_the_cli_and_its_children() {
    let cli = FakeCli::new(Claude, "hang");
    let mut stream = cli.send("hi").await;
    assert!(matches!(
        stream.next().await,
        Some(Ok(StreamChunk::TextDelta(text))) if text == "partial"
    ));
    cli.wait_for_grandchild().await;
    let scratch = scratch_dir(&cli.record());
    assert!(scratch.exists());

    drop(stream);
    cli.assert_tree_dies().await;
    wait_until("the scratch directory to go", || !scratch.exists()).await;
}

#[test]
fn shutting_down_the_runtime_kills_the_cli_and_its_children() {
    let cli = FakeCli::new(Claude, "hang");
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let stream = runtime.block_on(async {
        let stream = cli.send("hi").await;
        cli.wait_for_grandchild().await;
        stream
    });
    let scratch = scratch_dir(&cli.record());
    drop(runtime);
    assert!(!scratch.exists());
    tokio::runtime::Runtime::new()
        .expect("runtime")
        .block_on(cli.assert_tree_dies());
    drop(stream);
}

// --- Availability probe ---------------------------------------------------------------------

#[tokio::test]
async fn probe_reports_the_version_and_passes_no_other_arguments() {
    for provider in ALL_PROVIDERS {
        let cli = FakeCli::new(provider, "reply");
        let version = cli.dispatcher().probe_available().await.expect("available");
        assert_eq!(version, "1.2.3 (Fake CLI)[0m");
        let record = cli.record();
        assert_eq!(record["args"], json!(["--version"]));
        assert_eq!(record["cwd_entries"], json!([]));
        assert!(!scratch_dir(&record).exists());
    }
}

#[tokio::test]
async fn probe_fails_for_missing_broken_and_hanging_clis() {
    let missing = SubscriptionCliConfig::new(Codex).with_executable("no-such-cli-7f3a");
    let missing = SubscriptionCliCloudDispatcher::new(missing).expect("valid config");
    assert!(missing.probe_available().await.is_err());

    let broken = FakeCli::new(Codex, "broken");
    assert!(broken.dispatcher().probe_available().await.is_err());

    let hanging = FakeCli::new(Codex, "hang");
    let config = hanging.config().with_probe_timeout(Duration::from_secs(1));
    let dispatcher = SubscriptionCliCloudDispatcher::new(config).expect("valid config");
    let started = Instant::now();
    assert!(dispatcher.probe_available().await.is_err());
    assert!(started.elapsed() < Duration::from_secs(15));
}

// --- Multi-account failover (Issue #9d) -------------------------------------------------------

fn profile(cli: &FakeCli, label: &str, dir: &std::path::Path) -> SubscriptionCliCloudDispatcher {
    SubscriptionCliCloudDispatcher::new(cli.config().with_label(label).with_config_dir(dir))
        .expect("valid profile")
}

#[tokio::test]
async fn a_rate_limited_profile_fails_over_to_the_next_account_with_its_own_profile_dir() {
    for provider in ALL_PROVIDERS {
        let limited = FakeCli::new(provider, "rate-limited");
        let healthy = FakeCli::new(provider, "reply");
        let (dir_a, dir_b) = (
            TempDir::new().expect("dir a"),
            TempDir::new().expect("dir b"),
        );
        let failover = FailoverCloudDispatcher::new(vec![
            profile(&limited, "personal", dir_a.path()),
            profile(&healthy, "work", dir_b.path()),
        ])
        .expect("profiles");
        assert_eq!(failover.labels().collect::<Vec<_>>(), ["personal", "work"]);

        let collected = collect(failover.dispatch(cleared("hi")).await.expect("start")).await;
        collected.result.expect("the second account answers");
        assert!(
            collected.deltas.concat().ends_with("the CLI"),
            "{provider:?}: {:?}",
            collected.deltas
        );
        assert_eq!((limited.spawn_count(), healthy.spawn_count()), (1, 1));
        let labels: Vec<&str> = collected
            .switches
            .iter()
            .map(|s| s.profile.as_str())
            .collect();
        assert_eq!(labels, ["work"], "{provider:?}: the switch is announced");

        // Each account ran with its own profile directory, under the CLI's own variable.
        let var = provider.profile_env_var();
        for (cli, dir) in [(&limited, &dir_a), (&healthy, &dir_b)] {
            let env = &cli.record()["env"];
            assert_eq!(
                env[var],
                json!(dir.path().to_string_lossy()),
                "{provider:?} {var}"
            );
        }
        // Both saw the same prompt.
        assert_eq!(limited.record()["stdin"], healthy.record()["stdin"]);

        // The limited account cools down: the next turn does not start it again.
        let collected = collect(failover.dispatch(cleared("again")).await.expect("start")).await;
        collected.result.expect("second turn");
        assert_eq!((limited.spawn_count(), healthy.spawn_count()), (1, 2));
        // That turn was announced with the second account from the start: nothing switched.
        assert!(collected.switches.is_empty());
    }
}

#[tokio::test]
async fn when_every_profile_is_rate_limited_the_error_says_so_and_cooldown_ends() {
    let first = FakeCli::new(Claude, "rate-limited");
    let second = FakeCli::new(Codex, "rate-limited");
    let (dir_a, dir_b) = (
        TempDir::new().expect("dir a"),
        TempDir::new().expect("dir b"),
    );
    let failover = FailoverCloudDispatcher::new(vec![
        profile(&first, "a", dir_a.path()),
        profile(&second, "b", dir_b.path()),
    ])
    .expect("profiles")
    .with_cooldown(Duration::from_secs(4));

    let collected = collect(failover.dispatch(cleared("hi")).await.expect("start")).await;
    assert!(collected.deltas.is_empty());
    let error = collected.result.expect_err("all limited");
    assert!(error.is_rate_limited());
    assert_eq!(
        error.to_string(),
        "subscription CLI error: all configured subscription CLI profiles are rate-limited"
    );
    assert_eq!((first.spawn_count(), second.spawn_count()), (1, 1));

    // Cooling down: refused without starting anything.
    let Err(error) = failover.dispatch(cleared("hi")).await else {
        panic!("still cooling down");
    };
    assert!(error.is_rate_limited());
    assert_eq!((first.spawn_count(), second.spawn_count()), (1, 1));

    // After the cooldown, both are tried again in order.
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let collected = collect(failover.dispatch(cleared("hi")).await.expect("start")).await;
    assert!(collected.result.is_err());
    assert_eq!((first.spawn_count(), second.spawn_count()), (2, 2));
}

#[tokio::test]
async fn a_signed_out_profile_does_not_fail_over() {
    let signed_out = FakeCli::new(Gemini, "not-signed-in");
    let healthy = FakeCli::new(Gemini, "reply");
    let (dir_a, dir_b) = (
        TempDir::new().expect("dir a"),
        TempDir::new().expect("dir b"),
    );
    let failover = FailoverCloudDispatcher::new(vec![
        profile(&signed_out, "a", dir_a.path()),
        profile(&healthy, "b", dir_b.path()),
    ])
    .expect("profiles");
    let error = collect(failover.dispatch(cleared("hi")).await.expect("start"))
        .await
        .error();
    assert!(error.contains("may not be signed in"), "{error}");
    assert_eq!(healthy.spawn_count(), 0);
}

async fn audit_details(store: &SqliteStore, outcome: &str) -> Vec<Value> {
    store
        .query_audit_events(&AuditFilter::default())
        .await
        .expect("audit events")
        .iter()
        .filter(|event| event.outcome == outcome)
        .map(|event| serde_json::from_str(&event.detail_json).expect("detail JSON"))
        .collect()
}

#[tokio::test]
async fn the_router_audits_a_failover_and_stores_the_model_that_really_answered() {
    let limited = FakeCli::new(Claude, "rate-limited");
    let healthy = FakeCli::new(Gemini, "reply");
    let (dir_a, dir_b) = (
        TempDir::new().expect("dir a"),
        TempDir::new().expect("dir b"),
    );
    let first = profile(&limited, "a", dir_a.path());
    let second = profile(&healthy, "b", dir_b.path());
    let (first_info, second_info) = (first.info(), second.info());
    assert_ne!(
        first_info.model, second_info.model,
        "the test must tell them apart"
    );
    let failover = FailoverCloudDispatcher::new(vec![first, second]).expect("profiles");
    let harness = Harness::new(&limited).await;
    let request = harness
        .request(DomainTag::Public, RouteTarget::ForceCloud)
        .await;
    let thread_id = request.thread_id;
    let Harness {
        _dir: _keep,
        store,
        router,
    } = harness;
    let router = router.with_cloud_dispatcher(Arc::new(failover));

    let turn = router
        .route_stream(request)
        .await
        .expect("routed")
        .collect_and_persist()
        .await
        .expect("reply from the second account");
    assert_eq!(turn.decision.model, second_info.model);

    let stored = store
        .list_messages(thread_id, None)
        .await
        .expect("messages");
    let answer = stored.last().expect("answer stored");
    assert_eq!(
        answer.model_used.as_deref(),
        Some(second_info.model.as_str())
    );

    // The routing decision named the first profile; the failover event names the one that
    // really received the prompt, and points back at that decision.
    let routed = audit_details(&store, "routed_cloud").await;
    assert_eq!(routed.len(), 1);
    assert_eq!(routed[0]["provider_kind"], first_info.provider_kind);
    let switched = audit_details(&store, "cloud_failover").await;
    assert_eq!(switched.len(), 1, "{switched:?}");
    let event = &switched[0];
    assert_eq!(event["provider_kind"], second_info.provider_kind);
    assert_eq!(event["model"], second_info.model.as_str());
    assert_eq!(event["profile"], "b");
    assert_eq!(event["previous_model"], first_info.model.as_str());
    assert_eq!(event["thread_id"], json!(thread_id));
    assert_eq!(event["request_id"], routed[0]["request_id"]);
    assert!(
        !event.to_string().contains("hello"),
        "no prompt text in the audit trail"
    );
}

#[tokio::test]
async fn while_every_profile_cools_down_a_turn_stores_and_audits_nothing() {
    let first = FakeCli::new(Claude, "rate-limited");
    let second = FakeCli::new(Gemini, "rate-limited");
    let (dir_a, dir_b) = (
        TempDir::new().expect("dir a"),
        TempDir::new().expect("dir b"),
    );
    let failover = FailoverCloudDispatcher::new(vec![
        profile(&first, "a", dir_a.path()),
        profile(&second, "b", dir_b.path()),
    ])
    .expect("profiles")
    .with_cooldown(Duration::from_secs(600));
    let harness = Harness::new(&first).await;

    // The first turn tries both accounts and puts both aside.
    let request = harness
        .request(DomainTag::Public, RouteTarget::ForceCloud)
        .await;
    let Harness {
        _dir: _keep,
        store,
        router,
    } = harness;
    let router = router.with_cloud_dispatcher(Arc::new(failover));
    if let Ok(stream) = router.route_stream(request).await {
        assert!(stream.collect_and_persist().await.is_err());
    }
    assert_eq!((first.spawn_count(), second.spawn_count()), (1, 1));
    let routed_before = audit_details(&store, "routed_cloud").await.len();

    // The next one is refused before anything is stored or audited.
    let now = Utc::now();
    let thread = ChatThread {
        id: Uuid::new_v4(),
        title: "t".to_owned(),
        taint_domains: BTreeSet::new(),
        trust: TrustTaint::TrustedUser,
        locked_local: false,
        created_at: now,
        updated_at: now,
    };
    store.create_thread(&thread).await.expect("thread");
    let mut request = RouteRequest::new(
        thread.id,
        "hello",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    request.target = RouteTarget::ForceCloud;
    let Err(error) = router.route_stream(request).await else {
        panic!("every profile is cooling down");
    };
    assert!(error.is_rate_limited(), "{error}");
    assert!(error
        .to_string()
        .contains("all configured subscription CLI profiles are rate-limited"));
    assert!(store
        .list_messages(thread.id, None)
        .await
        .expect("messages")
        .is_empty());
    assert_eq!(
        audit_details(&store, "routed_cloud").await.len(),
        routed_before
    );
    assert_eq!((first.spawn_count(), second.spawn_count()), (1, 1));
}

#[tokio::test]
async fn the_router_routes_through_failover_and_stores_only_the_answer() {
    let limited = FakeCli::new(Claude, "rate-limited");
    let healthy = FakeCli::new(Claude, "reply");
    let (dir_a, dir_b) = (
        TempDir::new().expect("dir a"),
        TempDir::new().expect("dir b"),
    );
    let failover = FailoverCloudDispatcher::new(vec![
        profile(&limited, "a", dir_a.path()),
        profile(&healthy, "b", dir_b.path()),
    ])
    .expect("profiles");
    let harness = Harness::new(&limited).await;
    let request = harness
        .request(DomainTag::Public, RouteTarget::ForceCloud)
        .await;
    let thread_id = request.thread_id;
    let Harness {
        _dir: _keep,
        store,
        router,
    } = harness;
    let router = router.with_cloud_dispatcher(Arc::new(failover));

    let turn = router
        .route_stream(request)
        .await
        .expect("routed")
        .collect_and_persist()
        .await
        .expect("reply from the second account");
    assert_eq!(turn.decision.backend, SelectedBackend::Cloud);
    assert_eq!(turn.content, "Hello from the CLI");
    let messages = store
        .list_messages(thread_id, None)
        .await
        .expect("messages");
    assert_eq!(
        messages.last().map(|m| m.content.as_str()),
        Some("Hello from the CLI")
    );
}
