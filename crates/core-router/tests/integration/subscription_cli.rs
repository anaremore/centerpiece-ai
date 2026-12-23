//! Adversarial tests for the subscription CLI backends, run against a real child process.
use crate::support;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::routing::post;
use axum::Router;
use chrono::Utc;
use core_router::{
    Clock, CloudDispatcher, CloudProviderConfig, CloudProviderKind, CooldownKind, CooldownRecord,
    CooldownStore, FailoverCloudDispatcher, LocalProviderConfig, ModelRouter, ProfileState,
    ResponseFormat, RetrievedContext, RouteRequest, RouteTarget, RouterConfig, RouterError,
    SelectedBackend, StreamChunk, SubscriptionCliCloudDispatcher, SubscriptionCliConfig,
    SubscriptionCliProvider, ToolDefinition, TurnStatus, TurnStatusSink, VaultCooldownStore,
    CLOUD_COOLDOWNS_KEY, WEB_SEARCH_STATUS_LABEL,
};
use core_store::{AuditFilter, AuditStore, SecretVaultStore, SqliteStore, StoreKey, ThreadStore};
use core_types::{ChatThread, DomainTag, PrivacyPolicy, TrustTaint};
use futures_util::StreamExt;
use serde_json::{json, Value};
use support::{
    clear, clear_as, cleared, collect, prepared, scratch_dir, wait_until, FakeCli, ALL_PROVIDERS,
};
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
            archived_at: None,
            space_id: None,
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

    // Control: the same setup does start the CLI for data that is allowed to leave. (Without
    // tools: since Issue #25a an `Auto` turn with tools stays local while the cloud is text-only.)
    let request = harness.request(DomainTag::Public, RouteTarget::Auto).await;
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

/// A wall clock the test moves by hand.
struct ManualClock(std::sync::Mutex<chrono::DateTime<Utc>>);

impl ManualClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::new(Utc::now())))
    }

    fn advance(&self, by: chrono::Duration) {
        *self.0.lock().expect("clock") += by;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> chrono::DateTime<Utc> {
        *self.0.lock().expect("clock")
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
    let clock = ManualClock::new();
    let failover = FailoverCloudDispatcher::new(vec![
        profile(&first, "a", dir_a.path()),
        profile(&second, "b", dir_b.path()),
    ])
    .expect("profiles")
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_cooldown(Duration::from_secs(40));

    let collected = collect(failover.dispatch(cleared("hi")).await.expect("start")).await;
    assert!(collected.deltas.is_empty());
    let error = collected.result.expect_err("all limited");
    assert!(error.is_rate_limited() && error.is_cloud_exhausted());
    assert_eq!(
        error.to_string(),
        "every configured cloud profile is cooling down (usage limit, rate limit or sign-in)"
    );
    assert_eq!((first.spawn_count(), second.spawn_count()), (1, 1));
    // Claude named a reset time (in the past here, so the minimum applies); Codex did not (the
    // configured wait applies). Both are wall-clock times.
    let health = failover.health();
    assert_eq!(
        health[0].cooldown_until,
        Some(clock.now() + chrono::Duration::seconds(30))
    );
    assert_eq!(health[0].kind, Some(CooldownKind::SessionWindow));
    assert_eq!(
        health[1].cooldown_until,
        Some(clock.now() + chrono::Duration::seconds(40))
    );

    // Cooling down: refused without starting anything.
    let Err(error) = failover.dispatch(cleared("hi")).await else {
        panic!("still cooling down");
    };
    assert!(error.is_cloud_exhausted());
    assert_eq!((first.spawn_count(), second.spawn_count()), (1, 1));

    // After the first cooldown, only that profile is tried again.
    clock.advance(chrono::Duration::seconds(31));
    let collected = collect(failover.dispatch(cleared("hi")).await.expect("start")).await;
    assert!(collected.result.is_err());
    assert_eq!((first.spawn_count(), second.spawn_count()), (2, 1));
    // After both, both are tried again in order.
    clock.advance(chrono::Duration::minutes(10));
    let collected = collect(failover.dispatch(cleared("hi")).await.expect("start")).await;
    assert!(collected.result.is_err());
    assert_eq!((first.spawn_count(), second.spawn_count()), (3, 2));
}

#[tokio::test]
async fn a_signed_out_profile_is_put_aside_and_the_turn_moves_on() {
    let signed_out = FakeCli::new(Gemini, "not-signed-in");
    let healthy = FakeCli::new(Claude, "reply");
    let (dir_a, dir_b) = (
        TempDir::new().expect("dir a"),
        TempDir::new().expect("dir b"),
    );
    let failover = FailoverCloudDispatcher::new(vec![
        profile(&signed_out, "a", dir_a.path()),
        profile(&healthy, "b", dir_b.path()),
    ])
    .expect("profiles");
    let collected = collect(failover.dispatch(cleared("hi")).await.expect("start")).await;
    collected.result.expect("answered by the second profile");
    assert_eq!(collected.deltas.concat(), "Hello from the CLI");
    assert_eq!((signed_out.spawn_count(), healthy.spawn_count()), (1, 1));
    let health = failover.health();
    assert_eq!(health[0].state, ProfileState::Cooldown);
    assert_eq!(health[0].kind, Some(CooldownKind::AuthError));
    assert_eq!(health[1].state, ProfileState::Active);
}

#[tokio::test]
async fn cooldowns_survive_a_restart_through_the_encrypted_vault() {
    let dir = TempDir::new().expect("dir");
    let vault = Arc::new(
        SqliteStore::open(dir.path().join("v.db"), StoreKey::from_bytes([9; 32])).expect("db"),
    );
    let limited = FakeCli::new(Claude, "rate-limited");
    let healthy = FakeCli::new(Codex, "reply");
    let (dir_a, dir_b) = (
        TempDir::new().expect("dir a"),
        TempDir::new().expect("dir b"),
    );
    let build = || {
        FailoverCloudDispatcher::new(vec![
            profile(&limited, "claude-1", dir_a.path()),
            profile(&healthy, "codex-1", dir_b.path()),
        ])
        .expect("profiles")
        .with_cooldown(Duration::from_secs(3600))
    };
    let store = Arc::new(VaultCooldownStore::new(Arc::clone(&vault))) as Arc<dyn CooldownStore>;

    let before = build();
    before.attach_cooldown_store(Arc::clone(&store)).await;
    let collected = collect(before.dispatch(cleared("hi")).await.expect("start")).await;
    collected.result.expect("answered by codex");
    assert_eq!((limited.spawn_count(), healthy.spawn_count()), (1, 1));
    drop(before);

    let saved: Vec<CooldownRecord> = serde_json::from_slice(
        &vault
            .get_secret(CLOUD_COOLDOWNS_KEY)
            .await
            .expect("vault")
            .expect("saved"),
    )
    .expect("records");
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].profile_label, "claude-1");

    // The daemon restarts: the exhausted account is not started again.
    let after = build();
    assert_eq!(after.attach_cooldown_store(Arc::clone(&store)).await, 1);
    let collected = collect(after.dispatch(cleared("again")).await.expect("start")).await;
    collected.result.expect("answered by codex");
    assert_eq!((limited.spawn_count(), healthy.spawn_count()), (1, 2));
    assert!(
        collected.switches.is_empty(),
        "codex was announced up front"
    );

    // Clearing it is saved at once.
    assert_eq!(after.clear_cooldowns(Some("claude-1")).await, Some(1));
    let saved: Vec<CooldownRecord> = serde_json::from_slice(
        &vault
            .get_secret(CLOUD_COOLDOWNS_KEY)
            .await
            .expect("vault")
            .expect("saved"),
    )
    .expect("records");
    assert!(saved.is_empty());
}

#[tokio::test]
async fn a_limit_message_that_quotes_the_prompt_is_never_echoed() {
    const SECRET: &str = "PROMPT_SENTINEL_51d0";
    let limited = FakeCli::new(Claude, "limit-echo");
    let (dir_a, _) = (TempDir::new().expect("dir a"), ());
    let failover = FailoverCloudDispatcher::new(vec![profile(&limited, "work", dir_a.path())])
        .expect("profile");
    let harness = Harness::new(&limited).await;
    let request = {
        let mut request = harness
            .request(DomainTag::Public, RouteTarget::ForceCloud)
            .await;
        request.user_message = format!("tell me about {SECRET}");
        request
    };
    let Harness {
        _dir: _keep,
        store,
        router,
    } = harness;
    let router = router.with_cooldown_store(Arc::new(VaultCooldownStore::new(Arc::clone(&store))));
    router
        .install_cloud_dispatcher(Some(Arc::new(failover)))
        .await
        .expect("install");

    let error = match router.route_stream(request).await {
        Ok(stream) => stream.collect_and_persist().await.expect_err("limited"),
        Err(err) => err,
    };
    assert!(error.is_cloud_exhausted(), "{error}");
    assert_eq!(limited.spawn_count(), 1);
    // The CLI did see the prompt, and quoted it in its message.
    assert!(limited.record()["stdin"].to_string().contains(SECRET));

    let vault = store
        .get_secret(CLOUD_COOLDOWNS_KEY)
        .await
        .expect("vault")
        .expect("saved");
    let audit = serde_json::to_string(
        &store
            .query_audit_events(&AuditFilter::default())
            .await
            .expect("audit")
            .iter()
            .map(|event| event.detail_json.clone())
            .collect::<Vec<_>>(),
    )
    .expect("json");
    let health = serde_json::to_string(&router.cloud_health()).expect("json");
    for text in [
        String::from_utf8_lossy(&vault).into_owned(),
        audit,
        health.clone(),
        error.to_string(),
        format!("{error:?}"),
    ] {
        assert!(!text.contains(SECRET), "{text}");
        assert!(!text.contains(".claude-work"), "{text}");
    }
    // Only structure is left: the kind, and the time from "try again in 3h 5m".
    let records: Vec<CooldownRecord> = serde_json::from_slice(&vault).expect("records");
    assert_eq!(records[0].kind, CooldownKind::SessionWindow);
    let wait = records[0].until - Utc::now();
    assert!(
        wait > chrono::Duration::minutes(180) && wait <= chrono::Duration::minutes(185),
        "{wait:?}"
    );
    assert!(health.contains("\"cooldown\""), "{health}");
}

#[tokio::test]
async fn an_exhausted_pool_answers_auto_turns_locally_without_locking_the_thread() {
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
    let auto = harness.request(DomainTag::Public, RouteTarget::Auto).await;
    let thread_id = auto.thread_id;
    let Harness {
        _dir: _keep,
        store,
        router,
    } = harness;
    let router = router.with_cloud_dispatcher(Arc::new(failover));

    // 1. Mid-turn: both profiles report their limit before any text. The turn is answered by the
    //    local model instead of failing.
    let mut stream = router.route_stream(auto.clone()).await.expect("routed");
    assert_eq!(stream.decision.backend, SelectedBackend::Cloud);
    let mut text = String::new();
    while let Some(chunk) = stream.next_chunk().await {
        if let StreamChunk::TextDelta(delta) = chunk.expect("chunk") {
            text.push_str(&delta);
        }
    }
    assert_eq!(text, "local");
    assert_eq!(stream.decision.backend, SelectedBackend::Local);
    assert!(!stream.decision.locked_local);
    let switch = stream.switches().last().expect("switch recorded").clone();
    assert_eq!(switch.provider_kind, "local");
    let local_model = switch.model.clone();
    stream.persist_turn().await.expect("persist");
    // Gives back the local model's slot.
    drop(stream);
    assert_eq!((first.spawn_count(), second.spawn_count()), (1, 1));
    let thread = store
        .get_thread(thread_id)
        .await
        .expect("thread")
        .expect("exists");
    assert!(
        !thread.locked_local,
        "a Public thread must not be locked local"
    );
    let messages = store
        .list_messages(thread_id, None)
        .await
        .expect("messages");
    assert_eq!(messages.len(), 2, "one user message, one answer");
    assert_eq!(
        messages[1].model_used.as_deref(),
        Some(local_model.as_str())
    );
    let failovers = audit_details(&store, "cloud_failover").await;
    // Both switches of the turn carry the turn's timestamp, so their order is not defined.
    assert_eq!(failovers.len(), 2);
    let to_local = failovers
        .iter()
        .find(|failover| failover["backend"] == "local")
        .expect("audited");
    assert_eq!(to_local["reason"], "cloud_exhausted");
    assert_eq!(to_local["locked_local"], false);

    // 2. Before the turn: everything is known to be cooling down, so the local model answers
    //    straight away and the CLIs are not started. The switch is still listed, for the chat's
    //    `event: failover` (Issue #12c).
    let stream = router.route_stream(auto.clone()).await.expect("routed");
    let switch = stream.switches().last().expect("switch listed").clone();
    assert_eq!(switch.provider_kind, "local");
    assert_eq!(switch.model, local_model);
    let turn = stream
        .collect_and_persist()
        .await
        .expect("local answer");
    assert_eq!(turn.decision.backend, SelectedBackend::Local);
    assert!(!turn.decision.locked_local);
    assert_eq!(turn.content, "local");
    assert_eq!((first.spawn_count(), second.spawn_count()), (1, 1));
    let routed_local = audit_details(&store, "routed_local").await;
    assert_eq!(
        routed_local.last().expect("audited")["reason"],
        "cloud_exhausted"
    );
    let thread = store
        .get_thread(thread_id)
        .await
        .expect("thread")
        .expect("exists");
    assert!(!thread.locked_local);

    // 3. A turn that requires the cloud still fails, and stores nothing.
    let mut forced = auto.clone();
    forced.target = RouteTarget::ForceCloud;
    let before = store
        .list_messages(thread_id, None)
        .await
        .expect("messages")
        .len();
    let Err(error) = router.route_stream(forced).await else {
        panic!("forced cloud must not fall back");
    };
    assert!(error.is_cloud_exhausted());
    assert_eq!(
        store
            .list_messages(thread_id, None)
            .await
            .expect("messages")
            .len(),
        before
    );

    // 4. Once a profile is back (here: cleared by hand), the same thread goes to the cloud again.
    assert_eq!(router.clear_cloud_cooldowns(None).await, Some(2));
    let _ = router
        .route_stream(auto)
        .await
        .expect("routed")
        .collect_and_persist()
        .await;
    assert_eq!(first.spawn_count(), 2, "the cloud was tried again");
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
        archived_at: None,
        space_id: None,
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
    assert!(
        error.is_rate_limited() && error.is_cloud_exhausted(),
        "{error}"
    );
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

// --- Strictly-public server-side web search (Issue #96, ADR-058) ---------------------------------

/// What a CLI was started with, as plain strings.
fn argv(cli: &FakeCli) -> Vec<String> {
    cli.record()["args"]
        .as_array()
        .expect("args")
        .iter()
        .filter_map(|arg| arg.as_str().map(str::to_owned))
        .collect()
}

fn has_pair(args: &[String], flag: &str, value: &str) -> bool {
    args.windows(2).any(|pair| pair[0] == flag && pair[1] == value)
}

/// The CLI ran with its web search off: `--tools ""` (Claude) or `web_search="disabled"` (Codex).
fn assert_search_off(provider: SubscriptionCliProvider, args: &[String]) {
    match provider {
        Claude => {
            assert!(has_pair(args, "--tools", ""), "{args:?}");
            assert!(!args.iter().any(|arg| arg.contains("WebSearch")), "{args:?}");
        }
        Codex => {
            assert!(has_pair(args, "-c", "web_search=\"disabled\""), "{args:?}");
            assert!(!args.iter().any(|arg| arg == "web_search=\"cached\""), "{args:?}");
            assert!(!args.iter().any(|arg| arg == "web_search=\"live\""), "{args:?}");
        }
        Gemini => {}
    }
}

fn assert_search_on(provider: SubscriptionCliProvider, args: &[String]) {
    match provider {
        Claude => {
            assert!(has_pair(args, "--tools", "WebSearch"), "{args:?}");
            assert!(has_pair(args, "--allowedTools", "WebSearch"), "{args:?}");
            assert!(has_pair(args, "--permission-prompts", "none"), "{args:?}");
            assert!(args.iter().any(|arg| arg == "--restricted"), "{args:?}");
            assert!(args.iter().any(|arg| arg == "--strict-mcp-config"), "{args:?}");
        }
        Codex => assert!(has_pair(args, "-c", "web_search=\"cached\""), "{args:?}"),
        Gemini => {}
    }
}

/// A policy with web search on, every personal domain the CLI could see allowed to leave.
fn web_search_policy(open_personal: bool) -> PrivacyPolicy {
    let mut policy = PrivacyPolicy {
        allow_cloud_web_search: true,
        ..PrivacyPolicy::default()
    };
    if open_personal {
        // `open_default`-style: personal domains go to the cloud without asking.
        for domain in [DomainTag::Email, DomainTag::Notes, DomainTag::Calendar, DomainTag::Tasks] {
            policy.set_policy(domain, core_types::DomainPolicy::CloudAllowed);
        }
    }
    policy
}

/// Issue #96 (`ADR-058`): with the toggle on, a strictly-public turn runs the CLI with its web
/// search, streams the search and the thinking, shows "Searching the web…", and stores the reply
/// as `UntrustedExternal`. Reasoning is never part of the stored answer.
#[tokio::test]
async fn a_public_turn_searches_the_web_and_the_reply_is_untrusted() {
    for provider in [Claude, Codex] {
        let cli = FakeCli::new(provider, "web-search");
        let harness = Harness::new(&cli).await;
        harness.router.update_policy(web_search_policy(false)).await;

        let statuses = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut request = harness.request(DomainTag::Public, RouteTarget::Auto).await;
        let thread_id = request.thread_id;
        let sink = Arc::clone(&statuses);
        request.status = Some(TurnStatusSink::new(move |status| {
            sink.lock().expect("statuses").push(status);
        }));
        let mut stream = harness.router.route_stream(request).await.expect("routed");
        let mut reasoning = Vec::new();
        while let Some(chunk) = stream.next_chunk().await {
            match chunk.expect("chunk") {
                StreamChunk::Done => break,
                StreamChunk::ReasoningDelta(text) => reasoning.push(text),
                StreamChunk::WebSearch => panic!("a search never reaches the caller"),
                _ => {}
            }
        }
        assert!(stream.web_searched(), "{provider:?}");
        assert_eq!(stream.decision.trust, TrustTaint::UntrustedExternal);
        stream.persist_turn().await.expect("persist");
        stream.settle_usage().await;

        assert_search_on(provider, &argv(&cli));
        assert_eq!(reasoning, ["The results say sunny."], "{provider:?}");
        assert_eq!(
            *statuses.lock().expect("statuses"),
            [TurnStatus::RunningTool {
                label: WEB_SEARCH_STATUS_LABEL.to_owned()
            }],
            "{provider:?}: announced once"
        );
        let messages = harness
            .store
            .list_messages(thread_id, None)
            .await
            .expect("messages");
        let reply = messages.last().expect("reply");
        assert_eq!(reply.role, core_types::ChatRole::Assistant);
        assert!(reply.content.ends_with("It is sunny."), "{:?}", reply.content);
        assert!(!reply.content.contains("The results say sunny."));
        assert_eq!(reply.trust, TrustTaint::UntrustedExternal, "{provider:?}");
        // The user's own message keeps its own trust.
        assert_eq!(messages[0].trust, TrustTaint::TrustedUser);
        // Audited as allowed for this turn.
        let events = harness
            .store
            .query_audit_events(&AuditFilter::default())
            .await
            .expect("audit events");
        let routed: Value = events
            .iter()
            .find(|event| event.outcome == "routed_cloud")
            .map(|event| serde_json::from_str(&event.detail_json).expect("detail"))
            .expect("routed_cloud");
        assert_eq!(routed["web_search_allowed"], true);
    }
}

/// Issue #96 (`ADR-058`): with the toggle on, web search is still never offered when the turn
/// carries anything but `Public`: a consented `Email` or `Notes` turn, the same domains under an
/// `open_default`-style policy that sends them without asking, or `Public` mixed with one. Nor
/// on a tool follow-up (`answer_only`), nor with the toggle off. Fails without the gate: the
/// argv would carry `--tools WebSearch` / `web_search="cached"`.
#[tokio::test]
async fn personal_domains_never_get_web_search_even_when_consented_or_open() {
    for provider in [Claude, Codex] {
        // Consented, under the default (`AskBeforeCloud`) policy.
        for domain in [DomainTag::Email, DomainTag::Notes] {
            let cli = FakeCli::new(provider, "reply");
            let harness = Harness::new(&cli).await;
            harness.router.update_policy(web_search_policy(false)).await;
            let mut request = harness.request(domain, RouteTarget::ForceCloud).await;
            let now = Utc::now();
            request.consent_grant = Some(
                core_types::CloudConsentGrant::new(
                    [domain],
                    now - chrono::Duration::seconds(10),
                    now + chrono::Duration::minutes(5),
                )
                .for_thread(request.thread_id),
            );
            let turn = harness
                .router
                .route_stream(request)
                .await
                .expect("consented turn goes to the CLI")
                .collect_and_persist()
                .await
                .expect("reply");
            assert_eq!(turn.decision.backend, SelectedBackend::Cloud);
            assert_search_off(provider, &argv(&cli));
        }

        // `open_default`-style policy: personal domains leave without asking, alone or mixed.
        for domains in [
            vec![DomainTag::Email],
            vec![DomainTag::Notes],
            vec![DomainTag::Public, DomainTag::Calendar],
        ] {
            let cli = FakeCli::new(provider, "reply");
            let harness = Harness::new(&cli).await;
            harness.router.update_policy(web_search_policy(true)).await;
            let mut request = harness.request(DomainTag::Public, RouteTarget::Auto).await;
            request.input_domains = domains.iter().copied().collect();
            let turn = harness
                .router
                .route_stream(request)
                .await
                .expect("routed")
                .collect_and_persist()
                .await
                .expect("reply");
            assert_eq!(turn.decision.backend, SelectedBackend::Cloud, "{domains:?}");
            assert_search_off(provider, &argv(&cli));
        }

        // A public turn whose clean room carries an earlier personal turn.
        let cli = FakeCli::new(provider, "reply");
        let harness = Harness::new(&cli).await;
        harness.router.update_policy(web_search_policy(true)).await;
        let mut request = harness.request(DomainTag::Public, RouteTarget::Auto).await;
        request.retrieved_memories.push(RetrievedContext {
            content: "Dinner with Sam on Friday".to_owned(),
            domain: DomainTag::Calendar,
            trust: TrustTaint::TrustedUser,
            source_ref: None,
        });
        harness
            .router
            .route_stream(request)
            .await
            .expect("routed")
            .collect_and_persist()
            .await
            .expect("reply");
        assert_search_off(provider, &argv(&cli));

        // Public, but a tool follow-up, or the toggle off.
        for (toggle, answer_only) in [(true, true), (false, false)] {
            let cli = FakeCli::new(provider, "reply");
            let harness = Harness::new(&cli).await;
            harness.router.update_policy(web_search_policy(false)).await;
            if !toggle {
                harness.router.update_policy(PrivacyPolicy::default()).await;
            }
            let mut request = harness.request(DomainTag::Public, RouteTarget::Auto).await;
            request.answer_only = answer_only;
            harness
                .router
                .route_stream(request)
                .await
                .expect("routed")
                .collect_and_persist()
                .await
                .expect("reply");
            assert_search_off(provider, &argv(&cli));
        }
    }
}

/// Issue #96 (`ADR-058`): the dispatcher does not take the request's word for it. A request
/// that asks for web search but was cleared with any domain besides `Public` runs with search
/// off, and Gemini never gets it.
#[tokio::test]
async fn the_dispatcher_rechecks_the_cleared_domains() {
    for provider in ALL_PROVIDERS {
        for (domains, allowed) in [
            (vec![DomainTag::Public], provider != Gemini),
            (vec![DomainTag::Email], false),
            (vec![DomainTag::Public, DomainTag::Notes], false),
        ] {
            let cli = FakeCli::new(provider, "reply");
            let mut request = prepared("weather?");
            request.allow_web_search = true;
            let stream = cli
                .dispatcher()
                .dispatch(clear_as(request, domains.clone()))
                .await
                .expect("start");
            collect(stream).await.result.expect("turn succeeds");
            let args = argv(&cli);
            if allowed {
                assert_search_on(provider, &args);
            } else {
                assert_search_off(provider, &args);
            }
            if provider == Gemini {
                assert!(!args.iter().any(|arg| arg.to_lowercase().contains("search")), "{args:?}");
            }
        }
    }
}

/// Issue #96 (`ADR-058`): forbidden tools end the turn with `SubscriptionCli` before a single
/// byte of text, also on a turn that allows web search: `WebFetch`, `Bash`, `Read`, MCP servers,
/// and Codex commands, MCP calls and file changes. A web search on a turn that does not allow it
/// too.
#[tokio::test]
async fn forbidden_tools_abort_before_any_text_even_with_web_search_on() {
    let public_search = || {
        let mut request = prepared("weather?");
        request.allow_web_search = true;
        clear_as(request, [DomainTag::Public])
    };
    let cases: Vec<(SubscriptionCliProvider, &str, bool)> = vec![
        (Claude, "tool-WebFetch", true),
        (Claude, "tool-Bash", true),
        (Claude, "tool-Read", true),
        (Claude, "mcp-servers", true),
        (Claude, "tool-WebFetch", false),
        (Codex, "item-command_execution", true),
        (Codex, "item-mcp_tool_call", true),
        (Codex, "item-file_change", true),
        // A search the turn did not allow.
        (Claude, "web-search", false),
        (Codex, "web-search", false),
    ];
    for (provider, scenario, allow) in cases {
        let cli = FakeCli::new(provider, scenario);
        let started = Instant::now();
        let cleared = if allow { public_search() } else { cleared("weather?") };
        let collected = collect(cli.dispatcher().dispatch(cleared).await.expect("start")).await;
        assert!(
            matches!(collected.result, Err(RouterError::SubscriptionCli(_))),
            "{provider:?} {scenario} allow={allow}: {:?}",
            collected.result
        );
        assert!(collected.deltas.is_empty(), "{provider:?} {scenario}: {:?}", collected.deltas);
        assert!(collected.reasoning.is_empty(), "{provider:?} {scenario}");
        assert_eq!(collected.web_searches, 0, "{provider:?} {scenario}");
        assert!(started.elapsed() < Duration::from_secs(20));
    }
}

/// Issue #96: with web search allowed, both CLIs stream the search, the thinking and the answer
/// straight from the dispatcher.
#[tokio::test]
async fn an_allowed_search_streams_from_the_dispatcher() {
    for provider in [Claude, Codex] {
        let cli = FakeCli::new(provider, "web-search");
        let mut request = prepared("weather?");
        request.allow_web_search = true;
        let collected = collect(
            cli.dispatcher()
                .dispatch(clear_as(request, [DomainTag::Public]))
                .await
                .expect("start"),
        )
        .await;
        collected.result.expect("turn succeeds");
        assert_eq!(collected.web_searches, 1, "{provider:?}");
        assert_eq!(collected.reasoning, ["The results say sunny."], "{provider:?}");
        assert_eq!(collected.deltas, ["It is sunny."], "{provider:?}");
    }
}
