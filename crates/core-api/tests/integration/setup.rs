//! Issue #9e (ADR-014): first-run setup, discovery, live vault settings, opt-in model downloads and
//! the SimpleFIN claim, over real HTTP on a loopback port.

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    extract::State,
    http::header,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use base64ct::{Base64, Encoding};
use core_api::{
    connector_vault_key, load_vault_settings, simplefin_vault_key, AccessPolicy, ActiveVoice,
    AppState, AudioMemoService, ClaimError, ConfiguredConnector, ConnectorKind, ConnectorTestError, ConnectorTester,
    DeviceService, DiscoveryTargets, ManagedByConfig, PairingConfig, SetupOptions,
    SimplefinClaimer, VoiceCandidate, VoiceCandidates, VoiceEndpoint, VoiceSource,
    VAULT_SETTINGS_KEY,
};
use core_audio::{AudioPipelineConfig, EnergyVad, LocalHttpAsrConfig, LocalHttpAsrEngine};
use core_connectors::{CaldavConfig, ImapConfig};
use core_router::{LocalBackendKind, LocalProviderConfig, ModelRouter, RouterConfig};
use core_store::{AuditFilter, AuditStore, SecretVaultStore, SqliteStore, StoreKey};
use core_types::{DomainTag, PrivacyPolicy, PrivacyPreset};
use reqwest::{Method, RequestBuilder, StatusCode};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use url::Url;
use zeroize::Zeroizing;

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";
const ACCESS_URL: &str = "https://user-x:SECRET-PASSWORD-9e@bridge.example/simplefin";

/// A local Ollama: model list, chat and `/api/pull`.
#[derive(Clone, Default)]
struct MockOllama {
    chats: Arc<AtomicUsize>,
    pulls: Arc<Mutex<Vec<Value>>>,
    url: String,
}

impl MockOllama {
    async fn spawn(tags: Value) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mock = Self {
            url: format!("http://{}", listener.local_addr().expect("addr")),
            ..Self::default()
        };
        let app = Router::new()
            .route("/api/tags", get(move || async move { Json(tags.clone()) }))
            .route("/v1/chat/completions", post(Self::chat))
            .route("/api/chat", post(Self::chat_native))
            .route("/api/pull", post(Self::pull))
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        mock
    }

    async fn chat(State(mock): State<Self>) -> impl IntoResponse {
        mock.chats.fetch_add(1, Ordering::SeqCst);
        let chunk = json!({ "choices": [{ "delta": { "content": "hi" } }] });
        (
            [(header::CONTENT_TYPE, "text/event-stream")],
            format!("data: {chunk}\n\ndata: [DONE]\n\n"),
        )
    }

    /// Issue #74: Ollama's native `/api/chat` (NDJSON).
    async fn chat_native(State(mock): State<Self>) -> impl IntoResponse {
        mock.chats.fetch_add(1, Ordering::SeqCst);
        let line = json!({ "message": { "role": "assistant", "content": "hi" }, "done": false });
        let done = json!({ "done": true });
        (
            [(header::CONTENT_TYPE, "application/x-ndjson")],
            format!("{line}\n{done}\n"),
        )
    }

    async fn pull(State(mock): State<Self>, Json(body): Json<Value>) -> impl IntoResponse {
        mock.pulls.lock().expect("lock").push(body);
        let lines = [
            json!({"status": "pulling manifest"}),
            json!({"status": "downloading", "total": 100, "completed": 40}),
            json!({"status": "downloading", "total": 100, "completed": 100}),
            json!({"status": "success"}),
        ];
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        ([(header::CONTENT_TYPE, "application/x-ndjson")], text)
    }

    fn chats(&self) -> usize {
        self.chats.load(Ordering::SeqCst)
    }
}

/// Answers every claim with [`ACCESS_URL`], or fails, and remembers the claim URLs.
#[derive(Default)]
struct MockClaimer {
    claimed: Mutex<Vec<String>>,
    fail: bool,
}

#[async_trait]
impl SimplefinClaimer for MockClaimer {
    async fn claim(&self, claim_url: &Url) -> Result<Zeroizing<String>, ClaimError> {
        self.claimed
            .lock()
            .expect("lock")
            .push(claim_url.to_string());
        if self.fail {
            Err(ClaimError::Refused)
        } else {
            Ok(Zeroizing::new(ACCESS_URL.to_owned()))
        }
    }
}

/// Tests a connector without any network, remembering what it was asked to test.
#[derive(Default)]
struct MockTester {
    tested: Mutex<Vec<String>>,
    fail: Mutex<Option<ConnectorTestError>>,
}

impl MockTester {
    fn outcome(&self, what: String) -> Result<(), ConnectorTestError> {
        self.tested.lock().expect("lock").push(what);
        self.fail.lock().expect("lock").map_or(Ok(()), Err)
    }

    fn count(&self) -> usize {
        self.tested.lock().expect("lock").len()
    }
}

#[async_trait]
impl ConnectorTester for MockTester {
    async fn test_imap(&self, config: &ImapConfig) -> Result<(), ConnectorTestError> {
        assert!(config.public_only, "vault mailboxes are public-only");
        self.outcome(format!("imap {}:{}", config.host, config.port))
    }

    async fn test_caldav(&self, config: &CaldavConfig) -> Result<(), ConnectorTestError> {
        assert!(config.public_only, "vault calendars are public-only");
        self.outcome(format!("caldav {}", config.source.slug))
    }
}

/// Speech setup of a test daemon (Issue #16b).
#[derive(Default)]
struct VoiceHarness {
    candidates: VoiceCandidates,
    /// Whether speech-to-text can be set up at runtime, as the daemon allows.
    factory: bool,
    /// What the daemon started with, and from where.
    initial: ActiveVoice,
    /// A speech-to-text service already running at start, as `[daemon.audio]` makes one.
    running_stt: Option<String>,
}

fn memo_service(url: &str, store: &Arc<SqliteStore>) -> Result<AudioMemoService, String> {
    let asr = LocalHttpAsrEngine::new(&LocalHttpAsrConfig::new(url, "whisper-1"))
        .map_err(|err| err.to_string())?;
    AudioMemoService::new(
        AudioPipelineConfig::default(),
        EnergyVad::default(),
        Arc::new(asr),
        Arc::clone(store) as _,
        None,
    )
    .map_err(|err| err.to_string())
}

struct Daemon {
    addr: SocketAddr,
    tester: Arc<MockTester>,
    http: reqwest::Client,
    store: Arc<SqliteStore>,
    router: Arc<ModelRouter>,
    claimer: Arc<MockClaimer>,
    _dir: TempDir,
}

const INSTALLED: &str = "qwen2.5:7b";

fn tags() -> Value {
    json!({"models": [
        {"name": INSTALLED, "size": 4_700_000_000_u64},
        {"name": "llama3.2:3b"},
        {"name": "gpt-oss:120b-cloud"},
        {"name": "sneaky:671b", "remote_host": "https://ollama.com:443"},
    ]})
}

impl Daemon {
    async fn start(managed: ManagedByConfig, ollama: &MockOllama, fail_claims: bool) -> Self {
        let dir = TempDir::new().expect("dir");
        let store = Arc::new(
            SqliteStore::open(dir.path().join("t.db"), StoreKey::from_bytes([9; 32]))
                .expect("store"),
        );
        Self::start_on(managed, ollama, fail_claims, store, dir).await
    }

    async fn start_on(
        managed: ManagedByConfig,
        ollama: &MockOllama,
        fail_claims: bool,
        store: Arc<SqliteStore>,
        dir: TempDir,
    ) -> Self {
        Self::start_with(
            managed,
            ollama,
            fail_claims,
            store,
            dir,
            VoiceHarness::default(),
        )
        .await
    }

    /// With speech servers to detect, a runtime speech-to-text factory and what the daemon started
    /// with (Issue #16b).
    async fn start_voice(managed: ManagedByConfig, voice: VoiceHarness) -> Self {
        let ollama = MockOllama::spawn(tags()).await;
        let dir = TempDir::new().expect("dir");
        let store = Arc::new(
            SqliteStore::open(dir.path().join("t.db"), StoreKey::from_bytes([9; 32]))
                .expect("store"),
        );
        Self::start_with(managed, &ollama, false, store, dir, voice).await
    }

    async fn start_with(
        managed: ManagedByConfig,
        ollama: &MockOllama,
        fail_claims: bool,
        store: Arc<SqliteStore>,
        dir: TempDir,
        voice: VoiceHarness,
    ) -> Self {
        let router = ModelRouter::new(
            RouterConfig {
                local: LocalProviderConfig {
                    backend: LocalBackendKind::Ollama,
                    base_url: "http://127.0.0.1:9".to_owned(),
                    model: "qwen3:8b".to_owned(),
                    ..LocalProviderConfig::default()
                },
                ..RouterConfig::default()
            },
            PrivacyPolicy::default(),
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        let router = Arc::new(router);
        let devices = DeviceService::load(
            Arc::clone(&store),
            PairingConfig {
                app_url: "https://app.example".to_owned(),
                relay_url: None,
            },
        )
        .await
        .expect("devices");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let claimer = Arc::new(MockClaimer {
            fail: fail_claims,
            ..MockClaimer::default()
        });
        let tester = Arc::new(MockTester::default());
        let targets = DiscoveryTargets {
            ollama_url: ollama.url.clone(),
            voice: voice.candidates,
            ..DiscoveryTargets::offline()
        };
        let audio_factory: Option<core_api::AudioFactory> = voice.factory.then(|| {
            let store = Arc::clone(&store);
            Arc::new(move |url: &str| -> Result<core_api::AudioMemoService, String> {
                memo_service(url, &store)
            }) as _
        });
        let mut state = AppState::new(
            Arc::clone(&store),
            Arc::clone(&router),
            Arc::new(devices),
            AccessPolicy::new(TOKEN, addr).expect("policy"),
        )
        // Issue #99: these tests count the local model's requests; the intent router's own
        // `/api/chat` call is not what they are about.
        .with_intent_classifier(Arc::new(core_api::OfflineIntent))
        .with_setup(SetupOptions {
            managed,
            pinned_policy: managed.privacy.then(PrivacyPolicy::default),
            targets,
            audio_factory,
            voice: voice.initial,
            simplefin: Arc::clone(&claimer) as _,
            taken_slugs: ["from-config".to_owned()].into(),
            config_connectors: vec![ConfiguredConnector {
                kind: ConnectorKind::Imap,
                slug: "from-config".to_owned(),
            }],
            connector_tester: Arc::clone(&tester) as _,
            ..SetupOptions::default()
        });
        if let Some(url) = &voice.running_stt {
            state = state.with_audio(memo_service(url, &store).expect("audio"));
        }
        tokio::spawn(async move { axum::serve(listener, core_api::app(state)).await });
        Self {
            addr,
            tester,
            http: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("client"),
            store,
            router,
            claimer,
            _dir: dir,
        }
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("http://{}/api/v1{path}", self.addr))
            .bearer_auth(TOKEN)
            .timeout(Duration::from_secs(20))
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, String) {
        let mut request = self.request(method, path);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        (status, response.text().await.expect("text"))
    }

    async fn ok(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let (status, text) = self.call(method, path, body).await;
        assert!(status.is_success(), "{status}: {text}");
        serde_json::from_str(&text).expect("json")
    }

    async fn audit(&self) -> String {
        let events = self
            .store
            .query_audit_events(&AuditFilter::default())
            .await
            .expect("audit");
        serde_json::to_string(&events).expect("json")
    }
}

#[tokio::test]
async fn setup_saves_validates_and_applies_settings_live() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;

    let status = daemon.ok(Method::GET, "/setup/status", None).await;
    assert_eq!(status["completed"], false);
    assert_eq!(status["managed_by_config"]["local_model"], false);
    assert_eq!(status["relay_configured"], false);

    // Refused before anything is saved or applied.
    let profile_dir = std::env::temp_dir().join(".claude-work");
    for (bad, code) in [
        (json!({"local_llm_base_url": "http://192.168.1.10:11434"}), 400),
        (json!({"local_llm_model": "gpt-oss:120b-cloud"}), 400),
        (json!({"local_llm_model": "qwen3:cloud"}), 400),
        // Listed by Ollama as running remotely, under a name without "cloud" in it.
        (
            json!({"local_llm_base_url": ollama.url, "local_llm_model": "sneaky:671b"}),
            400,
        ),
        (
            json!({"cloud_cli_profiles": [{"provider": "claude", "config_dir": ".claude-work"}]}),
            400,
        ),
        (
            json!({"cloud_cli_profiles": [{"provider": "claude", "config_dir": profile_dir.join("..").join("x")}]}),
            400,
        ),
        (json!({"api_key": "sk-secret"}), 422),
    ] {
        let (status, text) = daemon
            .call(Method::POST, "/setup/complete", Some(bad.clone()))
            .await;
        assert_eq!(status.as_u16(), code, "{bad}: {text}");
        assert!(!text.contains("sk-secret"));
    }
    assert!(daemon
        .store
        .get_secret(VAULT_SETTINGS_KEY)
        .await
        .expect("vault")
        .is_none());
    assert_eq!(daemon.router.local_config().base_url, "http://127.0.0.1:9");

    let saved = daemon
        .ok(
            Method::POST,
            "/setup/complete",
            Some(json!({
                "local_llm_backend": "ollama",
                "local_llm_base_url": ollama.url,
                "local_llm_model": INSTALLED,
                "cloud_cli_profiles": [
                    {"provider": "claude", "label": "work", "config_dir": profile_dir},
                    {"provider": "codex"},
                ],
                "privacy_preset": "strict_local",
                "audio_tts_base_url": "http://127.0.0.1:8880",
            })),
        )
        .await;
    assert_eq!(saved["completed"], true);

    // Live: the router uses the new endpoint and failover profiles without a restart.
    let local = daemon.router.local_config();
    assert_eq!(local.base_url, ollama.url);
    assert_eq!(local.model, INSTALLED);
    assert_eq!(daemon.router.cloud_models().len(), 2);
    assert_eq!(
        daemon.router.policy().await,
        PrivacyPolicy::from_preset(core_types::PrivacyPreset::StrictLocal)
    );
    let thread = daemon
        .ok(Method::POST, "/threads", Some(json!({"title": "t"})))
        .await;
    let chat = daemon
        .request(Method::POST, "/chat")
        .json(&json!({"thread_id": thread["id"], "message": "hi", "target": "force_local"}))
        .send()
        .await
        .expect("chat");
    assert_eq!(chat.status(), StatusCode::OK);
    let text = chat.text().await.expect("stream");
    assert!(text.contains("event: done"), "{text}");
    assert_eq!(ollama.chats(), 1);

    // Persisted in the vault, and reported back.
    let vault = load_vault_settings(&daemon.store)
        .await
        .expect("load")
        .expect("saved");
    assert!(vault.completed);
    assert_eq!(vault.local_llm_model.as_deref(), Some(INSTALLED));
    assert_eq!(vault.cloud_cli_profiles.as_ref().map(Vec::len), Some(2));
    let status = daemon.ok(Method::GET, "/setup/status", None).await;
    assert_eq!(status["completed"], true);
    assert_eq!(status["effective"]["local_llm_model"], INSTALLED);

    // Metadata only: field names, never paths or URLs.
    let audit = daemon.audit().await;
    assert!(audit.contains("setup_settings"));
    assert!(!audit.contains(".claude-work"), "{audit}");
    assert!(!audit.contains(&ollama.url), "{audit}");

    // A later partial update keeps the rest; an empty string clears.
    daemon
        .ok(
            Method::PUT,
            "/setup/settings",
            Some(json!({"audio_tts_base_url": "", "cloud_cli_profiles": []})),
        )
        .await;
    let vault = load_vault_settings(&daemon.store)
        .await
        .expect("load")
        .expect("saved");
    assert_eq!(vault.audio_tts_base_url, None);
    assert_eq!(vault.local_llm_model.as_deref(), Some(INSTALLED));
    assert!(daemon.router.cloud_models().is_empty());
}

#[tokio::test]
async fn settings_pinned_in_config_toml_win_over_the_wizard() {
    let ollama = MockOllama::spawn(tags()).await;
    let managed = ManagedByConfig {
        local_model: true,
        privacy: true,
        ..ManagedByConfig::default()
    };
    let daemon = Daemon::start(managed, &ollama, false).await;
    let status = daemon.ok(Method::GET, "/setup/status", None).await;
    assert_eq!(status["managed_by_config"]["local_model"], true);
    assert_eq!(status["managed_by_config"]["privacy"], true);
    assert_eq!(status["managed_by_config"]["cloud"], false);

    for pinned in [
        json!({"local_llm_model": INSTALLED}),
        json!({"local_llm_base_url": ollama.url}),
        json!({"privacy_preset": "open_default"}),
    ] {
        let (status, text) = daemon
            .call(Method::POST, "/setup/complete", Some(pinned))
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{text}");
        assert!(text.contains("managed_by_config"));
    }
    assert_eq!(daemon.router.local_config().model, "qwen3:8b");
    assert_eq!(daemon.router.policy().await, PrivacyPolicy::default());

    // B1 (Carbon): the policy routes give way to the file too, except the panic button.
    let open = serde_json::to_value(PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault))
        .expect("json");
    let (status, text) = daemon
        .call(Method::PUT, "/privacy/policy", Some(open))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert!(text.contains("managed_by_config"));
    assert_eq!(daemon.router.policy().await, PrivacyPolicy::default());
    let strict = daemon
        .ok(Method::POST, "/privacy/strict-local", Some(json!({})))
        .await;
    assert_eq!(strict["domain_policies"]["public"], "ask_before_cloud");
    // The latch records the file's policy, so that a restart keeps strict-local.
    let latch = daemon
        .store
        .get_secret(core_api::STRICT_LATCH_KEY)
        .await
        .expect("vault")
        .expect("latched");
    let latched: PrivacyPolicy = serde_json::from_slice(&latch).expect("policy");
    assert_eq!(latched, PrivacyPolicy::default());

    // Skipping is always possible, and remembered.
    daemon
        .ok(Method::POST, "/setup/complete", Some(json!({})))
        .await;
    let status = daemon.ok(Method::GET, "/setup/status", None).await;
    assert_eq!(status["completed"], true);
}

#[tokio::test]
async fn completed_setup_survives_a_restart_on_the_same_store() {
    let ollama = MockOllama::spawn(tags()).await;
    let dir = TempDir::new().expect("dir");
    let open = || {
        Arc::new(
            SqliteStore::open(dir.path().join("t.db"), StoreKey::from_bytes([9; 32]))
                .expect("store"),
        )
    };
    {
        let first = Daemon::start_on(
            ManagedByConfig::default(),
            &ollama,
            false,
            open(),
            TempDir::new().expect("dir"),
        )
        .await;
        first
            .ok(
                Method::POST,
                "/setup/complete",
                Some(json!({"local_llm_model": INSTALLED})),
            )
            .await;
        first.store.checkpoint_wal().await.expect("checkpoint");
    }
    let second = Daemon::start_on(
        ManagedByConfig::default(),
        &ollama,
        false,
        open(),
        TempDir::new().expect("dir"),
    )
    .await;
    let status = second.ok(Method::GET, "/setup/status", None).await;
    assert_eq!(status["completed"], true);
    assert_eq!(status["settings"]["local_llm_model"], INSTALLED);
}

#[tokio::test]
async fn discovery_lists_only_local_models_and_recommends_one() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    let found = daemon.ok(Method::GET, "/setup/discovery", None).await;
    let servers = found["local_servers"].as_array().expect("servers");
    let ollama_entry = servers
        .iter()
        .find(|server| server["kind"] == "ollama")
        .expect("ollama");
    assert_eq!(ollama_entry["reachable"], true);
    let names: Vec<&str> = ollama_entry["models"]
        .as_array()
        .expect("models")
        .iter()
        .filter_map(|model| model["name"].as_str())
        .collect();
    assert_eq!(names, [INSTALLED, "llama3.2:3b"]);
    assert!(servers
        .iter()
        .filter(|server| server["kind"] != "ollama")
        .all(|server| server["reachable"] == false));
    // Unknown hardware recommends small models; the installed one of them is preselected.
    assert_eq!(found["recommendation"]["models"], json!(["qwen2.5:3b", INSTALLED]));
    assert_eq!(found["recommendation"]["installed_pick"], INSTALLED);
    assert_eq!(found["recommendation"]["installed_on"], "ollama");
    // Nothing set and no speech server running: reported calmly, never as an error (Issue #16b).
    assert_eq!(
        found["voice"],
        json!({
            "stt_available": false, "stt_endpoint": null, "stt_source": "none", "stt_server": null,
            "tts_available": false, "tts_endpoint": null, "tts_source": "none", "tts_server": null,
        })
    );
}

#[tokio::test]
async fn models_are_installed_only_on_request_and_never_cloud_tags() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    let idle = daemon.ok(Method::GET, "/setup/ollama/pull", None).await;
    assert_eq!(idle["pull"], Value::Null);

    for bad in ["gpt-oss:120b-cloud", "kimi:cloud", "", "a b"] {
        let (status, _) = daemon
            .call(Method::POST, "/setup/ollama/pull", Some(json!({"model": bad})))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert!(ollama.pulls.lock().expect("lock").is_empty());

    let (status, _) = daemon
        .call(
            Method::POST,
            "/setup/ollama/pull",
            Some(json!({"model": "qwen2.5:14b"})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let mut last = Value::Null;
    for _ in 0..100 {
        last = daemon.ok(Method::GET, "/setup/ollama/pull", None).await;
        if last["pull"]["state"] != "running" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(last["pull"]["state"], "done", "{last}");
    assert_eq!(last["pull"]["completed_bytes"], 100);
    assert_eq!(
        *ollama.pulls.lock().expect("lock"),
        [json!({"model": "qwen2.5:14b", "stream": true})]
    );
}

#[tokio::test]
async fn simplefin_claim_stores_the_access_url_and_never_returns_it() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    let claim_url = "https://bridge.example/simplefin/claim/one-time";
    let token = Base64::encode_string(claim_url.as_bytes());

    for (bad, code) in [
        (json!({"setup_token": "not base64 !!"}), 400),
        (
            json!({"setup_token": Base64::encode_string(b"http://bridge.example/claim")}),
            400,
        ),
        (json!({"setup_token": token, "slug": "../x"}), 400),
        (json!({"setup_token": token, "access_url": "x"}), 422),
    ] {
        let (status, _) = daemon
            .call(Method::POST, "/connectors/simplefin/claim", Some(bad.clone()))
            .await;
        assert_eq!(status.as_u16(), code, "{bad}");
    }
    assert!(daemon.claimer.claimed.lock().expect("lock").is_empty());

    let (status, text) = daemon
        .call(
            Method::POST,
            "/connectors/simplefin/claim",
            Some(json!({"setup_token": token, "slug": "bank"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    assert!(!text.contains("SECRET-PASSWORD-9e") && !text.contains("bridge.example"), "{text}");
    assert_eq!(
        *daemon.claimer.claimed.lock().expect("lock"),
        [claim_url.to_owned()]
    );
    let stored = daemon
        .store
        .get_secret(&simplefin_vault_key("bank"))
        .await
        .expect("vault")
        .expect("stored");
    assert_eq!(&stored[..], ACCESS_URL.as_bytes());
    let audit = daemon.audit().await;
    assert!(audit.contains("simplefin_claim"));
    assert!(!audit.contains("SECRET-PASSWORD-9e") && !audit.contains("one-time"));
    // Nothing else hands it out either.
    for path in ["/setup/status", "/connectors/status", "/audit"] {
        let (_, text) = daemon.call(Method::GET, path, None).await;
        assert!(!text.contains("SECRET-PASSWORD-9e"), "{path}");
    }
}

#[tokio::test]
async fn a_refused_simplefin_claim_stores_nothing() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, true).await;
    let token = Base64::encode_string(b"https://bridge.example/claim/used");
    let (status, text) = daemon
        .call(
            Method::POST,
            "/connectors/simplefin/claim",
            Some(json!({"setup_token": token})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(!text.contains("bridge.example"), "{text}");
    let keys = daemon.store.list_secret_keys().await.expect("keys");
    assert!(!keys.iter().any(|key| key.contains("simplefin")), "{keys:?}");
}

/// B1 (Claude): finishing the wizard without touching the privacy step keeps a saved strict or
/// custom policy, and choosing a preset keeps the cloud budget.
#[tokio::test]
async fn the_wizard_never_loosens_the_policy_in_force() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    let strict = PrivacyPolicy {
        monthly_cloud_budget_usd: 3.5,
        ..PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal)
    };
    daemon
        .ok(
            Method::PUT,
            "/privacy/policy",
            Some(serde_json::to_value(&strict).expect("json")),
        )
        .await;
    let status = daemon.ok(Method::GET, "/setup/status", None).await;
    assert_eq!(status["active_preset"], "strict_local");

    // What the wizard sends when the user only clicks through.
    daemon
        .ok(
            Method::POST,
            "/setup/complete",
            Some(json!({"cloud_cli_profiles": [], "audio_stt_base_url": "", "audio_tts_base_url": ""})),
        )
        .await;
    assert_eq!(daemon.router.policy().await, strict);

    // A preset the user picks replaces the domains, never the budget.
    daemon
        .ok(
            Method::PUT,
            "/setup/settings",
            Some(json!({"privacy_preset": "balanced_ask"})),
        )
        .await;
    let policy = daemon.router.policy().await;
    assert!(policy.matches_preset(PrivacyPreset::BalancedAsk));
    assert!((policy.monthly_cloud_budget_usd - 3.5).abs() < f64::EPSILON);

    let mut custom = policy;
    custom.background_allow_cloud = true;
    daemon
        .ok(
            Method::PUT,
            "/privacy/policy",
            Some(serde_json::to_value(&custom).expect("json")),
        )
        .await;
    let status = daemon.ok(Method::GET, "/setup/status", None).await;
    assert_eq!(status["active_preset"], "custom");
}

/// A slug in use is refused before the one-time Setup Token is spent.
#[tokio::test]
async fn a_simplefin_claim_for_a_taken_slug_keeps_the_token_unused() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    let token = Base64::encode_string(b"https://bridge.example/claim/once");
    let status = daemon.ok(Method::GET, "/setup/status", None).await;
    assert_eq!(status["simplefin_connected"], false);

    let (status, text) = daemon
        .call(
            Method::POST,
            "/connectors/simplefin/claim",
            Some(json!({"setup_token": token, "slug": "from-config", "replace": true})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    daemon
        .ok(
            Method::POST,
            "/connectors/simplefin/claim",
            Some(json!({"setup_token": token, "slug": "bank"})),
        )
        .await;
    let status = daemon.ok(Method::GET, "/setup/status", None).await;
    assert_eq!(status["simplefin_connected"], true);

    let (status, _) = daemon
        .call(
            Method::POST,
            "/connectors/simplefin/claim",
            Some(json!({"setup_token": token, "slug": "bank"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(daemon.claimer.claimed.lock().expect("lock").len(), 1);

    // Explicit replace: true overwrites a vault-stored connection (never a config.toml one).
    daemon
        .ok(
            Method::POST,
            "/connectors/simplefin/claim",
            Some(json!({"setup_token": token, "slug": "bank", "replace": true})),
        )
        .await;
    assert_eq!(daemon.claimer.claimed.lock().expect("lock").len(), 2);
}

const APP_PASSWORD: &str = "abcd efgh SECRET13A mnop";
const ICS_URL: &str =
    "https://calendar.google.com/calendar/ical/me%40gmail.com/private-T0K3N13A/basic.ics";

fn connector_domains(daemon: &Daemon) -> Vec<DomainTag> {
    daemon
        .router
        .os_topology()
        .connector_domains
        .into_iter()
        .collect()
}

/// Issue #13a: a Gmail mailbox and a Google `.ics` feed are tested, stored encrypted, polled at
/// once (Zone 1 knows at once) and removed again, without the password or the feed URL ever
/// leaving through a response, the status listing or the audit log.
#[tokio::test]
async fn vault_connectors_are_tested_stored_listed_and_removed_live() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    assert!(connector_domains(&daemon).is_empty());

    let (status, text) = daemon
        .call(
            Method::POST,
            "/connectors/imap",
            Some(json!({"preset": "gmail", "username": "me@gmail.com", "password": APP_PASSWORD})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let added: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(added["slug"], "gmail");
    assert_eq!(added["applies"], "now");
    assert_eq!(
        *daemon.tester.tested.lock().expect("lock"),
        ["imap imap.gmail.com:993".to_owned()]
    );
    assert_eq!(connector_domains(&daemon), [DomainTag::Email]);
    let stored = daemon
        .store
        .get_secret(&connector_vault_key(ConnectorKind::Imap, "gmail"))
        .await
        .expect("vault")
        .expect("stored");
    let stored: Value = serde_json::from_slice(&stored).expect("json");
    // The grouped App Password is stored without its spaces.
    assert_eq!(stored["password"], "abcdefghSECRET13Amnop");
    assert_eq!(stored["host"], "imap.gmail.com");
    assert_eq!(stored["tls"], "implicit");

    let (status, text) = daemon
        .call(
            Method::POST,
            "/connectors/caldav",
            Some(json!({"preset": "google_ics", "url": ICS_URL})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let mut domains = connector_domains(&daemon);
    domains.sort_by_key(|domain| domain.as_str());
    assert_eq!(domains, [DomainTag::Calendar, DomainTag::Email]);

    let listing = daemon.ok(Method::GET, "/connectors/status", None).await;
    let configured = listing["configured"].as_array().expect("configured");
    let find = |slug: &str| {
        configured
            .iter()
            .find(|c| c["slug"] == slug)
            .cloned()
            .unwrap_or(Value::Null)
    };
    assert_eq!(find("gmail")["origin"], "vault");
    assert_eq!(find("gmail")["preset"], "gmail");
    assert_eq!(find("gmail")["running"], true);
    assert_eq!(find("google-calendar")["kind"], "caldav");
    assert_eq!(find("from-config")["origin"], "config");

    for path in ["/connectors/status", "/setup/status", "/audit"] {
        let (_, text) = daemon.call(Method::GET, path, None).await;
        for secret in ["SECRET13A", "T0K3N13A", "me@gmail.com", "me%40gmail.com"] {
            assert!(!text.contains(secret), "{path} leaks {secret}: {text}");
        }
    }
    let audit = daemon.audit().await;
    assert!(audit.contains("connector_vault"), "{audit}");
    for secret in ["SECRET13A", "T0K3N13A", "me@gmail.com", "calendar.google.com"] {
        assert!(!audit.contains(secret), "audit leaks {secret}");
    }

    // Disconnecting stops the poller, wipes the vault entry and updates Zone 1 at once.
    let removed = daemon
        .ok(Method::DELETE, "/connectors/imap/gmail", None)
        .await;
    assert_eq!(removed["deleted"], true);
    assert_eq!(connector_domains(&daemon), [DomainTag::Calendar]);
    assert!(daemon
        .store
        .get_secret(&connector_vault_key(ConnectorKind::Imap, "gmail"))
        .await
        .expect("vault")
        .is_none());
    let (status, _) = daemon
        .call(Method::DELETE, "/connectors/imap/gmail", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    daemon
        .ok(Method::DELETE, "/connectors/caldav/google-calendar", None)
        .await;
    assert!(connector_domains(&daemon).is_empty());
    let (status, _) = daemon
        .call(Method::DELETE, "/connectors/jmap/whatever", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Issue #13a (SSRF): a vault connector can never point this machine at itself, its network or a
/// cloud metadata address, nor at plain `http://`. Refused before any connection test, and the
/// refusal never echoes the URL or the password. Fails without the public-only checks.
#[tokio::test]
async fn vault_connectors_refuse_private_hosts_before_connecting() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    for host in [
        "127.0.0.1",
        "localhost",
        "[::1]",
        "10.0.0.7",
        "192.168.1.1",
        "172.16.0.9",
        "169.254.169.254",
        "100.64.1.1",
        "imap.localhost",
    ] {
        let (status, text) = daemon
            .call(
                Method::POST,
                "/connectors/imap",
                Some(json!({
                    "preset": "custom",
                    "host": host,
                    "port": 993,
                    "username": "me@example.com",
                    "password": "SECRET13A",
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{host}: {text}");
        assert!(!text.contains("SECRET13A"), "{text}");
    }
    for url in [
        "http://calendar.example.com/private-T0K3N13A/basic.ics",
        "https://127.0.0.1/private-T0K3N13A/basic.ics",
        "https://localhost:8443/private-T0K3N13A/basic.ics",
        "https://169.254.169.254/latest/meta-data/T0K3N13A",
        "https://10.1.1.1/private-T0K3N13A.ics",
        "https://[fd12::1]/private-T0K3N13A.ics",
        "webcal://192.168.0.2/private-T0K3N13A.ics",
        "file:///etc/passwd?T0K3N13A",
    ] {
        let (status, text) = daemon
            .call(
                Method::POST,
                "/connectors/caldav",
                Some(json!({"preset": "custom", "url": url})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url}: {text}");
        assert!(!text.contains("T0K3N13A"), "{text}");
    }
    // A body that fails to parse never echoes what it holds, either.
    let (status, text) = daemon
        .call(
            Method::POST,
            "/connectors/imap",
            Some(json!({"preset": "SECRET13A", "username": "u", "password": "p"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!text.contains("SECRET13A"), "{text}");
    assert_eq!(daemon.tester.count(), 0, "nothing may be connected to");
    assert!(connector_domains(&daemon).is_empty());
    let keys = daemon.store.list_secret_keys().await.expect("keys");
    assert!(!keys.iter().any(|key| key.starts_with("connector:")), "{keys:?}");
}

/// Issue #13a: a connector that fails its test is not stored or started, and the error names no
/// host, URL or secret.
#[tokio::test]
async fn a_failed_connection_test_stores_nothing() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    *daemon.tester.fail.lock().expect("lock") = Some(ConnectorTestError::Unauthorized);
    let (status, text) = daemon
        .call(
            Method::POST,
            "/connectors/imap",
            Some(json!({"preset": "icloud", "username": "me@icloud.com", "password": "SECRET13A"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(text.contains("connector_test_failed"), "{text}");
    for secret in ["SECRET13A", "me@icloud.com", "imap.mail.me.com"] {
        assert!(!text.contains(secret), "{text}");
    }
    let (status, text) = daemon
        .call(
            Method::POST,
            "/connectors/caldav",
            Some(json!({"preset": "google_ics", "url": ICS_URL})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(!text.contains("T0K3N13A") && !text.contains("calendar.google.com"), "{text}");
    let keys = daemon.store.list_secret_keys().await.expect("keys");
    assert!(!keys.iter().any(|key| key.starts_with("connector:")), "{keys:?}");
    assert!(connector_domains(&daemon).is_empty());
    let audit = daemon.audit().await;
    assert!(audit.contains("test_failed") && !audit.contains("SECRET13A"));
}

/// Review SF3b (#13a): a `replace: true` whose connection test fails leaves the working mailbox
/// alone: the same vault bytes, still polling, still in Zone 1's connector domains.
#[tokio::test]
async fn a_failed_replacement_keeps_the_working_connector() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    let (status, text) = daemon
        .call(
            Method::POST,
            "/connectors/imap",
            Some(json!({"preset": "gmail", "username": "me@gmail.com", "password": APP_PASSWORD})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let key = connector_vault_key(ConnectorKind::Imap, "gmail");
    let before = daemon
        .store
        .get_secret(&key)
        .await
        .expect("vault")
        .expect("stored")
        .to_vec();

    *daemon.tester.fail.lock().expect("lock") = Some(ConnectorTestError::Unauthorized);
    let (status, text) = daemon
        .call(
            Method::POST,
            "/connectors/imap",
            Some(json!({
                "preset": "gmail",
                "username": "other@gmail.com",
                "password": "WRONGPASS13A",
                "replace": true,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{text}");
    assert!(!text.contains("WRONGPASS13A") && !text.contains("other@gmail.com"), "{text}");
    assert_eq!(daemon.tester.count(), 2, "the replacement was tested");

    let after = daemon
        .store
        .get_secret(&key)
        .await
        .expect("vault")
        .expect("still stored")
        .to_vec();
    assert_eq!(after, before, "the vault row is unchanged");
    assert_eq!(connector_domains(&daemon), [DomainTag::Email]);
    let listing = daemon.ok(Method::GET, "/connectors/status", None).await;
    let gmail = listing["configured"]
        .as_array()
        .expect("configured")
        .iter()
        .find(|c| c["slug"] == "gmail")
        .cloned()
        .expect("listed");
    assert_eq!(gmail["running"], true, "{listing}");
}

/// Issue #13a: a slug `config.toml` uses can be neither added, replaced nor deleted from the web
/// app (`409`), and slugs are unique across kinds; replacing needs `replace: true`.
#[tokio::test]
async fn config_pinned_and_taken_slugs_are_refused() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    let gmail = |slug: &str, replace: bool| {
        json!({"preset": "gmail", "username": "me@gmail.com", "password": "pw", "slug": slug, "replace": replace})
    };
    for replace in [false, true] {
        let (status, text) = daemon
            .call(Method::POST, "/connectors/imap", Some(gmail("from-config", replace)))
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{text}");
        assert!(text.contains("managed_by_config"), "{text}");
        let (status, _) = daemon
            .call(
                Method::POST,
                "/connectors/caldav",
                Some(json!({"preset": "custom", "url": ICS_URL, "slug": "from-config", "replace": replace})),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
    for kind in ["imap", "caldav", "simplefin"] {
        let (status, text) = daemon
            .call(Method::DELETE, &format!("/connectors/{kind}/from-config"), None)
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{kind}: {text}");
    }
    assert_eq!(daemon.tester.count(), 0);

    daemon
        .ok(Method::POST, "/connectors/imap", Some(gmail("home", false)))
        .await;
    let (status, _) = daemon
        .call(Method::POST, "/connectors/imap", Some(gmail("home", false)))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Sync cursors are keyed by slug alone: another kind may not reuse it.
    let (status, _) = daemon
        .call(
            Method::POST,
            "/connectors/caldav",
            Some(json!({"preset": "custom", "url": ICS_URL, "slug": "home", "replace": true})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let token = Base64::encode_string(b"https://bridge.example/claim/home");
    let (status, _) = daemon
        .call(
            Method::POST,
            "/connectors/simplefin/claim",
            Some(json!({"setup_token": token, "slug": "home", "replace": true})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(daemon.claimer.claimed.lock().expect("lock").is_empty());
    let replaced = daemon
        .ok(Method::POST, "/connectors/imap", Some(gmail("home", true)))
        .await;
    assert_eq!(replaced["stored"], true);
    assert!(daemon.audit().await.contains("replaced"));
}

/// Issue #13a: a claimed SimpleFIN source is polled at once (Zone 1 knows `finance` without a
/// restart) and can be disconnected from the web app.
#[tokio::test]
async fn a_simplefin_claim_starts_polling_without_a_restart() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    let token = Base64::encode_string(b"https://bridge.example/claim/live");
    let claimed = daemon
        .ok(
            Method::POST,
            "/connectors/simplefin/claim",
            Some(json!({"setup_token": token, "slug": "bank"})),
        )
        .await;
    assert_eq!(claimed["applies"], "now");
    assert_eq!(connector_domains(&daemon), [DomainTag::Finance]);
    daemon
        .ok(Method::DELETE, "/connectors/simplefin/bank", None)
        .await;
    assert!(connector_domains(&daemon).is_empty());
    assert!(daemon
        .store
        .get_secret(&simplefin_vault_key("bank"))
        .await
        .expect("vault")
        .is_none());
}

/// Issue #12b: `paid-api` names the paid fallback. A CLI profile may not take it, in any case,
/// or the daemon could not install its failover chain on the next start.
#[tokio::test]
async fn a_cli_profile_cannot_take_the_reserved_paid_label() {
    let ollama = MockOllama::spawn(tags()).await;
    let daemon = Daemon::start(ManagedByConfig::default(), &ollama, false).await;
    let models_before = daemon.router.cloud_models();
    for label in ["paid-api", "PAID-API", "Paid-Api"] {
        for path in ["/setup/settings", "/setup/complete"] {
            let method = if path == "/setup/settings" {
                Method::PUT
            } else {
                Method::POST
            };
            let (status, text) = daemon
                .call(
                    method,
                    path,
                    Some(json!({
                        "cloud_cli_profiles": [{"provider": "claude", "label": label}],
                        "privacy_preset": "strict_local",
                    })),
                )
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{label} {path}: {text}");
            assert!(text.contains("reserved"), "{text}");
        }
    }
    // Nothing was saved or applied: no settings, no policy, no dispatcher.
    assert!(daemon
        .store
        .get_secret(VAULT_SETTINGS_KEY)
        .await
        .expect("vault")
        .is_none());
    assert_eq!(daemon.router.policy().await, PrivacyPolicy::default());
    assert_eq!(daemon.router.cloud_models(), models_before);
}

/// `speaches` on a loopback port: speech-to-text and text-to-speech models.
async fn mock_speaches() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let app = Router::new().route("/health", get(|| async { "OK" })).route(
        "/v1/models",
        get(|| async {
            Json(json!({"object": "list", "data": [
                {"id": "Systran/faster-whisper-small"},
                {"id": "speaches-ai/Kokoro-82M-v1.0-ONNX"}
            ]}))
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

fn speaches_candidates(url: &str) -> VoiceCandidates {
    VoiceCandidates {
        stt: vec![VoiceCandidate::new(url, "speaches")],
        tts: vec![VoiceCandidate::new(url, "speaches")],
    }
}

impl Daemon {
    /// Whether text-to-speech is in use: without it `/audio/tts` answers `tts_unavailable`.
    async fn tts_in_use(&self) -> bool {
        let (_, text) = self
            .call(Method::POST, "/audio/tts", Some(json!({"text": "hi"})))
            .await;
        !text.contains("tts_unavailable")
    }

    async fn stt_in_use(&self) -> bool {
        let status = self.ok(Method::GET, "/setup/status", None).await;
        status["effective"]["audio_stt"] == true
    }
}

#[tokio::test]
async fn discovery_adopts_a_speech_server_started_later_until_turned_off() {
    let url = mock_speaches().await;
    let daemon = Daemon::start_voice(
        ManagedByConfig::default(),
        VoiceHarness {
            candidates: speaches_candidates(&url),
            factory: true,
            ..VoiceHarness::default()
        },
    )
    .await;
    assert!(!daemon.stt_in_use().await);
    assert!(!daemon.tts_in_use().await);

    let found = daemon.ok(Method::GET, "/setup/discovery", None).await;
    let voice = &found["voice"];
    assert_eq!(voice["stt_available"], true);
    assert_eq!(voice["stt_endpoint"], url.as_str());
    assert_eq!(voice["stt_source"], "auto_detected");
    assert_eq!(voice["stt_server"], "speaches");
    assert_eq!(voice["tts_source"], "auto_detected");
    assert!(daemon.stt_in_use().await, "speech-to-text not adopted");
    assert!(daemon.tts_in_use().await, "text-to-speech not adopted");

    // Turned off in the web app: discovery must not take it back into use.
    daemon
        .ok(
            Method::PUT,
            "/setup/settings",
            Some(json!({"audio_stt_base_url": "", "audio_tts_base_url": ""})),
        )
        .await;
    assert!(!daemon.stt_in_use().await);
    assert!(!daemon.tts_in_use().await);
    let found = daemon.ok(Method::GET, "/setup/discovery", None).await;
    let voice = &found["voice"];
    assert_eq!(voice["stt_available"], false, "{voice}");
    assert_eq!(voice["stt_source"], "none");
    assert_eq!(voice["tts_available"], false, "{voice}");
    assert!(!daemon.stt_in_use().await, "turned-off speech-to-text re-adopted");
    assert!(!daemon.tts_in_use().await, "turned-off text-to-speech re-adopted");
}

#[tokio::test]
async fn speech_to_text_from_the_config_file_is_never_replaced_by_discovery() {
    let url = mock_speaches().await;
    let configured = "http://127.0.0.1:9";
    let managed = ManagedByConfig {
        audio: true,
        ..ManagedByConfig::default()
    };
    let daemon = Daemon::start_voice(
        managed,
        VoiceHarness {
            candidates: speaches_candidates(&url),
            factory: true,
            initial: ActiveVoice {
                stt: Some(VoiceEndpoint {
                    base_url: configured.to_owned(),
                    source: VoiceSource::Config,
                    server: None,
                }),
                ..ActiveVoice::default()
            },
            running_stt: Some(configured.to_owned()),
        },
    )
    .await;
    for _ in 0..2 {
        let found = daemon.ok(Method::GET, "/setup/discovery", None).await;
        let voice = &found["voice"];
        assert_eq!(voice["stt_source"], "config", "{voice}");
        assert_eq!(voice["stt_endpoint"], configured, "{voice}");
        assert_eq!(voice["stt_server"], Value::Null);
    }
    assert!(daemon.stt_in_use().await);
}
