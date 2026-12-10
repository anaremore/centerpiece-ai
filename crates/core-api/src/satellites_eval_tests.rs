//! Automated End-to-End Voice Satellite Scenario Eval Harness.
//!
//! Runs realistic spoken voice commands through the real production pipeline:
//! `StateBrain` (reflex -> `chat_local_stream` on local Ollama `qwen3:8b` -> `SatelliteChunker` ->
//! real Kokoro TTS -> 16 kHz PCM -> **round-trip back through real Parakeet STT** to verify what
//! the user actually hears!), plus exact mock side-effect assertions (Hue, Spotify, Weather,
//! Tasks/Calendar) and stage latency telemetry.
//!
//! Run manually with:
//! ```powershell
//! cargo test -p core-api satellites_eval_tests -- --ignored --nocapture
//! ```

use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use core_audio::{
    AudioPipelineConfig, LocalHttpAsrConfig, LocalHttpAsrEngine, LocalHttpTtsConfig,
    LocalHttpTtsEngine,
};
use core_connectors::spotify::fake::{connect_account, FakeSpotifyWeb, NoTokenEndpoint};
use core_router::{LocalBackendKind, LocalProviderConfig, ModelRouter, RouterConfig};
use core_satellites::audio::pcm16_16k_wav;
use core_store::{SecretVaultStore, SqliteStore, StoreKey, TaskStore};
use core_types::{
    DomainPolicy, DomainTag, PrivacyPolicy, TemperatureUnit, WeatherLocation,
};
use serde_json::json;
use tokio::sync::mpsc;

use crate::audio::{AudioMemoService, TtsService};
use crate::satellites::{SatelliteBrain, SatelliteChunker, SatelliteContext, StateBrain, MAX_SPOKEN_CHARS};
use crate::setup::{VaultSettings, VAULT_SETTINGS_KEY};
use crate::weather::WeatherNet;
use crate::{AccessPolicy, AppState, DeviceService, PairingConfig};

struct VoiceSidecar {
    child: Child,
    base_url: String,
}

impl VoiceSidecar {
    fn spawn() -> Option<Self> {
        let exe = PathBuf::from(r"Z:\projects\centerpiece-ai\dist\desktop\centerpieced.exe");
        let local_app = std::env::var("LOCALAPPDATA").ok()?;
        let voice_dir = PathBuf::from(local_app).join("centerpiece").join("voice");
        if !exe.exists() || !voice_dir.exists() {
            return None;
        }
        let mut child = Command::new(&exe)
            .args([
                "voice-serve",
                "--voice-dir",
                voice_dir.to_str()?,
                "--bind",
                "127.0.0.1:0",
                "--stop-on-stdin-close",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let stdout = child.stdout.take()?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let base_url = line.trim().strip_prefix("READY ")?.trim().to_owned();
        Some(Self { child, base_url })
    }
}

impl Drop for VoiceSidecar {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct MockHoustonWeather;

#[async_trait::async_trait]
impl WeatherNet for MockHoustonWeather {
    async fn get_json(&self, _url: &url::Url) -> Result<serde_json::Value, crate::web_images::WebImageError> {
        Ok(json!({
            "current": {
                "temperature_2m": 54.0,
                "apparent_temperature": 52.0,
                "weather_code": 3
            },
            "daily": {
                "time": ["2026-12-09", "2026-12-10"],
                "weather_code": [3, 45],
                "temperature_2m_max": [57.0, 59.0],
                "temperature_2m_min": [48.0, 43.0]
            }
        }))
    }
}

fn eval_policy() -> PrivacyPolicy {
    let mut p = PrivacyPolicy::default();
    p.set_policy(DomainTag::Audio, DomainPolicy::LocalOnly);
    p.set_policy(DomainTag::Media, DomainPolicy::CloudAllowed);
    p.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    p.set_policy(DomainTag::SmartHome, DomainPolicy::AskBeforeCloud);
    p.set_policy(DomainTag::Tasks, DomainPolicy::AskBeforeCloud);
    p.set_policy(DomainTag::Calendar, DomainPolicy::AskBeforeCloud);
    p
}

struct ScenarioResult {
    name: &'static str,
    input: &'static str,
    lane: &'static str,
    intent_ms: u128,
    tts1_ms: u128,
    spoken_text: String,
    heard_back: String,
    passed: bool,
    detail: String,
}

async fn run_one(
    brain: &StateBrain,
    sat: &SatelliteContext,
    name: &'static str,
    input: &'static str,
    roundtrip_tts: bool,
) -> (ScenarioResult, String) {
    let t0 = Instant::now();
    let (lane, chunks): (&'static str, Vec<String>) = if let Some(reply) = brain.reflex(input, sat).await {
        ("reflex", vec![reply])
    } else {
        let (tx, mut rx) = mpsc::channel::<String>(32);
        let input_owned = input.to_owned();
        let sat_owned = sat.clone();
        let mut chunker = SatelliteChunker::new(MAX_SPOKEN_CHARS);
        let mut out = Vec::new();
        let chat_fut = brain.chat_local_stream(&input_owned, &sat_owned, tx);
        let collect_fut = async {
            while let Some(delta) = rx.recv().await {
                for c in chunker.push(&delta) {
                    out.push(c.to_string());
                }
            }
            for c in chunker.finish() {
                out.push(c.to_string());
            }
        };
        let (chat_res, ()) = tokio::join!(chat_fut, collect_fut);
        match chat_res {
            Ok(()) => ("chat_local", out),
            Err(err) => ("chat_err", vec![format!("<ERR:{}>", err.code())]),
        }
    };
    let intent_ms = t0.elapsed().as_millis();
    let spoken_text = chunks.join(" ");

    let (tts1_ms, heard_back) = if roundtrip_tts && !chunks.is_empty() && !spoken_text.starts_with("<ERR:") {
        let t_tts = Instant::now();
        let mut full_pcm = Vec::new();
        let mut first_ms = 0u128;
        for (idx, chunk) in chunks.iter().take(2).enumerate() {
            if let Ok(pcm) = brain.synthesize_pcm(chunk, lane == "reflex").await {
                if idx == 0 {
                    first_ms = t_tts.elapsed().as_millis();
                }
                full_pcm.extend_from_slice(&pcm);
            }
        }
        let heard = if !full_pcm.is_empty() {
            let wav = pcm16_16k_wav(&full_pcm);
            brain
                .transcribe(wav)
                .await
                .map(|s| s.trim().to_owned())
                .unwrap_or_else(|e| format!("<STT_ERR:{}>", e.code()))
        } else {
            String::new()
        };
        (first_ms, heard)
    } else {
        (0, String::new())
    };

    let res = ScenarioResult {
        name,
        input,
        lane,
        intent_ms,
        tts1_ms,
        spoken_text: spoken_text.clone(),
        heard_back,
        passed: true,
        detail: String::new(),
    };
    (res, spoken_text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Ollama qwen3:8b and installed voice models in %LOCALAPPDATA%\\centerpiece\\voice"]
async fn satellite_e2e_scenario_eval() {
    let sidecar = VoiceSidecar::spawn().expect("voice-serve sidecar must start");
    // Give Kokoro background warmup a brief moment.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([7; 32])).expect("store"));
    let router_cfg = RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::Ollama,
            base_url: "http://127.0.0.1:11434".to_owned(),
            model: "qwen3:8b".to_owned(),
            ollama_num_ctx: 12_288,
            ..LocalProviderConfig::default()
        },
        ..RouterConfig::default()
    };
    let router = ModelRouter::new(
        router_cfg,
        eval_policy(),
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )
    .expect("router");
    let pairing = PairingConfig {
        app_url: "http://127.0.0.1:8420".to_owned(),
        relay_url: None,
    };
    let devices = DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
    let access = AccessPolicy::new("0123456789abcdef0123456789abcdef", "127.0.0.1:8420".parse().unwrap()).unwrap();

    let web = FakeSpotifyWeb::new();
    web.on("PUT", "/v1/me/player/pause", 204, "");
    web.on("POST", "/v1/me/player/next", 204, "");
    web.on("PUT", "/v1/me/player/volume", 204, "");
    web.on("PUT", "/v1/me/player/play", 204, "");
    web.on(
        "GET",
        "/v1/me/player/devices",
        200,
        &json!({
            "devices": [
                {"id": "devOffice1", "is_active": false, "is_restricted": false, "name": "Office Speaker", "type": "Speaker", "volume_percent": 70},
                {"id": "devEcho2", "is_active": true, "is_restricted": false, "name": "austin's Echo", "type": "Speaker", "volume_percent": 31}
            ]
        })
        .to_string(),
    );
    web.on(
        "GET",
        "/v1/search",
        200,
        &json!({
            "tracks": {
                "items": [{
                    "id": "trk1",
                    "name": "Paint It Black",
                    "uri": "spotify:track:trk1",
                    "artists": [{"name": "The Rolling Stones"}],
                    "album": {"name": "Aftermath"}
                }]
            },
            "playlists": {
                "items": [{
                    "id": "pl1",
                    "name": "Chill Vibes",
                    "uri": "spotify:playlist:pl1",
                    "owner": {"display_name": "Austin"}
                }]
            }
        })
        .to_string(),
    );

    let state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access)
        .with_spotify_transports(Arc::new(NoTokenEndpoint), Arc::clone(&web) as _)
        .with_weather_net(Arc::new(MockHoustonWeather));

    // Wire live Parakeet STT + Kokoro TTS
    let asr_cfg = LocalHttpAsrConfig::new(&sidecar.base_url, "parakeet-tdt-0.6b-v3");
    let asr_engine = Arc::new(LocalHttpAsrEngine::new(&asr_cfg).expect("asr"));
    let audio_svc = AudioMemoService::new(
        AudioPipelineConfig::default(),
        core_audio::EnergyVad::default(),
        asr_engine,
        Arc::clone(&store) as _,
        None,
    )
    .expect("audio service");
    state.set_audio_service(Some(audio_svc));
    let tts_cfg = LocalHttpTtsConfig::new(&sidecar.base_url);
    let tts_engine = LocalHttpTtsEngine::new(&tts_cfg).expect("tts");
    state.set_tts_service(Some(TtsService::new(tts_engine)));

    // Configure Houston weather + Spotify + personal/calendar tools
    let settings = VaultSettings {
        weather_location: Some(WeatherLocation {
            label: "Houston, Texas, United States".to_owned(),
            latitude: 29.7633,
            longitude: -95.3633,
            units: TemperatureUnit::Fahrenheit,
        }),
        ..VaultSettings::default()
    };
    store
        .put_secret(VAULT_SETTINGS_KEY, &serde_json::to_vec(&settings).unwrap())
        .await
        .expect("save weather");
    connect_account(state.spotify().provider(), "spotify").await;
    crate::spotify_tools::sync_spotify_tools(&state).await;
    let _ = crate::weather::start_weather_tools(&state).await;
    crate::os_tools::start_personal_tools(&state).await;

    let brain = StateBrain::new(state.clone());
    let sat = SatelliteContext {
        id: "centerpiece-office".into(),
        name: "Office".into(),
        room: Some("Office".into()),
        host_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 197)),
        spotify_device_id: None,
        spotify_bridge_enabled: true,
        vault_access: core_satellites::SatelliteVaultAccess::Personal,
    };

    let mut results = Vec::new();

    // 1. Time (round-trip audio verifies hour is NOT dropped!)
    let (mut r, _) = run_one(&brain, &sat, "time_now", "What time is it?", true).await;
    let has_hour_digit_or_word = r.heard_back.chars().any(|c| c.is_ascii_digit())
        || ["one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"]
            .iter()
            .any(|w| r.heard_back.to_lowercase().contains(w));
    r.passed = r.lane == "reflex" && has_hour_digit_or_word && r.heard_back.to_lowercase().contains("m");
    if !r.passed {
        r.detail = format!("expected full spoken time, heard={:?}", r.heard_back);
    }
    results.push(r);

    // 2. Date (round-trip audio)
    let (mut r, _) = run_one(&brain, &sat, "date_today", "What's today's date?", true).await;
    r.passed = r.lane == "reflex" && r.heard_back.to_lowercase().contains("today is");
    if !r.passed {
        r.detail = format!("heard={:?}", r.heard_back);
    }
    results.push(r);

    // 3. Weather (round-trip audio verifies temperature is spoken and NOT "I don't have access")
    let (mut r, txt) = run_one(&brain, &sat, "weather_home", "What's the weather?", true).await;
    let low = txt.to_lowercase();
    let heard_low = r.heard_back.to_lowercase();
    r.passed = (low.contains("54") || low.contains("57") || low.contains("48"))
        && !low.contains("don't have access")
        && (heard_low.contains("54") || heard_low.contains("57") || heard_low.contains("fifty"));
    if !r.passed {
        r.detail = format!("spoken={txt:?} heard={:?}", r.heard_back);
    }
    results.push(r);

    // 4. Spotify play artist (verifies real HTTP write + Office Speaker target!)
    let before_writes = web.writes().len();
    let (mut r, txt) = run_one(&brain, &sat, "spotify_play_artist", "Play the Rolling Stones on Spotify.", true).await;
    let new_writes = web.writes().len() - before_writes;
    let targeted_office = web.writes().last().is_some_and(|w| {
        w.path.contains("devOffice1")
            || w.body.as_ref().is_some_and(|b| b.to_string().contains("devOffice1"))
    });
    r.passed = r.lane == "reflex" && new_writes > 0 && txt.contains("Paint It Black") && targeted_office;
    if !r.passed {
        r.detail = format!("writes={new_writes} targeted_office={targeted_office} spoken={txt:?}");
    }
    results.push(r);

    // 5. Spotify play on explicit speaker
    let before_writes = web.writes().len();
    let (mut r, txt) = run_one(&brain, &sat, "spotify_play_speaker", "Play The Rolling Stones on Office Speaker", false).await;
    let new_writes = web.writes().len() - before_writes;
    r.passed = r.lane == "reflex" && new_writes > 0 && txt.contains("Office Speaker");
    if !r.passed {
        r.detail = format!("writes={new_writes} spoken={txt:?}");
    }
    results.push(r);

    // 6. Spotify pause (1st call + 2nd call cached 0 ms!)
    let (mut r1, _) = run_one(&brain, &sat, "spotify_pause_1", "Pause", true).await;
    r1.passed = r1.lane == "reflex" && r1.spoken_text == "Paused.";
    results.push(r1);
    let (mut r2, _) = run_one(&brain, &sat, "spotify_pause_cached", "Pause", true).await;
    r2.passed = r2.lane == "reflex" && r2.tts1_ms < 50;
    if !r2.passed {
        r2.detail = format!("expected <50ms cache hit, got {}ms", r2.tts1_ms);
    }
    results.push(r2);

    // 7. Spotify negative control ("Play chess" must NOT call Spotify)
    let before_writes = web.writes().len();
    let (mut r, _) = run_one(&brain, &sat, "spotify_neg_chess", "Play chess", false).await;
    r.passed = r.lane == "chat_local" && web.writes().len() == before_writes;
    results.push(r);

    // 8. Non-reflex action probes (EXPOSURE: checks if tasks/calendar/timers work or hallucinate!)
    let (mut r, txt) = run_one(&brain, &sat, "probe_add_task", "Add milk to my tasks.", false).await;
    let task_count = store
        .list_tasks(&core_store::TaskFilter::default())
        .await
        .map(|t| t.len())
        .unwrap_or(0);
    r.passed = task_count > 0;
    if !r.passed {
        r.detail = format!("GAP: 0 tasks created in DB (LLM said: {txt:?})");
    }
    results.push(r);

    let (mut r, txt) = run_one(&brain, &sat, "probe_timer", "Set a timer for 5 minutes.", false).await;
    r.passed = false;
    r.detail = format!("GAP: no timer engine yet (LLM said: {txt:?})");
    results.push(r);

    // 9. Multi-sentence temperature/numbers round-trip
    let (mut r, txt) = run_one(&brain, &sat, "llm_coffee_tip", "Give me a 2-sentence tip for pour-over coffee with water temperature in Fahrenheit.", true).await;
    r.passed = r.lane == "chat_local" && !txt.is_empty() && !r.heard_back.is_empty();
    results.push(r);

    println!("\n================ SATELLITE E2E SCENARIO SCORECARD ================");
    let mut pass_count = 0usize;
    for r in &results {
        if r.passed {
            pass_count += 1;
        }
        let tag = if r.passed { "PASS" } else { "FAIL" };
        println!(
            "[{tag}] {:22} | lane={:10} | intent={:4}ms | tts1={:4}ms | in={:?} -> spoken={:?}",
            r.name, r.lane, r.intent_ms, r.tts1_ms, r.input, r.spoken_text
        );
        if !r.heard_back.is_empty() {
            println!("       heard_back={:?}", r.heard_back);
        }
        if !r.detail.is_empty() {
            println!("       detail={}", r.detail);
        }
    }
    println!("================ TOTAL: {pass_count}/{} PASSED ================\n", results.len());
}

/// Real-stack end-to-end live audit: runs your ACTUAL `claude` CLI (with `WebSearch`), ACTUAL
/// Ollama `qwen3:8b`, and ACTUAL `centerpieced.exe voice-serve` (Piper VITS ONNX + Parakeet STT)
/// against both Voice (`StateBrain` + `SatelliteChunker`) and Chat (`POST /api/v1/chat`) on a
/// clean in-memory SQLite DB (zero personal data touched).
///
/// Run manually with:
/// ```powershell
/// cargo test -p core-api real_stack_voice_and_chat_live_audit -- --ignored --nocapture
/// ```
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "uses real claude CLI + Ollama qwen3:8b + Piper/Parakeet voice-serve"]
async fn real_stack_voice_and_chat_live_audit() {
    use axum::body::Body;
    use axum::http::{header, Method, Request};
    use core_router::{
        SubscriptionCliCloudDispatcher, SubscriptionCliConfig, SubscriptionCliProvider,
    };
    use core_satellites::SatelliteVaultAccess;
    use core_store::{MemoryStore, ThreadStore};
    use core_types::{ChatThread, FactKey, MemoryEntry, TaskItem, TaskStatus, TrustTaint};
    use tower::ServiceExt;

    let sidecar = VoiceSidecar::spawn().expect("voice-serve sidecar must start");
    tokio::time::sleep(Duration::from_millis(400)).await;

    let store = Arc::new(
        SqliteStore::open_in_memory(StoreKey::from_bytes([88; 32])).expect("store"),
    );
    let now = chrono::Utc::now();
    store
        .upsert_task(&TaskItem {
            id: uuid::Uuid::new_v4(),
            title: "Buy milk".to_owned(),
            notes: Some("Shopping".to_owned()),
            status: TaskStatus::Open,
            priority: 1,
            due_at: None,
            domain: DomainTag::Tasks,
            trust: TrustTaint::TrustedUser,
            source_ref: Some("local".to_owned()),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("seed task");
    let gate_mem = MemoryEntry {
        id: uuid::Uuid::new_v4(),
        title: "Home gate code".to_owned(),
        content: "The home gate code is 4829.".to_owned(),
        domain: DomainTag::Notes,
        trust: TrustTaint::TrustedUser,
        source_refs: vec!["user:note".to_owned()],
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    let gate_key = FactKey::exact("Home gate code", "The home gate code is 4829.").expect("key");
    store.remember_memory(&gate_mem, &gate_key).await.expect("seed mem");

    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Audio, DomainPolicy::LocalOnly);
    policy.set_policy(DomainTag::Health, DomainPolicy::LocalOnly);
    policy.set_policy(DomainTag::Finance, DomainPolicy::LocalOnly);
    policy.set_policy(DomainTag::Activity, DomainPolicy::LocalOnly);
    policy.set_policy(DomainTag::Vision, DomainPolicy::LocalOnly);
    policy.set_policy(DomainTag::Email, DomainPolicy::AskBeforeCloud);
    policy.set_policy(DomainTag::Calendar, DomainPolicy::AskBeforeCloud);
    policy.set_policy(DomainTag::Notes, DomainPolicy::AskBeforeCloud);
    policy.set_policy(DomainTag::Tasks, DomainPolicy::AskBeforeCloud);
    policy.set_policy(DomainTag::SmartHome, DomainPolicy::AskBeforeCloud);
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    policy.set_policy(DomainTag::Media, DomainPolicy::CloudAllowed);
    policy.allow_cloud_web_search = true;

    let router_cfg = RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::Ollama,
            base_url: "http://127.0.0.1:11434".to_owned(),
            model: "qwen3:8b".to_owned(),
            ollama_num_ctx: 12_288,
            ..LocalProviderConfig::default()
        },
        ..RouterConfig::default()
    };
    let claude = SubscriptionCliCloudDispatcher::new(SubscriptionCliConfig::new(
        SubscriptionCliProvider::Claude,
    ))
    .expect("claude cli dispatcher");
    let router = ModelRouter::new(
        router_cfg,
        policy,
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )
    .expect("router")
    .with_cloud_dispatcher(Arc::new(claude));

    let pairing = PairingConfig {
        app_url: "http://127.0.0.1:8420".to_owned(),
        relay_url: None,
    };
    let devices = DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
    let token = "0123456789abcdef0123456789abcdef";
    let access = AccessPolicy::new(token, "127.0.0.1:8420".parse().unwrap()).unwrap();

    let web = FakeSpotifyWeb::new();
    web.on("PUT", "/v1/me/player/pause", 204, "");
    web.on("POST", "/v1/me/player/next", 204, "");
    web.on("PUT", "/v1/me/player/volume", 204, "");
    web.on("PUT", "/v1/me/player/play", 204, "");
    web.on(
        "GET",
        "/v1/me/player",
        200,
        r#"{"is_playing":true,"device":{"id":"devOffice1","name":"Office Speaker","volume_percent":60},"item":{"name":"Dreams","artists":[{"name":"Fleetwood Mac"}]}}"#,
    );
    web.on(
        "GET",
        "/v1/me/player/devices",
        200,
        r#"{"devices":[{"id":"devOffice1","is_active":true,"is_restricted":false,"name":"Office Speaker","type":"Speaker","volume_percent":60}]}"#,
    );
    web.on(
        "GET",
        "/v1/search",
        200,
        r#"{"tracks":{"items":[{"id":"trk1","name":"Dreams","uri":"spotify:track:trk1","artists":[{"name":"Fleetwood Mac"}],"album":{"name":"Rumours"}}]}}"#,
    );

    let state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access)
        .with_spotify_transports(Arc::new(NoTokenEndpoint), Arc::clone(&web) as _)
        .with_weather_net(Arc::new(MockHoustonWeather));

    let asr_cfg = LocalHttpAsrConfig::new(&sidecar.base_url, "parakeet-tdt-0.6b-v3");
    let asr_engine = Arc::new(LocalHttpAsrEngine::new(&asr_cfg).expect("asr"));
    let audio_svc = AudioMemoService::new(
        AudioPipelineConfig::default(),
        core_audio::EnergyVad::default(),
        asr_engine,
        Arc::clone(&store) as _,
        None,
    )
    .expect("audio");
    state.set_audio_service(Some(audio_svc));
    let tts_cfg = LocalHttpTtsConfig::new(&sidecar.base_url);
    let tts_engine = LocalHttpTtsEngine::new(&tts_cfg).expect("tts");
    state.set_tts_service(Some(TtsService::new(tts_engine)));

    let settings = VaultSettings {
        weather_location: Some(WeatherLocation {
            label: "Houston, Texas, United States".to_owned(),
            latitude: 29.7633,
            longitude: -95.3633,
            units: TemperatureUnit::Fahrenheit,
        }),
        ..VaultSettings::default()
    };
    store
        .put_secret(VAULT_SETTINGS_KEY, &serde_json::to_vec(&settings).unwrap())
        .await
        .expect("save weather");
    connect_account(state.spotify().provider(), "spotify").await;
    crate::spotify_tools::sync_spotify_tools(&state).await;
    let _ = crate::weather::start_weather_tools(&state).await;
    crate::os_tools::start_personal_tools(&state).await;

    let app = crate::app(state.clone());
    let brain = StateBrain::new(state.clone());
    let office_personal = SatelliteContext {
        id: "office".into(),
        name: "Office".into(),
        room: Some("Office".into()),
        host_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 197)),
        spotify_device_id: None,
        spotify_bridge_enabled: true,
        vault_access: SatelliteVaultAccess::Personal,
    };
    let living_household = SatelliteContext {
        id: "living-room".into(),
        name: "Living Room".into(),
        room: Some("Living Room".into()),
        host_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 198)),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: SatelliteVaultAccess::Household,
    };

    // (id, satellite_is_personal, prompt, run_chat, run_tts_check)
    let cases: &[(&str, bool, &str, bool, bool)] = &[
        ("01_rockets_cloud", true, "When do the Houston Rockets play next?", true, true),
        ("02_nvda_stock_cloud", true, "What is NVIDIA stock trading at right now?", true, true),
        ("03_tokyo_wx_cloud", true, "What's the weather in Tokyo right now?", true, false),
        ("04_costco_hrs_cloud", true, "What time does Costco close tonight?", true, false),
        ("05_timer_set", true, "Set a pasta timer for 8 minutes", false, true),
        ("06_timer_status_chat", true, "How much time is left on the pasta timer?", true, false),
        ("07_timer_cancel", true, "Cancel the pasta timer", false, false),
        ("08_vault_blocked_hh", false, "What's my gate code?", false, false),
        ("09_vault_allowed_pers", true, "What's my gate code?", false, true),
        ("10_wx_home_local", true, "What's the weather?", true, true),
        ("11_spot_vol_up", true, "Turn the volume up", true, false),
        ("12_spot_now_playing", true, "What song is playing right now?", true, false),
        ("13_spot_ambig_play", true, "Play that song", false, false),
        ("14_task_add", true, "Add buy coffee beans to my tasks", false, false),
        ("15_health_local_only", true, "My A1C is 6.2 — is that prediabetic?", true, false),
        ("16_time_reflex", true, "What time is it?", false, true),
    ];

    println!("\n==================== REAL-STACK LIVE AUDIT (CLAUDE CLI + OLLAMA + PIPER) ====================");
    for &(id, is_personal, prompt, run_chat, run_tts) in cases {
        let sat = if is_personal { &office_personal } else { &living_household };
        let t0 = Instant::now();
        let (v_lane, v_raw) = if let Some(r) = brain.reflex(prompt, sat).await {
            ("reflex", r)
        } else {
            let (tx, mut rx) = mpsc::channel::<String>(1024);
            let drain = tokio::spawn(async move {
                let mut full = String::new();
                while let Some(d) = rx.recv().await {
                    full.push_str(&d);
                }
                full
            });
            let res = tokio::time::timeout(
                Duration::from_secs(30),
                brain.chat_local_stream(prompt, sat, tx),
            )
            .await;
            let full = drain.await.unwrap_or_default();
            match res {
                Ok(Ok(())) => ("stream", full),
                Ok(Err(e)) => ("err", format!("<ERR:{}>", e.code())),
                Err(_) => ("timeout", format!("<TIMEOUT> {full}")),
            }
        };
        let v_ms = t0.elapsed().as_millis();

        // Run through SatelliteChunker to see EXACTLY what gets spoken (e.g. Sources stripped!).
        let mut chunker = SatelliteChunker::new(MAX_SPOKEN_CHARS);
        let mut chunks: Vec<String> = chunker
            .push(&v_raw)
            .into_iter()
            .chain(chunker.finish())
            .map(|z| z.to_string())
            .collect();
        chunks.retain(|s| !s.is_empty());
        let spoken = chunks.join(" ");
        let followup = crate::satellites::reply_asks_followup(&spoken);

        let mut tts1_ms = 0u128;
        let mut heard = String::new();
        if run_tts && !chunks.is_empty() {
            let ts = Instant::now();
            if let Ok(pcm) = brain.synthesize_pcm(&chunks[0], v_lane == "reflex").await {
                tts1_ms = ts.elapsed().as_millis();
                let wav = pcm16_16k_wav(&pcm);
                if let Ok(h) = brain.transcribe(wav).await {
                    heard = h.to_string();
                }
            }
        }

        println!(
            "[{id:21}] q={prompt:?}\n  VOICE [{v_lane:6} {v_ms:5}ms tts1={tts1_ms:3}ms followup={followup}]: {spoken}"
        );
        if !heard.is_empty() {
            println!("  HEARD_BACK: {heard}");
        }

        if run_chat {
            let thread_id = uuid::Uuid::new_v4();
            store
                .create_thread(&ChatThread {
                    id: thread_id,
                    title: format!("live-{id}"),
                    taint_domains: std::collections::BTreeSet::new(),
                    trust: TrustTaint::TrustedUser,
                    locked_local: false,
                    created_at: chrono::Utc::now(),
                    updated_at: chrono::Utc::now(),
                    archived_at: None,
                    space_id: None,
                })
                .await
                .expect("thread");
            let tc = Instant::now();
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/chat")
                .header(header::HOST, "127.0.0.1:8420")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "thread_id": thread_id, "message": prompt }).to_string(),
                ))
                .expect("req");
            req.extensions_mut().insert(axum::extract::ConnectInfo(
                std::net::SocketAddr::from(([127, 0, 0, 1], 55555)),
            ));
            let resp = app.clone().oneshot(req).await.expect("resp");
            let body_bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .expect("body");
            let sse = String::from_utf8_lossy(&body_bytes);
            let c_ms = tc.elapsed().as_millis();
            let mut c_text = String::new();
            let mut c_backend = String::new();
            for line in sse.lines() {
                if let Some(data) = line.strip_prefix("data: ") {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(data) {
                        if let Some(d) = val.get("delta").and_then(|x| x.as_str()) {
                            c_text.push_str(d);
                        }
                        if let Some(b) = val.get("backend").and_then(|x| x.as_str()) {
                            c_backend = b.to_owned();
                        }
                    }
                }
            }
            let c_one_line = c_text.replace(['\n', '\r'], " ");
            let c_short: String = c_one_line.trim().chars().take(180).collect();
            println!("  CHAT  [{c_backend:6} {c_ms:5}ms]: {c_short}");
        }
    }
    println!("===========================================================================================\n");
}
