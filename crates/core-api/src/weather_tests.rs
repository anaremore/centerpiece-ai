use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use core_mcp::{GateContext, McpInvokeOutcome, McpToolCall};
use core_router::{ModelRouter, RetrievedContext, RouteRequest, RouteTarget, RouterConfig};
use core_store::{SecretVaultStore, SqliteStore, StoreKey, ThreadStore};
use core_types::{
    ChatThread, DomainPolicy, DomainSyncState, DomainTag, PrivacyPolicy, PrivacyPreset,
    ResponseCard, TaintedContext, TemperatureUnit, TrustTaint, WeatherLocation, MAX_WEATHER_DAYS,
};
use serde_json::{json, Value};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;

use super::*;
use crate::{
    setup::{load_vault_settings, VaultSettings, VAULT_SETTINGS_KEY},
    AccessPolicy, AppState, DeviceService, PairingConfig,
};

struct FakeWeatherNet {
    calls: Mutex<Vec<String>>,
    forecast: Value,
    geocode: Value,
}

impl FakeWeatherNet {
    fn new(forecast: Value, geocode: Value) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            forecast,
            geocode,
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("lock").clone()
    }
}

#[async_trait]
impl WeatherNet for FakeWeatherNet {
    async fn get_json(&self, url: &Url) -> Result<Value, WebImageError> {
        self.calls.lock().expect("lock").push(url.to_string());
        match url.host_str() {
            Some(WEATHER_FORECAST_HOST) => Ok(self.forecast.clone()),
            Some(WEATHER_GEOCODE_HOST) => Ok(self.geocode.clone()),
            _ => Err(WebImageError::Refused),
        }
    }
}

fn fixture_forecast_json() -> Value {
    json!({
        "current": {
            "temperature_2m": 72.4,
            "apparent_temperature": 70.8,
            "weather_code": 2
        },
        "daily": {
            "time": [
                "2026-12-09",
                "2026-12-10",
                "2026-12-11",
                "2026-12-12",
                "2026-12-13",
                "2026-12-14",
                "2026-12-15"
            ],
            "weather_code": [2, 61, 0, 3, 71, 95, 45],
            "temperature_2m_max": [75.2, 68.1, 70.0, 65.4, 42.2, 55.0, 60.0],
            "temperature_2m_min": [58.0, 52.3, 49.8, 48.1, 29.6, 40.0, 44.0]
        }
    })
}

fn fixture_geocode_json() -> Value {
    json!({
        "results": [
            {
                "name": "Tokyo",
                "latitude": 35.6895,
                "longitude": 139.6917,
                "admin1": "Tokyo",
                "country": "Japan"
            },
            {
                "name": "Austin",
                "latitude": 30.2672,
                "longitude": -97.7431,
                "admin1": "Texas",
                "country": "United States"
            },
            {
                "name": "InvalidPlace",
                "latitude": 99.9,
                "longitude": 0.0,
                "country": "Nowhere"
            }
        ]
    })
}

fn austin() -> WeatherLocation {
    WeatherLocation {
        label: "Austin, Texas".to_owned(),
        latitude: 30.2672,
        longitude: -97.7431,
        units: TemperatureUnit::Fahrenheit,
    }
}

async fn test_state(net: Arc<FakeWeatherNet>, policy: PrivacyPolicy) -> AppState {
    let store = Arc::new(
        SqliteStore::open_in_memory(StoreKey::from_bytes([17; 32])).expect("store"),
    );
    let router = ModelRouter::new(
        RouterConfig::default(),
        policy,
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )
    .expect("router");
    let pairing = PairingConfig {
        app_url: "https://app.example".to_owned(),
        relay_url: None,
    };
    let devices = DeviceService::load(Arc::clone(&store), pairing)
        .await
        .expect("devices");
    let access = AccessPolicy::new(
        "0123456789abcdef0123456789abcdef",
        "127.0.0.1:8420".parse().expect("addr"),
    )
    .expect("access");
    let state = AppState::new(store, Arc::new(router), Arc::new(devices), access)
        .with_weather_net(net);
    assert!(start_weather_tools(&state).await);
    state
}

async fn save_weather_location(store: &SqliteStore, location: Option<WeatherLocation>) {
    let settings = VaultSettings {
        weather_location: location,
        ..VaultSettings::default()
    };
    store
        .put_secret(
            VAULT_SETTINGS_KEY,
            &serde_json::to_vec(&settings).expect("serialize"),
        )
        .await
        .expect("put_secret");
}

#[test]
fn wmo_codes_map_to_plain_english() {
    assert_eq!(wmo_condition(0), "Clear");
    assert_eq!(wmo_condition(1), "Mostly clear");
    assert_eq!(wmo_condition(2), "Partly cloudy");
    assert_eq!(wmo_condition(3), "Overcast");
    assert_eq!(wmo_condition(45), "Fog");
    assert_eq!(wmo_condition(51), "Drizzle");
    assert_eq!(wmo_condition(56), "Freezing drizzle");
    assert_eq!(wmo_condition(61), "Rain");
    assert_eq!(wmo_condition(67), "Freezing rain");
    assert_eq!(wmo_condition(71), "Snow");
    assert_eq!(wmo_condition(77), "Snow grains");
    assert_eq!(wmo_condition(80), "Rain showers");
    assert_eq!(wmo_condition(85), "Snow showers");
    assert_eq!(wmo_condition(95), "Thunderstorm");
    assert_eq!(wmo_condition(99), "Thunderstorm with hail");
    assert_eq!(wmo_condition(999), "Unknown");
}

#[test]
fn forecast_parsing_caps_at_five_days_and_handles_units() {
    let card = parse_forecast(
        &fixture_forecast_json(),
        "Austin, Texas",
        TemperatureUnit::Fahrenheit,
    )
    .expect("parse");
    let ResponseCard::Weather {
        location,
        current_temp,
        feels_like,
        condition,
        high,
        low,
        daily,
    } = card
    else {
        panic!("expected weather card");
    };
    assert_eq!(location, "Austin, Texas");
    assert_eq!(current_temp, "72°F");
    assert_eq!(feels_like, "71°F");
    assert_eq!(condition, "Partly cloudy");
    assert_eq!(high, "75°F");
    assert_eq!(low, "58°F");
    assert_eq!(daily.len(), MAX_WEATHER_DAYS);
    assert_eq!(daily[0].date, "2026-12-09");
    assert_eq!(daily[1].condition, "Rain");
    assert_eq!(daily[4].condition, "Snow");

    // Negative zero rounds cleanly to 0°C, never -0°C.
    let zero_c = parse_forecast(
        &json!({
            "current": {
                "temperature_2m": -0.3,
                "apparent_temperature": -0.2,
                "weather_code": 0
            },
            "daily": {}
        }),
        "Oslo",
        TemperatureUnit::Celsius,
    )
    .expect("zero celsius");
    let ResponseCard::Weather {
        current_temp,
        feels_like,
        ..
    } = zero_c
    else {
        panic!("weather");
    };
    assert_eq!(current_temp, "0°C");
    assert_eq!(feels_like, "0°C");

    // Missing `current` fails closed.
    assert!(parse_forecast(&json!({}), "Oslo", TemperatureUnit::Celsius).is_err());
}

#[test]
fn forecast_url_sends_only_coords_and_units_never_label() {
    let loc = WeatherLocation {
        label: "My Secret Home Address".to_owned(),
        latitude: 30.2672,
        longitude: -97.7431,
        units: TemperatureUnit::Celsius,
    };
    let url = forecast_url(&loc).expect("url").to_string();
    assert!(url.starts_with("https://api.open-meteo.com/v1/forecast?"));
    assert!(url.contains("latitude=30.2672"));
    assert!(url.contains("longitude=-97.7431"));
    assert!(url.contains("temperature_unit=celsius"));
    assert!(url.contains("forecast_days=5"));
    assert!(!url.contains("Secret"));
    assert!(!url.contains("Home"));
}

#[test]
fn geocode_parsing_deduplicates_admin1_and_skips_invalid_coords() {
    let results = parse_geocode(&fixture_geocode_json());
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].label, "Tokyo, Japan");
    assert_eq!(results[1].label, "Austin, Texas, United States");
    assert!(parse_geocode(&json!({})).is_empty());
}

#[test]
fn city_query_sanitization_scrubs_hard_pii_and_bounds() {
    assert_eq!(sanitize_city_query("  Seattle  "), Some("Seattle".to_owned()));
    assert_eq!(sanitize_city_query(""), None);
    assert_eq!(sanitize_city_query(&"a".repeat(81)), None);
    let scrubbed = sanitize_city_query("Austin 123-45-6789").expect("scrubbed");
    assert!(!scrubbed.contains("123-45-6789"), "{scrubbed}");
    assert!(scrubbed.contains("Austin"), "{scrubbed}");
}

#[test]
fn weather_query_and_other_city_detection() {
    for q in [
        "What's the weather today?",
        "Will it rain tomorrow?",
        "5 day forecast",
        "Is it cold outside?",
        "Do I need an umbrella?",
        "What's the temperature in Tokyo?",
    ] {
        assert!(asks_for_weather(q), "expected weather query: {q}");
    }
    for non in [
        "Explain how cloud models work",
        "What's a cold start in serverless?",
        "Give me a hot take on Rust",
        "Clear the cache please",
        "Summarize my latest emails",
    ] {
        assert!(!asks_for_weather(non), "unexpected weather query: {non}");
    }

    assert!(!mentions_other_city("What's the weather today?", "Austin, Texas"));
    assert!(!mentions_other_city("What's the weather in Austin?", "Austin, Texas"));
    assert!(!mentions_other_city("Forecast for tomorrow", "Austin, Texas"));
    assert!(mentions_other_city("What's the weather in Tokyo?", "Austin, Texas"));
    assert!(mentions_other_city("Weather in Seattle", ""));
}

#[test]
fn weather_tool_offer_is_capability_and_privacy_gated() {
    let policy = PrivacyPolicy::from_preset(PrivacyPreset::BalancedAsk);
    let strict = PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal);
    let empty_taint = BTreeSet::new();
    let private_taint = BTreeSet::from([DomainTag::Finance]);

    let make_req = |msg: &str, domains: &[DomainTag]| {
        RouteRequest::new(
            Uuid::new_v4(),
            msg,
            domains.iter().copied(),
            TrustTaint::TrustedUser,
        )
    };

    // Unconfigured + no city -> NOT offered.
    let local_q = make_req("What's the weather today?", &[DomainTag::Public]);
    assert!(!weather_offered(&WeatherTurn {
        registered: true,
        location_configured: false,
        policy: &policy,
        cloud_takes_tools: None,
        thread_locked: false,
        thread_taint: &empty_taint,
        request: &local_q,
    }));

    // Configured + weather query -> offered.
    assert!(weather_offered(&WeatherTurn {
        registered: true,
        location_configured: true,
        policy: &policy,
        cloud_takes_tools: None,
        thread_locked: false,
        thread_taint: &empty_taint,
        request: &local_q,
    }));

    // Unconfigured + explicit public city -> offered.
    let city_q = make_req("What's the weather in Seattle?", &[DomainTag::Public]);
    assert!(weather_offered(&WeatherTurn {
        registered: true,
        location_configured: false,
        policy: &policy,
        cloud_takes_tools: None,
        thread_locked: false,
        thread_taint: &empty_taint,
        request: &city_q,
    }));

    // StrictLocal -> NEVER offered (Public is AskBeforeCloud).
    assert!(!weather_offered(&WeatherTurn {
        registered: true,
        location_configured: true,
        policy: &strict,
        cloud_takes_tools: None,
        thread_locked: false,
        thread_taint: &empty_taint,
        request: &local_q,
    }));

    // Locked thread -> NEVER offered.
    assert!(!weather_offered(&WeatherTurn {
        registered: true,
        location_configured: true,
        policy: &policy,
        cloud_takes_tools: None,
        thread_locked: true,
        thread_taint: &empty_taint,
        request: &local_q,
    }));

    // Private thread taint -> NEVER offered.
    assert!(!weather_offered(&WeatherTurn {
        registered: true,
        location_configured: true,
        policy: &policy,
        cloud_takes_tools: None,
        thread_locked: false,
        thread_taint: &private_taint,
        request: &local_q,
    }));

    // Private turn domain -> NEVER offered.
    let mixed_q = make_req(
        "What's the weather and my bank balance?",
        &[DomainTag::Public, DomainTag::Finance],
    );
    assert!(!weather_offered(&WeatherTurn {
        registered: true,
        location_configured: true,
        policy: &policy,
        cloud_takes_tools: None,
        thread_locked: false,
        thread_taint: &empty_taint,
        request: &mixed_q,
    }));

    // Recalled private memory -> NEVER offered.
    let mut mem_q = make_req("What's the weather today?", &[DomainTag::Public]);
    mem_q.retrieved_memories.push(RetrievedContext {
        content: "Private note".to_owned(),
        domain: DomainTag::Notes,
        trust: TrustTaint::TrustedUser,
        source_ref: None,
    });
    assert!(!weather_offered(&WeatherTurn {
        registered: true,
        location_configured: true,
        policy: &policy,
        cloud_takes_tools: None,
        thread_locked: false,
        thread_taint: &empty_taint,
        request: &mem_q,
    }));

    // Non-weather query -> NEVER offered even when configured.
    let non_weather = make_req("Explain Rust lifetimes", &[DomainTag::Public]);
    assert!(!weather_offered(&WeatherTurn {
        registered: true,
        location_configured: true,
        policy: &policy,
        cloud_takes_tools: None,
        thread_locked: false,
        thread_taint: &empty_taint,
        request: &non_weather,
    }));

    // Text-only cloud keeps Auto turns (pre-hydration handles them); ForceLocal still gets tool.
    assert!(!weather_offered(&WeatherTurn {
        registered: true,
        location_configured: true,
        policy: &policy,
        cloud_takes_tools: Some(false),
        thread_locked: false,
        thread_taint: &empty_taint,
        request: &local_q,
    }));
    let mut forced = local_q.clone();
    forced.target = RouteTarget::ForceLocal;
    assert!(weather_offered(&WeatherTurn {
        registered: true,
        location_configured: true,
        policy: &policy,
        cloud_takes_tools: Some(false),
        thread_locked: false,
        thread_taint: &empty_taint,
        request: &forced,
    }));
}

#[tokio::test]
async fn mcp_weather_tool_fetches_configured_and_city_and_blocks_private_taint() {
    let net = Arc::new(FakeWeatherNet::new(
        fixture_forecast_json(),
        fixture_geocode_json(),
    ));
    let mut open_policy = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
    open_policy.set_policy(DomainTag::Finance, DomainPolicy::CloudAllowed);
    let state = test_state(Arc::clone(&net), open_policy.clone()).await;
    save_weather_location(&state.store, Some(austin())).await;

    let gate = GateContext {
        policy: &open_policy,
        consent: None,
        is_unattended: false,
    };

    // 1. Private-tainted call is refused even when Finance is CloudAllowed (strictly {Public}).
    let call = McpToolCall::new(WEATHER_SERVER_ID, GET_FORECAST, &serde_json::Map::new())
        .expect("call");
    let tainted = TaintedContext::new_multi(
        call.clone(),
        [DomainTag::Public, DomainTag::Finance],
        TrustTaint::TrustedUser,
    );
    let outcome = state.mcp.invoke(tainted, gate).await.expect("invoke");
    let McpInvokeOutcome::Completed { output } = outcome else {
        panic!("expected completed error output");
    };
    assert!(output.as_local_ref().is_error);
    assert!(net.calls().is_empty(), "must make zero network calls when tainted");

    // 2. Strictly {Public} call with {} uses configured location and produces a Weather card.
    let public_call = TaintedContext::new(call.clone(), DomainTag::Public, TrustTaint::TrustedUser);
    let McpInvokeOutcome::Completed { output } = state
        .mcp
        .invoke(public_call, gate)
        .await
        .expect("invoke")
    else {
        panic!("expected completed output");
    };
    assert!(!output.as_local_ref().is_error);
    let card = card_from_results(&state.weather, &[(call, output)]).expect("weather card");
    assert_eq!(card.domain, DomainTag::Public);
    assert_eq!(card.trust, TrustTaint::UntrustedExternal);
    assert_eq!(card.sync, DomainSyncState::LiveWeb);
    assert!(matches!(
        card.card,
        ResponseCard::Weather { ref location, ref current_temp, .. }
            if location == "Austin, Texas" && current_temp == "72°F"
    ));

    // 3. Explicit city lookup geocodes then fetches forecast.
    let mut args = serde_json::Map::new();
    args.insert("location".to_owned(), json!("Tokyo"));
    let city_call = McpToolCall::new(WEATHER_SERVER_ID, GET_FORECAST, &args).expect("city call");
    let McpInvokeOutcome::Completed { output } = state
        .mcp
        .invoke(
            TaintedContext::new(city_call.clone(), DomainTag::Public, TrustTaint::TrustedUser),
            gate,
        )
        .await
        .expect("city invoke")
    else {
        panic!("expected city output");
    };
    assert!(!output.as_local_ref().is_error);
    let city_card = card_from_results(&state.weather, &[(city_call, output)]).expect("city card");
    assert!(matches!(
        city_card.card,
        ResponseCard::Weather { ref location, .. } if location == "Tokyo, Japan"
    ));
    assert_eq!(net.calls().len(), 3); // 1 forecast (Austin) + 1 geocode (Tokyo) + 1 forecast (Tokyo)
}

#[tokio::test]
async fn prehydration_and_morning_briefing_respect_config_and_privacy() {
    let net = Arc::new(FakeWeatherNet::new(
        fixture_forecast_json(),
        fixture_geocode_json(),
    ));
    let policy = PrivacyPolicy::from_preset(PrivacyPreset::BalancedAsk);
    let state = test_state(Arc::clone(&net), policy.clone()).await;

    let thread = ChatThread {
        id: Uuid::new_v4(),
        title: "Weather".to_owned(),
        taint_domains: BTreeSet::new(),
        trust: TrustTaint::TrustedUser,
        locked_local: false,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        archived_at: None,
        space_id: None,
    };
    state.store.create_thread(&thread).await.expect("thread");

    // Unconfigured: neither pre-hydration nor briefing hydrates.
    let req = RouteRequest::new(
        thread.id,
        "What's the weather today?",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    assert!(prehydrate_weather_card(&state, &req).await.is_none());
    assert!(
        hydrate_morning_briefing_card(&state.weather, &state.store, &policy, true)
            .await
            .is_none()
    );

    // Configured: interactive pre-hydration hydrates `ResponseCard::Weather`, while morning
    // briefing MUST stay silent under default `BalancedAsk` (`background_allow_cloud == false`,
    // Issue #109 review B1).
    save_weather_location(&state.store, Some(austin())).await;
    let card = prehydrate_weather_card(&state, &req)
        .await
        .expect("prehydrated weather card");
    assert!(matches!(card.card, ResponseCard::Weather { .. }));

    assert!(
        hydrate_morning_briefing_card(&state.weather, &state.store, &policy, true)
            .await
            .is_none(),
        "default BalancedAsk has background_allow_cloud = false and must not fetch weather"
    );

    // When both `policy.background_allow_cloud` and `allow_cloud` are true, morning briefing hydrates.
    let mut bg_policy = policy.clone();
    bg_policy.background_allow_cloud = true;
    assert!(
        hydrate_morning_briefing_card(&state.weather, &state.store, &bg_policy, false)
            .await
            .is_none(),
        "job allow_cloud = false must suppress briefing weather"
    );
    let briefing_card =
        hydrate_morning_briefing_card(&state.weather, &state.store, &bg_policy, true)
            .await
            .expect("briefing weather card when background_allow_cloud and allow_cloud are true");
    assert!(matches!(briefing_card.card, ResponseCard::Weather { .. }));

    // SF4: pre-hydration refuses a thread carrying private `taint_domains` or `locked_local`.
    let tainted_thread = ChatThread {
        id: Uuid::new_v4(),
        title: "Finance".to_owned(),
        taint_domains: BTreeSet::from([DomainTag::Finance]),
        trust: TrustTaint::TrustedUser,
        locked_local: false,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        archived_at: None,
        space_id: None,
    };
    state.store.create_thread(&tainted_thread).await.expect("tainted thread");
    let tainted_req = RouteRequest::new(
        tainted_thread.id,
        "What's the weather today?",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    assert!(prehydrate_weather_card(&state, &tainted_req).await.is_none());

    let locked_thread = ChatThread {
        id: Uuid::new_v4(),
        title: "Locked".to_owned(),
        taint_domains: BTreeSet::new(),
        trust: TrustTaint::TrustedUser,
        locked_local: true,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        archived_at: None,
        space_id: None,
    };
    state.store.create_thread(&locked_thread).await.expect("locked thread");
    let locked_req = RouteRequest::new(
        locked_thread.id,
        "What's the weather today?",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    assert!(prehydrate_weather_card(&state, &locked_req).await.is_none());

    // SF2: negative controls for common LLM / OS / music phrases must not trigger weather.
    for non_weather in [
        "What temperature should I set for the local model?",
        "clear the temp folder",
        "play Purple Rain",
    ] {
        assert!(!asks_for_weather(non_weather), "false positive: {non_weather}");
    }
    for real_weather in [
        "What's the temperature outside today?",
        "Will it rain tomorrow?",
        "Is snow expected this weekend?",
    ] {
        assert!(asks_for_weather(real_weather), "missed weather: {real_weather}");
    }

    // Asking about another city skips pre-hydrating the saved home city.
    let tokyo_req = RouteRequest::new(
        thread.id,
        "What's the weather in Tokyo?",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    assert!(prehydrate_weather_card(&state, &tokyo_req).await.is_none());

    // Under StrictLocal: both pre-hydration and morning briefing stay silent.
    let strict = PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal);
    state.router.update_policy(strict.clone()).await;
    assert!(prehydrate_weather_card(&state, &req).await.is_none());
    assert!(
        hydrate_morning_briefing_card(&state.weather, &state.store, &strict, true)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn settings_and_geocode_routes_save_validate_clear_and_stay_loopback_only() {
    let net = Arc::new(FakeWeatherNet::new(
        fixture_forecast_json(),
        fixture_geocode_json(),
    ));
    let state = test_state(
        Arc::clone(&net),
        PrivacyPolicy::from_preset(PrivacyPreset::BalancedAsk),
    )
    .await;
    let app = crate::app(state.clone());

    let auth = |req: axum::http::request::Builder| {
        req.header(header::HOST, "127.0.0.1:8420")
            .header(header::ORIGIN, "http://127.0.0.1:8420")
            .header(
                header::AUTHORIZATION,
                "Bearer 0123456789abcdef0123456789abcdef",
            )
    };

    // 1. Geocode returns candidates via fake Open-Meteo net.
    let resp = app
        .clone()
        .oneshot(
            auth(Request::builder().uri("/api/v1/weather/geocode?q=Austin"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.expect("bytes");
    let json: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["results"].as_array().expect("arr").len(), 2);

    // 2. PUT /setup/settings rejects invalid coordinates.
    let bad = app
        .clone()
        .oneshot(
            auth(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/setup/settings")
                    .header(header::CONTENT_TYPE, "application/json"),
            )
            .body(Body::from(
                json!({
                    "weather_location": {
                        "label": "Bad",
                        "latitude": 120.0,
                        "longitude": -97.0,
                        "units": "fahrenheit"
                    }
                })
                .to_string(),
            ))
            .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // 3. PUT /setup/settings saves valid weather_location and GET /setup/settings reads it back.
    let saved = app
        .clone()
        .oneshot(
            auth(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/setup/settings")
                    .header(header::CONTENT_TYPE, "application/json"),
            )
            .body(Body::from(
                json!({
                    "weather_location": {
                        "label": "  Austin, Texas  ",
                        "latitude": 30.2672,
                        "longitude": -97.7431,
                        "units": "celsius"
                    }
                })
                .to_string(),
            ))
            .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(saved.status(), StatusCode::OK);

    let got = app
        .clone()
        .oneshot(
            auth(Request::builder().uri("/api/v1/setup/settings"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(got.status(), StatusCode::OK);
    let got_body = axum::body::to_bytes(got.into_body(), 65536).await.expect("bytes");
    let got_json: Value = serde_json::from_slice(&got_body).expect("json");
    assert_eq!(got_json["settings"]["weather_location"]["label"], "Austin, Texas");
    assert_eq!(got_json["settings"]["weather_location"]["units"], "celsius");

    // 4. Omitting weather_location on another PUT leaves it intact.
    let keep = app
        .clone()
        .oneshot(
            auth(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/setup/settings")
                    .header(header::CONTENT_TYPE, "application/json"),
            )
            .body(Body::from("{}"))
            .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(keep.status(), StatusCode::OK);
    assert!(load_vault_settings(&state.store)
        .await
        .expect("load")
        .and_then(|s| s.weather_location)
        .is_some());

    // 5. Explicit `null` clears weather_location.
    let clear = app
        .clone()
        .oneshot(
            auth(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/setup/settings")
                    .header(header::CONTENT_TYPE, "application/json"),
            )
            .body(Body::from(r#"{"weather_location":null}"#))
            .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(clear.status(), StatusCode::OK);
    assert!(load_vault_settings(&state.store)
        .await
        .expect("load")
        .and_then(|s| s.weather_location)
        .is_none());

    // 6. Paired device is refused directly by `this_machine_only`.
    let err = this_machine_only(Actor::Device(Uuid::new_v4())).expect_err("device refused");
    assert_eq!(err.status(), StatusCode::FORBIDDEN);
}
