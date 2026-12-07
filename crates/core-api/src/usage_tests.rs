//! Issue #63a (`ADR-040`): `GET /api/v1/usage` (this machine and paired devices) and the
//! loopback-only `POST /api/v1/models/cloud/probe`.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use core_router::{
    CloudBackendInfo, CloudDispatcher, FailoverCloudDispatcher, ModelRouter, PreparedRequest,
    ProviderStream, RouterConfig, RouterError, RouterResult,
};
use core_store::{
    AuditFilter, AuditStore, PrivacyClass, SqliteStore, StoreKey, UsageEvent, UsageLane,
    UsageStore, UsageSurface,
};
use core_types::{CloudCleared, PrivacyPolicy};
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

use super::*;
use crate::quota_probe::{QuotaProbe, QuotaSource};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// A subscription CLI profile whose `--version` answers `version`, or fails.
struct Cli(&'static str, Option<&'static str>);

#[async_trait::async_trait]
impl CloudDispatcher for Cli {
    fn info(&self) -> CloudBackendInfo {
        CloudBackendInfo {
            provider_kind: self.0,
            model: format!("{}-model", self.0),
            input_cost_per_million_usd: 0.0,
            output_cost_per_million_usd: 0.0,
            supports_tools: false,
        }
    }
    fn preflight(&self) -> RouterResult<()> {
        Ok(())
    }
    async fn dispatch(&self, _: CloudCleared<PreparedRequest>) -> RouterResult<ProviderStream> {
        Err(RouterError::CloudNotConfigured)
    }
    async fn probe(&self) -> Option<RouterResult<String>> {
        Some(self.1.map(str::to_owned).ok_or(RouterError::CloudNotConfigured))
    }
}

/// The owner's quota command, as a test double.
struct Quotas(&'static str);

#[async_trait::async_trait]
impl QuotaSource for Quotas {
    async fn fetch(&self) -> Option<Vec<u8>> {
        Some(self.0.as_bytes().to_vec())
    }
}

async fn state() -> (AppState, Arc<SqliteStore>) {
    let store =
        Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([0x63; 32])).expect("store"));
    let policy = PrivacyPolicy {
        monthly_cloud_budget_usd: 5.0,
        ..PrivacyPolicy::default()
    };
    let router = ModelRouter::new(
        RouterConfig::default(),
        policy,
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )
    .expect("router");
    let failover = FailoverCloudDispatcher::from_dispatchers(vec![
        (
            "work".to_owned(),
            Arc::new(Cli("claude_cli", Some("2.1.0 (Claude Code)"))) as Arc<dyn CloudDispatcher>,
        ),
        (
            "backup".to_owned(),
            Arc::new(Cli("gemini_cli", None)) as Arc<dyn CloudDispatcher>,
        ),
    ])
    .expect("profiles");
    router
        .install_cloud_dispatcher(Some(Arc::new(failover)))
        .await
        .expect("install");
    let devices = DeviceService::load(
        Arc::clone(&store),
        PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: None,
        },
    )
    .await
    .expect("devices");
    let access =
        AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
    let state = AppState::new(
        Arc::clone(&store),
        Arc::new(router),
        Arc::new(devices),
        access,
    );
    (state, store)
}

async fn call(app: Router, method: Method, path: &str) -> (StatusCode, String) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::empty())
        .expect("request");
    let response = app.oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    (status, String::from_utf8(bytes.to_vec()).expect("utf-8"))
}

#[allow(clippy::too_many_arguments)]
fn event(
    lane: UsageLane,
    provider_kind: &str,
    label: &str,
    privacy_class: PrivacyClass,
    prompt_tokens: u64,
    cached_tokens: u64,
    cost_micro_usd: u64,
    failover_hops: u32,
) -> UsageEvent {
    UsageEvent {
        id: Uuid::new_v4(),
        created_at: Utc::now(),
        lane,
        provider_kind: provider_kind.to_owned(),
        profile_label: label.to_owned(),
        model: "m".to_owned(),
        surface: UsageSurface::Full,
        privacy_class,
        prompt_tokens,
        cached_tokens,
        completion_tokens: 10,
        tokens_estimated: false,
        cost_micro_usd,
        omitted_turns: 1,
        redaction_count: 2,
        failover_hops,
        duration_ms: 40,
    }
}

/// The report is aggregated from the ledger, carries the budget and the configured profiles'
/// external quotas only, and is the same for a paired device. A label that looked like a path
/// never comes back. Fails without the route: `404`.
#[tokio::test]
async fn usage_is_aggregated_for_this_machine_and_paired_devices_without_paths_or_secrets() {
    let (mut state, store) = state().await;
    let reset = (Utc::now() + chrono::Duration::hours(3)).to_rfc3339();
    let quotas: &'static str = Box::leak(
        format!(
            r#"[{{"profile_label":"work","session_pct_left":42,"session_resets_at":"{reset}"}},
                {{"profile_label":"stranger","weekly_pct_left":10}}]"#
        )
        .into_boxed_str(),
    );
    state.quota_probe = Some(Arc::new(QuotaProbe::with_source(Arc::new(Quotas(quotas)))));
    for event in [
        event(UsageLane::Local, "ollama", "local", PrivacyClass::PinnedLocal, 900, 0, 0, 0),
        event(UsageLane::Reflex, "reflex", "reflex", PrivacyClass::ReflexLocal, 0, 0, 0, 0),
        event(UsageLane::CloudCli, "claude_cli", "work", PrivacyClass::CloudCleared, 1000, 800, 0, 1),
        event(
            UsageLane::CloudApi,
            "anthropic",
            r"C:\Users\someone\secret",
            PrivacyClass::CloudCleared,
            2000,
            0,
            250_000,
            2,
        ),
    ] {
        store.record_usage_event(&event).await.expect("record");
    }

    let (status, local) = call(app(state.clone()), Method::GET, "/api/v1/usage?window=5h").await;
    assert_eq!(status, StatusCode::OK, "{local}");
    for forbidden in ["Users", "someone", "secret", TOKEN, "thread_id", "message_id"] {
        assert!(!local.contains(forbidden), "{forbidden} in {local}");
    }
    let report: Value = serde_json::from_str(&local).expect("json");
    assert_eq!(report["window"], "5h");
    assert_eq!(report["bucket_secs"], 900);
    assert_eq!(report["totals"]["turns"], 4);
    assert_eq!(report["totals"]["cost_micro_usd"], 250_000);
    let savings = &report["privacy_savings"];
    assert_eq!(
        (
            &savings["local_turns"],
            &savings["reflex_turns"],
            &savings["cloud_cli_turns"],
            &savings["cloud_api_turns"],
        ),
        (&Value::from(1), &Value::from(1), &Value::from(1), &Value::from(1))
    );
    assert_eq!(savings["cached_tokens"], 800);
    assert_eq!(savings["redaction_count"], 8);
    let budget = &report["monthly_budget"];
    assert_eq!(budget["limit_usd"], 5.0);
    let spent = budget["spent_usd"].as_f64().expect("spent");
    assert!((spent - 0.25).abs() < 1e-9, "{spent}");
    assert_eq!(report["recent_failovers"].as_array().expect("failovers").len(), 2);
    let labels: Vec<&str> = report["by_profile"]
        .as_array()
        .expect("profiles")
        .iter()
        .filter_map(|p| p["profile_label"].as_str())
        .collect();
    assert!(labels.contains(&"unknown"), "{labels:?}");
    let health: Vec<&str> = report["cloud_health"]
        .as_array()
        .expect("health")
        .iter()
        .filter_map(|p| p["label"].as_str())
        .collect();
    assert_eq!(health, ["work", "backup"]);
    let external = report["external_quotas"].as_array().expect("quotas");
    assert_eq!(external.len(), 1, "configured profiles only: {external:?}");
    assert_eq!(external[0]["profile_label"], "work");
    assert_eq!(external[0]["session_pct_left"], 42.0);

    // A paired device sees the same report.
    let (status, remote) = call(remote_app(state.clone()), Method::GET, "/api/v1/usage?window=5h").await;
    assert_eq!(status, StatusCode::OK, "{remote}");
    let remote: Value = serde_json::from_str(&remote).expect("json");
    assert_eq!(remote["totals"], report["totals"]);

    for bad in ["/api/v1/usage?window=1y", "/api/v1/usage?thread_id=x"] {
        let (status, body) = call(app(state.clone()), Method::GET, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    // The default window.
    let (status, body) = call(app(state.clone()), Method::GET, "/api/v1/usage").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_str::<Value>(&body).expect("json")["window"], "7d");
}

/// Without a `quota_probe_cmd`, `external_quotas` is empty (and nothing is spawned).
#[tokio::test]
async fn without_a_quota_command_there_are_no_external_quotas() {
    let (state, _) = state().await;
    assert!(state.quota_probe.is_none());
    let (status, body) = call(app(state), Method::GET, "/api/v1/usage?window=30d").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let report: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(report["external_quotas"], serde_json::json!([]));
    assert_eq!(report["totals"]["turns"], 0);
    assert_eq!(report["monthly_budget"]["spent_usd"], 0.0);
}

/// The CLI probe spawns processes: on this machine only. A paired device gets `404`; locally each
/// CLI profile's `--version` is reported and a metadata-only audit row is written. Fails if the
/// route is served to paired devices: `200`.
#[tokio::test]
async fn the_cli_probe_is_for_this_machine_only() {
    let (state, store) = state().await;
    let (status, _) = call(
        remote_app(state.clone()),
        Method::POST,
        "/api/v1/models/cloud/probe",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let audit = AuditFilter {
        event_type: Some("cloud_probe".to_owned()),
        ..AuditFilter::default()
    };
    assert!(store.query_audit_events(&audit).await.expect("audit").is_empty());

    let (status, body) = call(app(state.clone()), Method::POST, "/api/v1/models/cloud/probe").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let report: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(
        report["profiles"],
        serde_json::json!([
            { "label": "work", "provider": "claude_cli", "available": true, "version": "2.1.0 (Claude Code)" },
            { "label": "backup", "provider": "gemini_cli", "available": false, "version": null },
        ])
    );
    let rows = store.query_audit_events(&audit).await.expect("audit");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, "checked");
    assert!(!rows[0].detail_json.contains("2.1.0"), "{}", rows[0].detail_json);
}
