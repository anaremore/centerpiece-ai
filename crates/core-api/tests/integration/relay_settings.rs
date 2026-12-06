//! Issue #42: the relay is set, changed and removed live in Settings → Devices, over real HTTP on a
//! loopback port, against real `relayd`s on `127.0.0.1`. No daemon restart, no `config.toml`.

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use core_api::{
    load_vault_settings, start_relay, stop_relay, AccessPolicy, AppState, DeviceService,
    ManagedByConfig, PairingConfig, SetupOptions,
};
use core_router::{LocalProviderConfig, ModelRouter, RouterConfig};
use core_store::{AuditFilter, AuditStore, SqliteStore, StoreKey};
use core_types::PrivacyPolicy;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::{net::TcpListener, time::sleep};

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";
const PATIENCE: Duration = Duration::from_secs(10);

struct Daemon {
    addr: SocketAddr,
    http: reqwest::Client,
    state: AppState,
    store: Arc<SqliteStore>,
}

impl Daemon {
    /// Starts like the daemon does: the relay from `config.toml` (`pinned`) wins, else the one
    /// saved in Settings.
    async fn start(store: Arc<SqliteStore>, pinned: Option<String>) -> Self {
        let saved = load_vault_settings(&store)
            .await
            .expect("vault")
            .and_then(|settings| settings.relay_url);
        let managed = ManagedByConfig {
            relay: pinned.is_some(),
            ..ManagedByConfig::default()
        };
        let router = ModelRouter::new(
            RouterConfig {
                local: LocalProviderConfig {
                    base_url: "http://127.0.0.1:9".to_owned(),
                    ..LocalProviderConfig::default()
                },
                ..RouterConfig::default()
            },
            PrivacyPolicy::default(),
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        let devices = DeviceService::load(
            Arc::clone(&store),
            PairingConfig {
                app_url: "https://app.example".to_owned(),
                relay_url: pinned.or(saved),
            },
        )
        .await
        .expect("devices");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let state = AppState::new(
            Arc::clone(&store),
            Arc::new(router),
            Arc::new(devices),
            AccessPolicy::new(TOKEN, addr).expect("policy"),
        )
        .with_setup(SetupOptions {
            managed,
            ..SetupOptions::default()
        });
        start_relay(&state).await;
        let app = core_api::app(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let http = reqwest::Client::builder().no_proxy().build().expect("client");
        Self {
            addr,
            http,
            state,
            store,
        }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self
            .http
            .request(method, format!("http://{}/api/v1{path}", self.addr))
            .bearer_auth(TOKEN)
            .timeout(Duration::from_secs(20));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        let text = response.text().await.expect("text");
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    async fn relay(&self, url: &str) -> (StatusCode, Value) {
        let body = json!({ "relay_url": url });
        self.call(Method::PUT, "/setup/settings", Some(body)).await
    }

    async fn status(&self) -> Value {
        let (status, body) = self.call(Method::GET, "/setup/status", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn pair_qr(&self) -> (StatusCode, Value) {
        self.call(Method::POST, "/devices/pair/qr", None).await
    }
}

fn store(dir: &TempDir) -> Arc<SqliteStore> {
    let key = StoreKey::from_bytes([4; 32]);
    Arc::new(SqliteStore::open(dir.path().join("t.db"), key).expect("store"))
}

/// Waits until `relay` has `rooms` rooms open (the daemon needs a moment to leave or join).
async fn rooms_settle(relay: &relayd::RelayHandle, check: impl Fn(usize) -> bool) -> usize {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let open = relay.open_rooms();
        if check(open) || Instant::now() > deadline {
            return open;
        }
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_relay_set_in_settings_works_at_once_and_after_a_restart() {
    let first_relay = relayd::spawn_local().await.expect("relay");
    let second_relay = relayd::spawn_local().await.expect("relay");
    let dir = TempDir::new().expect("dir");
    let daemon = Daemon::start(store(&dir), None).await;

    // Nothing configured: pairing says where to set a relay.
    let status = daemon.status().await;
    assert_eq!(status["relay_url"], Value::Null);
    assert_eq!(status["relay_pinned"], false);
    assert_eq!(status["relay_state"], "not_configured");
    let (code, body) = daemon.pair_qr().await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "relay_not_configured", "{body}");
    assert!(body.to_string().contains("Settings"), "{body}");

    // Plaintext to another machine, other schemes and look-alike hosts are refused, unechoed, and
    // nothing is saved.
    for bad in [
        "ws://relay.example",
        "http://relay.example",
        "https://relay.example",
        "ws://127.0.0.1.evil.example:8787",
        "ws://localhost@evil.example",
        "wss://relay.example/?token=x",
        "wss://",
        "relay.example",
    ] {
        let (code, body) = daemon.relay(bad).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{bad}: {body}");
        assert!(!body.to_string().contains("evil"), "{body}");
    }
    let (code, _) = daemon.relay(&"wss://a.example/".repeat(64)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(daemon.status().await["relay_url"], Value::Null);
    let saved = load_vault_settings(&daemon.store).await.expect("vault");
    assert_eq!(saved.and_then(|s| s.relay_url), None);

    // A public `wss://` relay is accepted and stored (it cannot be reached from the test).
    let (code, body) = daemon.relay("  wss://relay.example/  ").await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["relay_url"], "wss://relay.example");
    assert_eq!(daemon.status().await["relay_url"], "wss://relay.example");

    // A relay on this machine: pairing works at once, through the new relay.
    let first = first_relay.ws_url();
    let (code, body) = daemon.relay(&format!("{first}/")).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let (code, offer) = daemon.pair_qr().await;
    assert_eq!(code, StatusCode::OK, "{offer}");
    assert_eq!(offer["relay_url"], first.as_str());
    assert!(offer["url"].as_str().expect("url").contains(&first));
    assert!(rooms_settle(&first_relay, |open| open >= 1).await >= 1);
    let status = daemon.status().await;
    assert_eq!(status["relay_url"], first.as_str());
    assert_eq!(status["relay_state"], "connected");

    // Another relay: the old client leaves the first relay, the new one pairs on the second.
    let second = second_relay.ws_url();
    let (code, body) = daemon.relay(&second).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(rooms_settle(&first_relay, |open| open == 0).await, 0);
    let (code, offer) = daemon.pair_qr().await;
    assert_eq!(code, StatusCode::OK, "{offer}");
    assert_eq!(offer["relay_url"], second.as_str());
    assert!(rooms_settle(&second_relay, |open| open >= 1).await >= 1);
    // Saving the same relay again keeps the client and its open offer.
    let (code, _) = daemon.relay(&second).await;
    assert_eq!(code, StatusCode::OK);
    let (_, devices) = daemon.call(Method::GET, "/devices", None).await;
    assert_eq!(devices["pairing"]["qr_open"], true, "{devices}");
    assert_eq!(devices["pairing"]["relay_url"], second.as_str());

    // The audit log names the field, never the URL.
    let audit = daemon
        .store
        .query_audit_events(&AuditFilter::default())
        .await
        .expect("audit");
    let audit = serde_json::to_string(&audit).expect("json");
    assert!(audit.contains("relay_url"));
    assert!(!audit.contains(&second), "{audit}");

    // A restart on the same store uses the saved relay, with no configuration file.
    stop_relay(&daemon.state).await;
    daemon.store.checkpoint_wal().await.expect("checkpoint");
    let restarted = Daemon::start(Arc::clone(&daemon.store), None).await;
    assert_eq!(restarted.status().await["relay_url"], second.as_str());
    let (code, offer) = restarted.pair_qr().await;
    assert_eq!(code, StatusCode::OK, "{offer}");
    assert_eq!(offer["relay_url"], second.as_str());
    stop_relay(&restarted.state).await;
}

#[tokio::test]
async fn removing_the_relay_stops_the_client_and_pairing() {
    let relay = relayd::spawn_local().await.expect("relay");
    let dir = TempDir::new().expect("dir");
    let daemon = Daemon::start(store(&dir), None).await;
    let (code, body) = daemon.relay(&relay.ws_url()).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let (code, offer) = daemon.pair_qr().await;
    assert_eq!(code, StatusCode::OK, "{offer}");
    assert!(rooms_settle(&relay, |open| open >= 1).await >= 1);

    let (code, body) = daemon.relay("  ").await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["relay_url"], Value::Null);
    // The client left the relay, and the open offer is gone with it.
    assert_eq!(rooms_settle(&relay, |open| open == 0).await, 0);
    let status = daemon.status().await;
    assert_eq!(status["relay_url"], Value::Null);
    assert_eq!(status["relay_state"], "not_configured");
    let (_, devices) = daemon.call(Method::GET, "/devices", None).await;
    assert_eq!(devices["pairing"]["qr_open"], false, "{devices}");
    let (code, body) = daemon.pair_qr().await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "relay_not_configured");
    // Nothing comes back after a restart either.
    let saved = load_vault_settings(&daemon.store).await.expect("vault");
    assert_eq!(saved.and_then(|s| s.relay_url), None);
}

#[tokio::test]
async fn a_relay_pinned_by_the_configuration_cannot_be_changed() {
    let relay = relayd::spawn_local().await.expect("relay");
    let dir = TempDir::new().expect("dir");
    let daemon = Daemon::start(store(&dir), Some(relay.ws_url())).await;
    let status = daemon.status().await;
    assert_eq!(status["relay_pinned"], true);
    assert_eq!(status["managed_by_config"]["relay"], true);
    assert_eq!(status["relay_url"], relay.ws_url().as_str());
    for change in ["wss://relay.example", ""] {
        let (code, body) = daemon.relay(change).await;
        assert_eq!(code, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "managed_by_config", "{body}");
    }
    assert_eq!(daemon.status().await["relay_url"], relay.ws_url().as_str());
    let (code, offer) = daemon.pair_qr().await;
    assert_eq!(code, StatusCode::OK, "{offer}");
    stop_relay(&daemon.state).await;
}
