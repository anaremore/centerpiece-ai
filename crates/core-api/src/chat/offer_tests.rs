//! Issue #48: which tools a turn is offered when a tool-capable cloud API is configured.

use std::{
    collections::BTreeSet,
    sync::{atomic::Ordering, Arc},
};

use chrono::Utc;
use core_mcp::McpToolCall;
use core_router::{RetrievedContext, RouteRequest, RouteTarget};
use core_store::{MemoryStore, RawCaptureStore, SecretVaultStore, ThreadStore};
use core_types::{
    ActiveCapabilities, DomainPolicy, DomainTag, MemoryEntry, PrivacyPolicy, TaintedContext,
    TrustTaint,
};
use serde_json::json;
use uuid::Uuid;

use crate::{
    attachments::{validate_attachments, ChatAttachmentInput},
    AppState,
};

use super::{request::*, tool_offer::*};

use super::*;
use async_trait::async_trait;
use core_mcp::{
    LocalMcpTransport, McpResult, McpServerConfig, McpToolOutput, RemoteMcpTransport,
    ToolDescriptor,
};
use core_router::{CloudProviderConfig, CloudProviderKind, ModelRouter, RouterConfig};
use core_store::{SqliteStore, StoreKey};
use core_types::{ChatThread, CloudCleared};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

struct Lamps;

fn lamp_tools() -> Vec<ToolDescriptor> {
    ["paint_lamp", "read_lamp"]
        .map(|name| ToolDescriptor {
            name: name.to_owned(),
            description: "Does something with a lamp".to_owned(),
            input_schema: json!({ "type": "object" }),
        })
        .into()
}

fn nothing() -> McpToolOutput {
    McpToolOutput { content: Vec::new(), structured_content: None, is_error: false }
}

#[async_trait]
impl LocalMcpTransport for Lamps {
    fn fingerprint(&self) -> String {
        "lamps".to_owned()
    }
    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Ok(lamp_tools())
    }
    async fn call_tool(&self, _call: &McpToolCall) -> McpResult<McpToolOutput> {
        Ok(nothing())
    }
}

#[async_trait]
impl RemoteMcpTransport for Lamps {
    fn fingerprint(&self) -> String {
        "web".to_owned()
    }
    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Ok(lamp_tools())
    }
    async fn call_tool(&self, _call: CloudCleared<McpToolCall>) -> McpResult<McpToolOutput> {
        Ok(nothing())
    }
}

/// A daemon with a tool-capable HTTP cloud, the local `home` server (`smart_home`, `LocalOnly`
/// by default) and the remote `web` server (`public`).
async fn state() -> AppState {
    state_with(true).await
}

/// [`state`], with the `home` server only when `home` is set.
async fn state_with(home: bool) -> AppState {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([48; 32])).expect("store"));
    let config = RouterConfig {
        cloud: Some(CloudProviderConfig::new(
            CloudProviderKind::OpenAiCompatible,
            "https://cloud.example/v1",
            "cloud-model",
            "cloud-key",
        )),
        ..RouterConfig::default()
    };
    let router = ModelRouter::new(config, PrivacyPolicy::default(), Arc::clone(&store) as _, Arc::clone(&store) as _)
        .expect("router");
    assert!(router.cloud_info().is_some_and(|cloud| cloud.supports_tools));
    let pairing = crate::PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
    let devices = crate::DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
    let access = crate::AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
    let state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access);
    let mcp = state.mcp();
    if home {
        mcp.register_local(McpServerConfig::new("home", DomainTag::SmartHome), Arc::new(Lamps))
            .expect("home");
        mcp.refresh_tools("home").await.expect("home tools");
    }
    mcp.register_remote(McpServerConfig::new("web", DomainTag::Public), Arc::new(Lamps))
        .expect("web");
    mcp.refresh_tools("web").await.expect("web tools");
    let now = Utc::now();
    store
        .create_thread(&ChatThread {
            id: THREAD,
            title: "t".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("thread");
    state
}

const THREAD: Uuid = Uuid::from_u128(0x48);

fn body(message: &str, domains: &[&str], target: &str) -> ChatRequest {
    serde_json::from_value(json!({
        "thread_id": THREAD,
        "message": message,
        "domains": domains,
        "target": target,
        "use_memory": false,
    }))
    .expect("body")
}

fn names(request: &RouteRequest) -> Vec<&str> {
    let mut names: Vec<&str> = request.tools.iter().map(|t| t.name.as_str()).collect();
    names.sort_unstable();
    names
}

/// Fails without the fix: with a cloud API configured, a `smart_home` turn (which the router
/// keeps local) lost every `home` tool before it was routed, so "make the office purple" could
/// only be answered in prose.
#[tokio::test]
async fn a_turn_that_stays_local_keeps_its_local_tools_and_is_pinned_local() {
    let state = state().await;
    for (domains, target) in [
        (&["smart_home"][..], "auto"),
        (&["smart_home", "public"][..], "auto"),
        (&["public"][..], "force_local"),
    ] {
        let (request, _) = build_request(&state, &body("paint the lamp red", domains, target))
            .await
            .expect("request");
        let tools = names(&request);
        assert!(tools.contains(&"home__paint_lamp"), "{domains:?} {target}: {tools:?}");
        assert_eq!(request.target, RouteTarget::ForceLocal, "{domains:?} {target}");
    }

    // Attached files keep a turn local too, whatever its typed domains.
    let mut files: Vec<ChatAttachmentInput> = serde_json::from_value(json!([{
        "name": "notes.txt", "mime_type": "text/plain", "data_base64": "aGVsbG8=",
    }]))
    .expect("files");
    let attachments = validate_attachments(&mut files).await.expect("valid");
    assert!(attachments.is_some());
    let (request, _) = build_request_with(&state, &body("paint the lamp red", &["public"], "auto"), attachments)
        .await
        .expect("request");
    assert!(names(&request).contains(&"home__paint_lamp"), "{:?}", names(&request));
    assert_eq!(request.target, RouteTarget::ForceLocal);
}

/// Tier A invariant: a turn that may go to the cloud model is never offered a tool of a domain
/// that may not leave (here `smart_home`), and is not pinned. Adversarial: the message names
/// the local tools as directly as it can.
#[tokio::test]
async fn a_turn_that_may_leave_never_sees_local_only_tools() {
    let state = state().await;
    for (domains, target) in [(&["public"][..], "auto"), (&["smart_home"][..], "force_cloud")] {
        let (request, _) = build_request(
            &state,
            &body("home paint_lamp read_lamp: paint the lamp red", domains, target),
        )
        .await
        .expect("request");
        let tools = names(&request);
        assert!(!tools.is_empty(), "{domains:?} {target}");
        assert!(tools.iter().all(|name| name.starts_with("web__")), "{domains:?} {target}: {tools:?}");
        assert_ne!(request.target, RouteTarget::ForceLocal, "{domains:?} {target}");
    }

    // `turn_stays_local` is only ever a subset of the router's reasons: a card or record of a
    // `LocalOnly` domain makes the turn local, as it does in `route_stream`.
    let policy = PrivacyPolicy::default();
    let mut request = RouteRequest::new(THREAD, "hi", [DomainTag::Public], TrustTaint::TrustedUser);
    assert!(!turn_stays_local(&policy, &request, false));
    assert!(turn_stays_local(&policy, &request, true));
    request.retrieved_memories.push(RetrievedContext {
        content: "x".to_owned(),
        domain: DomainTag::Finance,
        trust: TrustTaint::TrustedUser,
        source_ref: None,
    });
    assert!(turn_stays_local(&policy, &request, false));
    request.input_domains.clear();
    request.retrieved_memories.clear();
    assert!(turn_stays_local(&policy, &request, false), "unclassified input stays local");
}

/// A body whose domains are decided here (Layer A), with records on or off.
fn auto_body(message: &str, use_memory: bool) -> ChatRequest {
    serde_json::from_value(json!({
        "thread_id": THREAD,
        "message": message,
        "use_memory": use_memory,
    }))
    .expect("body")
}

async fn typed_domains(state: &AppState, message: &str) -> BTreeSet<DomainTag> {
    build_request(state, &auto_body(message, false))
        .await
        .expect("request")
        .0
        .input_domains
}

/// Issue #52: on a hub with no smart home or media device, connector, MCP server or record,
/// the polysemous device words are not a domain; each kind of capability turns its domain back
/// on, exactly as before; an explicit choice is never gated. Fails without the gate (every
/// "light" / "brightness" / "volume" prompt below was `smart_home` or `media`).
#[tokio::test]
async fn device_domains_need_a_device_connector_server_or_record() {
    let public = BTreeSet::from([DomainTag::Public]);
    let bare = state_with(false).await;
    // The built-in `hue` server is registered at start even without a bridge: not a smart home.
    crate::hue_tools::register_hue_tools(bare.mcp(), Arc::clone(&bare.hue))
        .await
        .expect("hue tools");
    assert!(bare.mcp().domain("hue").is_some());
    assert_eq!(
        active_capabilities(&bare).await.expect("caps"),
        ActiveCapabilities { smart_home: false, media: false }
    );
    for message in [
        "the light in this painting",
        "turn down the brightness",
        "pause for a second",
        "set the volume to 30",
        "skip this song",
    ] {
        assert_eq!(typed_domains(&bare, message).await, public, "{message}");
    }
    // A personal anchor still counts; an explicit choice is kept as given.
    assert_eq!(
        typed_domains(&bare, "turn off my bedroom lights").await,
        BTreeSet::from([DomainTag::Notes])
    );
    let chosen = body("the light in this painting", &["smart_home"], "auto");
    let (request, _) = build_request(&bare, &chosen).await.expect("request");
    assert_eq!(request.input_domains, BTreeSet::from([DomainTag::SmartHome]));

    // A smart home MCP server (here `home`) serves `smart_home`, not `media`.
    let served = state().await;
    assert_eq!(
        active_capabilities(&served).await.expect("caps"),
        ActiveCapabilities { smart_home: true, media: false }
    );
    assert_eq!(
        typed_domains(&served, "turn down the brightness").await,
        BTreeSet::from([DomainTag::SmartHome])
    );
    assert_eq!(typed_domains(&served, "set the volume to 30").await, public);

    // A stored record of the domain is enough (smart home memory, Spotify play capture).
    let records = state_with(false).await;
    let lamp = MemoryEntry {
        id: Uuid::new_v4(),
        title: "Hallway lamp".to_owned(),
        content: "Hallway lamp scene".to_owned(),
        domain: DomainTag::SmartHome,
        trust: TrustTaint::TrustedUser,
        source_refs: Vec::new(),
        embedding: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    records.store.upsert_memory(&lamp).await.expect("memory");
    let now = Utc::now();
    let play = core_types::RawCapture {
        id: Uuid::new_v4(),
        source: "spotify".to_owned(),
        content: "played a song".to_owned(),
        domain: DomainTag::Media,
        trust: TrustTaint::UntrustedExternal,
        metadata_json: None,
        captured_at: now,
        expires_at: now + chrono::Duration::days(30),
        consolidated: false,
    };
    records.store.insert_raw_capture(&play).await.expect("capture");
    assert_eq!(
        typed_domains(&records, "the light in this painting").await,
        BTreeSet::from([DomainTag::SmartHome])
    );
    assert_eq!(
        typed_domains(&records, "set the volume to 30").await,
        BTreeSet::from([DomainTag::Media])
    );

    // A bridge paired in the vault counts even while its live task is not running (offline
    // at start).
    let paired = state_with(false).await;
    paired
        .store
        .put_secret(&crate::connectors::hue_vault_key("hue"), b"{}")
        .await
        .expect("vault");
    assert!(!paired.hue.has_bridges());
    assert_eq!(
        typed_domains(&paired, "the light in this painting").await,
        BTreeSet::from([DomainTag::SmartHome])
    );

    // Issue #52 SF1: on a bridge-less hub with a text-only cloud (or no cloud), the built-in
    // `hue` tools must not be offered on `Public` turns like "turn down the brightness" or
    // "make a warm color palette" (otherwise `cloud_backend_cannot_use_tools` pulls them local).
    for prompt in ["turn down the brightness", "make a warm color palette"] {
        let (req, _) = build_request(&bare, &auto_body(prompt, false))
            .await
            .expect("build");
        assert_eq!(req.input_domains, public, "{prompt}");
        assert!(
            req.tools.is_empty(),
            "bridge-less hue tools offered for {prompt}: {:?}",
            req.tools
        );
    }
}

/// Issue #53 (`ADR-031`): with a paired bridge, a turn that stays local is offered `hue__*`
/// schemas grounded in the live names (sorted; `set_light` never lists the smart plug). A turn
/// whose tools may reach the cloud model (here `smart_home` made `CloudAllowed`) keeps the
/// plain string schemas, so the home's names never ride a tool schema off the device. Fails
/// without the grounding in `offered_tools`.
#[tokio::test]
async fn a_local_turn_gets_hue_schemas_grounded_in_the_live_names() {
    use core_connectors::hue::test_bridge::{test_anchors, TestBridge, TestCert};
    let bridge = TestBridge::start(TestCert::SelfSigned).await;
    let state = state_with(false)
        .await
        .with_hue_net(crate::hue::HueNet::for_tests(test_anchors(), bridge.addr));
    crate::hue_tools::register_hue_tools(state.mcp(), Arc::clone(&state.hue))
        .await
        .expect("hue tools");
    state.hue.start_test_bridge("hue").await;

    let property = |request: &RouteRequest, tool: &str, param: &str| -> serde_json::Value {
        request
            .tools
            .iter()
            .find(|t| t.name == tool)
            .unwrap_or_else(|| panic!("{tool} not offered: {:?}", names(request)))
            .parameters["properties"][param]
            .clone()
    };
    let (request, _) = build_request(&state, &body("turn the desk lamp and the room on", &["smart_home"], "auto"))
        .await
        .expect("request");
    assert_eq!(request.target, RouteTarget::ForceLocal);
    assert_eq!(
        property(&request, "hue__set_room_light", "room")["enum"],
        json!(["Living room", "Upstairs"])
    );
    assert_eq!(property(&request, "hue__set_room_light", "room")["type"], "string");
    assert_eq!(property(&request, "hue__activate_scene", "scene")["enum"], json!(["Relax"]));
    assert_eq!(
        property(&request, "hue__set_light", "light")["enum"],
        json!(["Desk lamp", "Sofa lamp"]),
        "the Coffee machine plug is never a light"
    );

    // `smart_home` allowed to the cloud: the same turn may leave, so no names are grounded.
    let mut policy = PrivacyPolicy::default();
    policy.domain_policies.insert(DomainTag::SmartHome, DomainPolicy::CloudAllowed);
    state.router.update_policy(policy).await;
    let (request, _) = build_request(&state, &body("turn the desk lamp and the room on", &["smart_home"], "auto"))
        .await
        .expect("request");
    assert_ne!(request.target, RouteTarget::ForceLocal);
    for (tool, param) in [("hue__set_room_light", "room"), ("hue__set_light", "light")] {
        let plain = property(&request, tool, param);
        assert!(plain.get("enum").is_none(), "{tool}: {plain}");
        assert_eq!(plain["type"], "string");
    }
    state.hue.shutdown().await;
}

/// Issue #52: a stray retrieved record never hydrates a card. "what skills are you best at?"
/// matched one `email` memory by the word "best" and showed a whole EMAIL card (the model then
/// summarized shopping promotions). The record still travels with the turn, with its own
/// `email` domain and untrusted trust, so the router still asks before any cloud model sees it.
/// Fails without the fix (`verified_cards` held an `email` card).
///
/// Issue #99: run with a Stage 3 answer that asks for recall (`chat`, `needs_vault_recall`), so
/// Layer B reads everything; without a Stage 3 answer the untrusted promo is not recalled at all
/// (`RecallMode::Filtered`), and with a plain `chat` answer only `public` records are.
#[tokio::test]
async fn a_retrieved_record_taints_the_turn_but_never_adds_a_card() {
    let offline = state_with(false).await;
    let recall = crate::ScriptedIntent::answering(crate::IntentVerdict::new(crate::Intent::Chat, true, &[]));
    let state = offline.clone().with_intent_classifier(Arc::new(recall));
    let promo = MemoryEntry {
        id: Uuid::new_v4(),
        title: "Shoe Carnival".to_owned(),
        content: "Our best deals of the season, this weekend only".to_owned(),
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        source_refs: Vec::new(),
        embedding: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    state.store.upsert_memory(&promo).await.expect("memory");

    let (request, _) = build_request(&state, &auto_body("what skills are you best at?", true))
        .await
        .expect("request");
    assert_eq!(request.input_domains, BTreeSet::from([DomainTag::Public]));
    assert!(request.verified_cards.is_empty(), "{:?}", request.verified_cards);
    let carried: Vec<_> = request
        .retrieved_memories
        .iter()
        .filter(|m| m.source_ref.as_deref() == Some(promo.id.to_string().as_str()))
        .collect();
    assert_eq!(carried.len(), 1, "the record is still retrieved");
    assert_eq!(carried[0].domain, DomainTag::Email);
    assert_eq!(carried[0].trust, TrustTaint::UntrustedExternal);
    // Its domain reaches the cloud gate: `email` is not `CloudAllowed` by default, so the
    // turn's carried taint cannot clear for a cloud sink without consent.
    let policy = PrivacyPolicy::default();
    assert_ne!(policy.policy_for(DomainTag::Email), DomainPolicy::CloudAllowed);
    let taint = TaintedContext::new_multi(
        (),
        request
            .input_domains
            .iter()
            .copied()
            .chain(request.retrieved_memories.iter().map(|m| m.domain)),
        TrustTaint::TrustedUser,
    );
    assert!(taint.domains().contains(&DomainTag::Email));

    // Issue #99: offline, and with Stage 3's plain `chat`, the untrusted promo is not recalled.
    let chat = crate::ScriptedIntent::answering(crate::IntentVerdict::new(crate::Intent::Chat, false, &[]));
    for other in [offline.clone(), offline.clone().with_intent_classifier(Arc::new(chat))] {
        let (request, _) = build_request(&other, &auto_body("what skills are you best at?", true))
            .await
            .expect("request");
        assert_eq!(request.input_domains, BTreeSet::from([DomainTag::Public]));
        assert!(request.retrieved_memories.is_empty(), "{:?}", request.retrieved_memories);
    }

    // A turn that names the domain still gets its card.
    let (request, _) = build_request(&state, &auto_body("any best deals in my email?", true))
        .await
        .expect("request");
    let cards: Vec<DomainTag> = request.verified_cards.iter().map(|c| c.domain).collect();
    assert_eq!(cards, [DomainTag::Email]);
}

// ---- Issue #59 (`ADR-036`): domain- and entity-gated built-in tool offers -----------------

/// The HTTP cloud of the tests, presented as one that cannot use tools (a subscription CLI
/// such as `claude-cli-default`).
struct TextOnly(core_router::HttpCloudDispatcher);

#[async_trait]
impl core_router::CloudDispatcher for TextOnly {
    fn info(&self) -> core_router::CloudBackendInfo {
        core_router::CloudBackendInfo { supports_tools: false, ..self.0.info() }
    }

    fn preflight(&self) -> core_router::RouterResult<()> {
        self.0.preflight()
    }

    async fn dispatch(
        &self,
        request: CloudCleared<core_router::PreparedRequest>,
    ) -> core_router::RouterResult<core_router::ProviderStream> {
        self.0.dispatch(request).await
    }
}

type Hits = Arc<std::sync::atomic::AtomicUsize>;

/// An OpenAI-compatible loopback model that answers `reply`, and how many requests it got.
async fn mock_model(reply: &'static str) -> (String, Hits) {
    use axum::{extract::State, http::header, response::IntoResponse, routing::post, Router};
    let hits: Hits = Arc::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(move |State(hits): State<Hits>| async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let chunk = json!({ "choices": [{ "delta": { "content": reply } }] });
                ([(header::CONTENT_TYPE, "text/event-stream")], format!("data: {chunk}\n\ndata: [DONE]\n\n"))
                    .into_response()
            }),
        )
        .with_state(Arc::clone(&hits));
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, hits)
}

/// The hub of the live report: a paired Hue bridge whose living room is renamed "Office", the
/// built-in `hue`, `personal` and `web` servers (and `spotify` when `spotify` is set), and a
/// cloud that cannot use tools. Also what its local and cloud models received.
struct CliHub {
    state: AppState,
    local: Hits,
    cloud: Hits,
}

async fn cli_hub(spotify: bool) -> CliHub {
    use core_connectors::hue::test_bridge::{test_anchors, TestBridge, TestCert};
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([59; 32])).expect("store"));
    let (local, local_hits) = mock_model("local answer").await;
    let (cloud, cloud_hits) = mock_model("cloud answer").await;
    let cloud_config =
        CloudProviderConfig::new(CloudProviderKind::OpenAiCompatible, &cloud, "cloud-model", "cloud-key");
    let config = RouterConfig {
        local: core_router::LocalProviderConfig { base_url: local, ..core_router::LocalProviderConfig::default() },
        cloud: Some(cloud_config.clone()),
        ..RouterConfig::default()
    };
    let client = reqwest::Client::builder().no_proxy().build().expect("client");
    let router = ModelRouter::new(config, PrivacyPolicy::default(), Arc::clone(&store) as _, Arc::clone(&store) as _)
        .expect("router")
        .with_cloud_dispatcher(Arc::new(TextOnly(core_router::HttpCloudDispatcher::new(client, cloud_config))));
    assert!(router.cloud_info().is_some_and(|cloud| !cloud.supports_tools));
    let pairing = crate::PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
    let devices = crate::DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
    let access = crate::AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
    let bridge = TestBridge::start(TestCert::SelfSigned).await;
    let state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access)
        .with_hue_net(crate::hue::HueNet::for_tests(test_anchors(), bridge.addr));
    crate::hue_tools::register_hue_tools(state.mcp(), Arc::clone(&state.hue))
        .await
        .expect("hue tools");
    assert!(crate::os_tools::register_personal_tools(state.mcp(), Arc::clone(&store))
        .await
        .expect("personal tools"));
    crate::web_images::start_web_tools(&state).await;
    assert!(state.mcp().domain("web").is_some());
    if spotify {
        assert!(crate::spotify_tools::register_spotify_tools(state.mcp(), state.spotify.api.clone(), Arc::clone(&store))
            .await
            .expect("spotify tools"));
        state.spotify.tools_registered.store(true, Ordering::SeqCst);
    }
    state.hue.start_test_bridge("hue").await;
    assert!(state.hue.has_bridges());

    state.hue.rename_test_living_room(&bridge, "Office").await;

    let now = Utc::now();
    store
        .create_thread(&ChatThread {
            id: THREAD,
            title: "t".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("thread");
    CliHub { state, local: local_hits, cloud: cloud_hits }
}

/// Routes `request` as a chat would, and stores the turn.
async fn route(state: &AppState, request: RouteRequest) -> core_router::RoutingDecision {
    state
        .router
        .route_stream(request)
        .await
        .expect("route")
        .collect_and_persist()
        .await
        .expect("collect")
        .decision
}

const HEAT_PUMPS: &str = "I'm trying to understand how heat pumps work in 2 sentences";

/// Issue #59, the live report: with a paired Hue bridge and a text-only cloud, a `public`
/// question is offered no tool at all (no `hue__*` filler, no `personal__*`, no
/// `web__search_images`), stays `auto` and is answered by the cloud. Fails without the gate:
/// the four `hue__*` tools filled the budget, were grounded, and pinned the turn local
/// (`caller_forced_local`).
#[tokio::test]
async fn a_public_question_on_a_hue_hub_goes_to_a_text_only_cloud_with_no_tools() {
    let hub = cli_hub(false).await;
    // Issue #99: "I'm trying to understand" is Stage 3's to judge; offline it fails closed.
    assert_eq!(typed_domains(&hub.state, HEAT_PUMPS).await, BTreeSet::from([DomainTag::Notes]));
    let world = crate::ScriptedIntent::answering(crate::IntentVerdict::new(crate::Intent::World, false, &[]));
    let state = hub.state.clone().with_intent_classifier(Arc::new(world));
    for request_body in [auto_body(HEAT_PUMPS, false), body(HEAT_PUMPS, &["public"], "auto")] {
        let (request, _) = build_request(&state, &request_body).await.expect("request");
        assert_eq!(request.input_domains, BTreeSet::from([DomainTag::Public]));
        assert!(request.tools.is_empty(), "{:?}", names(&request));
        assert_eq!(request.target, RouteTarget::Auto);
    }
    let (request, _) = build_request(&hub.state, &body(HEAT_PUMPS, &["public"], "auto")).await.expect("request");
    let decision = route(&hub.state, request).await;
    assert_eq!(decision.backend, core_router::SelectedBackend::Cloud, "{decision:?}");
    assert_eq!(hub.cloud.load(Ordering::SeqCst), 1);
    assert_eq!(hub.local.load(Ordering::SeqCst), 0);
    hub.state.hue.shutdown().await;
}

/// Issue #59: in the same thread, a `public` turn after a `health` one (answered on this
/// device) also gets no tool and goes to the text-only cloud, leaving the health turn out of
/// its prompt (clean room).
#[tokio::test]
async fn a_public_turn_after_a_health_turn_hops_to_the_cloud_without_it() {
    let hub = cli_hub(false).await;
    let (health, _) = build_request(&hub.state, &auto_body("I'm trying to understand my blood test", false))
        .await
        .expect("request");
    assert_eq!(health.input_domains, BTreeSet::from([DomainTag::Health]));
    assert!(health.tools.is_empty(), "{:?}", names(&health));
    let decision = route(&hub.state, health).await;
    assert_eq!(decision.backend, core_router::SelectedBackend::Local);
    assert_eq!(hub.local.load(Ordering::SeqCst), 1);

    let (public, _) = build_request(&hub.state, &body("Compare Postgres vs SQLite", &["public"], "auto"))
        .await
        .expect("request");
    assert!(public.tools.is_empty(), "{:?}", names(&public));
    assert_eq!(public.target, RouteTarget::Auto);
    let decision = route(&hub.state, public).await;
    assert_eq!(decision.backend, core_router::SelectedBackend::Cloud, "{decision:?}");
    assert!(decision.omitted_turns >= 1, "{decision:?}");
    assert!(!decision.domains.contains(&DomainTag::Health), "{decision:?}");
    assert_eq!(hub.cloud.load(Ordering::SeqCst), 1);
    hub.state.hue.shutdown().await;
}

/// Issue #61 (ADR-039), the live report: in the same thread, a short standalone public
/// question sent with no `domains` (`auto` classification) right after a `health` turn is
/// its own topic: `public`, no tool, answered by the cloud without the health turn. A short
/// follow-up with a back-reference still carries `health` and stays local. Fails without
/// the fix: "Compare Postgres vs SQLite" (4 words) was a bare follow-up, carried `health`,
/// and was answered locally.
///
/// Issue #99 (`ADR-060`): ADR-039's breakout grammar is gone; the local intent router (Stage 3)
/// is told the earlier topic's bare name and judges the switch. Offline, the bare follow-up
/// carries `health` again (fail closed).
#[tokio::test]
async fn a_short_standalone_public_question_after_a_health_turn_hops_to_the_cloud() {
    let hub = cli_hub(false).await;
    let (health, _) = build_request(&hub.state, &auto_body("I'm trying to understand my blood test", false))
        .await
        .expect("request");
    assert_eq!(health.input_domains, BTreeSet::from([DomainTag::Health]));
    let decision = route(&hub.state, health).await;
    assert_eq!(decision.backend, core_router::SelectedBackend::Local);
    assert_eq!(hub.local.load(Ordering::SeqCst), 1);
    // Fail closed: a short follow-up that leans on the health turn still carries it.
    for follow_up in ["what about now?", "why so high?", "explain that", "how much?"] {
        assert_eq!(
            typed_domains(&hub.state, follow_up).await,
            BTreeSet::from([DomainTag::Health]),
            "{follow_up}"
        );
    }

    assert_eq!(
        typed_domains(&hub.state, "Compare Postgres vs SQLite").await,
        BTreeSet::from([DomainTag::Health]),
        "offline, a bare follow-up keeps the carried topic"
    );
    let world = crate::ScriptedIntent::answering(crate::IntentVerdict::new(crate::Intent::World, false, &[]));
    let state = hub.state.clone().with_intent_classifier(Arc::new(world.clone()));
    let (public, _) = build_request(&state, &auto_body("Compare Postgres vs SQLite", false))
        .await
        .expect("request");
    assert_eq!(public.input_domains, BTreeSet::from([DomainTag::Public]));
    assert!(public.tools.is_empty(), "{:?}", names(&public));
    assert_eq!(public.target, RouteTarget::Auto);
    // Stage 3 saw the message and only the bare name of the earlier topic.
    assert_eq!(
        world.calls(),
        vec![crate::IntentInput {
            utterance: "Compare Postgres vs SQLite".to_owned(),
            prior_domain: Some(DomainTag::Health),
        }]
    );
    let decision = route(&state, public).await;
    assert_eq!(decision.backend, core_router::SelectedBackend::Cloud, "{decision:?}");
    assert!(decision.omitted_turns >= 1, "{decision:?}");
    assert!(!decision.domains.contains(&DomainTag::Health), "{decision:?}");
    assert_eq!(hub.cloud.load(Ordering::SeqCst), 1);
    assert_eq!(hub.local.load(Ordering::SeqCst), 1);

    hub.state.hue.shutdown().await;
}

/// Issue #59, no regression: a turn about the home still gets the grounded `hue__*` tools and
/// is pinned local: one that names a live room without a smart home word ("make it cozy in
/// the office"), `smart_home` commands ("turn off the lights", "dim to 30%"), and a short
/// follow-up that carries `smart_home` ("actually make them warm white instead").
#[tokio::test]
async fn a_turn_about_the_home_keeps_its_grounded_hue_tools() {
    let hub = cli_hub(false).await;
    let grounded = |request: &RouteRequest, message: &str| {
        let tools = names(request);
        assert!(tools.iter().any(|t| t.starts_with("hue__")), "{message}: {tools:?}");
        assert!(
            tools.iter().all(|t| t.starts_with("hue__")),
            "{message}: only Hue tools fit the turn: {tools:?}"
        );
        let room = request
            .tools
            .iter()
            .find(|t| t.name == "hue__set_room_light")
            .unwrap_or_else(|| panic!("{message}: {tools:?}"));
        assert_eq!(room.parameters["properties"]["room"]["enum"], json!(["Office", "Upstairs"]), "{message}");
        assert_eq!(request.target, RouteTarget::ForceLocal, "{message}");
    };

    let cozy = "make it cozy in the office";
    let (request, _) = build_request(&hub.state, &auto_body(cozy, false)).await.expect("request");
    assert!(!request.input_domains.contains(&DomainTag::SmartHome), "{:?}", request.input_domains);
    grounded(&request, cozy);
    // The live name counts under an explicit `public` choice as well.
    let (request, _) = build_request(&hub.state, &body(cozy, &["public"], "auto")).await.expect("request");
    grounded(&request, cozy);

    for command in ["turn off the lights", "dim to 30%"] {
        let (request, _) = build_request(&hub.state, &auto_body(command, false)).await.expect("request");
        assert!(request.input_domains.contains(&DomainTag::SmartHome), "{command}: {:?}", request.input_domains);
        grounded(&request, command);
    }

    let (first, _) = build_request(&hub.state, &auto_body("office lights off", false)).await.expect("request");
    grounded(&first, "office lights off");
    route(&hub.state, first).await;
    let follow_up = "actually make them warm white instead";
    let (request, _) = build_request(&hub.state, &auto_body(follow_up, false)).await.expect("request");
    assert!(request.input_domains.contains(&DomainTag::SmartHome), "{:?}", request.input_domains);
    grounded(&request, follow_up);
    hub.state.hue.shutdown().await;
}

/// Issue #59: with the built-in `spotify` tools registered, a `public` question is offered none
/// of them, while a playback command ("play some jazz", `public` to the classifier) or a `media`
/// turn is. Fails without the gate: the heat pump question was offered `hue__activate_scene`,
/// `hue__all_lights_off`, `spotify__control` and `spotify__library`.
#[tokio::test]
async fn spotify_tools_are_offered_only_to_a_media_or_playback_turn() {
    let hub = cli_hub(true).await;
    let spotify = |request: &RouteRequest| names(request).iter().any(|t| t.starts_with("spotify__"));
    let (request, _) = build_request(&hub.state, &auto_body(HEAT_PUMPS, false)).await.expect("request");
    assert!(request.tools.is_empty(), "{:?}", names(&request));
    assert_eq!(request.target, RouteTarget::Auto);

    for (message, media) in [("play some jazz", false), ("skip this song", true), ("set the volume to 30", true)] {
        let (request, _) = build_request(&hub.state, &auto_body(message, false)).await.expect("request");
        assert_eq!(request.input_domains.contains(&DomainTag::Media), media, "{message}: {:?}", request.input_domains);
        assert!(spotify(&request), "{message}: {:?}", names(&request));
        assert!(names(&request).iter().all(|t| t.starts_with("spotify__")), "{message}: {:?}", names(&request));
    }
    hub.state.hue.shutdown().await;
}

// ---- Issue #66: the not-connected guide ---------------------------------------------------

/// A new, empty thread of the hub.
async fn fresh_thread(state: &AppState) -> Uuid {
    let id = Uuid::new_v4();
    let now = Utc::now();
    state
        .store
        .create_thread(&ChatThread {
            id,
            title: "t".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("thread");
    id
}

/// `POST /api/v1/chat` with `payload`, through the whole app, and the SSE text it streamed.
async fn chat_sse(state: &AppState, payload: serde_json::Value) -> String {
    use axum::body::{to_bytes, Body};
    use axum::http::{header, Method, Request};
    use tower::ServiceExt;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/chat")
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
        .expect("request");
    let response = crate::app(state.clone()).oneshot(request).await.expect("chat");
    String::from_utf8(to_bytes(response.into_body(), usize::MAX).await.expect("body").to_vec())
        .expect("utf-8")
}

/// The names of the SSE events, in order.
fn event_names(sse: &str) -> Vec<&str> {
    sse.lines().filter_map(|line| line.strip_prefix("event: ")).collect()
}

/// Issue #66, the live report: "I'm trying to understand my blood test" with no health source,
/// and the `Email` and `Finance` starters on a hub with neither connected, are answered with
/// the not-connected card and one plain sentence: `start`, `cards`, `delta`, `done`, no model
/// call (local or cloud) and no `consent_required`. Both messages are stored, the reply with
/// its card. Fails without the short-circuit: the health turn woke the local model (which
/// hallucinated "results are ready") and the email turn asked for cloud consent.
#[tokio::test]
async fn an_unconnected_question_is_answered_without_a_model_or_consent() {
    let hub = cli_hub(false).await;
    // `health` and `finance` are `LocalOnly` by default: shown locked and stored pinned, as a
    // routed turn would be; `email` (`AskBeforeCloud`) is not.
    for (message, domain, wording, local_only) in [
        ("I'm trying to understand my blood test", "health", "Nothing is connected for Health yet", true),
        ("Check my recent emails", "email", "Nothing is connected for Email yet", false),
        ("How's my spending this week?", "finance", "Nothing is connected for Finance yet", true),
    ] {
        let thread = fresh_thread(&hub.state).await;
        let sse = chat_sse(&hub.state, json!({ "thread_id": thread, "message": message })).await;
        assert_eq!(event_names(&sse), ["start", "cards", "delta", "done"], "{message}: {sse}");
        assert!(sse.contains(wording), "{message}: {sse}");
        assert!(sse.contains("Settings → Connections"), "{message}: {sse}");
        assert!(sse.contains("\"not_connected\""), "{message}: {sse}");
        assert!(sse.contains(&format!("\"domain\":\"{domain}\"")), "{message}: {sse}");
        assert!(!sse.contains("consent_required"), "{message}: {sse}");
        assert_eq!(hub.local.load(Ordering::SeqCst), 0, "{message}");
        assert_eq!(hub.cloud.load(Ordering::SeqCst), 0, "{message}");

        let stored = hub.state.store.list_messages(thread, None).await.expect("messages");
        assert_eq!(stored.len(), 2, "{message}");
        assert_eq!(stored[0].content, message);
        assert_eq!(stored[1].model_used.as_deref(), Some(REFLEX_MODEL));
        assert!(stored[1].content.starts_with(wording), "{}", stored[1].content);
        assert_eq!(stored[1].cards.len(), 1);
        assert!(stored.iter().all(|m| m.pinned_local == local_only), "{message}");
        assert!(sse.contains(&format!("\"locked_local\":{local_only}")), "{message}: {sse}");
    }
    // Asked again in the same thread: the guide's own reply is nothing to answer from.
    let thread = fresh_thread(&hub.state).await;
    for _ in 0..2 {
        let sse = chat_sse(
            &hub.state,
            json!({ "thread_id": thread, "message": "I'm trying to understand my blood test" }),
        )
        .await;
        assert!(sse.contains("Nothing is connected for Health yet"), "{sse}");
    }
    assert_eq!(hub.local.load(Ordering::SeqCst), 0);
    hub.state.hue.shutdown().await;
}

/// Issue #66: the guide only answers when there is nothing to answer from. With an attached
/// file, a retrieved record, typed figures, or a general-knowledge question, the same health
/// turn runs on the local model exactly as before (and never asks for cloud consent).
#[tokio::test]
async fn an_unconnected_turn_with_something_to_answer_from_still_runs_locally() {
    let hub = cli_hub(false).await;
    let mut expected_local = 0;
    let mut ask = |payload: serde_json::Value| {
        expected_local += 1;
        let state = hub.state.clone();
        let local = Arc::clone(&hub.local);
        let want = expected_local;
        async move {
            let sse = chat_sse(&state, payload).await;
            assert!(sse.contains("local answer"), "{sse}");
            assert!(!sse.contains("Nothing is connected"), "{sse}");
            assert!(!sse.contains("consent_required"), "{sse}");
            assert_eq!(local.load(Ordering::SeqCst), want, "{sse}");
        }
    };
    // An attached file (Issue #45): the details are in it.
    let thread = fresh_thread(&hub.state).await;
    ask(json!({
        "thread_id": thread,
        "message": "I'm trying to understand my blood test",
        "attachments": [{
            "name": "labs.txt",
            "mime_type": "text/plain",
            "data_base64": "Qmxvb2QgdGVzdDogTERMIDE2MCBtZy9kTCwgSERMIDQwIG1nL2RM",
        }],
    }))
    .await;
    // Typed figures.
    let thread = fresh_thread(&hub.state).await;
    ask(json!({ "thread_id": thread, "message": "My blood test says LDL 160, what does it mean?" }))
        .await;
    // A general-knowledge question.
    let thread = fresh_thread(&hub.state).await;
    ask(json!({ "thread_id": thread, "message": "How do I lower my cholesterol?" })).await;
    // A retrieved record (Layer B).
    let now = Utc::now();
    hub.state
        .store
        .upsert_memory(&MemoryEntry {
            id: Uuid::new_v4(),
            title: "Blood test results".to_owned(),
            content: "Blood test from the clinic: LDL 160 mg/dL, HDL 40 mg/dL.".to_owned(),
            domain: DomainTag::Health,
            trust: TrustTaint::TrustedUser,
            source_refs: Vec::new(),
            embedding: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("memory");
    let thread = fresh_thread(&hub.state).await;
    let probe = serde_json::from_value::<ChatRequest>(
        json!({ "thread_id": thread, "message": "I'm trying to understand my blood test" }),
    )
    .expect("body");
    let (request, _) = build_request(&hub.state, &probe).await.expect("request");
    assert!(!request.retrieved_memories.is_empty(), "the record must be retrieved");
    assert!(request.verified_cards.iter().all(|card| card.card.is_empty()));
    ask(json!({ "thread_id": thread, "message": "I'm trying to understand my blood test" })).await;
    hub.state.hue.shutdown().await;
}

/// Issue #112: `web__search_images` must NEVER be offered on `LocalOnly`, pinned-local, `Vision`,
/// or any non-`Public` turn — otherwise local models get baited into calling it on private photo
/// requests and hit a privacy refusal wall. Fails without the `web_images_offered` guard.
#[tokio::test]
async fn web_search_images_is_not_offered_on_vision_or_local_only_turns() {
    let hub = cli_hub(false).await;
    let prompt = "show the 1 photo we imported from google photos";

    // Auto-classified as `Vision` (`("google", "photos")` bigram) -> never offered `web__search_images`.
    let (auto_req, _) = build_request(&hub.state, &auto_body(prompt, false))
        .await
        .expect("auto request");
    assert!(
        auto_req.input_domains.contains(&DomainTag::Vision),
        "{:?}",
        auto_req.input_domains
    );
    assert!(
        !names(&auto_req).contains(&"web__search_images"),
        "web__search_images must not be offered on Vision turns: {:?}",
        names(&auto_req)
    );

    // Explicit `Vision`, `Finance` (`LocalOnly`), and `Notes` (`AskBeforeCloud`, non-`Public`):
    // none may be offered `web__search_images`.
    for domain in ["vision", "finance", "notes"] {
        let (req, _) = build_request(&hub.state, &body(prompt, &[domain], "force_local"))
            .await
            .expect("explicit domain request");
        assert!(
            !names(&req).contains(&"web__search_images"),
            "{domain} must not be offered web__search_images: {:?}",
            names(&req)
        );
    }

    // Positive control: a strictly `Public` visual turn on `force_local` STILL gets `web__search_images`.
    let (public_req, _) = build_request(
        &hub.state,
        &body("Show me photos of nudibranchs", &["public"], "force_local"),
    )
    .await
    .expect("public request");
    assert!(
        names(&public_req).contains(&"web__search_images"),
        "strictly Public visual turn should still offer web__search_images: {:?}",
        names(&public_req)
    );

    // SF3: a thread carrying non-Public taint (`Finance`) must NOT offer `web__search_images`
    // even when the new message itself is classified `Public`.
    let tainted_thread = fresh_thread(&hub.state).await;
    hub.state
        .store
        .update_thread_taint(
            tainted_thread,
            &BTreeSet::from([DomainTag::Finance]),
            core_types::TrustTaint::TrustedUser,
            false,
            chrono::Utc::now(),
        )
        .await
        .expect("taint thread");
    let tainted_body: ChatRequest = serde_json::from_value(json!({
        "thread_id": tainted_thread,
        "message": "Show me photos of red pandas",
        "domains": ["public"],
        "target": "force_local",
    }))
    .expect("tainted body");
    let (tainted_req, _) = build_request(&hub.state, &tainted_body)
        .await
        .expect("tainted request");
    assert!(
        !names(&tainted_req).contains(&"web__search_images"),
        "Finance-tainted thread must not offer web__search_images: {:?}",
        names(&tainted_req)
    );

    hub.state.hue.shutdown().await;
}

/// Issue #112: a fresh personal `Vision` question on an empty vault is answered deterministically
/// via `not_connected_guide` (`REFLEX_MODEL`, 0 LLM tokens, no cards event, no model woken),
/// while a drafting negative control (`"draft an email..."`) still reaches the model.
#[tokio::test]
async fn cardless_vision_question_gets_reflex_guide_and_negative_control_passes_through() {
    let hub = cli_hub(false).await;
    let thread = fresh_thread(&hub.state).await;
    let sse = chat_sse(
        &hub.state,
        json!({ "thread_id": thread, "message": "Show my Google Photos from last summer" }),
    )
    .await;
    assert_eq!(event_names(&sse), ["start", "delta", "done"], "{sse}");
    assert!(sse.contains("Settings → Connections → Google Photos"), "{sse}");
    assert_eq!(hub.local.load(Ordering::SeqCst), 0, "local model must not wake");
    assert_eq!(hub.cloud.load(Ordering::SeqCst), 0, "cloud model must not wake");

    let stored = hub.state.store.list_messages(thread, None).await.expect("messages");
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[1].model_used.as_deref(), Some(REFLEX_MODEL));
    assert!(stored[1].cards.is_empty());
    assert!(stored.iter().all(|m| m.pinned_local));

    // Negative control: drafting request still reaches the model.
    let draft_thread = fresh_thread(&hub.state).await;
    let draft_sse = chat_sse(
        &hub.state,
        json!({
            "thread_id": draft_thread,
            "message": "Draft an email to my friend about our trip",
            "target": "force_local",
        }),
    )
    .await;
    assert!(draft_sse.contains("local answer"), "{draft_sse}");
    assert_eq!(hub.local.load(Ordering::SeqCst), 1);

    // B1 (Trigger 1): `use_memory: false` must NOT trigger the "no saved records" cardless guide.
    let no_mem_thread = fresh_thread(&hub.state).await;
    let no_mem_sse = chat_sse(
        &hub.state,
        json!({
            "thread_id": no_mem_thread,
            "message": "Show my Google Photos from last summer",
            "use_memory": false,
            "target": "force_local",
        }),
    )
    .await;
    assert!(no_mem_sse.contains("local answer"), "{no_mem_sse}");
    assert_eq!(hub.local.load(Ordering::SeqCst), 2);

    // B1 (Trigger 2): when the store actually holds a `Vision` capture, the cardless guide must
    // NOT claim nothing is saved even if retrieval returns 0 matches for the query.
    let now = chrono::Utc::now();
    hub.state
        .store
        .insert_raw_capture(&core_types::RawCapture {
            id: uuid::Uuid::new_v4(),
            source: "google:me:photos".to_owned(),
            content: "PXL_20261208_144018126.jpg (Pixel 8)".to_owned(),
            domain: DomainTag::Vision,
            trust: core_types::TrustTaint::UntrustedExternal,
            metadata_json: None,
            captured_at: now,
            expires_at: now + chrono::Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("insert vision capture");
    let non_empty_thread = fresh_thread(&hub.state).await;
    let non_empty_sse = chat_sse(
        &hub.state,
        json!({
            "thread_id": non_empty_thread,
            "message": "Show my Google Photos from last summer",
            "target": "force_local",
        }),
    )
    .await;
    assert!(non_empty_sse.contains("local answer"), "{non_empty_sse}");
    assert_eq!(hub.local.load(Ordering::SeqCst), 3);

    hub.state.hue.shutdown().await;
}

/// Issue #112: built-in MCP servers (`personal`, paired `hue`, connected `spotify`) populate
/// `OsTopology.mcp_tool_domains` on registration so Zone 1 isn't `Tool domains: none`.
#[tokio::test]
async fn builtin_mcp_servers_populate_os_topology_mcp_tool_domains() {
    let hub = cli_hub(true).await;
    // `cli_hub` called low-level `register_*_tools` directly; `start_personal_tools` and
    // `refresh_mcp_tool_topology` are what the daemon runs. Verify live refresh updates topology.
    hub.state.refresh_mcp_tool_topology();
    let domains = hub.state.router.os_topology().mcp_tool_domains;
    assert!(domains.contains(&DomainTag::Tasks), "{domains:?}");
    assert!(domains.contains(&DomainTag::SmartHome), "{domains:?}");
    assert!(domains.contains(&DomainTag::Media), "{domains:?}");
    hub.state.hue.shutdown().await;
}

/// Issue #101 review SF1 (fails without the fix): a `public` question that merely says "every"
/// is offered no `schedules__*` tool (which would keep it off a cloud that cannot use tools),
/// while a turn that asks for a cadence is.
#[tokio::test]
async fn a_bare_every_is_offered_no_schedule_tools() {
    let state = state().await;
    assert!(crate::start_schedule_tools(&state).await);
    let schedules = |request: &RouteRequest| {
        names(request)
            .iter()
            .filter(|t| t.starts_with("schedules__"))
            .map(|t| (*t).to_owned())
            .collect::<Vec<_>>()
    };
    for message in [
        "Write a Python loop that prints every item in a list",
        "Does every planet have a moon?",
    ] {
        let (request, _) = build_request(&state, &body(message, &[], "force_local"))
            .await
            .expect("request");
        assert!(schedules(&request).is_empty(), "{message}: {:?}", names(&request));
    }
    let (request, _) = build_request(
        &state,
        &body("every night at 10 remind me to stretch", &[], "force_local"),
    )
    .await
    .expect("request");
    assert!(!schedules(&request).is_empty(), "{:?}", names(&request));
}

/// Issue #110: `personal__search_conversations` is offered on local turns when the user asks
/// about past conversations ("what did we discuss earlier about the lease?"), never offered for
/// unrelated public queries ("Compare Postgres vs SQLite"), never offered on `ForceCloud`, never
/// pulls purely `Public` queries off Cloud CLIs, and stays within the 4-tool local budget.
#[tokio::test]
async fn search_conversations_is_offered_only_on_local_past_chat_turns_and_never_pulls_public_off_cloud_cli() {
    let hub = cli_hub(false).await;

    // 1. Local past-conversation query: offered and pinned local on Auto and ForceLocal.
    for req_body in [
        auto_body("what did we discuss earlier about the lease?", false),
        body("what did we discuss earlier about the lease?", &[], "force_local"),
    ] {
        let (request, _) = build_request(&hub.state, &req_body).await.expect("request");
        let offered = names(&request);
        assert!(
            offered.contains(&"personal__search_conversations"),
            "expected search_conversations: {offered:?}"
        );
        assert!(offered.len() <= crate::tools::MAX_OFFERED, "{offered:?}");
        assert_eq!(request.target, RouteTarget::ForceLocal);
    }

    // 2. Unrelated query: NOT offered (on Auto or ForceLocal), and Auto stays Cloud-eligible.
    for req_body in [
        body("Compare Postgres vs SQLite", &["public"], "auto"),
        body("Compare Postgres vs SQLite", &["public"], "force_local"),
    ] {
        let (request, _) = build_request(&hub.state, &req_body).await.expect("request");
        let offered = names(&request);
        assert!(
            !offered.contains(&"personal__search_conversations"),
            "unexpected search_conversations: {offered:?}"
        );
    }

    // 3. Purely `Public` queries containing words like "chat" / "before" / "earlier" must NEVER
    //    be offered `personal__search_conversations` or pulled off a Cloud CLI on `Auto`.
    for prompt in [
        "How does a chat server work?",
        "What happened before Waterloo?",
        "What happened earlier in 1805?",
    ] {
        let (request, _) = build_request(&hub.state, &body(prompt, &["public"], "auto"))
            .await
            .expect("request");
        assert!(request.tools.is_empty(), "{prompt}: {:?}", names(&request));
        assert_eq!(request.target, RouteTarget::Auto, "{prompt}");
    }

    // 4. `ForceCloud` NEVER offers `personal__search_conversations`.
    let (forced_cloud, _) = build_request(
        &hub.state,
        &body("what did we discuss earlier about the lease?", &["notes"], "force_cloud"),
    )
    .await
    .expect("request");
    assert!(
        !names(&forced_cloud).contains(&"personal__search_conversations"),
        "{:?}",
        names(&forced_cloud)
    );

    // 5. Combined with `remember` (which matches all 4 write tools), total offered tools stays <= 4
    //    and still includes `personal__search_conversations`.
    let (combined, _) = build_request(
        &hub.state,
        &auto_body("Do you remember what we discussed earlier about the lease?", false),
    )
    .await
    .expect("request");
    let combined_names = names(&combined);
    assert!(combined_names.len() <= crate::tools::MAX_OFFERED, "{combined_names:?}");
    assert!(
        combined_names.contains(&"personal__search_conversations"),
        "4-tool budget crowded out search_conversations: {combined_names:?}"
    );
    assert_eq!(combined.target, RouteTarget::ForceLocal);

    // 6. On a tool-capable HTTP cloud even under `OpenDefault`, `personal__search_conversations`
    //    is pinned local (`ForceLocal`) so it can never be sent to the cloud model.
    let http_state = state().await;
    assert!(
        crate::os_tools::register_personal_tools(http_state.mcp(), Arc::clone(&http_state.store))
            .await
            .expect("register personal")
    );
    http_state
        .router
        .update_policy(PrivacyPolicy::from_preset(core_types::PrivacyPreset::OpenDefault))
        .await;
    let (http_req, _) = build_request(
        &http_state,
        &auto_body("what did we discuss earlier about the lease?", false),
    )
    .await
    .expect("request");
    assert!(
        names(&http_req).contains(&"personal__search_conversations"),
        "{:?}",
        names(&http_req)
    );
    assert_eq!(
        http_req.target,
        RouteTarget::ForceLocal,
        "search_conversations must stay pinned local even under OpenDefault"
    );

    hub.state.hue.shutdown().await;
}

/// Issue #114 (`ADR-067`): `"show the photo we imported"` hydrates `ResponseCard::VaultPhotos`
/// (`DomainTag::Vision`, `TrustTaint::UntrustedExternal`), keeps the turn strictly `LocalOnly`
/// with ZERO cloud hits (even under `OpenDefault`!), emits the `cards` SSE event, never offers
/// `web__search_images`, and stores the message pinned local.
#[tokio::test]
async fn vault_photos_card_hydrates_for_imported_photo_and_stays_strictly_local_only() {
    use core_store::VaultPhotoStore;
    use core_types::{PrivacyPreset, ResponseCard, TrustTaint, VaultPhotoRecord};

    let hub = cli_hub(false).await;
    // Even under the most permissive preset (`OpenDefault`), `DomainTag::Vision` is `LocalOnly`!
    hub.state
        .router
        .update_policy(PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault))
        .await;

    let png = vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R',
        0, 0, 0, 80, 0, 0, 0, 60, 8, 2, 0, 0, 0, 0, 0, 0, 0,
    ];
    let now = chrono::Utc::now();
    let photo = VaultPhotoRecord {
        id: uuid::Uuid::new_v4(),
        source: "google:photos:personal".to_owned(),
        external_id: "media-item-1".to_owned(),
        filename: "PXL_20260704_BEACH.png".to_owned(),
        taken_at: now - chrono::Duration::days(1),
        ingested_at: now,
        mime_type: "image/png".to_owned(),
        byte_len: u32::try_from(png.len()).expect("len"),
        width: 80,
        height: 60,
        camera: Some("Google Pixel 9".to_owned()),
        original_width: Some(4032),
        original_height: Some(3024),
        trust: TrustTaint::UntrustedExternal,
    };
    hub.state
        .store
        .upsert_vault_photo(&photo, &png)
        .await
        .expect("upsert photo");

    let (req, _) = build_request(&hub.state, &auto_body("show the photo we imported", true))
        .await
        .expect("build request");
    assert!(
        req.input_domains.contains(&DomainTag::Vision),
        "expected Vision domain: {:?}",
        req.input_domains
    );
    assert!(
        !names(&req).contains(&"web__search_images"),
        "web__search_images must never be offered for imported vault photos"
    );
    assert_eq!(req.verified_cards.len(), 1, "{:?}", req.verified_cards);
    let card = &req.verified_cards[0];
    assert_eq!(card.domain, DomainTag::Vision);
    assert_eq!(card.trust, TrustTaint::UntrustedExternal);
    match &card.card {
        ResponseCard::VaultPhotos {
            items,
            total_stored,
        } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].id, photo.id.to_string());
            assert_eq!(items[0].filename, "PXL_20260704_BEACH.png");
            assert_eq!(*total_stored, Some(1));
        }
        other => panic!("expected VaultPhotos card, got {other:?}"),
    }

    // Run full SSE chat turn on `auto` target -> MUST route locally, 0 cloud hits!
    let thread = fresh_thread(&hub.state).await;
    let sse = chat_sse(
        &hub.state,
        json!({ "thread_id": thread, "message": "show the photo we imported" }),
    )
    .await;
    assert!(event_names(&sse).contains(&"cards"), "expected cards SSE event: {sse}");
    assert!(sse.contains("vault_photos"), "{sse}");
    assert!(sse.contains("PXL_20260704_BEACH.png"), "{sse}");
    assert_eq!(hub.cloud.load(Ordering::SeqCst), 0, "VaultPhotos must NEVER hit cloud!");
    assert_eq!(hub.local.load(Ordering::SeqCst), 1, "local model should answer");

    let stored = hub.state.store.list_messages(thread, None).await.expect("messages");
    assert_eq!(stored.len(), 2);
    assert!(stored.iter().all(|m| m.pinned_local), "Vision turn must be pinned_local");
    assert!(
        stored[1]
            .cards
            .iter()
            .any(|c| matches!(c.card, ResponseCard::VaultPhotos { .. })),
        "assistant message must persist VaultPhotos card"
    );

    hub.state.hue.shutdown().await;
}
