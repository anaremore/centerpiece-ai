//! Which tools a new turn is offered (Issues #48, #53, #59, #97), and which capability-gated
//! device domains this hub can serve (Issue #52).

use std::{collections::BTreeSet, sync::atomic::Ordering};

use core_router::{RouteRequest, RouteTarget, ToolDefinition};
use core_store::{
    CalendarEventFilter, CalendarEventStore, EmailFilter, EmailStore, MemoryFilter, MemoryStore,
    RawCaptureFilter, RawCaptureStore, SecretVaultStore,
};
use core_types::{ActiveCapabilities, DomainPolicy, DomainTag, PrivacyPolicy};

use crate::{error::ApiError, tools, AppState};

use super::ChatRequest;

/// Issue #52: which capability-gated device domains this hub can serve, read from live state,
/// never from the typed text ([`ActiveCapabilities`]).
pub(crate) async fn active_capabilities(state: &AppState) -> Result<ActiveCapabilities, ApiError> {
    Ok(ActiveCapabilities {
        smart_home: serves_domain(state, DomainTag::SmartHome).await?,
        media: serves_domain(state, DomainTag::Media).await?,
    })
}

/// Whether the hub can serve `domain`: a paired Hue bridge, running or not (`smart_home`), or a
/// connected Spotify account (`media`), a running connector or `config.toml` source of the
/// domain, an MCP server of the domain with tools, or any memory or capture stored under it. The
/// built-in `hue` server is registered at start even without a bridge, so it does not count by
/// itself.
async fn serves_domain(state: &AppState, domain: DomainTag) -> Result<bool, ApiError> {
    let device = match domain {
        DomainTag::SmartHome => {
            state.hue.has_bridges()
                || state
                    .store
                    .list_secret_keys()
                    .await?
                    .iter()
                    .any(|key| crate::connectors::hue_slug_of_vault_key(key).is_some())
        }
        DomainTag::Media => crate::spotify_player::primary_slug(&state.store)
            .await?
            .is_some(),
        _ => false,
    };
    let connectors = state.connectors();
    if device || !connectors.sources_for(domain).is_empty() || connectors.is_base_domain(domain) {
        return Ok(true);
    }
    let builtin_hue = state.hue.builtin_tools.load(Ordering::SeqCst);
    let mcp_server = state.mcp.tools().iter().any(|tool| {
        !(builtin_hue && tool.server_id == crate::hue_tools::HUE_SERVER_ID)
            && state.mcp.domain(&tool.server_id) == Some(domain)
    });
    if mcp_server {
        return Ok(true);
    }
    let memories = MemoryFilter {
        domain: Some(domain),
        limit: Some(1),
        ..MemoryFilter::default()
    };
    if !state.store.list_memories(&memories).await?.is_empty() {
        return Ok(true);
    }
    let captures = RawCaptureFilter {
        domain: Some(domain),
        limit: Some(1),
        ..RawCaptureFilter::default()
    };
    Ok(!state.store.list_raw_captures(&captures).await?.is_empty())
}

/// The tools a new turn is offered, and whether the turn must be pinned local to keep them there.
pub(crate) struct ToolOffer {
    pub tools: Vec<ToolDefinition>,
    /// The offer holds a tool whose domain may not simply leave the device, which is only made to a
    /// turn that stays local: send it `ForceLocal`, so a policy loosened between this decision and
    /// the router's cannot carry those tools to a cloud model.
    pub pin_local: bool,
}

/// Issue #48: whether the router will certainly run `request` on this device, whatever cloud is
/// configured: a thread created locked, attached files, unclassified input, or a `LocalOnly` domain
/// in the turn's own taint (its input domains, retrieved records and cards, counted exactly as
/// `ModelRouter::route_stream` counts them). Only ever a subset of the router's own reasons to stay
/// local, so `true` here means local there.
pub(crate) fn turn_stays_local(
    policy: &PrivacyPolicy,
    request: &RouteRequest,
    thread_locked: bool,
) -> bool {
    if thread_locked || request.attachments.is_some() || request.input_domains.is_empty() {
        return true;
    }
    let mut domains = request.input_domains.clone();
    domains.extend(request.retrieved_memories.iter().map(|m| m.domain));
    for card in &request.verified_cards {
        domains.extend(card.taint_domains());
    }
    policy.contains_local_only(&domains)
}

/// Backends that cannot use tools get none (`CloudBackendInfo::supports_tools`). The router sees to
/// that as well, for turns where it decides about the backend.
///
/// A turn that may go to a cloud model is offered only tools of `CloudAllowed` domains. Issue #48:
/// a turn that stays on the device ([`turn_stays_local`], or `force_local`) is offered every
/// relevant tool, so "make the office purple" keeps its `hue` tools when a cloud API is configured;
/// such an offer is pinned local ([`ToolOffer::pin_local`]).
///
/// Issue #59 (`ADR-036`): the built-in `hue` and `spotify` tools are offered only to a turn about
/// them ([`builtin_server_offered`]), so a `public` question never carries them (which would keep
/// it off a cloud that cannot use tools).
///
/// Issue #97 (`ADR-059`): `web__search` is never ranked by keywords; it is added, within the
/// budget, only when [`crate::web_search::web_search_offered`] says so.
pub(super) async fn offered_tools(
    state: &AppState,
    body: &ChatRequest,
    request: &RouteRequest,
    domains: &BTreeSet<DomainTag>,
    thread: &core_types::ChatThread,
) -> ToolOffer {
    let thread_locked = thread.locked_local;
    let cloud_tools = state.router.cloud_info().map(|cloud| cloud.supports_tools);
    let cloud_takes_tools = cloud_tools == Some(true);
    if body.target == RouteTarget::ForceCloud && !cloud_takes_tools {
        return ToolOffer { tools: Vec::new(), pin_local: false };
    }
    let policy = state.router.policy().await;
    // A `force_cloud` turn never stays local: the router refuses it or asks first.
    let stays_local = body.target != RouteTarget::ForceCloud
        && turn_stays_local(&policy, request, thread_locked);
    let may_leave = cloud_takes_tools && body.target != RouteTarget::ForceLocal && !stays_local;
    let cloud_allowed = |server_id: &str| {
        state
            .mcp
            .domain(server_id)
            .is_some_and(|d| policy.policy_for(d) == DomainPolicy::CloudAllowed)
    };
    let builtin = builtin_server_offered(state, &body.message, domains);
    // Issue #99 review (SF1): a turn that dropped the private topic of the turn before it is
    // offered no outbound search tool at all.
    let searches = !request.public_search_blocked;
    // Issue #112 (+ review SF3): never offer cloud-only `web__search_images` on `LocalOnly`,
    // pinned-local, `Vision`, non-`Public` turns, or threads carrying non-`Public` taint.
    let web_images_allowed = web_images_offered(
        &policy,
        request,
        thread_locked,
        &thread.taint_domains,
        stays_local,
    );
    // Descriptions come from the server and can tell something about the data behind it.
    let mut tools = tools::offer(&state.mcp, &body.message, |tool| {
        let is_web_images = tool.server_id == crate::web_images::WEB_SERVER_ID
            && tool.name == crate::web_images::SEARCH_IMAGES;
        builtin(&tool.server_id)
            && (searches || tool.server_id != crate::web_images::WEB_SERVER_ID)
            && (web_images_allowed || !is_web_images)
            && (!may_leave || cloud_allowed(&tool.server_id))
    });
    // Issue #110: offer `personal__search_conversations` only on local turns when the user asks
    // about past chats/conversations, keeping the 4-tool local budget clean and never pulling
    // purely `Public` queries off Cloud CLIs or offering it to a cloud model.
    let search_conversations = search_conversations_offered(
        state,
        body,
        request,
        cloud_tools,
        stays_local,
    );
    if search_conversations {
        if tools.len() >= tools::MAX_OFFERED {
            tools.truncate(tools::MAX_OFFERED - 1);
        }
        tools.push(crate::os_tools::search_conversations_tool_definition());
    }
    // Issue #115a (`ADR-063`): offer built-in `ReadOnly` local query tools `calendar__list_events`
    // and `email__search_messages` only on turns that are already running locally (`ForceLocal`,
    // `stays_local`, or no cloud configured) when the turn or carried follow-up touches `Calendar`
    // / `Email` and the corresponding store/connector is active. Never offered on `ForceCloud`,
    // purely `Public` turns, or `Auto` turns that may ask for cloud consent (`BalancedAsk`) or
    // route to cloud (`OpenDefault`).
    let calendar_query =
        calendar_query_offered(state, body, request, domains, cloud_tools, stays_local).await;
    if calendar_query {
        let def = crate::mail_calendar_tools::list_events_tool_definition();
        if !tools.iter().any(|t| t.name == def.name) {
            if tools.len() >= tools::MAX_OFFERED {
                tools.truncate(tools::MAX_OFFERED - 1);
            }
            tools.push(def);
        }
    }
    let email_query =
        email_query_offered(state, body, request, domains, cloud_tools, stays_local).await;
    if email_query {
        let def = crate::mail_calendar_tools::search_messages_tool_definition();
        if !tools.iter().any(|t| t.name == def.name) {
            if tools.len() >= tools::MAX_OFFERED {
                tools.truncate(tools::MAX_OFFERED - 1);
            }
            tools.push(def);
        }
    }
    // Issue #115b (`ADR-064`, review B4): offer opt-in approval-gated email/calendar write tools
    // ONLY on local turns (`ForceLocal`, `stays_local`, or no cloud configured — never hijacking
    // `AskBeforeCloud`/`OpenDefault`!) when the user has an active connected Google account with
    // `GmailSend` / `CalendarEvents` granted AND the message has write/reply/create/update intent.
    // Collect all write tools first and truncate ONCE so adding the second write tool never evicts
    // the first within the 4-tool budget.
    let email_write =
        email_write_offered(state, body, request, domains, cloud_tools, stays_local).await;
    let calendar_write =
        calendar_write_offered(state, body, request, domains, cloud_tools, stays_local).await;
    let mut write_defs = Vec::new();
    if email_write {
        write_defs.push(crate::mail_calendar_tools::send_email_tool_definition());
        write_defs.push(crate::mail_calendar_tools::reply_email_tool_definition());
    }
    if calendar_write {
        write_defs.push(crate::mail_calendar_tools::create_event_tool_definition());
        write_defs.push(crate::mail_calendar_tools::update_event_tool_definition());
    }
    write_defs.retain(|def| !tools.iter().any(|existing| existing.name == def.name));
    write_defs.truncate(tools::MAX_OFFERED);
    if !write_defs.is_empty() {
        let keep = tools::MAX_OFFERED.saturating_sub(write_defs.len());
        if tools.len() > keep {
            tools.truncate(keep);
        }
        tools.extend(write_defs);
    }
    // Issue #97b (`ADR-030`): only when a provider is configured, so a hub without one keeps the
    // tool slot and the turn's local ambient context.
    let provider_configured = state.web_images.search.configured(&state.store).await;
    let web_search = crate::web_search::web_search_offered(&crate::web_search::WebSearchTurn {
        registered: state.web_images.is_registered(),
        provider_configured,
        policy: &policy,
        cloud_takes_tools: cloud_tools,
        thread_locked,
        thread_taint: &thread.taint_domains,
        request,
    });
    if web_search && searches && tools.len() < tools::MAX_OFFERED {
        tools.push(crate::web_search::tool_definition());
    }
    // Issue #109: capability-gated `weather__get_forecast` — offered only on weather queries when
    // `weather_location` is configured (or an explicit public city lookup is asked), `Public` is
    // `CloudAllowed`, and every domain on the turn and thread is strictly `Public`.
    let weather_location_configured = if state.weather.is_registered()
        && crate::weather::asks_for_weather(&request.user_message)
    {
        crate::setup::load_vault_settings(&state.store)
            .await
            .ok()
            .flatten()
            .and_then(|s| s.weather_location)
            .is_some()
    } else {
        false
    };
    let weather_ok = crate::weather::weather_offered(&crate::weather::WeatherTurn {
        registered: state.weather.is_registered(),
        location_configured: weather_location_configured,
        policy: &policy,
        cloud_takes_tools: cloud_tools,
        thread_locked,
        thread_taint: &thread.taint_domains,
        request,
    });
    if weather_ok && tools.len() < tools::MAX_OFFERED {
        tools.push(crate::weather::tool_definition());
    }
    // Issue #105 (`ADR-071`): offer built-in read-only local `data__*` tools ONLY when the turn
    // has attached tabular files (`.csv`, `.tsv`, `.jsonl`) or active RAM buffers — never on
    // `ForceCloud` or clean `Public` turns without attachments/buffers!
    let data_defs = data_tools_offered(state, body, request);
    let has_data_tools = !data_defs.is_empty();
    if has_data_tools {
        let mut to_add: Vec<ToolDefinition> = data_defs
            .into_iter()
            .filter(|def| !tools.iter().any(|existing| existing.name == def.name))
            .collect();
        to_add.truncate(tools::MAX_OFFERED);
        if !to_add.is_empty() {
            let keep = tools::MAX_OFFERED.saturating_sub(to_add.len());
            if tools.len() > keep {
                tools.truncate(keep);
            }
            tools.extend(to_add);
        }
    }
    let mut pin_local = (cloud_takes_tools
        && body.target == RouteTarget::Auto
        && tools.iter().any(|tool| {
            tool.name
                .split_once("__")
                .is_none_or(|(server, _)| !cloud_allowed(server))
        }))
        || ((search_conversations
            || calendar_query
            || email_query
            || email_write
            || calendar_write
            || has_data_tools)
            && body.target == RouteTarget::Auto);
    // Issue #53 (`ADR-031`): ground the `hue__*` schemas in the live room, scene, light and plug
    // names, but only on an offer no cloud model can receive: a text-only (or absent) cloud gets
    // no tools at all, and a `force_local` or pinned turn (`ForceLocal`) never leaves. Names of
    // the owner's home therefore never ride a tool schema to a cloud model, even when
    // `smart_home` is `CloudAllowed`; such an offer keeps the plain string schemas.
    // Also pin grounded `Auto` offers local so a concurrent settings update installing a
    // tool-capable cloud dispatcher between `offered_tools` and `route_stream` cannot send them.
    let local_only_offer =
        !cloud_takes_tools || body.target == RouteTarget::ForceLocal || pin_local;
    if local_only_offer {
        let grounded = crate::hue_tools::ground_offered_tools(&state.hue, &mut tools);
        pin_local |= grounded && body.target == RouteTarget::Auto;
    }
    ToolOffer { tools, pin_local }
}

/// Issue #110: whether `personal__search_conversations` may be offered on this turn.
///
/// Requires:
/// - the built-in local `personal__search_conversations` tool is registered,
/// - the message asks to check, find, or quote past chats/conversations,
/// - and the turn is a local turn (never `ForceCloud`, and on `Auto` with a cloud configured
///   never a purely `Public` turn that would otherwise route to a Cloud CLI or cloud API).
fn search_conversations_offered(
    state: &AppState,
    body: &ChatRequest,
    request: &RouteRequest,
    cloud_tools: Option<bool>,
    stays_local: bool,
) -> bool {
    if body.target == RouteTarget::ForceCloud {
        return false;
    }
    let registered = state.mcp.locality(crate::os_tools::PERSONAL_SERVER_ID)
        == Some(core_mcp::McpServerLocality::LocalStdio)
        && state.mcp.tools().iter().any(|tool| {
            tool.server_id == crate::os_tools::PERSONAL_SERVER_ID
                && tool.name == crate::os_tools::SEARCH_CONVERSATIONS
        });
    if !registered || !crate::os_tools::asks_for_past_conversations(&body.message) {
        return false;
    }
    let is_purely_public = !request.input_domains.is_empty()
        && request.input_domains.iter().all(|d| *d == DomainTag::Public)
        && request
            .retrieved_memories
            .iter()
            .all(|m| m.domain == DomainTag::Public)
        && request
            .verified_cards
            .iter()
            .all(|c| c.taint_domains().into_iter().all(|d| d == DomainTag::Public));
    // Issue #110 review (SF1): never hijack purely `Public` turns (whether no-cloud or CLI
    // `force_local`) so public questions never lose `web__search`.
    if is_purely_public {
        return false;
    }
    match body.target {
        RouteTarget::ForceCloud => false,
        RouteTarget::ForceLocal => true,
        RouteTarget::Auto => stays_local || cloud_tools.is_none() || !is_purely_public,
    }
}

fn is_request_purely_public(request: &RouteRequest) -> bool {
    !request.input_domains.is_empty()
        && request.input_domains.iter().all(|d| *d == DomainTag::Public)
        && request
            .retrieved_memories
            .iter()
            .all(|m| m.domain == DomainTag::Public)
        && request
            .verified_cards
            .iter()
            .all(|c| c.taint_domains().into_iter().all(|d| d == DomainTag::Public))
}

/// Issue #115a (`ADR-063`): whether `calendar__list_events` may be offered on this turn.
///
/// Offered only on turns already running locally (`ForceLocal`, `stays_local`, or no cloud
/// configured — never `ForceCloud`, never purely `Public`, never hijacking `AskBeforeCloud`
/// `consent_required` or `OpenDefault` cloud routing) when the turn or carried follow-up touches
/// `Calendar`, is not a reminder/schedule creation prompt, and a calendar connector or stored
/// `calendar_events` row is active.
async fn calendar_query_offered(
    state: &AppState,
    body: &ChatRequest,
    request: &RouteRequest,
    domains: &BTreeSet<DomainTag>,
    cloud_tools: Option<bool>,
    stays_local: bool,
) -> bool {
    let local_turn = match body.target {
        RouteTarget::ForceCloud => false,
        RouteTarget::ForceLocal => true,
        RouteTarget::Auto => stays_local || cloud_tools.is_none(),
    };
    if !local_turn || is_request_purely_public(request) {
        return false;
    }
    let registered = state
        .mcp
        .locality(crate::mail_calendar_tools::CALENDAR_SERVER_ID)
        == Some(core_mcp::McpServerLocality::LocalStdio)
        && state.mcp.tools().iter().any(|tool| {
            tool.server_id == crate::mail_calendar_tools::CALENDAR_SERVER_ID
                && tool.name == crate::mail_calendar_tools::LIST_EVENTS
        });
    if !registered {
        return false;
    }
    let touches_calendar = domains.contains(&DomainTag::Calendar)
        || request
            .verified_cards
            .iter()
            .any(|card| card.domain == DomainTag::Calendar);
    if !touches_calendar || crate::cards::is_reminder_schedule_creation(&body.message) {
        return false;
    }
    let connectors = state.connectors();
    if !connectors.sources_for(DomainTag::Calendar).is_empty()
        || connectors.is_base_domain(DomainTag::Calendar)
    {
        return true;
    }
    state
        .store
        .list_calendar_events(&CalendarEventFilter {
            limit: Some(1),
            ..CalendarEventFilter::default()
        })
        .await
        .is_ok_and(|rows| !rows.is_empty())
}

/// Issue #115a (`ADR-063`): whether `email__search_messages` may be offered on this turn.
///
/// Offered only on turns already running locally (`ForceLocal`, `stays_local`, or no cloud
/// configured — never `ForceCloud`, never purely `Public`, never hijacking `AskBeforeCloud`
/// `consent_required` or `OpenDefault` cloud routing) when the turn or carried follow-up touches
/// `Email`, is not an email compose/send or reminder-creation prompt, and an email connector or
/// stored `emails` row is active.
async fn email_query_offered(
    state: &AppState,
    body: &ChatRequest,
    request: &RouteRequest,
    domains: &BTreeSet<DomainTag>,
    cloud_tools: Option<bool>,
    stays_local: bool,
) -> bool {
    let local_turn = match body.target {
        RouteTarget::ForceCloud => false,
        RouteTarget::ForceLocal => true,
        RouteTarget::Auto => stays_local || cloud_tools.is_none(),
    };
    if !local_turn || is_request_purely_public(request) {
        return false;
    }
    let registered = state
        .mcp
        .locality(crate::mail_calendar_tools::EMAIL_SERVER_ID)
        == Some(core_mcp::McpServerLocality::LocalStdio)
        && state.mcp.tools().iter().any(|tool| {
            tool.server_id == crate::mail_calendar_tools::EMAIL_SERVER_ID
                && tool.name == crate::mail_calendar_tools::SEARCH_MESSAGES
        });
    if !registered {
        return false;
    }
    let touches_email = domains.contains(&DomainTag::Email)
        || request
            .verified_cards
            .iter()
            .any(|card| card.domain == DomainTag::Email);
    if !touches_email
        || crate::cards::is_email_write_intent(&body.message)
        || crate::cards::is_reminder_schedule_creation(&body.message)
    {
        return false;
    }
    let connectors = state.connectors();
    if !connectors.sources_for(DomainTag::Email).is_empty()
        || connectors.is_base_domain(DomainTag::Email)
    {
        return true;
    }
    state
        .store
        .list_emails(&EmailFilter {
            limit: Some(1),
            ..EmailFilter::default()
        })
        .await
        .is_ok_and(|rows| !rows.is_empty())
}

/// Issue #115b (`ADR-064`): whether `email__send` and `email__reply` may be offered on this turn.
///
/// Strictly scope-gated: offered ONLY on local turns (`ForceLocal`, `stays_local`, or no cloud
/// configured — never `ForceCloud`, never purely `Public`, never hijacking `AskBeforeCloud` /
/// `OpenDefault`) when the turn has email write/reply intent and at least one active Google
/// account has `GoogleScope::GmailSend` granted.
async fn email_write_offered(
    state: &AppState,
    body: &ChatRequest,
    request: &RouteRequest,
    domains: &BTreeSet<DomainTag>,
    cloud_tools: Option<bool>,
    stays_local: bool,
) -> bool {
    let local_turn = match body.target {
        RouteTarget::ForceCloud => false,
        RouteTarget::ForceLocal => true,
        RouteTarget::Auto => stays_local || cloud_tools.is_none(),
    };
    if !local_turn || is_request_purely_public(request) {
        return false;
    }
    let registered = state
        .mcp
        .locality(crate::mail_calendar_tools::EMAIL_SERVER_ID)
        == Some(core_mcp::McpServerLocality::LocalStdio)
        && state.mcp.tools().iter().any(|tool| {
            tool.server_id == crate::mail_calendar_tools::EMAIL_SERVER_ID
                && tool.name == crate::mail_calendar_tools::SEND_EMAIL
        });
    if !registered {
        return false;
    }
    let touches_email = domains.contains(&DomainTag::Email)
        || request
            .verified_cards
            .iter()
            .any(|card| card.domain == DomainTag::Email);
    if !touches_email || !crate::cards::asks_for_email_write(&body.message) {
        return false;
    }
    !state
        .google
        .accounts_with_scope(&state.store, core_connectors::GoogleScope::GmailSend)
        .await
        .is_empty()
}

/// Issue #115b (`ADR-064`): whether `calendar__create_event` and `calendar__update_event` may be
/// offered on this turn.
///
/// Strictly scope-gated: offered ONLY on local turns (`ForceLocal`, `stays_local`, or no cloud
/// configured — never `ForceCloud`, never purely `Public`, never hijacking `AskBeforeCloud` /
/// `OpenDefault`) when the turn has calendar create/schedule/update intent and at least one active
/// Google account has `GoogleScope::CalendarEvents` granted.
async fn calendar_write_offered(
    state: &AppState,
    body: &ChatRequest,
    request: &RouteRequest,
    domains: &BTreeSet<DomainTag>,
    cloud_tools: Option<bool>,
    stays_local: bool,
) -> bool {
    let local_turn = match body.target {
        RouteTarget::ForceCloud => false,
        RouteTarget::ForceLocal => true,
        RouteTarget::Auto => stays_local || cloud_tools.is_none(),
    };
    if !local_turn || is_request_purely_public(request) {
        return false;
    }
    let registered = state
        .mcp
        .locality(crate::mail_calendar_tools::CALENDAR_SERVER_ID)
        == Some(core_mcp::McpServerLocality::LocalStdio)
        && state.mcp.tools().iter().any(|tool| {
            tool.server_id == crate::mail_calendar_tools::CALENDAR_SERVER_ID
                && tool.name == crate::mail_calendar_tools::CREATE_EVENT
        });
    if !registered {
        return false;
    }
    let touches_calendar = domains.contains(&DomainTag::Calendar)
        || request
            .verified_cards
            .iter()
            .any(|card| card.domain == DomainTag::Calendar);
    if !touches_calendar || !crate::cards::is_calendar_write_intent(&body.message) {
        return false;
    }
    !state
        .google
        .accounts_with_scope(&state.store, core_connectors::GoogleScope::CalendarEvents)
        .await
        .is_empty()
}

/// Issue #105 (`ADR-071`): built-in local `data__*` tools to offer for this turn, if any.
///
/// Offered ONLY when:
/// - `body.target != RouteTarget::ForceCloud`,
/// - the built-in local `data` server is registered (`LocalStdio`), AND
/// - the turn carries attached tabular files (`.csv`, `.tsv`, `.jsonl` -> `data__inspect` +
///   `data__query`) and/or active RAM tool buffers (`data__read_buffer` + `data__inspect`).
///
/// Clean `Public` turns without tabular attachments or buffers get zero `data__*` tools and
/// continue routing to cloud unaffected.
fn data_tools_offered(
    state: &AppState,
    body: &ChatRequest,
    request: &RouteRequest,
) -> Vec<ToolDefinition> {
    if body.target == RouteTarget::ForceCloud {
        return Vec::new();
    }
    if state.mcp.locality(crate::tabular::DATA_SERVER_ID)
        != Some(core_mcp::McpServerLocality::LocalStdio)
    {
        return Vec::new();
    }
    let has_tabular = request
        .attachments
        .as_ref()
        .is_some_and(|att| crate::tabular::has_tabular_attachments(att.as_local_ref()));
    let has_buffers = crate::tabular::current_turn_has_buffers();
    if !has_tabular && !has_buffers {
        return Vec::new();
    }
    let registered_tools = state.mcp.tools();
    let has_tool = |name: &str| {
        registered_tools
            .iter()
            .any(|t| t.server_id == crate::tabular::DATA_SERVER_ID && t.name == name)
    };
    let mut out = Vec::new();
    if has_tool(crate::tabular::INSPECT) {
        out.push(crate::tabular::inspect_tool_definition());
    }
    if has_tabular && has_tool(crate::tabular::QUERY) {
        out.push(crate::tabular::query_tool_definition());
    }
    if has_buffers && has_tool(crate::tabular::READ_BUFFER) {
        out.push(crate::tabular::read_buffer_tool_definition());
    }
    out
}

/// Issue #112: whether `web__search_images` may be offered to the model on this turn.
/// Only on turns whose policy allows `Public` to leave, that are not locked, attached,
/// `stays_local`, or `public_search_blocked`, and whose every domain (input, recalled memories,
/// cards) is strictly `DomainTag::Public`.
fn web_images_offered(
    policy: &PrivacyPolicy,
    request: &RouteRequest,
    thread_locked: bool,
    thread_taint: &BTreeSet<DomainTag>,
    stays_local: bool,
) -> bool {
    if request.public_search_blocked
        || thread_locked
        || stays_local
        || request.attachments.is_some()
        || policy.policy_for(DomainTag::Public) != DomainPolicy::CloudAllowed
        || request.input_domains.is_empty()
    {
        return false;
    }
    thread_taint.iter().all(|d| *d == DomainTag::Public)
        && request.input_domains.iter().all(|d| *d == DomainTag::Public)
        && request
            .retrieved_memories
            .iter()
            .all(|m| m.domain == DomainTag::Public)
        && request
            .verified_cards
            .iter()
            .all(|c| c.taint_domains().into_iter().all(|d| d == DomainTag::Public))
}

/// Issue #59 (`ADR-036`): which built-in servers one turn may be offered tools of, as a test of a
/// server id. Every other server is decided by its keywords alone ([`tools::offer`]).
///
/// - The built-in `hue` server: only with a paired bridge (Issue #52), and only for a `smart_home`
///   turn (its own words, or a short follow-up carrying the topic) or one that names a live room,
///   zone, light or scene ("make it cozy in the office"; [`crate::hue_tools::mentions_live_name`]).
/// - The built-in `spotify` server: only for a `media` turn, or one that opens with a playback
///   command ("play some jazz"; [`crate::spotify_tools::asks_for_playback`]).
/// - The `schedules` server (Issue #101 review SF1): only for a turn that asks for a schedule; a
///   bare "every" is not enough ([`crate::schedule_tools::asks_for_schedule`]).
///
/// Decided once per turn, from in-RAM state only; the live names never leave this function.
fn builtin_server_offered(
    state: &AppState,
    message: &str,
    domains: &BTreeSet<DomainTag>,
) -> impl Fn(&str) -> bool {
    let builtin_hue = state.hue.builtin_tools.load(Ordering::SeqCst);
    let hue = !builtin_hue
        || (state.hue.has_bridges()
            && (domains.contains(&DomainTag::SmartHome)
                || crate::hue_tools::mentions_live_hue_name(&state.hue, message)
                || crate::hue_tools::asks_for_lighting(message)));
    let builtin_spotify = state.spotify.tools_registered.load(Ordering::SeqCst);
    let spotify = !builtin_spotify
        || domains.contains(&DomainTag::Media)
        || crate::spotify_tools::asks_for_playback(message);
    let schedules = crate::schedule_tools::asks_for_schedule(message);
    move |server_id: &str| match server_id {
        crate::hue_tools::HUE_SERVER_ID => hue,
        crate::spotify_tools::SPOTIFY_SERVER_ID => spotify,
        crate::schedule_tools::SCHEDULES_SERVER_ID => schedules,
        _ => true,
    }
}
