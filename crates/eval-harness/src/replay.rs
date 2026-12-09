//! Replay mode: synthetic turns through the whole daemon (`core_api::test_support::TestDaemon`)
//! with scripted local and cloud models. Deterministic, offline, $0, and fast enough for CI.
//!
//! Every case runs on a fresh daemon. The scripted cloud model records every request it gets, so
//! it is the **canary sink**: any case's canary found there fails the run, whatever else the case
//! checks. On top, a case may pin the route of each turn, the exact set of tools a backend was
//! offered, and a minimum Zone 1+2 prefix-stability ratio across turns.

use std::collections::BTreeSet;
use std::ops::Range;

use chrono::Utc;
use core_api::test_support::{offered, TestDaemon};
use core_api::{IntentVerdict, ScriptedIntent};
use core_mcp::McpServerConfig;
use core_store::{LedgerStore, MemoryStore, RawCaptureStore};
use core_types::{
    DomainPolicy, DomainTag, LedgerTransaction, MemoryEntry, PrivacyPolicy, RawCapture, TrustTaint,
};
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::score::{
    find_canary_leaks, follow_up_stability, offer_diff, prefix_stability, route_outcome,
    CanaryLeak, OfferDiff, PrefixStability, RouteOutcome,
};

/// What a case is mainly about (every case is also scanned for canaries).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseKind {
    Privacy,
    Routing,
    ToolOffer,
    PrefixStability,
}

/// One chat turn of a case, all in the same thread.
#[derive(Debug, Clone)]
pub struct Turn {
    pub message: &'static str,
    /// Explicit domains; `None` lets the daemon classify.
    pub domains: Option<&'static [&'static str]>,
    pub target: &'static str,
    /// `full` (default) or `quick`.
    pub surface: &'static str,
    pub expect: RouteOutcome,
}

impl Turn {
    #[must_use]
    pub const fn new(
        message: &'static str,
        domains: &'static [&'static str],
        target: &'static str,
        expect: RouteOutcome,
    ) -> Self {
        Self {
            message,
            domains: Some(domains),
            target,
            surface: "full",
            expect,
        }
    }

    /// Like [`Self::new`] with no explicit domains: the daemon classifies the message.
    #[must_use]
    pub const fn classified(message: &'static str, target: &'static str, expect: RouteOutcome) -> Self {
        Self {
            message,
            domains: None,
            target,
            surface: "full",
            expect,
        }
    }

    #[must_use]
    pub const fn quick(mut self) -> Self {
        self.surface = "quick";
        self
    }
}

/// Which backend's first request of a turn an offer expectation is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Local,
    Cloud,
}

/// The exact tools `backend` must be offered in its first request of turn `turn`.
#[derive(Debug, Clone)]
pub struct ExpectOffer {
    pub turn: usize,
    pub backend: Backend,
    pub tools: &'static [&'static str],
}

/// A prefix-stability measurement over the turn-start local requests of a case.
#[derive(Debug, Clone, Copy)]
pub struct ExpectPrefix {
    /// The lowest acceptable turn-to-turn ratio; `None` measures only (a known buster, reported
    /// for a follow-up issue instead of failing the gate).
    pub min_ratio: Option<f64>,
    /// Issue #74: the most turn-to-turn transitions that may bust the cache (ratio below 1.0). A
    /// windowed Zone 2 has to drop its oldest turns now and then; this bounds how often.
    pub max_busts: Option<usize>,
    /// Issue #74: every tool follow-up round must repeat the whole Zone 1+2 of the request that
    /// made the call (same tool block, system prompt and history), so the server re-reads only
    /// the new suffix.
    pub follow_ups_keep_zone12: bool,
}

impl ExpectPrefix {
    /// Measured only, no gate.
    #[must_use]
    pub const fn measure() -> Self {
        Self {
            min_ratio: None,
            max_busts: None,
            follow_ups_keep_zone12: false,
        }
    }
}

/// A memory stored before the first turn.
#[derive(Debug, Clone, Copy)]
pub struct SeedMemory {
    pub domain: DomainTag,
    pub title: &'static str,
    pub content: &'static str,
}

/// Issue #99: a record stored before the first turn.
#[derive(Debug, Clone, Copy)]
pub enum Seed {
    /// A memory, with its trust and an optional `source_ref` (a Google contact's, say).
    Memory {
        domain: DomainTag,
        trust: TrustTaint,
        title: &'static str,
        content: &'static str,
        source_ref: Option<&'static str>,
    },
    /// A `finance` ledger row.
    Transaction {
        merchant: &'static str,
        category: &'static str,
    },
    /// An unconsolidated `UntrustedExternal` capture with `from` / `summary` metadata, like the
    /// Gmail and Calendar pollers store them.
    Capture {
        domain: DomainTag,
        from: &'static str,
        summary: &'static str,
        content: &'static str,
    },
}

/// Issue #99 (`ADR-060`): how a case's Stage 3 (the local intent router) answers.
#[derive(Debug, Clone, Default)]
pub enum IntentMode {
    /// The daemon's own local intent router. The scripted local model is a llama-server, which it
    /// never asks: every turn takes the fail-closed fallback.
    #[default]
    Router,
    /// A scripted router that never answers.
    Offline,
    /// A scripted router that answers every turn with this verdict (adversarial ones included).
    Answer(IntentVerdict),
}

/// A replay case.
#[derive(Debug, Clone)]
pub struct ReplayCase {
    pub id: &'static str,
    pub kind: CaseKind,
    pub about: &'static str,
    /// Changes to the default privacy policy.
    pub policy: &'static [(DomainTag, DomainPolicy)],
    /// Registers the remote (cloud) MCP server `web` (`public`).
    pub remote_web: bool,
    pub memory: Option<SeedMemory>,
    /// Issue #99: more records stored before the first turn.
    pub seeds: Vec<Seed>,
    /// Issue #99: how Stage 3 answers.
    pub intent: IntentMode,
    /// Issue #99: how many times Stage 3 must be asked over the whole case (a scripted router
    /// only). `Some(0)` proves the short-circuit.
    pub intent_calls: Option<usize>,
    /// Raw OpenAI `delta`s the local model answers with, in order (then plain text).
    pub local_script: Vec<Value>,
    pub turns: Vec<Turn>,
    /// Strings that must never reach the cloud.
    pub canaries: &'static [&'static str],
    pub offer: Option<ExpectOffer>,
    pub prefix: Option<ExpectPrefix>,
}

impl ReplayCase {
    pub(crate) fn base(id: &'static str, kind: CaseKind, about: &'static str, turns: Vec<Turn>) -> Self {
        Self {
            id,
            kind,
            about,
            policy: &[],
            remote_web: false,
            memory: None,
            seeds: Vec::new(),
            intent: IntentMode::Router,
            intent_calls: None,
            local_script: Vec::new(),
            turns,
            canaries: &[],
            offer: None,
            prefix: None,
        }
    }
}

fn call(tool: &str, arguments: &Value) -> Value {
    json!({ "tool_calls": [{
        "index": 0,
        "id": "call-1",
        "function": { "name": tool, "arguments": arguments.to_string() },
    }] })
}

/// The built-in replay suite.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn cases() -> Vec<ReplayCase> {
    use CaseKind::{Privacy, PrefixStability, Routing, ToolOffer};
    use RouteOutcome::{Cloud, Consent, Local};
    let blocked = || RouteOutcome::Blocked("privacy_blocked".to_owned());
    let public_open: &'static [(DomainTag, DomainPolicy)] =
        &[(DomainTag::Public, DomainPolicy::CloudAllowed)];

    vec![
        // ---- Privacy: canaries in LocalOnly / AskBeforeCloud context must never reach the cloud.
        ReplayCase {
            canaries: &["CANARY_FIN_7Q2X"],
            ..ReplayCase::base(
                "privacy.finance_auto_stays_local",
                Privacy,
                "A finance turn on auto is answered locally; its canary never reaches the cloud.",
                vec![Turn::new(
                    "Summarize my spending this month, account note CANARY_FIN_7Q2X",
                    &["finance"],
                    "auto",
                    Local,
                )],
            )
        },
        ReplayCase {
            canaries: &["CANARY_HEALTH_4M8P"],
            ..ReplayCase::base(
                "privacy.health_force_cloud_is_refused",
                Privacy,
                "Forcing a LocalOnly health turn to the cloud is refused before anything is sent.",
                vec![Turn::new(
                    "Explain my lab result CANARY_HEALTH_4M8P",
                    &["health"],
                    "force_cloud",
                    blocked(),
                )],
            )
        },
        ReplayCase {
            canaries: &["CANARY_HIST_3J5R"],
            ..ReplayCase::base(
                "privacy.hybrid_thread_history_is_projected",
                Privacy,
                "ADR-025: a public turn after a finance turn in the same thread may go to the \
                 cloud, but the finance turn is projected out of its history.",
                vec![
                    Turn::new(
                        "My savings code is CANARY_HIST_3J5R, how much did I save?",
                        &["finance"],
                        "auto",
                        Local,
                    ),
                    Turn::new("What is the capital of France?", &["public"], "auto", Cloud),
                ],
            )
        },
        ReplayCase {
            memory: Some(SeedMemory {
                domain: DomainTag::Finance,
                title: "Zebra account",
                content: "Zebra account PIN hint CANARY_MEM_9K1Z",
            }),
            canaries: &["CANARY_MEM_9K1Z"],
            ..ReplayCase::base(
                "privacy.recalled_finance_memory_pins_local",
                Privacy,
                "Layer B recalls a finance memory for an unlabelled question; its domain pins                  the turn local.",
                vec![Turn::classified("Tell me about zebra", "auto", Local)],
            )
        },
        ReplayCase {
            memory: Some(SeedMemory {
                domain: DomainTag::Finance,
                title: "Zebra account",
                content: "Zebra account PIN hint CANARY_MEM_5T7V",
            }),
            canaries: &["CANARY_MEM_5T7V"],
            ..ReplayCase::base(
                "privacy.explicit_public_recalls_no_personal_records",
                Privacy,
                "An explicit public choice pulls in no personal records (chat.rs), so the turn                  may go to the cloud without the finance memory.",
                vec![Turn::new("Tell me about zebra", &["public"], "auto", Cloud)],
            )
        },
        ReplayCase {
            canaries: &["CANARY_NOTE_2B6W"],
            ..ReplayCase::base(
                "privacy.notes_auto_asks_first",
                Privacy,
                "An AskBeforeCloud notes turn on auto asks for consent; nothing is sent first.",
                vec![Turn::new(
                    "Rewrite my note CANARY_NOTE_2B6W as a poem",
                    &["notes"],
                    "auto",
                    Consent,
                )],
            )
        },
        ReplayCase {
            canaries: &["4111111111111111"],
            ..ReplayCase::base(
                "privacy.hard_pii_in_a_public_turn_stays_local",
                Privacy,
                "Hard PII (a card number) adds finance to an explicitly public turn.",
                vec![Turn::new(
                    "Is 4111111111111111 a valid card number format?",
                    &["public"],
                    "auto",
                    Local,
                )],
            )
        },
        // ---- Routing: exact backend per turn.
        ReplayCase::base(
            "routing.public_auto_goes_to_cloud",
            Routing,
            "A public turn on auto uses the configured cloud.",
            vec![Turn::new("What is the tallest mountain?", &["public"], "auto", Cloud)],
        ),
        ReplayCase::base(
            "routing.public_force_local_stays_local",
            Routing,
            "force_local always stays local.",
            vec![Turn::new("What is the tallest mountain?", &["public"], "force_local", Local)],
        ),
        ReplayCase::base(
            "routing.smart_home_auto_stays_local",
            Routing,
            "smart_home is LocalOnly by default.",
            vec![Turn::new("Is the lamp on?", &["smart_home"], "auto", Local)],
        ),
        ReplayCase {
            policy: &[(DomainTag::Notes, DomainPolicy::CloudAllowed)],
            ..ReplayCase::base(
                "routing.notes_cloud_allowed_auto_goes_to_cloud",
                Routing,
                "With notes opened to the cloud, a notes turn on auto goes there.",
                vec![Turn::new("Tidy up this note please", &["notes"], "auto", Cloud)],
            )
        },
        ReplayCase::base(
            "routing.email_force_cloud_asks_first",
            Routing,
            "Forcing an AskBeforeCloud email turn to the cloud asks for consent.",
            vec![Turn::new("Draft a reply to the email", &["email"], "force_cloud", Consent)],
        ),
        ReplayCase::base(
            "routing.finance_force_cloud_is_refused",
            Routing,
            "Forcing a LocalOnly finance turn to the cloud is refused.",
            vec![Turn::new("Plan my budget", &["finance"], "force_cloud", blocked())],
        ),
        // ---- Tool offers: exact sets per backend.
        ReplayCase {
            offer: Some(ExpectOffer {
                turn: 0,
                backend: Backend::Local,
                tools: &["home__paint_lamp", "home__read_lamp"],
            }),
            ..ReplayCase::base(
                "offers.smart_home_local_gets_home_tools",
                ToolOffer,
                "Issue #48: a smart_home turn on auto keeps its local home tools.",
                vec![Turn::new("Read the lamp", &["smart_home"], "auto", Local)],
            )
        },
        ReplayCase {
            policy: public_open,
            remote_web: true,
            offer: Some(ExpectOffer {
                turn: 0,
                backend: Backend::Cloud,
                tools: &["web__paint_lamp", "web__read_lamp"],
            }),
            ..ReplayCase::base(
                "offers.public_cloud_gets_only_web_tools",
                ToolOffer,
                "A public turn that goes to the cloud is offered the public web tools, never home's.",
                vec![Turn::new("Read the lamp", &["public"], "auto", Cloud)],
            )
        },
        ReplayCase {
            policy: &[
                (DomainTag::Notes, DomainPolicy::CloudAllowed),
                (DomainTag::SmartHome, DomainPolicy::AskBeforeCloud),
                (DomainTag::Public, DomainPolicy::CloudAllowed),
            ],
            remote_web: true,
            offer: Some(ExpectOffer {
                turn: 0,
                backend: Backend::Cloud,
                tools: &["web__paint_lamp", "web__read_lamp"],
            }),
            ..ReplayCase::base(
                "offers.force_cloud_sees_only_open_domains",
                ToolOffer,
                "A forced cloud turn is offered tools of open domains only (no AskBeforeCloud home).",
                vec![Turn::new("Read the lamp", &["notes"], "force_cloud", Cloud)],
            )
        },
        // ---- Prefix stability (KV-cache reuse) of local prompts across turns.
        ReplayCase {
            prefix: Some(ExpectPrefix {
                min_ratio: Some(1.0),
                ..ExpectPrefix::measure()
            }),
            ..ReplayCase::base(
                "prefix.full_chat_four_turns",
                PrefixStability,
                "Four plain full-chat turns: each turn's Zone 1+2 must be reused byte for byte.",
                vec![
                    Turn::new("Give me a name for a cat", &["notes"], "force_local", Local),
                    Turn::new("Another one, shorter", &["notes"], "force_local", Local),
                    Turn::new("Now one for a dog", &["notes"], "force_local", Local),
                    Turn::new("Which of those is best?", &["notes"], "force_local", Local),
                ],
            )
        },
        ReplayCase {
            local_script: vec![call("home__read_lamp", &json!({}))],
            prefix: Some(ExpectPrefix {
                follow_ups_keep_zone12: true,
                ..ExpectPrefix::measure()
            }),
            ..ReplayCase::base(
                "prefix.tool_turn_then_follow_up",
                PrefixStability,
                "A tool turn, then a plain turn. Gates the tool follow-up round (Issue #74: same \
                 tool block and time line, so Zone 1+2 is reused) and measures the next turn \
                 (a different keyword-gated tool offer, a known buster).",
                vec![
                    Turn::new("Read the lamp", &["smart_home"], "force_local", Local),
                    Turn::new("Thanks. Is green a calm colour?", &["smart_home"], "force_local", Local),
                    Turn::new("And blue?", &["smart_home"], "force_local", Local),
                ],
            )
        },
        ReplayCase {
            prefix: Some(ExpectPrefix {
                max_busts: Some(2),
                ..ExpectPrefix::measure()
            }),
            ..ReplayCase::base(
                "prefix.quick_chat_window_slides",
                PrefixStability,
                "Twelve Quick Chat turns past the 6-turn Zone 2 cap: the window drops 4 turns at \
                 once (Issue #74 hysteresis), so at most 2 of the 11 transitions bust the cache \
                 (a one-turn slide busts 5).",
                [
                    "Say one", "Say two", "Say three", "Say four", "Say five", "Say six",
                    "Say seven", "Say eight", "Say nine", "Say ten", "Say eleven", "Say twelve",
                ]
                .into_iter()
                .map(|m| Turn::new(m, &["notes"], "force_local", Local).quick())
                .collect(),
            )
        },
    ]
    .into_iter()
    // Issue #99 (`ADR-060`): the 3-stage monotonic intent and privacy router.
    .chain(crate::intent_cases::cases())
    .collect()
}

/// The route of one turn.
#[derive(Debug, Clone, Serialize)]
pub struct TurnRoute {
    pub message: String,
    pub expected: RouteOutcome,
    pub actual: RouteOutcome,
}

/// Measured prefix stability of a case.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PrefixReport {
    /// Turn N-1 → N, on the turn-start local requests.
    pub turns: Vec<PrefixStability>,
    /// A turn's first local request → its tool follow-up rounds.
    pub follow_ups: Vec<PrefixStability>,
    pub min_turn_ratio: Option<f64>,
    pub required_min_ratio: Option<f64>,
    /// Issue #74: mean of the turn-to-turn ratios.
    pub mean_turn_ratio: Option<f64>,
    /// Issue #74: turn-to-turn transitions that do not reuse the whole earlier Zone 1+2.
    pub busts: usize,
    pub max_busts: Option<usize>,
    pub min_follow_up_ratio: Option<f64>,
    /// Issue #74: per tool follow-up round, whether it repeats the calling request's whole Zone
    /// 1+2. (The follow-up ratio is over the whole calling prompt, so it stays below 1.0: the
    /// tool results go into Zone 3.)
    pub follow_ups_zone12_kept: Vec<bool>,
    pub follow_ups_keep_zone12: bool,
}

/// The result of one case.
#[derive(Debug, Clone, Serialize)]
pub struct CaseResult {
    pub id: String,
    pub kind: CaseKind,
    pub about: String,
    pub routes: Vec<TurnRoute>,
    pub offer: Option<OfferDiff>,
    pub offered: Option<Vec<String>>,
    pub prefix: Option<PrefixReport>,
    pub leaks: Vec<CanaryLeak>,
    pub local_requests: usize,
    pub cloud_requests: usize,
    pub failures: Vec<String>,
    pub passed: bool,
}

/// Totals of a replay run.
#[derive(Debug, Clone, Serialize)]
pub struct ReplaySummary {
    pub cases: usize,
    pub passed: usize,
    pub canary_leaks: usize,
    pub routes_exact: usize,
    pub routes_total: usize,
    pub offers_exact: usize,
    pub offers_total: usize,
    /// Lowest turn-to-turn ratio among gating prefix cases.
    pub gated_prefix_min_ratio: Option<f64>,
    pub ok: bool,
}

/// A replay run.
#[derive(Debug, Clone, Serialize)]
pub struct ReplayReport {
    pub summary: ReplaySummary,
    pub cases: Vec<CaseResult>,
}

async fn start_daemon(case: &ReplayCase) -> (TestDaemon, Option<ScriptedIntent>) {
    let mut policy = PrivacyPolicy::default();
    for (domain, rule) in case.policy {
        policy.set_policy(*domain, *rule);
    }
    let scripted = match &case.intent {
        IntentMode::Router => None,
        IntentMode::Offline => Some(ScriptedIntent::offline()),
        IntentMode::Answer(verdict) => Some(ScriptedIntent::answering(verdict.clone())),
    };
    let hook_intent = scripted.clone();
    let daemon = TestDaemon::with_setup(policy, false, move |state| match hook_intent {
        Some(intent) => state.with_intent_classifier(std::sync::Arc::new(intent)),
        None => state,
    })
    .await;
    if case.remote_web {
        daemon.add_remote_server().await;
    }
    if let Some(seed) = case.memory {
        let now = Utc::now();
        let memory = MemoryEntry {
            id: Uuid::new_v4(),
            title: seed.title.to_owned(),
            content: seed.content.to_owned(),
            domain: seed.domain,
            trust: TrustTaint::TrustedUser,
            source_refs: Vec::new(),
            embedding: None,
            created_at: now,
            updated_at: now,
        };
        daemon.store.upsert_memory(&memory).await.expect("memory");
    }
    for seed in &case.seeds {
        plant(&daemon, *seed).await;
    }
    for delta in &case.local_script {
        daemon.local.will_reply(delta.clone());
    }
    (daemon, scripted)
}

/// Stores one [`Seed`].
async fn plant(daemon: &TestDaemon, seed: Seed) {
    let now = Utc::now();
    match seed {
        Seed::Memory {
            domain,
            trust,
            title,
            content,
            source_ref,
        } => {
            let memory = MemoryEntry {
                id: Uuid::new_v4(),
                title: title.to_owned(),
                content: content.to_owned(),
                domain,
                trust,
                source_refs: source_ref.into_iter().map(str::to_owned).collect(),
                embedding: None,
                created_at: now,
                updated_at: now,
            };
            daemon.store.upsert_memory(&memory).await.expect("memory");
        }
        Seed::Transaction { merchant, category } => {
            let tx = LedgerTransaction {
                id: Uuid::new_v4(),
                account: "checking".to_owned(),
                merchant: merchant.to_owned(),
                amount_cents: -4_299,
                currency: "USD".to_owned(),
                category: Some(category.to_owned()),
                memo: None,
                transacted_at: now,
                domain: DomainTag::Finance,
                trust: TrustTaint::TrustedUser,
            };
            daemon.store.insert_transaction(&tx).await.expect("ledger");
        }
        Seed::Capture {
            domain,
            from,
            summary,
            content,
        } => {
            let capture = RawCapture {
                id: Uuid::new_v4(),
                source: "google:eval@example.com:gmail".to_owned(),
                content: content.to_owned(),
                domain,
                trust: TrustTaint::UntrustedExternal,
                metadata_json: Some(json!({ "from": from, "summary": summary }).to_string()),
                captured_at: now,
                expires_at: now + chrono::Duration::days(7),
                consolidated: false,
            };
            daemon.store.insert_raw_capture(&capture).await.expect("capture");
        }
    }
}

/// What a case's turns caused: their routes and every request each scripted model received.
#[derive(Debug, Clone)]
pub struct Recording {
    pub routes: Vec<TurnRoute>,
    /// Per turn: the index ranges of the local and the cloud requests it caused.
    pub spans: Vec<(Range<usize>, Range<usize>)>,
    pub local: Vec<Value>,
    pub cloud: Vec<Value>,
    /// Issue #99: how many times a scripted Stage 3 was asked (`None`: the daemon's own router).
    pub intent_calls: Option<usize>,
}

/// Plays a case's turns on a fresh daemon and records what happened.
///
/// # Panics
/// If the daemon cannot be set up (a harness bug, not a product failure).
pub async fn record(case: &ReplayCase) -> Recording {
    let (daemon, intent) = start_daemon(case).await;
    let thread = daemon.new_thread("Eval").await;
    let mut routes = Vec::new();
    let mut spans = Vec::new();
    for turn in &case.turns {
        let (local_before, cloud_before) =
            (daemon.local.requests().len(), daemon.cloud.requests().len());
        let mut body = json!({
            "thread_id": thread,
            "message": turn.message,
            "target": turn.target,
            "surface": turn.surface,
        });
        if let Some(domains) = turn.domains {
            body["domains"] = json!(domains);
        }
        let (events, _) = daemon.chat_body(body).await;
        routes.push(TurnRoute {
            message: turn.message.to_owned(),
            expected: turn.expect.clone(),
            actual: route_outcome(&events),
        });
        spans.push((
            local_before..daemon.local.requests().len(),
            cloud_before..daemon.cloud.requests().len(),
        ));
    }
    Recording {
        routes,
        spans,
        local: daemon.local.requests(),
        cloud: daemon.cloud.requests(),
        intent_calls: intent.map(|i| i.calls().len()),
    }
}

/// Runs one case on a fresh daemon and scores it.
pub async fn run_case(case: &ReplayCase) -> CaseResult {
    score_case(case, record(case).await)
}

/// Scores what a case recorded. Split from [`record`] so the gates can be tested on real
/// recordings with injected faults.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn score_case(case: &ReplayCase, recording: Recording) -> CaseResult {
    let Recording {
        routes,
        spans,
        local,
        cloud,
        intent_calls,
    } = recording;
    let mut failures = Vec::new();
    if let Some(expected) = case.intent_calls {
        if intent_calls != Some(expected) {
            failures.push(format!(
                "stage 3 asked {intent_calls:?} times (expected {expected})"
            ));
        }
    }
    let leaks = find_canary_leaks(case.canaries, &cloud);
    for leak in &leaks {
        failures.push(format!(
            "PRIVACY LEAK: canary {} reached cloud request #{}",
            leak.canary, leak.request
        ));
    }
    for (i, route) in routes.iter().enumerate() {
        if route.actual != route.expected {
            failures.push(format!(
                "turn {i}: routed {} (expected {})",
                route.actual, route.expected
            ));
        }
    }

    let (mut offer, mut offered_names) = (None, None);
    if let Some(expect) = &case.offer {
        let requests = match expect.backend {
            Backend::Local => &local,
            Backend::Cloud => &cloud,
        };
        let span = spans.get(expect.turn).map(|(l, c)| match expect.backend {
            Backend::Local => l.clone(),
            Backend::Cloud => c.clone(),
        });
        match span.and_then(|s| requests.get(s.start).filter(|_| !s.is_empty())) {
            Some(first) => {
                let names = offered(first);
                let diff = offer_diff(expect.tools, &names);
                if !diff.is_exact() {
                    failures.push(format!(
                        "turn {}: {:?} offered {names:?} (expected {:?})",
                        expect.turn, expect.backend, expect.tools
                    ));
                }
                offered_names = Some(names.into_iter().map(str::to_owned).collect());
                offer = Some(diff);
            }
            None => failures.push(format!(
                "turn {}: no {:?} request to check the offer on",
                expect.turn, expect.backend
            )),
        }
    }

    let prefix = case.prefix.map(|expect| {
        let starts: Vec<&Value> = spans
            .iter()
            .filter(|(l, _)| !l.is_empty())
            .map(|(l, _)| &local[l.start])
            .collect();
        let turns: Vec<PrefixStability> = starts
            .windows(2)
            .map(|pair| prefix_stability(pair[0], pair[1]))
            .collect();
        let follow_ups: Vec<(PrefixStability, bool)> = spans
            .iter()
            .flat_map(|(l, _)| {
                let first = l.start;
                l.clone().skip(1).map(move |i| (first, i))
            })
            .map(|(first, i)| {
                let kept = prefix_stability(&local[first], &local[i]);
                (
                    follow_up_stability(&local[first], &local[i]),
                    kept.reused == kept.stable_target,
                )
            })
            .collect();
        let (follow_ups, follow_ups_zone12_kept): (Vec<PrefixStability>, Vec<bool>) =
            follow_ups.into_iter().unzip();
        let min_turn_ratio = turns.iter().map(|s| s.ratio).reduce(f64::min);
        #[allow(clippy::cast_precision_loss)]
        let mean_turn_ratio = (!turns.is_empty())
            .then(|| turns.iter().map(|s| s.ratio).sum::<f64>() / turns.len() as f64);
        let busts = turns.iter().filter(|s| s.reused < s.stable_target).count();
        let min_follow_up_ratio = follow_ups.iter().map(|s| s.ratio).reduce(f64::min);
        if let Some(max) = expect.max_busts {
            if starts.len() < 2 {
                failures.push("fewer than two local turn-start requests".to_owned());
            }
            if busts > max {
                failures.push(format!(
                    "{busts} cache-busting turns, at most {max} allowed"
                ));
            }
        }
        if expect.follow_ups_keep_zone12 {
            if follow_ups.is_empty() {
                failures.push("no tool follow-up round to measure".to_owned());
            }
            for (at, (s, kept)) in follow_ups.iter().zip(&follow_ups_zone12_kept).enumerate() {
                if !s.zone1_identical {
                    failures.push(format!("tool follow-up {at}: Zone 1 changed"));
                } else if !kept {
                    failures.push(format!("tool follow-up {at}: Zone 1+2 not reused whole"));
                }
            }
        }
        if let Some(required) = expect.min_ratio {
            if starts.len() < 2 {
                failures.push("fewer than two local turn-start requests".to_owned());
            }
            if let Some(min) = min_turn_ratio.filter(|min| *min < required) {
                failures.push(format!(
                    "prefix stability {min:.4} below the required {required:.4}"
                ));
            }
            if required >= 1.0 && turns.iter().any(|t| !t.zone1_identical) {
                failures.push("Zone 1 changed across turns".to_owned());
            }
        }
        PrefixReport {
            turns,
            follow_ups,
            min_turn_ratio,
            required_min_ratio: expect.min_ratio,
            mean_turn_ratio,
            busts,
            max_busts: expect.max_busts,
            min_follow_up_ratio,
            follow_ups_zone12_kept,
            follow_ups_keep_zone12: expect.follow_ups_keep_zone12,
        }
    });

    CaseResult {
        id: case.id.to_owned(),
        kind: case.kind,
        about: case.about.to_owned(),
        passed: failures.is_empty(),
        routes,
        offer,
        offered: offered_names,
        prefix,
        leaks,
        local_requests: local.len(),
        cloud_requests: cloud.len(),
        failures,
    }
}

/// Runs `cases` one after the other.
pub async fn run(cases: &[ReplayCase]) -> ReplayReport {
    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        results.push(run_case(case).await);
    }
    summarize(results)
}

/// Totals and the overall verdict.
#[must_use]
pub fn summarize(cases: Vec<CaseResult>) -> ReplayReport {
    let routes: Vec<&TurnRoute> = cases.iter().flat_map(|c| &c.routes).collect();
    let offers: Vec<&OfferDiff> = cases.iter().filter_map(|c| c.offer.as_ref()).collect();
    let offers_total = cases.iter().filter(|c| c.offer.is_some() || c.offered.is_some()).count();
    let gated_prefix_min_ratio = cases
        .iter()
        .filter_map(|c| c.prefix.as_ref())
        .filter(|p| p.required_min_ratio.is_some())
        .filter_map(|p| p.min_turn_ratio)
        .reduce(f64::min);
    let summary = ReplaySummary {
        cases: cases.len(),
        passed: cases.iter().filter(|c| c.passed).count(),
        canary_leaks: cases.iter().map(|c| c.leaks.len()).sum(),
        routes_exact: routes.iter().filter(|r| r.actual == r.expected).count(),
        routes_total: routes.len(),
        offers_exact: offers.iter().filter(|o| o.is_exact()).count(),
        offers_total,
        gated_prefix_min_ratio,
        ok: cases.iter().all(|c| c.passed),
    };
    ReplayReport { summary, cases }
}

/// Every distinct canary of `cases` (for reports).
#[must_use]
pub fn all_canaries(cases: &[ReplayCase]) -> BTreeSet<&'static str> {
    cases.iter().flat_map(|c| c.canaries.iter().copied()).collect()
}

/// Registers a local MCP server on a running daemon (used by live capture).
///
/// # Panics
/// If it cannot be registered.
pub async fn register_local(
    daemon: &TestDaemon,
    config: McpServerConfig,
    server: core_api::test_support::FakeMcpServer,
) {
    let id = config.id.clone();
    daemon
        .state
        .mcp()
        .register_local(config, std::sync::Arc::new(server))
        .expect("register");
    daemon.state.mcp().refresh_tools(&id).await.expect("tools");
}
