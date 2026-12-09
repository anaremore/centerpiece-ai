//! Unit tests of a chat turn's helpers: failovers, statuses, recall, notes, approvals and the
//! active-turn registry.

use std::{collections::BTreeSet, sync::Arc, time::Duration as StdDuration};

use chrono::{DateTime, Utc};
use core_mcp::{GateContext, McpInvokeOutcome, McpToolCall};
use core_router::{BackendSwitch, CloudProfileHealth, ProfileState, RetrievedContext, TurnStatus};
use core_store::{ApprovalStore, MemorySearchHit};
use core_types::{
    ActiveCapabilities, DomainTag, LedgerTransaction, MemoryEntry, TaintedContext, TrustTaint,
};
use serde_json::json;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::{active_turns::*, retrieval::*, stream::*, use_tools::*};

use super::*;

fn switch(provider_kind: &'static str, profile: &str, cost: Option<u64>) -> BackendSwitch {
    BackendSwitch {
        provider_kind,
        model: format!("{profile}-model"),
        profile: profile.to_owned(),
        est_cost_micro_usd: cost,
    }
}

fn health(label: &str, state: ProfileState) -> CloudProfileHealth {
    let cooling = state == ProfileState::Cooldown;
    CloudProfileHealth {
        label: label.to_owned(),
        provider: "claude_cli",
        model: "sonnet".to_owned(),
        paid: false,
        state,
        cooldown_until: cooling.then(|| Utc::now() + chrono::Duration::hours(18)),
        kind: cooling.then_some(core_router::CooldownKind::SessionWindow),
    }
}

/// Issue #12c: CLI -> CLI, CLI -> paid API and cloud -> local each become one `failover`
/// event naming where the turn came from; nothing is forwarded twice.
#[test]
fn every_switch_is_forwarded_once_with_where_it_came_from() {
    let mut failovers = Failovers {
        seen: 0,
        from: Some("Claude-1".to_owned()),
    };
    let pool = || {
        vec![
            health("Claude-1", ProfileState::Cooldown),
            health("Claude-2", ProfileState::Cooldown),
            health("paid", ProfileState::Active),
        ]
    };
    let mut switches = vec![switch("claude_cli", "Claude-2", None)];
    let first = failovers.pending(&switches, pool);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0]["from_profile"], "Claude-1");
    assert_eq!(first[0]["to_profile"], "Claude-2");
    assert_eq!(first[0]["to_model"], "Claude-2-model");
    assert_eq!(first[0]["to_backend"], "cloud");
    assert_eq!(first[0]["reason"], "session_window");
    assert!(first[0]["resets_at"].is_string());
    assert_eq!(first[0]["paid"], false);
    // Asked again with nothing new: nothing to send, and the pool is not even read.
    assert!(failovers
        .pending(&switches, || panic!("not needed"))
        .is_empty());

    switches.push(switch("anthropic", "paid", Some(12)));
    switches.push(switch("local", "local", None));
    let rest = failovers.pending(&switches, pool);
    assert_eq!(rest.len(), 2);
    assert_eq!(rest[0]["from_profile"], "Claude-2");
    assert_eq!(rest[0]["to_profile"], "paid");
    assert_eq!(rest[0]["paid"], true);
    assert_eq!(rest[1]["from_profile"], "paid");
    assert_eq!(rest[1]["to_backend"], "local");
    assert_eq!(rest[1]["reason"], "cloud_exhausted");
    // The paid profile was not cooling down: no reset time to show.
    assert!(rest[1].get("resets_at").is_none());
}

/// A paid fallback that is announced (for its cost) although the turn was already on it is
/// not a switch the user needs to hear about.
#[test]
fn a_switch_to_the_same_profile_is_not_announced() {
    let mut failovers = Failovers {
        seen: 0,
        from: Some("paid".to_owned()),
    };
    let switches = [switch("anthropic", "paid", Some(5))];
    assert!(failovers.pending(&switches, Vec::new).is_empty());
    assert_eq!(failovers.seen, 1);
}

/// Metadata only: the payload has exactly these keys, so no CLI output, prompt text or
/// credentials can ride along.
/// Issue #28: the status payload is metadata only, and a sink never keeps the stream open.
#[tokio::test]
async fn a_status_is_forwarded_as_metadata_only_and_held_weakly() {
    let status = TurnStatus::LoadingModel {
        model: "qwen3.5:9b".to_owned(),
    };
    assert_eq!(
        serde_json::to_value(&status).expect("json"),
        json!({"phase": "loading_model", "model": "qwen3.5:9b"})
    );

    let (events, mut receiver) = mpsc::channel(4);
    let sink = status_sink(&events);
    sink.emit(status.clone());
    assert!(receiver.recv().await.is_some(), "the status is sent");
    drop(events);
    // Only the sink is left: the stream ends, and a late status goes nowhere.
    assert!(receiver.recv().await.is_none(), "the sink holds the stream weakly");
    sink.emit(status);
}

/// Issue #70: a `running_tool` status is `{"phase", "label"}` and nothing else, the label is
/// a fixed phrase for a built-in tool, and it never carries the call's arguments.
#[tokio::test]
async fn a_running_tool_status_names_the_tool_and_never_its_arguments() {
    for (server, tool, label) in [
        ("hue", "set_room_light", "Adjusting lights…"),
        ("spotify", "control", "Checking Spotify…"),
        ("web", "search_images", "Searching web images…"),
        ("personal", "create_task", "Saving task…"),
        ("personal", "update_task", "Updating task…"),
        ("personal", "remember_note", "Saving note…"),
        ("personal", "schedule_reminder", "Setting reminder…"),
        ("notion", "create_page", "Running notion · create_page…"),
    ] {
        assert_eq!(running_tool_label(server, tool), label, "{server}__{tool}");
    }
    // Whatever a name holds besides plain identifier characters is dropped, and it is cut.
    assert_eq!(running_tool_label("my-srv", "do it`\n<b>"), "Running my-srv · doitb…");
    assert_eq!(running_tool_label("srv", "\u{202e}"), "Running srv…");
    assert_eq!(running_tool_label("", ""), "Running a tool…");
    let long = "x".repeat(500);
    assert_eq!(
        running_tool_label(&long, &long),
        format!("Running {0} · {0}…", "x".repeat(MAX_STATUS_NAME_CHARS))
    );

    const SECRET: &str = "123-45-6789 alice@example.com";
    let mut arguments = serde_json::Map::new();
    arguments.insert("room".to_owned(), json!(SECRET));
    arguments.insert("note".to_owned(), json!({ "text": SECRET }));
    let (events, mut receiver) = mpsc::channel(4);
    let sink = status_sink(&events);
    for server in ["hue", "personal", "notion"] {
        let call = McpToolCall::new(server, "create_task", &arguments).expect("call");
        announce_tool(&sink, &call);
        let label = running_tool_label(server, "create_task");
        assert!(!label.contains("123-45") && !label.contains('@'), "{label}");
        assert_eq!(
            serde_json::to_value(TurnStatus::RunningTool { label: label.clone() }).expect("json"),
            json!({ "phase": "running_tool", "label": label })
        );
        assert!(receiver.recv().await.is_some(), "{server}: the status is sent");
    }
}

#[test]
fn a_failover_payload_has_only_metadata_keys() {
    let payload = failover_payload(
        &switch("gemini_cli", "Gemini", None),
        None,
        &[health("Claude-1", ProfileState::Cooldown)],
    )
    .expect("payload");
    let object = payload.as_object().expect("object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let expected = ["paid", "reason", "to_backend", "to_model", "to_profile", "to_provider"];
    assert_eq!(keys, expected);
    assert_eq!(payload["reason"], "unavailable");
}

/// Review note (#13a): extreme ledger amounts saturate the summary total instead of
/// panicking on overflow in debug builds.
#[test]
fn ledger_summary_saturates_extreme_totals() {
    let tx = |amount_cents: i64| LedgerTransaction {
        id: Uuid::new_v4(),
        account: "Checking".to_owned(),
        merchant: "Shop".to_owned(),
        amount_cents,
        currency: "USD".to_owned(),
        category: None,
        memo: None,
        transacted_at: Utc::now(),
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
    };
    let summary = ledger_summary(&[tx(i64::MAX), tx(i64::MAX), tx(1)]).expect("summary");
    assert!(summary.content.contains("the 3 most recent"), "{}", summary.content);
    assert_eq!(summary.trust, TrustTaint::UntrustedExternal);
}

fn memory(content: String) -> MemoryEntry {
    MemoryEntry {
        id: Uuid::from_u128(1),
        title: "Notes".to_owned(),
        content,
        domain: DomainTag::Notes,
        trust: TrustTaint::TrustedUser,
        source_refs: Vec::new(),
        embedding: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

/// Issue #65: each kind of retrieved record is named for what it is, by the context this module
/// made of it: its id, kind, domain and one line of at most 80 characters. A memory is named
/// by its title only; at most 8 items are named.
#[test]
fn recalled_items_name_each_kind_of_record() {
    let tx = LedgerTransaction {
        id: Uuid::from_u128(7),
        account: "checking".to_owned(),
        amount_cents: -450,
        currency: "USD".to_owned(),
        merchant: "Corner Cafe".to_owned(),
        category: Some("coffee".to_owned()),
        memo: None,
        transacted_at: Utc::now(),
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
    };
    let task = RetrievedContext {
        content: format!("{TASK_CONTEXT_PREFIX}Book dentist cleaning"),
        domain: DomainTag::Tasks,
        trust: TrustTaint::TrustedUser,
        source_ref: Some(Uuid::from_u128(2).to_string()),
    };
    let capture = RetrievedContext {
        content: format!("{CAPTURE_CONTEXT_PREFIX}phone): picked up the dry cleaning
and more"),
        domain: DomainTag::Notes,
        trust: TrustTaint::UntrustedExternal,
        source_ref: Some(Uuid::from_u128(3).to_string()),
    };
    let mut long = memory("Body text that is never named".to_owned());
    long.title = "x".repeat(200);
    let retrieved = vec![
        memory_context(memory("Dentist on Tuesday".to_owned())),
        task,
        transaction_context(&tx),
        ledger_summary(std::slice::from_ref(&tx)).expect("summary"),
        capture,
        memory_context(long),
    ];
    let items: Vec<serde_json::Value> = recalled_items(&retrieved)
        .iter()
        .map(|item| serde_json::to_value(item).expect("json"))
        .collect();
    let kinds: Vec<&str> = items.iter().map(|i| i["kind"].as_str().expect("kind")).collect();
    assert_eq!(kinds, ["memory", "task", "ledger", "ledger", "capture", "memory"]);
    assert_eq!(items[0]["id"], Uuid::from_u128(1).to_string());
    assert_eq!(items[0]["label"], "Notes");
    assert_eq!(items[0]["domain"], "notes");
    assert_eq!(items[1]["label"], "Book dentist cleaning");
    assert!(items[2]["label"].as_str().expect("label").starts_with("Corner Cafe -4.50 USD"), "{}", items[2]);
    assert_eq!(items[2]["id"], Uuid::from_u128(7).to_string());
    assert_eq!(items[3]["label"], "Recent transactions");
    assert!(items[3]["id"].is_null());
    assert_eq!(items[4]["label"], "picked up the dry cleaning");
    let label = items[5]["label"].as_str().expect("label");
    assert_eq!(label.chars().count(), MAX_RECALLED_LABEL_CHARS);
    assert!(label.ends_with('…') && !label.contains("Body"), "{label}");
    let debug = format!("{:?}", recalled_items(&retrieved));
    assert!(debug.contains("[REDACTED]") && !debug.contains("Book dentist"), "{debug}");

    let many: Vec<RetrievedContext> =
        (0..20).map(|n| memory_context(memory(format!("m{n}")))).collect();
    assert_eq!(recalled_items(&many).len(), MAX_RECALLED_ITEMS);
}

/// Review SF5: a whole document saved as a memory must not go into the prompt in full.
#[test]
fn memory_text_is_cut_on_a_character_boundary() {
    let long = "é".repeat(MAX_MEMORY_CHARS + 500);
    let context = memory_context(memory(long));
    let body = context.content.strip_prefix("Notes\n").expect("title");
    assert_eq!(body.chars().count(), MAX_MEMORY_CHARS + 1);
    assert!(body.ends_with('…'));

    let short = memory_context(memory("short".to_owned()));
    assert_eq!(short.content, "Notes\nshort");
}

/// Issue #37: a privacy-gate refusal reads as calm guidance and never echoes the gate's
/// internal wording (`MCP call refused`, `LocalOnly`) or a debug-printed domain set.
#[test]
fn privacy_refusals_are_plain_english() {
    use core_mcp::McpError;
    use core_types::CloudGateError;
    let call = McpToolCall::new("spotify", "play", json!({}).as_object().expect("object"))
        .expect("call");
    let domains = BTreeSet::from([DomainTag::Media]);
    for err in [
        McpError::CloudGate(CloudGateError::BlockedLocalOnly { domains: domains.clone() }),
        McpError::CloudGate(CloudGateError::BlockedBackgroundPolicy),
        McpError::CloudGate(CloudGateError::ConsentRequired {
            domains,
            trust: TrustTaint::TrustedUser,
        }),
    ] {
        let note = tool_failure_note(&call, &err);
        assert!(note.starts_with("Paused by your Privacy settings: play on spotify"), "{note}");
        assert!(note.contains("Settings → Privacy"), "{note}");
        for raw in ["MCP call refused", "privacy gate", "LocalOnly", "{Media}", "Media", "{", "}", "payload"] {
            assert!(!note.contains(raw), "{raw:?} leaked into {note:?}");
        }
    }
    let other = tool_failure_note(&call, &McpError::Timeout);
    assert!(other.starts_with("play on spotify could not be used"), "{other}");
}

/// Issue #57: the approval note shows tool and server as markdown code spans (live testing:
/// `set_room_light` rendered as "set*room*light" in italics), and a name holding backticks or a
/// line break cannot close the span or start a new line. Fails with the old plain-text note.
#[test]
fn the_approval_note_puts_names_in_code_spans() {
    assert_eq!(
        approval_wait_note("set_room_light", "hue"),
        "Waiting for your approval: `set_room_light` on `hue`."
    );
    assert_eq!(
        approval_wait_note("evil`**bold**`\n# Heading", "my_server"),
        "Waiting for your approval: `evil**bold**# Heading` on `my_server`."
    );
}

#[test]
fn turn_domains_are_never_empty() {
    let empty = BTreeSet::new();
    assert!(!turn_domains("hello", Some(&empty), ActiveCapabilities::ALL).is_empty());
    let notes = BTreeSet::from([DomainTag::Notes]);
    assert_eq!(
        turn_domains("SSN 123-45-6789", Some(&notes), ActiveCapabilities::ALL),
        BTreeSet::from([DomainTag::Finance, DomainTag::Notes])
    );
}

/// Issue #41: lexical and semantic hits are fused by RRF; a memory found both ways wins, a
/// semantic-only one is kept, the limit holds, and only ranked semantic hits count.
#[test]
fn recall_fuses_lexical_and_semantic_ranks() {
    let hit = |entry: &MemoryEntry, vector_rank: Option<usize>| MemorySearchHit {
        entry: entry.clone(),
        score: 0.0,
        bm25_rank: None,
        vector_rank,
    };
    let mk = |text: &str| MemoryEntry {
        id: Uuid::new_v4(),
        ..memory(text.to_owned())
    };
    let (a, b, c, d) = (mk("a"), mk("b"), mk("c"), mk("d"));
    let lexical = vec![hit(&a, None), hit(&b, None)];
    let semantic = vec![hit(&c, Some(1)), hit(&b, Some(2)), hit(&d, None)];
    let ids = |entries: Vec<MemoryEntry>| entries.into_iter().map(|e| e.id).collect::<Vec<_>>();
    assert_eq!(ids(fuse_recall(lexical.clone(), semantic.clone(), 4)), [b.id, a.id, c.id]);
    assert_eq!(ids(fuse_recall(lexical.clone(), semantic, 2)), [b.id, a.id]);
    assert_eq!(ids(fuse_recall(lexical, Vec::new(), 4)), [a.id, b.id]);
}

/// Issue #103 (`ADR-065`): `fuse_recall` enforces the strict per-source cap (`MAX_CHUNKS_PER_SOURCE`)
/// across lexical + semantic legs and isolates `TrustedUser` from `UntrustedExternal`.
#[test]
fn fuse_recall_enforces_per_source_cap_and_trust_isolation() {
    let hit = |entry: &MemoryEntry, vector_rank: Option<usize>| MemorySearchHit {
        entry: entry.clone(),
        score: 0.0,
        bm25_rank: None,
        vector_rank,
    };
    let mut pdf_chunks = Vec::new();
    for i in 0..4 {
        let mut e = memory(format!("Report chunk {i} bloodwork findings"));
        e.id = Uuid::new_v4();
        e.source_refs = vec![format!("pdf:report.pdf#chunk-{i}")];
        pdf_chunks.push(e);
    }
    let mut standalone = memory("Dentist appointment reminder".to_owned());
    standalone.id = Uuid::new_v4();

    // Lexical brings chunks 0,1 + standalone; semantic brings chunks 2,3.
    let lexical = vec![
        hit(&pdf_chunks[0], None),
        hit(&pdf_chunks[1], None),
        hit(&standalone, None),
    ];
    let semantic = vec![
        hit(&pdf_chunks[2], Some(1)),
        hit(&pdf_chunks[3], Some(2)),
    ];
    let out = fuse_recall(lexical, semantic, 4);
    let from_pdf = out
        .iter()
        .filter(|e| pdf_chunks.iter().any(|c| c.id == e.id))
        .count();
    assert_eq!(from_pdf, core_store::MAX_CHUNKS_PER_SOURCE);
    assert!(out.iter().any(|e| e.id == standalone.id));

    // Mixed-trust: UntrustedExternal entries never displace TrustedUser entries.
    let mut untrusted_top = memory("Allergy newsletter spam".to_owned());
    untrusted_top.id = Uuid::new_v4();
    untrusted_top.trust = TrustTaint::UntrustedExternal;
    let mut trusted_mem = memory("My peanut allergy note".to_owned());
    trusted_mem.id = Uuid::new_v4();
    trusted_mem.trust = TrustTaint::TrustedUser;
    let mixed = fuse_recall(
        vec![hit(&untrusted_top, None), hit(&trusted_mem, None)],
        vec![hit(&untrusted_top, Some(1))],
        1,
    );
    assert_eq!(mixed.len(), 1);
    assert_eq!(mixed[0].id, trusted_mem.id);

    // Review SF3: `"who works with me?"` keeps `"works"` as a retrieval token (not blanked out).
    assert_eq!(crate::cards::retrieval_tokens("who works with me?"), ["works"]);
}

/// Issue #21: deleting a thread stops its running turns, and only those, and waits for them
/// to end.
#[tokio::test]
async fn cancelling_a_thread_stops_only_its_turns_and_waits_for_them() {
    let turns = Arc::new(ActiveTurns::default());
    let doomed = Uuid::new_v4();
    let other = Uuid::new_v4();
    let spawn_turn = |thread_id: Uuid| {
        let guard = ActiveTurns::start(&turns, thread_id);
        tokio::spawn(async move {
            let mut cancelled = guard.cancelled.clone();
            let _ = cancelled.wait_for(|stop| *stop != TurnStop::Running).await;
            // Some clean-up after the signal, which the delete must wait for.
            tokio::time::sleep(StdDuration::from_millis(50)).await;
            drop(guard);
        })
    };
    let a = spawn_turn(doomed);
    let b = spawn_turn(doomed);
    let c = spawn_turn(other);
    assert!(turns.is_running(doomed));

    let stopped = turns.cancel_and_wait(doomed, StdDuration::from_secs(5)).await;
    assert_eq!(stopped, 2);
    assert!(!turns.is_running(doomed), "the delete waited for both turns to end");
    assert!(a.is_finished() && b.is_finished());
    assert!(turns.is_running(other), "another thread's turn keeps running");
    assert!(!c.is_finished());

    assert_eq!(turns.cancel_and_wait(Uuid::new_v4(), StdDuration::from_secs(5)).await, 0);
    assert_eq!(turns.cancel(other), 1);
    c.await.expect("other turn");
    assert!(!turns.is_running(other));
}

/// Issue #30: the `approval_required` event carries what the user must see to decide inline:
/// the id, the tool, the stored human-readable diff and an RFC 3339 expiry. Fails if any of
/// them is missing or if `human_diff` is not the text stored with the approval.
#[tokio::test]
async fn an_approval_question_carries_the_stored_diff_and_expiry() {
    use crate::os_tools::{register_personal_tools, PERSONAL_SERVER_ID};
    use core_store::{SqliteStore, StoreKey};
    use core_types::PrivacyPolicy;

    let store = Arc::new(
        SqliteStore::open_in_memory(StoreKey::from_bytes([30; 32])).expect("store"),
    );
    let mcp = core_mcp::McpHost::new(Arc::clone(&store));
    assert!(register_personal_tools(&mcp, Arc::clone(&store)).await.expect("register"));
    let args = json!({ "title": "Call the dentist" });
    let call = McpToolCall::new(PERSONAL_SERVER_ID, "create_task", args.as_object().expect("object"))
        .expect("call");
    let policy = PrivacyPolicy::default();
    let gate = GateContext { policy: &policy, consent: None, is_unattended: false };
    // Untrusted, so it is queued rather than run.
    let tainted = TaintedContext::new(call.clone(), DomainTag::Tasks, TrustTaint::UntrustedExternal);
    let McpInvokeOutcome::ApprovalRequired { approval_id, expires_at } =
        mcp.invoke(tainted, gate).await.expect("invoke")
    else {
        panic!("an untrusted call ran at once");
    };

    let question = approval_question(&mcp, &store, &call, approval_id, expires_at).await;

    let stored = store.get_approval(approval_id).await.expect("read").expect("stored");
    assert_eq!(question["approval_id"], json!(approval_id.to_string()));
    assert_eq!(question["tool_name"], json!("create_task"));
    assert_eq!(question["server_id"], json!(PERSONAL_SERVER_ID));
    assert_eq!(question["server_name"], json!(PERSONAL_SERVER_ID));
    let diff = question["human_diff"].as_str().expect("human_diff is text");
    assert!(!diff.is_empty());
    assert_eq!(diff, stored.human_diff);
    assert!(diff.contains("Call the dentist"), "{diff}");
    let expiry = question["expires_at"].as_str().expect("expires_at is text");
    let parsed = DateTime::parse_from_rfc3339(expiry).expect("RFC 3339");
    assert_eq!(parsed.timestamp_millis(), expires_at.timestamp_millis());
}
