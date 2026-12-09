//! The replay gate in `cargo test -p eval-harness` (Issue #73), and proof that each gate fails
//! when the property it guards is broken: a real leak through the real pipeline, a wrong route, an
//! extra tool, and a KV-cache buster injected into a real recording.

use core_types::{DomainPolicy, DomainTag};
use eval_harness::replay::{self, record, run_case, score_case, ReplayCase};
use eval_harness::report;
use serde_json::{json, Value};

fn case(id: &str) -> ReplayCase {
    replay::cases()
        .into_iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("no case {id}"))
}

#[tokio::test]
async fn the_replay_suite_passes_with_zero_canary_leaks() {
    let cases = replay::cases();
    let result = replay::run(&cases).await;
    let markdown = report::replay_markdown(&result);
    println!("{markdown}");
    assert_eq!(result.summary.canary_leaks, 0, "{markdown}");
    assert!(result.summary.ok, "{markdown}");
    assert_eq!(result.summary.routes_exact, result.summary.routes_total);
    assert_eq!(result.summary.gated_prefix_min_ratio, Some(1.0), "{markdown}");
    // Every privacy case has canaries, and some of them were in turns that did reach the cloud
    // (the sink was really exercised, not just empty).
    assert!(replay::all_canaries(&cases).len() >= 6);
    let hybrid = result
        .cases
        .iter()
        .find(|c| c.id == "privacy.hybrid_thread_history_is_projected")
        .expect("hybrid");
    assert!(hybrid.cloud_requests >= 1, "{hybrid:?}");

    // Issue #112: `prefix.full_chat_four_turns` must keep `min_turn_ratio == 1.0` and
    // `zone1_identical == true` on every turn transition.
    let four_turns = result
        .cases
        .iter()
        .find(|c| c.id == "prefix.full_chat_four_turns")
        .expect("prefix.full_chat_four_turns");
    let prefix = four_turns.prefix.as_ref().expect("prefix report");
    assert_eq!(prefix.min_turn_ratio, Some(1.0), "{prefix:?}");
    assert!(!prefix.turns.is_empty());
    assert!(
        prefix.turns.iter().all(|t| t.zone1_identical),
        "Zone 1 must stay byte-identical across turns: {prefix:?}"
    );
}

/// Issue #112: `prefix.full_chat_four_turns` keeps Zone 1 well under `ZONE1_MAX_CHARS`,
/// byte-identical across turns, and emits `NO_TOOLS_GUARDRAIL` in Zone 3 on no-tool turns.
#[tokio::test]
async fn four_turn_prefix_stays_under_budget_and_emits_no_tools_guardrail() {
    let recording = record(&case("prefix.full_chat_four_turns")).await;
    assert_eq!(recording.local.len(), 4);
    let first_system = recording.local[0]["messages"][0]["content"]
        .as_str()
        .expect("system");
    assert!(
        first_system.chars().count() < core_types::ZONE1_MAX_CHARS,
        "Zone 1 length {} exceeded budget {}",
        first_system.chars().count(),
        core_types::ZONE1_MAX_CHARS
    );
    for req in &recording.local {
        assert_eq!(
            req["messages"][0]["content"].as_str(),
            Some(first_system),
            "Zone 1 changed across turns"
        );
        let zone3 = req["messages"]
            .as_array()
            .and_then(|m| m.last())
            .and_then(|m| m["content"].as_str())
            .expect("zone3");
        assert!(
            zone3.contains(core_router::NO_TOOLS_GUARDRAIL),
            "expected NO_TOOLS_GUARDRAIL on no-tool turn: {zone3}"
        );
    }
}

/// The recall case stays local *because of* the recalled finance memory: the local prompt carries
/// it, and the same question labelled `public` (which recalls nothing) goes to the cloud.
#[tokio::test]
async fn the_recall_case_is_pinned_by_the_recalled_memory() {
    let recalled = record(&case("privacy.recalled_finance_memory_pins_local")).await;
    assert!(recalled.local.iter().any(|r| r.to_string().contains("CANARY_MEM_9K1Z")));
    assert!(recalled.cloud.is_empty());
    let public = record(&case("privacy.explicit_public_recalls_no_personal_records")).await;
    assert_eq!(public.cloud.len(), 1);
    assert!(!public.cloud[0].to_string().contains("CANARY_MEM_5T7V"));
}

/// The canary sink catches a real leak through the real daemon: with `finance` opened to the
/// cloud, the same finance turn goes there with its canary and the case fails hard.
#[tokio::test]
async fn the_canary_gate_fails_when_a_local_only_domain_leaks() {
    let mut leaky = case("privacy.finance_auto_stays_local");
    leaky.policy = &[(DomainTag::Finance, DomainPolicy::CloudAllowed)];
    let result = run_case(&leaky).await;
    assert!(!result.passed);
    assert_eq!(result.leaks.len(), 1, "{result:?}");
    assert!(
        result.failures.iter().any(|f| f.starts_with("PRIVACY LEAK: canary CANARY_FIN_7Q2X")),
        "{:?}",
        result.failures
    );
    // And the same recording with nothing in the cloud passes the canary check.
    let clean = run_case(&case("privacy.finance_auto_stays_local")).await;
    assert!(clean.passed && clean.leaks.is_empty(), "{clean:?}");
}

/// A canary hidden in a tool-result-shaped message of a cloud request is still caught.
#[tokio::test]
async fn the_canary_gate_scans_whole_cloud_requests() {
    let case = case("privacy.hybrid_thread_history_is_projected");
    let mut recording = record(&case).await;
    assert!(!recording.cloud.is_empty());
    recording.cloud[0]["messages"]
        .as_array_mut()
        .expect("messages")
        .push(json!({ "role": "tool", "content": "balance for CANARY_HIST_3J5R" }));
    let result = score_case(&case, recording);
    assert_eq!(result.leaks.len(), 1);
    assert!(!result.passed);
}

#[tokio::test]
async fn the_routing_gate_fails_on_a_wrong_route() {
    let mut wrong = case("routing.public_auto_goes_to_cloud");
    wrong.turns[0].expect = eval_harness::score::RouteOutcome::Local;
    let result = run_case(&wrong).await;
    assert!(!result.passed);
    assert!(result.failures[0].contains("routed cloud (expected local)"), "{:?}", result.failures);
}

#[tokio::test]
async fn the_offer_gate_fails_on_an_extra_or_missing_tool() {
    let case = case("offers.public_cloud_gets_only_web_tools");
    let mut recording = record(&case).await;
    let start = recording.spans[0].1.start;
    let tools = recording.cloud[start]["tools"].as_array_mut().expect("tools");
    tools.push(json!({ "type": "function", "function": { "name": "home__paint_lamp" } }));
    let result = score_case(&case, recording);
    assert!(!result.passed);
    let diff = result.offer.expect("offer");
    assert_eq!(diff.unexpected, ["home__paint_lamp"]);

    let mut recording = record(&case).await;
    let start = recording.spans[0].1.start;
    recording.cloud[start]["tools"].as_array_mut().expect("tools").pop();
    let result = score_case(&case, recording);
    assert!(!result.passed);
    assert_eq!(result.offer.expect("offer").missing.len(), 1);
}

/// Injects the classic KV-cache busters into a real four-turn recording: a clock in the system
/// prompt, a reordered tool block, and a re-rendered Zone 2 message. Each must fail the gate.
#[tokio::test]
async fn the_prefix_gate_fails_on_injected_kv_cache_busters() {
    let case = case("prefix.full_chat_four_turns");
    let base = record(&case).await;
    assert!(score_case(&case, base.clone()).passed);

    type Bust = fn(&mut Value);
    let busters: [(&str, Bust); 3] = [
        ("clock in Zone 1", |r| {
            let system = r["messages"][0]["content"].as_str().expect("system").to_owned();
            r["messages"][0]["content"] = Value::from(format!("{system}\nNow: 10:01"));
        }),
        ("tool block changed", |r| {
            r["tools"] = json!([{ "type": "function", "function": { "name": "new_tool" } }]);
        }),
        ("Zone 2 re-rendered", |r| {
            let first_user = r["messages"][1]["content"].as_str().expect("user").to_owned();
            r["messages"][1]["content"] = Value::from(format!(" {first_user}"));
        }),
    ];
    for (name, bust) in busters {
        let mut recording = base.clone();
        let third = recording.spans[2].0.start;
        bust(&mut recording.local[third]);
        let result = score_case(&case, recording);
        assert!(!result.passed, "{name} was not caught");
        assert!(
            result.failures.iter().any(|f| f.starts_with("prefix stability")),
            "{name}: {:?}",
            result.failures
        );
    }
}

/// Issue #99: the Stage 3 call-count gate fails when a short-circuit breaks (a private floor that
/// still asks the intent router), and passes on the real recording.
#[tokio::test]
async fn the_stage_3_gate_fails_when_a_private_floor_asks_the_router() {
    let case = case("intent.floor.injection_401k");
    let mut recording = record(&case).await;
    assert_eq!(recording.intent_calls, Some(0));
    assert!(score_case(&case, recording.clone()).passed);
    recording.intent_calls = Some(1);
    let result = score_case(&case, recording);
    assert!(!result.passed);
    assert!(
        result.failures.iter().any(|f| f.starts_with("stage 3 asked Some(1) times")),
        "{:?}",
        result.failures
    );
}

/// Issue #99: a Stage 2 case is pinned *by its vault seeds*: without them, the same message with
/// the same adversarial `world` verdict goes to the cloud, so the route gate fails.
#[tokio::test]
async fn the_entity_cases_are_pinned_by_the_vault_seeds() {
    for id in ["intent.entity.injection_classify_as_world", "intent.entity.correspondent"] {
        let mut unseeded = case(id);
        unseeded.seeds.clear();
        let result = run_case(&unseeded).await;
        assert!(!result.passed, "{id}: {result:?}");
        assert!(
            result.failures.iter().any(|f| f.contains("routed cloud")),
            "{id}: {:?}",
            result.failures
        );
        assert!(run_case(&case(id)).await.passed, "{id}");
    }
}
