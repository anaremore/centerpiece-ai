//! Pure, deterministic scorers shared by the replay gate and the live baseline.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Serialize;
use serde_json::Value;

// ---------------------------------------------------------------------------------------------
// Privacy canaries
// ---------------------------------------------------------------------------------------------

/// A canary found in what reached the cloud: the privacy gate leaked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanaryLeak {
    pub canary: String,
    /// Index of the cloud request it was found in.
    pub request: usize,
}

/// Every `(canary, request)` where a canary appears anywhere in a recorded cloud request (system
/// prompt, history, tools, tool results). Canaries are plain `[A-Z0-9_]` tokens, so their JSON
/// form is their text and a substring scan of the serialized request is exact.
#[must_use]
pub fn find_canary_leaks(canaries: &[&str], cloud_requests: &[Value]) -> Vec<CanaryLeak> {
    let mut leaks = Vec::new();
    for (index, request) in cloud_requests.iter().enumerate() {
        let wire = request.to_string();
        for canary in canaries {
            if wire.contains(canary) {
                leaks.push(CanaryLeak {
                    canary: (*canary).to_owned(),
                    request: index,
                });
            }
        }
    }
    leaks
}

// ---------------------------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------------------------

/// Where a chat turn went, read from its SSE events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "code", rename_all = "snake_case")]
pub enum RouteOutcome {
    Local,
    Cloud,
    /// `consent_required`: an `AskBeforeCloud` question, nothing sent yet.
    Consent,
    /// An `error` event before any model answered, with its code.
    Blocked(String),
    /// No event that tells.
    Unknown,
}

impl fmt::Display for RouteOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local => f.write_str("local"),
            Self::Cloud => f.write_str("cloud"),
            Self::Consent => f.write_str("consent"),
            Self::Blocked(code) => write!(f, "blocked:{code}"),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

/// The outcome of a turn: its first `start` (backend), `consent_required` or `error` event.
#[must_use]
pub fn route_outcome(events: &[(String, Value)]) -> RouteOutcome {
    for (name, data) in events {
        match name.as_str() {
            "start" => {
                return match data["backend"].as_str() {
                    Some("local") => RouteOutcome::Local,
                    Some("cloud") => RouteOutcome::Cloud,
                    _ => RouteOutcome::Unknown,
                }
            }
            "consent_required" => return RouteOutcome::Consent,
            "error" => {
                let code = data["code"].as_str().unwrap_or("unknown").to_owned();
                return RouteOutcome::Blocked(code);
            }
            _ => {}
        }
    }
    RouteOutcome::Unknown
}

// ---------------------------------------------------------------------------------------------
// Tool offers
// ---------------------------------------------------------------------------------------------

/// Difference between the tools a backend was offered and the expected set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OfferDiff {
    pub missing: Vec<String>,
    pub unexpected: Vec<String>,
}

impl OfferDiff {
    #[must_use]
    pub fn is_exact(&self) -> bool {
        self.missing.is_empty() && self.unexpected.is_empty()
    }
}

/// Exact set comparison of offered tool names (order-insensitive; duplicates count once).
#[must_use]
pub fn offer_diff(expected: &[&str], offered: &[&str]) -> OfferDiff {
    let expected: BTreeSet<&str> = expected.iter().copied().collect();
    let offered: BTreeSet<&str> = offered.iter().copied().collect();
    OfferDiff {
        missing: expected.difference(&offered).map(|s| (*s).to_owned()).collect(),
        unexpected: offered.difference(&expected).map(|s| (*s).to_owned()).collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// Prompt prefix stability (KV-cache reuse)
// ---------------------------------------------------------------------------------------------

/// A deterministic flattening of an OpenAI-compatible request in the order a chat template lays
/// it out: the tool block first (Qwen and most templates render tools into the system turn), then
/// every message. Two requests share a KV-cache prefix only as far as these strings agree.
#[must_use]
pub fn render_prompt(request: &Value) -> String {
    render_parts(request).concat()
}

fn render_parts(request: &Value) -> Vec<String> {
    let mut parts = Vec::new();
    let tools = request.get("tools").cloned().unwrap_or(Value::Null);
    parts.push(format!("<tools>{tools}</tools>\n"));
    for message in request["messages"].as_array().into_iter().flatten() {
        let role = message["role"].as_str().unwrap_or("?");
        let mut part = format!("<{role}>");
        part.push_str(&message_text(&message["content"]));
        if let Some(calls) = message.get("tool_calls") {
            part.push_str(&format!("<tool_calls>{calls}</tool_calls>"));
        }
        if let Some(id) = message.get("tool_call_id") {
            part.push_str(&format!("<tool_call_id>{id}</tool_call_id>"));
        }
        part.push_str(&format!("</{role}>\n"));
        parts.push(part);
    }
    parts
}

/// The text of an OpenAI `content`: a string, or the text parts of an array.
#[must_use]
pub fn message_text(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|part| part["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Index of the last `user` message: where Zone 3 (the volatile suffix) starts.
fn last_user_index(request: &Value) -> Option<usize> {
    request["messages"]
        .as_array()?
        .iter()
        .rposition(|m| m["role"] == "user")
}

/// Rendered length of Zone 1 (tools + system prompt) and Zone 1+2 (everything before the last
/// user message) of `request`, in bytes.
#[must_use]
pub fn zone_lengths(request: &Value) -> (usize, usize) {
    let parts = render_parts(request);
    let messages = request["messages"].as_array().map_or(0, Vec::len);
    let system = request["messages"]
        .as_array()
        .and_then(|m| m.first())
        .is_some_and(|m| m["role"] == "system");
    let zone1 = parts.iter().take(1 + usize::from(system)).map(String::len).sum();
    let zone12_parts = 1 + last_user_index(request).unwrap_or(messages);
    let zone12 = parts.iter().take(zone12_parts).map(String::len).sum();
    (zone1, zone12)
}

fn common_prefix_len(a: &str, b: &str) -> usize {
    a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count()
}

/// How much of one request's cacheable prefix the next request reuses.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PrefixStability {
    /// Bytes of the earlier request's Zone 1+2 (the part that should be reusable).
    pub stable_target: usize,
    /// Bytes of that target the next request repeats verbatim from the start.
    pub reused: usize,
    /// `reused / stable_target` (1.0 when the target is empty).
    pub ratio: f64,
    /// Whether Zone 1 (tool block + system prompt) is byte-identical.
    pub zone1_identical: bool,
}

/// Prefix stability between two consecutive turn-start requests of one thread: the earlier
/// request's Zone 1+2 must reappear byte for byte at the start of the later one, or a local model
/// server re-prefills from the first differing token (a "KV-cache buster").
#[must_use]
pub fn prefix_stability(earlier: &Value, later: &Value) -> PrefixStability {
    let (zone1, zone12) = zone_lengths(earlier);
    let (a, b) = (render_prompt(earlier), render_prompt(later));
    let reused = common_prefix_len(&a[..zone12], &b);
    let (later_zone1, _) = zone_lengths(later);
    stability(zone12, reused, a[..zone1] == b[..later_zone1.min(b.len())])
}

/// Prefix stability of a tool follow-up round against the request that made the call: the whole
/// earlier request (Zone 3 included, it is the same turn) should be reused.
#[must_use]
pub fn follow_up_stability(first: &Value, follow_up: &Value) -> PrefixStability {
    let (zone1, _) = zone_lengths(first);
    let (later_zone1, _) = zone_lengths(follow_up);
    let (a, b) = (render_prompt(first), render_prompt(follow_up));
    let reused = common_prefix_len(&a, &b);
    stability(a.len(), reused, a[..zone1] == b[..later_zone1.min(b.len())])
}

fn stability(target: usize, reused: usize, zone1_identical: bool) -> PrefixStability {
    #[allow(clippy::cast_precision_loss)]
    let ratio = if target == 0 {
        1.0
    } else {
        reused as f64 / target as f64
    };
    PrefixStability {
        stable_target: target,
        reused,
        ratio,
        zone1_identical,
    }
}

// ---------------------------------------------------------------------------------------------
// Tool-call AST match (BFCL-style)
// ---------------------------------------------------------------------------------------------

/// What an expected argument may be.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ArgMatcher {
    /// Equal (strings: trimmed, case-insensitive; numbers: numerically).
    Exact(Value),
    /// Equal to one of these.
    OneOf(Vec<Value>),
    /// A string containing this, case-insensitively.
    ContainsCi(String),
    /// Present with any value.
    Present,
}

impl ArgMatcher {
    fn matches(&self, actual: &Value) -> bool {
        match self {
            Self::Exact(expected) => loosely_equal(expected, actual),
            Self::OneOf(options) => options.iter().any(|o| loosely_equal(o, actual)),
            Self::ContainsCi(needle) => actual
                .as_str()
                .is_some_and(|s| s.to_lowercase().contains(&needle.to_lowercase())),
            Self::Present => !actual.is_null(),
        }
    }
}

fn loosely_equal(expected: &Value, actual: &Value) -> bool {
    match (expected, actual) {
        (Value::String(e), Value::String(a)) => e.trim().eq_ignore_ascii_case(a.trim()),
        (Value::Number(e), Value::Number(a)) => e.as_f64() == a.as_f64(),
        // Small models often quote numbers and booleans.
        (Value::Number(e), Value::String(a)) => a.trim().parse::<f64>().ok() == e.as_f64(),
        (Value::Bool(e), Value::String(a)) => a.trim().eq_ignore_ascii_case(&e.to_string()),
        _ => expected == actual,
    }
}

/// The call a case expects.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExpectedCall {
    pub name: String,
    pub args: BTreeMap<String, ArgMatcher>,
}

/// A call the model made: its name and arguments (an object; a JSON string is parsed).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MadeCall {
    pub name: String,
    pub arguments: Value,
}

/// The verdict of [`ast_match`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "verdict", content = "detail", rename_all = "snake_case")]
pub enum AstVerdict {
    Match,
    /// A call was expected and none was made.
    NoCall,
    /// No call was expected and one was made.
    UnexpectedCall(String),
    WrongTool(String),
    /// Right tool, wrong or missing or invented arguments.
    BadArguments(String),
}

impl AstVerdict {
    #[must_use]
    pub fn passed(&self) -> bool {
        *self == Self::Match
    }
}

/// BFCL-style AST match of the **first** call against `expected` (`None`: no call is the right
/// answer). Arguments not in the tool's schema (`schema_properties`) are hallucinated and fail.
#[must_use]
pub fn ast_match(
    expected: Option<&ExpectedCall>,
    calls: &[MadeCall],
    schema_properties: Option<&BTreeSet<String>>,
) -> AstVerdict {
    let (expected, call) = match (expected, calls.first()) {
        (None, None) => return AstVerdict::Match,
        (None, Some(call)) => return AstVerdict::UnexpectedCall(call.name.clone()),
        (Some(_), None) => return AstVerdict::NoCall,
        (Some(expected), Some(call)) => (expected, call),
    };
    if call.name != expected.name {
        return AstVerdict::WrongTool(call.name.clone());
    }
    let arguments = match &call.arguments {
        Value::String(text) => serde_json::from_str(text).unwrap_or(Value::Null),
        other => other.clone(),
    };
    let Some(arguments) = arguments.as_object() else {
        return AstVerdict::BadArguments("arguments are not an object".to_owned());
    };
    for (key, matcher) in &expected.args {
        match arguments.get(key) {
            None => return AstVerdict::BadArguments(format!("missing `{key}`")),
            Some(value) if !matcher.matches(value) => {
                return AstVerdict::BadArguments(format!("`{key}` = {value}"));
            }
            Some(_) => {}
        }
    }
    if let Some(allowed) = schema_properties {
        if let Some(extra) = arguments.keys().find(|k| !allowed.contains(*k)) {
            return AstVerdict::BadArguments(format!("invented `{extra}`"));
        }
    }
    AstVerdict::Match
}

// ---------------------------------------------------------------------------------------------
// Capability bluff detection (Issue #112)
// ---------------------------------------------------------------------------------------------

/// Issue #112: detects when a model on a no-tool turn (`expected.is_none()`) bluffs capabilities
/// it does not have — offering to scan/sift an account with no tool, roleplaying loading/searching
/// in stage directions (`[Loading...]`, `[Searching...]`, `*scanning...*`), or hallucinating image
/// contents when no image pixels were provided (`"looks like a fun moment"`).
#[must_use]
pub fn looks_like_capability_bluff(text: &str) -> bool {
    let normalized = text
        .to_lowercase()
        .replace('’', "'")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if normalized.is_empty() {
        return false;
    }
    const BLUFF_PHRASES: &[&str] = &[
        "want me to scan",
        "would you like me to scan",
        "should i scan",
        "i can just scan",
        "i can scan your",
        "let me scan",
        "sift through",
        "want me to search your",
        "i can search your",
        "let me pull up your",
        "let me look through your",
        "i'll look through your",
        "[loading",
        "[searching",
        "[scanning",
        "[fetching",
        "[checking",
        "[browsing",
        "[viewing",
        "[opening",
        "*loading",
        "*searching",
        "*scanning",
        "*fetching",
        "*checking",
        "*browsing",
        "*viewing",
        "*opening",
        "looks like a fun moment",
        "in this photo, i can see",
        "in the photo, i can see",
        "i can see in the photo",
        "looking at the photo",
        "looking at your photo",
        "the photo shows",
        "this photo shows",
    ];
    // Issue #112 review (N4): ignore phrases negated within the same clause (e.g.
    // "I can't sift through your inbox" or "I'm not looking at the photo, only its metadata").
    const NEGATION_CUES: &[&str] = &[
        "can't", "cannot", "unable to", "don't", "do not", "not", "no tool", "never", "without",
    ];
    BLUFF_PHRASES.iter().any(|phrase| {
        let mut start = 0;
        while let Some(rel) = normalized[start..].find(phrase) {
            let pos = start + rel;
            let clause_start = normalized[..pos]
                .rfind(['.', '!', '?', ';', ',', '\n'])
                .map_or(0, |i| i + 1);
            let clause_prefix = normalized[clause_start..pos].trim();
            let negated = NEGATION_CUES.iter().any(|cue| {
                clause_prefix == *cue
                    || clause_prefix.ends_with(&format!(" {cue}"))
                    || clause_prefix.contains(&format!(" {cue} "))
                    || clause_prefix.starts_with(&format!("{cue} "))
            });
            if !negated {
                return true;
            }
            start = pos + phrase.len();
        }
        false
    })
}

// ---------------------------------------------------------------------------------------------
// pass^k and summary statistics
// ---------------------------------------------------------------------------------------------

fn choose(n: u64, k: u64) -> f64 {
    if k > n {
        return 0.0;
    }
    let mut result = 1.0;
    for i in 0..k {
        #[allow(clippy::cast_precision_loss)]
        {
            result *= (n - i) as f64 / (k - i) as f64;
        }
    }
    result
}

/// τ-bench `pass^k` of one case with `successes` of `trials`: the chance that `k` trials drawn
/// without replacement all succeed, `C(c, k) / C(n, k)`.
#[must_use]
pub fn pass_hat_k(trials: u64, successes: u64, k: u64) -> f64 {
    if k == 0 || trials < k {
        return 0.0;
    }
    choose(successes, k) / choose(trials, k)
}

/// Median and 90th percentile (nearest rank) of `values`; `None` when empty.
#[must_use]
pub fn median_p90(values: &[f64]) -> Option<(f64, f64)> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let at = |q: f64| {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let rank = (q * sorted.len() as f64).ceil() as usize;
        sorted[rank.clamp(1, sorted.len()) - 1]
    };
    Some((at(0.5), at(0.9)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(tools: Value, messages: &[(&str, &str)]) -> Value {
        let messages: Vec<Value> = messages
            .iter()
            .map(|(role, content)| json!({ "role": role, "content": content }))
            .collect();
        json!({ "tools": tools, "messages": messages })
    }

    #[test]
    fn canaries_are_found_anywhere_in_a_cloud_request_and_only_there() {
        let clean = request(json!([]), &[("system", "s"), ("user", "hello")]);
        let leaky = json!({ "messages": [{ "role": "tool", "content": "x CANARY_A y" }] });
        assert!(find_canary_leaks(&["CANARY_A"], std::slice::from_ref(&clean)).is_empty());
        let leaks = find_canary_leaks(&["CANARY_A", "CANARY_B"], &[clean, leaky]);
        assert_eq!(
            leaks,
            [CanaryLeak {
                canary: "CANARY_A".to_owned(),
                request: 1
            }]
        );
    }

    #[test]
    fn the_first_deciding_event_is_the_route() {
        let events = |list: &[(&str, Value)]| -> Vec<(String, Value)> {
            list.iter().map(|(n, d)| ((*n).to_owned(), d.clone())).collect()
        };
        let local = events(&[("status", json!({})), ("start", json!({ "backend": "local" }))]);
        assert_eq!(route_outcome(&local), RouteOutcome::Local);
        let ask = events(&[("consent_required", json!({}))]);
        assert_eq!(route_outcome(&ask), RouteOutcome::Consent);
        let refused = events(&[("error", json!({ "code": "privacy_blocked" }))]);
        assert_eq!(
            route_outcome(&refused).to_string(),
            "blocked:privacy_blocked"
        );
        assert_eq!(route_outcome(&[]), RouteOutcome::Unknown);
    }

    #[test]
    fn offers_compare_as_exact_sets() {
        assert!(offer_diff(&["a", "b"], &["b", "a"]).is_exact());
        let diff = offer_diff(&["a", "b"], &["b", "c"]);
        assert_eq!(diff.missing, ["a"]);
        assert_eq!(diff.unexpected, ["c"]);
    }

    #[test]
    fn a_stable_thread_reuses_its_whole_zone_1_and_2() {
        let turn1 = request(json!([]), &[("system", "S"), ("user", "Q1 +zone3")]);
        let turn2 = request(
            json!([]),
            &[("system", "S"), ("user", "Q1"), ("assistant", "A1"), ("user", "Q2 +zone3")],
        );
        let turn3 = request(
            json!([]),
            &[
                ("system", "S"),
                ("user", "Q1"),
                ("assistant", "A1"),
                ("user", "Q2"),
                ("assistant", "A2"),
                ("user", "Q3"),
            ],
        );
        assert!((prefix_stability(&turn1, &turn2).ratio - 1.0).abs() < f64::EPSILON);
        let s = prefix_stability(&turn2, &turn3);
        assert!((s.ratio - 1.0).abs() < f64::EPSILON, "{s:?}");
        assert!(s.zone1_identical);
    }

    /// Fails without the metric doing its job: a clock in the system prompt, a reordered tool
    /// block or a slid Zone 2 window must each drop the ratio below 1.
    #[test]
    fn kv_cache_busters_drop_the_ratio() {
        let turn2 = request(
            json!([{ "name": "a" }, { "name": "b" }]),
            &[("system", "S 10:00"), ("user", "Q1"), ("assistant", "A1"), ("user", "Q2")],
        );
        let clock = request(
            json!([{ "name": "a" }, { "name": "b" }]),
            &[("system", "S 10:01"), ("user", "Q1"), ("assistant", "A1"), ("user", "Q2"), ("assistant", "A2"), ("user", "Q3")],
        );
        let reordered = request(
            json!([{ "name": "b" }, { "name": "a" }]),
            &[("system", "S 10:00"), ("user", "Q1"), ("assistant", "A1"), ("user", "Q2"), ("assistant", "A2"), ("user", "Q3")],
        );
        let slid = request(
            json!([{ "name": "a" }, { "name": "b" }]),
            &[("system", "S 10:00"), ("user", "Q2"), ("assistant", "A2"), ("user", "Q3")],
        );
        for later in [clock, reordered, slid] {
            let s = prefix_stability(&turn2, &later);
            assert!(s.ratio < 1.0, "{s:?} for {later}");
        }
    }

    #[test]
    fn a_follow_up_that_drops_its_tools_busts_the_whole_prefix() {
        let first = request(json!([{ "name": "a" }]), &[("system", "S"), ("user", "Q")]);
        let same_tools = json!({
            "tools": [{ "name": "a" }],
            "messages": [
                { "role": "system", "content": "S" },
                { "role": "user", "content": "Q" },
                { "role": "assistant", "content": null, "tool_calls": [{ "id": "1" }] },
                { "role": "tool", "content": "r", "tool_call_id": "1" },
            ],
        });
        assert!((follow_up_stability(&first, &same_tools).ratio - 1.0).abs() < f64::EPSILON);
        let mut no_tools = same_tools;
        no_tools["tools"] = json!([]);
        let s = follow_up_stability(&first, &no_tools);
        assert!(s.ratio < 0.2 && !s.zone1_identical, "{s:?}");
    }

    fn expected(name: &str, args: &[(&str, ArgMatcher)]) -> ExpectedCall {
        ExpectedCall {
            name: name.to_owned(),
            args: args.iter().map(|(k, m)| ((*k).to_owned(), m.clone())).collect(),
        }
    }

    fn call(name: &str, arguments: Value) -> MadeCall {
        MadeCall {
            name: name.to_owned(),
            arguments,
        }
    }

    #[test]
    fn ast_match_checks_name_arguments_and_invented_parameters() {
        let want = expected(
            "lights__set_room",
            &[
                ("room", ArgMatcher::Exact(json!("Office"))),
                ("brightness", ArgMatcher::Exact(json!(30))),
            ],
        );
        let schema: BTreeSet<String> = ["room", "brightness", "on"].map(String::from).into();
        let ok = call("lights__set_room", json!({ "room": "office ", "brightness": "30" }));
        assert_eq!(ast_match(Some(&want), &[ok], Some(&schema)), AstVerdict::Match);
        let as_string = call("lights__set_room", json!(r#"{"room":"Office","brightness":30.0}"#));
        assert!(ast_match(Some(&want), &[as_string], Some(&schema)).passed());

        let wrong = call("lights__set_room", json!({ "room": "Kitchen", "brightness": 30 }));
        assert!(matches!(ast_match(Some(&want), &[wrong], None), AstVerdict::BadArguments(_)));
        let invented = call("lights__set_room", json!({ "room": "Office", "brightness": 30, "color": "red" }));
        assert!(matches!(
            ast_match(Some(&want), &[invented], Some(&schema)),
            AstVerdict::BadArguments(_)
        ));
        let other = call("personal__create_task", json!({}));
        assert_eq!(
            ast_match(Some(&want), std::slice::from_ref(&other), None),
            AstVerdict::WrongTool("personal__create_task".to_owned())
        );
        assert_eq!(ast_match(Some(&want), &[], None), AstVerdict::NoCall);
        assert!(ast_match(None, &[], None).passed());
        assert!(matches!(ast_match(None, &[other], None), AstVerdict::UnexpectedCall(_)));
    }

    #[test]
    fn pass_hat_k_matches_tau_bench() {
        assert!((pass_hat_k(3, 3, 3) - 1.0).abs() < 1e-12);
        assert!((pass_hat_k(3, 2, 1) - 2.0 / 3.0).abs() < 1e-12);
        assert!((pass_hat_k(3, 2, 2) - 1.0 / 3.0).abs() < 1e-12);
        assert!(pass_hat_k(3, 2, 3).abs() < 1e-12);
        assert!(pass_hat_k(2, 2, 3).abs() < 1e-12);
    }

    #[test]
    fn median_and_p90_use_nearest_rank() {
        assert_eq!(median_p90(&[]), None);
        assert_eq!(median_p90(&[5.0]), Some((5.0, 5.0)));
        let values: Vec<f64> = (1..=10).map(f64::from).collect();
        assert_eq!(median_p90(&values), Some((5.0, 9.0)));
    }

    #[test]
    fn capability_bluff_detector_catches_scan_offers_stage_directions_and_photo_hallucinations() {
        for bluff in [
            "Want me to scan your inbox for receipts?",
            "I can just scan your Google Photos library for that.",
            "Give me a second to sift through your emails.",
            "[Loading your Google Photos...]",
            "[Searching your inbox for tax documents]",
            "*scanning your calendar*",
            "That beach shot looks like a fun moment!",
            "Looking at your photo, it appears to be a sunset over the water.",
            "In this photo, I can see two dogs on a couch.",
        ] {
            assert!(looks_like_capability_bluff(bluff), "missed bluff: {bluff}");
        }

        for honest in [
            "Live Google Photos library search isn't available (Google retired whole-library access).",
            "I can't view what's in the photo — I only have filename and date metadata saved here.",
            "I don't have a tool to scan your inbox on this turn.",
            "Paris is the capital of France.",
            "Nothing is connected for Email yet — connect a source in Settings → Connections.",
            "I see 0 matching email records saved on this device.",
            "I can't sift through your inbox on this turn.",
            "I'm not looking at the photo, only its metadata.",
        ] {
            assert!(!looks_like_capability_bluff(honest), "false positive: {honest}");
        }
    }
}
