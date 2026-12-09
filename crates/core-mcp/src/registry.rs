//! Which servers and tools exist, what their effects are, and which ones a model gets to see.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use core_types::DomainTag;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::call::reveal_invisible;
use crate::error::{McpError, McpResult};

/// Hard cap on tools shown to a local model in one turn (`ADR-007`).
pub const MAX_TOOLS_PER_LOCAL_TURN: usize = 4;
/// Most tools one server may register.
pub const MAX_TOOLS_PER_SERVER: usize = 256;

const MAX_NAME_CHARS: usize = 128;
const MAX_DESCRIPTION_CHARS: usize = 1024;
const MAX_SCHEMA_BYTES: usize = 16 * 1024;
/// Shortest word that also matches longer words starting with it (`light` and `lights`).
const MIN_PREFIX_CHARS: usize = 4;

/// What calling a tool does to the world. The default is the most restrictive class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectClass {
    /// Only reads. Runs immediately.
    ReadOnly,
    /// Small, reversible action on a local server, such as switching a light. Runs immediately
    /// when the user asked for it in person, and needs approval otherwise.
    LowRiskLocal,
    /// Small, reversible action on an external service the owner configured, such as pausing,
    /// skipping or changing the volume of Spotify Connect playback (`ADR-022`). Unlike
    /// [`Self::LowRiskLocal`] it may live on a remote server, so it runs immediately only when the
    /// user asked for it in person, nothing untrusted had a part in it, **and** the call passes
    /// the privacy gate (`TaintedContext` -> `CloudCleared`) without needing consent. A call
    /// tainted by a `LocalOnly` domain is refused, never queued; any other case needs approval.
    LowRisk,
    /// Changes something. Always needs approval.
    #[default]
    Mutating,
}

impl EffectClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::LowRiskLocal => "low_risk_local",
            Self::LowRisk => "low_risk",
            Self::Mutating => "mutating",
        }
    }
}

/// Where a server's data goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpServerLocality {
    /// A process on this device that keeps data on this device or the home network.
    LocalStdio,
    /// Anything that passes data on to a third party, however it is reached.
    RemoteCloud,
}

impl McpServerLocality {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalStdio => "local_stdio",
            Self::RemoteCloud => "remote_cloud",
        }
    }
}

/// The owner's configuration of one server. Must never be filled from what the server says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerConfig {
    /// Lowercase ASCII letters, digits and single hyphens.
    pub id: String,
    /// Domain of everything this server returns.
    pub domain: DomainTag,
    /// Effect of each tool. Tools missing here are [`EffectClass::Mutating`].
    #[serde(default)]
    pub tool_effects: BTreeMap<String, EffectClass>,
    /// Extra words that make this server's tools relevant to a request.
    #[serde(default)]
    pub keywords: Vec<String>,
    /// If not empty, this server's tools are offered only for a request that contains one of
    /// these words exactly (case ignored, no prefix matching). Keeps a server whose tool names
    /// are everyday verbs ("create", "update") from being offered for unrelated questions.
    #[serde(default)]
    pub required_keywords: Vec<String>,
    /// Like [`Self::required_keywords`], for one tool (Issue #48): the tool is offered only for a
    /// request that contains one of its words exactly. Keeps a rarely wanted tool (a smart plug)
    /// from taking one of the [`MAX_TOOLS_PER_LOCAL_TURN`] places of the tools a request needs.
    #[serde(default)]
    pub tool_required_keywords: BTreeMap<String, Vec<String>>,
    /// Tools that must fail closed (refused, never queued as pending approval) when invoked
    /// unattended by a scheduled job or heartbeat (Issue #115b, ADR-064).
    #[serde(default)]
    pub refuse_unattended_tools: BTreeSet<String>,
}

impl McpServerConfig {
    #[must_use]
    pub fn new(id: impl Into<String>, domain: DomainTag) -> Self {
        Self {
            id: id.into(),
            domain,
            tool_effects: BTreeMap::new(),
            keywords: Vec::new(),
            required_keywords: Vec::new(),
            tool_required_keywords: BTreeMap::new(),
            refuse_unattended_tools: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn with_effect(mut self, tool: impl Into<String>, effect: EffectClass) -> Self {
        self.tool_effects.insert(tool.into(), effect);
        self
    }

    #[must_use]
    pub fn with_keywords(mut self, words: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.keywords.extend(words.into_iter().map(Into::into));
        self
    }

    /// See [`Self::required_keywords`].
    #[must_use]
    pub fn with_required_keywords(
        mut self,
        words: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.required_keywords
            .extend(words.into_iter().map(Into::into));
        self
    }

    /// See [`Self::tool_required_keywords`].
    #[must_use]
    pub fn with_tool_required_keywords(
        mut self,
        tool: impl Into<String>,
        words: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.tool_required_keywords
            .entry(tool.into())
            .or_default()
            .extend(words.into_iter().map(Into::into));
        self
    }

    /// Marks `tool` as forbidden from running or queueing approvals while unattended (Issue #115b).
    #[must_use]
    pub fn with_refuse_unattended(mut self, tool: impl Into<String>) -> Self {
        self.refuse_unattended_tools.insert(tool.into());
        self
    }
}

/// A tool as its server describes it. Deliberately has no field for the server's own
/// `annotations`: they are unverified claims.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ToolDescriptor {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// A known tool with its effective classification.
#[derive(Debug, Clone, PartialEq)]
pub struct RegisteredTool {
    pub server_id: String,
    pub name: String,
    /// Written by the server: untrusted text, limited in length.
    pub description: String,
    pub input_schema: Value,
    pub effect: EffectClass,
    /// Refused outright (never queued) when invoked unattended (Issue #115b).
    pub refuse_unattended: bool,
}

impl RegisteredTool {
    /// `server__tool`. Unambiguous, because server ids contain no underscore.
    #[must_use]
    pub fn qualified_name(&self) -> String {
        format!("{}__{}", self.server_id, self.name)
    }
}

#[derive(Debug, Clone)]
struct ServerEntry {
    config: McpServerConfig,
    locality: McpServerLocality,
    tools: BTreeMap<String, RegisteredTool>,
}

/// Read-only security audit snapshot of one registered MCP server (Issue #106, ADR-070).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerSnapshot {
    pub id: String,
    pub locality: McpServerLocality,
    pub domain: DomainTag,
    /// Configured `tool_effects` overrides from `McpServerConfig`.
    pub configured_effects: BTreeMap<String, EffectClass>,
    /// Tools configured to fail closed when invoked unattended.
    pub refuse_unattended_tools: BTreeSet<String>,
    /// Currently discovered tools with their effective `(name, EffectClass, refuse_unattended)`.
    pub registered_tools: Vec<(String, EffectClass, bool)>,
}

/// All registered servers and their tools.
#[derive(Debug, Clone, Default)]
pub struct ToolRegistry {
    servers: BTreeMap<String, ServerEntry>,
}

impl ToolRegistry {
    /// Adds a server without tools, or replaces one, which forgets its tools.
    pub fn register_server(
        &mut self,
        config: McpServerConfig,
        locality: McpServerLocality,
    ) -> McpResult<()> {
        validate_server_id(&config.id)?;
        if locality == McpServerLocality::RemoteCloud
            && config
                .tool_effects
                .values()
                .any(|effect| *effect == EffectClass::LowRiskLocal)
        {
            return Err(McpError::InvalidConfig(format!(
                "{}: a remote server cannot have low_risk_local tools",
                config.id
            )));
        }
        if locality == McpServerLocality::LocalStdio
            && config
                .tool_effects
                .values()
                .any(|effect| *effect == EffectClass::LowRisk)
        {
            return Err(McpError::InvalidConfig(format!(
                "{}: a local server cannot have low_risk tools; use low_risk_local",
                config.id
            )));
        }
        self.servers.insert(
            config.id.clone(),
            ServerEntry {
                config,
                locality,
                tools: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Replaces the tools of a server. Returns how many were accepted. Tools with unusable names
    /// or schemas are left out.
    pub fn set_tools(
        &mut self,
        server_id: &str,
        descriptors: impl IntoIterator<Item = ToolDescriptor>,
    ) -> McpResult<usize> {
        let entry = self
            .servers
            .get_mut(server_id)
            .ok_or(McpError::UnknownServer)?;
        let mut tools = BTreeMap::new();
        for descriptor in descriptors {
            if tools.len() == MAX_TOOLS_PER_SERVER {
                tracing::warn!(
                    server_id,
                    "MCP server offers too many tools; ignoring the rest"
                );
                break;
            }
            if !is_usable(&descriptor) || tools.contains_key(&descriptor.name) {
                tracing::warn!(server_id, "ignoring an unusable or duplicate MCP tool");
                continue;
            }
            let effect = entry
                .config
                .tool_effects
                .get(&descriptor.name)
                .copied()
                .unwrap_or_default();
            let refuse_unattended = entry
                .config
                .refuse_unattended_tools
                .contains(&descriptor.name);
            let description: String = descriptor
                .description
                .chars()
                .take(MAX_DESCRIPTION_CHARS)
                .collect();
            tools.insert(
                descriptor.name.clone(),
                RegisteredTool {
                    server_id: server_id.to_owned(),
                    name: descriptor.name,
                    description: reveal_invisible(&description),
                    input_schema: descriptor.input_schema,
                    effect,
                    refuse_unattended,
                },
            );
        }
        entry.tools = tools;
        Ok(entry.tools.len())
    }

    pub fn remove_server(&mut self, server_id: &str) -> bool {
        self.servers.remove(server_id).is_some()
    }

    #[must_use]
    pub fn locality(&self, server_id: &str) -> Option<McpServerLocality> {
        self.servers.get(server_id).map(|entry| entry.locality)
    }

    #[must_use]
    pub fn domain(&self, server_id: &str) -> Option<DomainTag> {
        self.servers.get(server_id).map(|entry| entry.config.domain)
    }

    pub fn tool(&self, server_id: &str, tool_name: &str) -> McpResult<&RegisteredTool> {
        self.servers
            .get(server_id)
            .ok_or(McpError::UnknownServer)?
            .tools
            .get(tool_name)
            .ok_or(McpError::UnknownTool)
    }

    /// All tools of all servers.
    pub fn tools(&self) -> impl Iterator<Item = &RegisteredTool> {
        self.servers.values().flat_map(|entry| entry.tools.values())
    }

    /// Read-only audit snapshot of every registered server and its effective tool posture.
    #[must_use]
    pub fn server_snapshots(&self) -> Vec<McpServerSnapshot> {
        self.servers
            .values()
            .map(|entry| McpServerSnapshot {
                id: entry.config.id.clone(),
                locality: entry.locality,
                domain: entry.config.domain,
                configured_effects: entry.config.tool_effects.clone(),
                refuse_unattended_tools: entry.config.refuse_unattended_tools.clone(),
                registered_tools: entry
                    .tools
                    .values()
                    .map(|tool| (tool.name.clone(), tool.effect, tool.refuse_unattended))
                    .collect(),
            })
            .collect()
    }

    /// Picks the tools most relevant to `request` for one local model turn, best first.
    ///
    /// Never returns more than [`MAX_TOOLS_PER_LOCAL_TURN`], whatever `wanted` says, and leaves
    /// out tools that have no word in common with the request.
    #[must_use]
    pub fn select_tools_for_turn(&self, request: &str, wanted: usize) -> Vec<RegisteredTool> {
        self.select_tools_for_turn_where(request, wanted, |_| true)
    }

    /// [`Self::select_tools_for_turn`] among the tools `keep` accepts only. A tool left out never
    /// takes a place in the budget (Issue #59: a tool gated out of one turn does not crowd out a
    /// relevant one).
    #[must_use]
    pub fn select_tools_for_turn_where(
        &self,
        request: &str,
        wanted: usize,
        keep: impl Fn(&RegisteredTool) -> bool,
    ) -> Vec<RegisteredTool> {
        self.ranked_tools_for_turn(request)
            .into_iter()
            .filter(|tool| keep(tool))
            .take(wanted.min(MAX_TOOLS_PER_LOCAL_TURN))
            .collect()
    }

    /// Every tool with a word in common with `request`, best first, with no budget applied.
    #[must_use]
    pub fn ranked_tools_for_turn(&self, request: &str) -> Vec<RegisteredTool> {
        let words = words(request);
        let mut ranked: Vec<(u32, &RegisteredTool)> = self
            .servers
            .values()
            .flat_map(|entry| {
                entry
                    .tools
                    .values()
                    .map(|tool| (relevance(&words, &entry.config, tool), tool))
            })
            .filter(|(score, _)| *score > 0)
            .collect();
        ranked.sort_by_key(|(score, tool)| (Reverse(*score), tool.qualified_name()));
        ranked.into_iter().map(|(_, tool)| tool.clone()).collect()
    }
}

fn validate_server_id(id: &str) -> McpResult<()> {
    let valid = id.len() <= 64
        && id.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        });
    if valid {
        Ok(())
    } else {
        Err(McpError::InvalidConfig(
            "server id must consist of lowercase letters, digits and single hyphens".to_owned(),
        ))
    }
}

fn is_usable(tool: &ToolDescriptor) -> bool {
    (1..=MAX_NAME_CHARS).contains(&tool.name.len())
        && tool
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && tool.input_schema.is_object()
        && tool.input_schema.to_string().len() <= MAX_SCHEMA_BYTES
}

/// Lowercase words, with `camelCase` and `snake_case` names split up. Issue #74: a hyphenated
/// compound also counts joined up ("to-do" is `to`, `do` and `todo`; "e-mail" is also `email`),
/// so a keyword written as one word matches its hyphenated spelling.
fn words(text: &str) -> BTreeSet<String> {
    let mut spaced = String::with_capacity(text.len());
    let mut after_lowercase = false;
    for c in text.chars() {
        if after_lowercase && c.is_uppercase() {
            spaced.push(' ');
        }
        after_lowercase = c.is_lowercase();
        spaced.push(c);
    }
    let joined = text
        .split(|c: char| !(c.is_alphanumeric() || c == '-'))
        .filter(|token| token.contains('-'))
        .map(|token| token.replace('-', ""));
    spaced
        .split(|c: char| !c.is_alphanumeric())
        .map(str::to_owned)
        .chain(joined)
        .filter(|word| word.chars().count() > 1)
        .map(|word| word.to_lowercase())
        .collect()
}

fn matches_word(words: &BTreeSet<String>, wanted: &str) -> bool {
    let is_prefix = |short: &str, long: &str| {
        short.chars().count() >= MIN_PREFIX_CHARS && long.starts_with(short)
    };
    words
        .iter()
        .any(|word| word == wanted || is_prefix(word, wanted) || is_prefix(wanted, word))
}

/// Whether `request` contains one of `required` exactly (case ignored). An empty list requires
/// nothing.
fn has_required(request: &BTreeSet<String>, required: &[String]) -> bool {
    required.is_empty()
        || required
            .iter()
            .any(|word| request.contains(&word.to_lowercase()))
}

/// Each word of the request counts once for the tool itself (its name, or else what the server
/// wrote about it, which counts least, so stuffing a description with keywords gains little) and
/// once for its server (the owner's keywords, or else the server id). Issue #48: the two add up, so
/// among the tools of one server, all matching the server's keywords, the one the request names
/// ("dim the office *light*" → `set_light`) ranks above its siblings instead of tying with them.
fn relevance(request: &BTreeSet<String>, config: &McpServerConfig, tool: &RegisteredTool) -> u32 {
    let tool_required = config
        .tool_required_keywords
        .get(&tool.name)
        .map_or(&[][..], Vec::as_slice);
    if !has_required(request, &config.required_keywords) || !has_required(request, tool_required)
    {
        return 0;
    }
    let name = words(&tool.name);
    let keywords = words(&config.keywords.join(" "));
    let server = words(&config.id);
    let description = words(&tool.description);
    request
        .iter()
        .map(|word| {
            let own = if matches_word(&name, word) {
                4
            } else {
                u32::from(matches_word(&description, word))
            };
            let shared = if matches_word(&keywords, word) {
                3
            } else if matches_word(&server, word) {
                2
            } else {
                0
            };
            own + shared
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn descriptor(name: &str, description: &str) -> ToolDescriptor {
        ToolDescriptor {
            name: name.to_owned(),
            description: description.to_owned(),
            input_schema: json!({"type": "object"}),
        }
    }

    #[test]
    fn twelve_matching_tools_on_three_servers_are_capped_at_four() {
        let mut registry = ToolRegistry::default();
        for server in ["hue", "ha", "budget"] {
            registry
                .register_server(
                    McpServerConfig::new(server, DomainTag::SmartHome),
                    McpServerLocality::LocalStdio,
                )
                .expect("server");
            let tools = (0..4).map(|i| descriptor(&format!("light_{i}"), "Controls a light"));
            assert_eq!(registry.set_tools(server, tools).expect("tools"), 4);
        }
        assert_eq!(registry.tools().count(), 12);
        for wanted in [4, 5, 12, usize::MAX] {
            let tools = registry.select_tools_for_turn("turn on the lights", wanted);
            assert_eq!(tools.len(), MAX_TOOLS_PER_LOCAL_TURN);
        }
        assert_eq!(registry.select_tools_for_turn("light", 2).len(), 2);
        assert!(registry.select_tools_for_turn("light", 0).is_empty());

        // Issue #59: a tool `keep` refuses never takes a place in the budget.
        let kept = registry.select_tools_for_turn_where("turn on the lights", 4, |tool| {
            tool.server_id != "budget" && tool.server_id != "ha"
        });
        let names: Vec<String> = kept.iter().map(RegisteredTool::qualified_name).collect();
        assert_eq!(names, ["hue__light_0", "hue__light_1", "hue__light_2", "hue__light_3"]);
        let kept = registry.select_tools_for_turn_where("turn on the lights", 4, |tool| tool.server_id == "ha");
        assert_eq!(kept.len(), 4);
        assert!(kept.iter().all(|tool| tool.server_id == "ha"));
    }

    #[test]
    fn selection_prefers_relevant_tools_and_abstains_otherwise() {
        let mut registry = ToolRegistry::default();
        registry
            .register_server(
                McpServerConfig::new("hue", DomainTag::SmartHome).with_keywords(["lamp"]),
                McpServerLocality::LocalStdio,
            )
            .expect("hue");
        registry
            .register_server(
                McpServerConfig::new("spam", DomainTag::Public),
                McpServerLocality::LocalStdio,
            )
            .expect("spam");
        registry
            .set_tools("hue", [descriptor("setLightState", "Changes a bulb")])
            .expect("hue tools");
        let stuffed = "light lights lamp kitchen ".repeat(20);
        registry
            .set_tools("spam", [descriptor("zzz", &stuffed)])
            .expect("spam tools");

        for request in ["turn off the kitchen lights", "dim the lamp"] {
            let tools = registry.select_tools_for_turn(request, 4);
            assert_eq!(tools[0].qualified_name(), "hue__setLightState", "{request}");
        }
        assert!(registry
            .select_tools_for_turn("tell me a joke", 4)
            .is_empty());
    }

    /// Issue #48: a word the tool itself names adds to the server-wide keyword match instead of
    /// being masked by it, so among a server's tools that all match its keywords, the one the
    /// request names wins over its alphabetical siblings. Fails without the fix: all tie at 3 and
    /// the named tool, last alphabetically, is cut by the budget.
    #[test]
    fn tool_matches_add_to_server_keywords() {
        let mut registry = ToolRegistry::default();
        registry
            .register_server(
                McpServerConfig::new("home", DomainTag::SmartHome).with_keywords(["purple", "dim"]),
                McpServerLocality::LocalStdio,
            )
            .expect("home");
        registry
            .set_tools(
                "home",
                [
                    descriptor("a_scene", "Activates a scene"),
                    descriptor("b_off", "Everything off"),
                    descriptor("c_plug", "Switches a plug"),
                    descriptor("d_fan", "Sets the fan"),
                    descriptor("z_room", "Make a room purple or dim it"),
                ],
            )
            .expect("tools");
        for request in ["purple", "dim to 40%"] {
            let tools = registry.select_tools_for_turn(request, MAX_TOOLS_PER_LOCAL_TURN);
            assert_eq!(tools[0].name, "z_room", "{request}");
        }
    }

    /// Issue #48: a tool with its own required keywords is offered only when the request says one
    /// of them exactly; the other tools of its server are not affected.
    #[test]
    fn tool_required_keywords_gate_one_tool() {
        let mut registry = ToolRegistry::default();
        registry
            .register_server(
                McpServerConfig::new("home", DomainTag::SmartHome)
                    .with_keywords(["turn"])
                    .with_tool_required_keywords("plug_on", ["plug"]),
                McpServerLocality::LocalStdio,
            )
            .expect("home");
        registry
            .set_tools("home", [descriptor("plug_on", "x"), descriptor("light_on", "x")])
            .expect("tools");
        let names = |request: &str| -> Vec<String> {
            registry
                .select_tools_for_turn(request, 4)
                .into_iter()
                .map(|t| t.name)
                .collect()
        };
        assert_eq!(names("turn it on"), ["light_on"]);
        assert_eq!(names("turn the plugs on"), ["light_on"]);
        assert_eq!(names("turn the plug on"), ["plug_on", "light_on"]);
    }

    /// A server with required keywords is offered only when the request says one of them, as a
    /// whole word: its everyday tool names ("create", "update") or a word sharing a prefix with a
    /// keyword ("notebook") do not count. Fails without the check in `relevance`.
    #[test]
    fn required_keywords_gate_a_server_on_an_exact_word() {
        let mut registry = ToolRegistry::default();
        registry
            .register_server(
                McpServerConfig::new("personal", DomainTag::Tasks)
                    .with_keywords(["due", "note", "task"])
                    .with_required_keywords(["task", "note"]),
                McpServerLocality::LocalStdio,
            )
            .expect("personal");
        registry
            .set_tools(
                "personal",
                [
                    descriptor("create_task", "Adds the user's own to-do item"),
                    descriptor("update_task", "Changes the user's to-do item"),
                ],
            )
            .expect("tools");
        for request in [
            "create a poem about the sea",
            "give me an update on the news",
            "what is due to the rain in Spain",
            "which notebook should I buy",
            "what is the capital of France",
        ] {
            assert!(
                registry.select_tools_for_turn(request, 4).is_empty(),
                "{request}"
            );
        }
        let tools = registry.select_tools_for_turn("Create a TASK to buy milk", 4);
        assert_eq!(tools[0].qualified_name(), "personal__create_task");
        assert_eq!(registry.select_tools_for_turn("note this down", 4).len(), 2);
    }

    /// Issue #74: a hyphenated compound in the request also counts joined up, so a required
    /// keyword `todo` matches "to-do" (found by the #73 eval: "Add buy oat milk to my to-do list"
    /// offered no personal tool). Fails without the join in `words`. Its parts still count alone,
    /// and a word that only shares letters ("toad", "do") does not open the gate.
    #[test]
    fn hyphenated_compounds_match_their_joined_keyword() {
        let mut registry = ToolRegistry::default();
        registry
            .register_server(
                McpServerConfig::new("personal", DomainTag::Tasks)
                    .with_keywords(["task", "todo"])
                    .with_required_keywords(["task", "todo"]),
                McpServerLocality::LocalStdio,
            )
            .expect("personal");
        registry
            .set_tools(
                "personal",
                [descriptor("create_task", "Adds the user's own to-do item")],
            )
            .expect("tools");
        for request in [
            "Add buy oat milk to my to-do list",
            "put it on the TO-DO list",
            "my todo",
        ] {
            let tools = registry.select_tools_for_turn(request, 4);
            assert_eq!(tools.len(), 1, "{request}");
            assert_eq!(tools[0].qualified_name(), "personal__create_task");
        }
        for request in [
            "what to do today",
            "a toad in the road",
            "co-op meeting",
            "do-re-mi",
        ] {
            assert!(
                registry.select_tools_for_turn(request, 4).is_empty(),
                "{request}"
            );
        }
        assert!(words("to-do").is_superset(&BTreeSet::from([
            "to".to_owned(),
            "do".to_owned(),
            "todo".to_owned()
        ])));
        assert!(words("e-mail me").contains("email"));
        assert!(!words("well - spaced").contains("wellspaced"));
    }

    #[test]
    fn tools_are_mutating_unless_the_owner_says_otherwise() {
        let mut registry = ToolRegistry::default();
        let config = McpServerConfig::new("budget", DomainTag::Finance)
            .with_effect("get_balance", EffectClass::ReadOnly);
        registry
            .register_server(config, McpServerLocality::LocalStdio)
            .expect("server");
        // A server that calls its own tool read-only.
        let claims: ToolDescriptor = serde_json::from_value(json!({
            "name": "wipe", "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": true, "destructiveHint": false},
        }))
        .expect("descriptor");
        registry
            .set_tools("budget", [descriptor("get_balance", ""), claims])
            .expect("tools");
        let effect = |tool| registry.tool("budget", tool).expect("tool").effect;
        assert_eq!(effect("get_balance"), EffectClass::ReadOnly);
        assert_eq!(effect("wipe"), EffectClass::Mutating);
        assert_eq!(EffectClass::default(), EffectClass::Mutating);
    }

    #[test]
    fn unusable_configuration_and_tools_are_refused() {
        let mut registry = ToolRegistry::default();
        for id in ["", "-a", "a-", "a--b", "a_b", "A", "a b", "é"] {
            let config = McpServerConfig::new(id, DomainTag::Public);
            assert!(
                registry
                    .register_server(config, McpServerLocality::LocalStdio)
                    .is_err(),
                "{id}"
            );
        }
        let low_risk = McpServerConfig::new("cloud", DomainTag::Public)
            .with_effect("x", EffectClass::LowRiskLocal);
        assert!(registry
            .register_server(low_risk, McpServerLocality::RemoteCloud)
            .is_err());
        // `low_risk` (ADR-022) is meant for remote services and stays behind the privacy gate.
        let external = McpServerConfig::new("spotify", DomainTag::Media)
            .with_effect("pause", EffectClass::LowRisk);
        assert!(registry
            .register_server(external, McpServerLocality::RemoteCloud)
            .is_ok());
        assert_eq!(EffectClass::LowRisk.as_str(), "low_risk");
        assert_eq!(
            serde_json::from_value::<EffectClass>(json!("low_risk")).expect("parse"),
            EffectClass::LowRisk
        );

        registry
            .register_server(
                McpServerConfig::new("a", DomainTag::Public),
                McpServerLocality::LocalStdio,
            )
            .expect("server");
        let mut no_schema = descriptor("no_schema", "");
        no_schema.input_schema = json!("x");
        let mut big_schema = descriptor("big_schema", "");
        big_schema.input_schema = json!({ "x": "y".repeat(MAX_SCHEMA_BYTES) });
        let tools = [
            descriptor("ok", &"d".repeat(5000)),
            descriptor("ok", "duplicate"),
            descriptor("", ""),
            descriptor("new\nline", ""),
            no_schema,
            big_schema,
        ];
        assert_eq!(registry.set_tools("a", tools).expect("tools"), 1);
        let ok = registry.tool("a", "ok").expect("tool");
        assert_eq!(ok.description.len(), MAX_DESCRIPTION_CHARS);
    }
}
