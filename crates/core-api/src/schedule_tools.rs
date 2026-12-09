//! Issue #101 (`ADR-062`): the general-purpose wall-clock scheduler in chat. Registered on the
//! [`McpHost`] as the in-process local server `schedules`, so every call goes through the same
//! approval gate as any other MCP tool.
//!
//! | Tool | Effect | Runs |
//! |---|---|---|
//! | `schedules__create_schedule` | `LowRiskLocal` | at once for the user in person; else approval |
//! | `schedules__list_schedules` | `ReadOnly` | at once |
//! | `schedules__change_schedule` | `LowRiskLocal` | the same as create (pause, resume, delete) |
//!
//! Offered only for a request with a whole word such as "schedule", "every", "nightly",
//! "weekdays", "timer" or "automation" ([`McpServerConfig::required_keywords`]); listing also
//! needs "list"/"show"/"what"/..., changing "pause"/"resume"/"stop"/"delete"/..., so a request
//! to set something up never spends two of the four tool places on them.
//!
//! What the gate guarantees, and this module relies on: a `create_schedule` proposed while
//! anything untrusted had a part in the turn (an email, a web page), or by a scheduled job, waits
//! for a 1-tap approval. What this module adds: the schedule keeps the trust of the call that
//! created it (`ScheduledJob::created_trust`). An approved proposal from untrusted content is
//! stored `UntrustedExternal`, never laundered, so every tool call it makes when it fires waits
//! for an approval of its own (`McpHost::invoke_scheduled`). A schedule can never target this
//! server (no schedule creates schedules).

use std::fmt;
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Local, Utc};
use core_heartbeat::{validate_trigger, SchedulerEngine};
use core_mcp::{
    EffectClass, LocalMcpTransport, McpError, McpHost, McpResult, McpServerConfig,
    McpServerLocality, McpToolCall, McpToolOutput, ToolDescriptor, WeakMcpHost,
};
use core_store::{ScheduledJobStore, SqliteStore};
use core_types::{
    DomainTag, JobAction, MisfirePolicy, ScheduledJob, TaintedContext, TriggerSpec, TrustTaint,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::os_tools::{
    clean_text, parse, parse_remind_at, storage_domain, storage_origin, CallOrigin,
    MAX_TITLE_CHARS,
};

/// The server id: tools are offered as `schedules__<tool>`.
pub const SCHEDULES_SERVER_ID: &str = "schedules";

pub(crate) const CREATE_SCHEDULE: &str = "create_schedule";
pub(crate) const LIST_SCHEDULES: &str = "list_schedules";
pub(crate) const CHANGE_SCHEDULE: &str = "change_schedule";

/// Longest saved prompt, in characters.
pub(crate) const MAX_PROMPT_CHARS: usize = 2000;
/// Most enabled schedules of the three user actions at once.
pub(crate) const MAX_ACTIVE_USER_SCHEDULES: usize = 50;
/// Furthest a one-shot `in_minutes` may lie ahead (a year).
const MAX_IN_MINUTES: u64 = 365 * 24 * 60;
/// Longest interval of a recurring `every_minutes` (a week).
const MAX_EVERY_MINUTES: u64 = 7 * 24 * 60;
/// Most schedules named in a list or in an ambiguity answer.
const MAX_LISTED: usize = 12;

/// Anti-stampede defaults (`ADR-062`). A reminder that was missed by more than this is recorded as
/// `skipped_stale` rather than raised long after it mattered.
pub(crate) const NOTIFY_GRACE_SECS: u64 = 12 * 3600;
/// A light, a playlist or a plug changed more than this late is worse than not changed at all.
pub(crate) const INVOKE_TOOL_GRACE_SECS: u64 = 15 * 60;

/// The misfire policy a new schedule of `action` gets unless the owner chose one (REST).
#[must_use]
pub(crate) const fn default_misfire_policy(action: &JobAction) -> MisfirePolicy {
    match action {
        JobAction::Notify { .. } => MisfirePolicy::SkipIfStale {
            max_staleness_secs: NOTIFY_GRACE_SECS,
        },
        JobAction::InvokeTool { .. } => MisfirePolicy::SkipIfStale {
            max_staleness_secs: INVOKE_TOOL_GRACE_SECS,
        },
        _ => MisfirePolicy::CoalesceOnce,
    }
}

/// Words that ask for a schedule by themselves.
const SCHEDULE_WORDS: [&str; 13] = [
    "schedule", "schedules", "scheduled", "nightly", "hourly", "daily", "weekly", "weekdays",
    "weekends", "timer", "automation", "automations", "recurring",
];

/// What "every" must come with to ask for a cadence: "every night", "every 30 minutes",
/// "every monday".
const CADENCE_WORDS: [&str; 36] = [
    "minute", "minutes", "hour", "hours", "day", "days", "night", "nights", "morning", "mornings",
    "evening", "evenings", "afternoon", "afternoons", "week", "weeks", "weekday", "weekend",
    "month", "months", "noon", "midnight", "monday", "tuesday", "wednesday", "thursday", "friday",
    "saturday", "sunday", "mondays", "tuesdays", "wednesdays", "thursdays", "fridays",
    "saturdays", "sundays",
];

/// Issue #101 review (SF1): whether a chat message asks for a schedule, so the built-in
/// `schedules` tools are offered to it. A schedule word does ("schedule", "nightly", "weekdays",
/// "timer", ...); "every" only with a time unit or a day ("every night at 10", "every 30
/// minutes"). "Write a Python loop that prints every item in a list" does not, so a `public`
/// question never carries the tools (which would keep it off a cloud that cannot use them).
#[must_use]
pub(crate) fn asks_for_schedule(message: &str) -> bool {
    let words: Vec<String> = message
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect();
    let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
    has(&SCHEDULE_WORDS) || (has(&["every"]) && has(&CADENCE_WORDS))
}

/// The tools' effects and when they are offered.
#[must_use]
pub fn schedules_server_config() -> McpServerConfig {
    McpServerConfig::new(SCHEDULES_SERVER_ID, DomainTag::Tasks)
        .with_effect(CREATE_SCHEDULE, EffectClass::LowRiskLocal)
        .with_effect(LIST_SCHEDULES, EffectClass::ReadOnly)
        .with_effect(CHANGE_SCHEDULE, EffectClass::LowRiskLocal)
        .with_keywords(SCHEDULE_WORDS.into_iter().chain(["every"]))
        // "every" passes this word gate, but the chat offer also asks
        // [`asks_for_schedule`]: alone ("prints every item in a list") it offers nothing.
        .with_required_keywords(SCHEDULE_WORDS.into_iter().chain(["every"]))
        .with_tool_required_keywords(
            LIST_SCHEDULES,
            ["list", "show", "what", "which", "my", "all", "upcoming"],
        )
        .with_tool_required_keywords(
            CHANGE_SCHEDULE,
            [
                "pause", "resume", "stop", "cancel", "delete", "remove", "disable", "enable",
                "unpause", "restart",
            ],
        )
}

/// Registers the tools on the daemon's MCP host, unless a server named `schedules` exists
/// already (one from `config.toml` is left alone). Returns whether it registered them.
pub async fn start_schedule_tools(state: &crate::AppState) -> bool {
    let tools = ScheduleTools::new(
        Arc::clone(&state.store),
        Arc::downgrade(&state.scheduler),
        state.mcp.downgrade(),
    );
    match register_schedule_tools_with(&state.mcp, tools).await {
        Ok(true) => {
            tracing::info!("schedule tools added");
            true
        }
        Ok(false) => false,
        Err(err) => {
            tracing::warn!(error = %err, "the schedule tools could not be added");
            false
        }
    }
}

async fn register_schedule_tools_with(mcp: &McpHost, tools: ScheduleTools) -> McpResult<bool> {
    if mcp.locality(SCHEDULES_SERVER_ID).is_some() {
        tracing::warn!(
            "an MCP server named schedules is configured; the built-in schedule tools are not added"
        );
        return Ok(false);
    }
    mcp.register_local(schedules_server_config(), Arc::new(tools))?;
    mcp.refresh_tools(SCHEDULES_SERVER_ID).await?;
    Ok(true)
}

/// Checks (and trims) an Issue #101 action before it is saved, from chat or REST alike: bounded
/// text without control or invisible characters, and for `InvokeTool` a tool that exists now, a
/// JSON object of arguments within the MCP size cap, and never this server.
pub(crate) fn normalize_user_action(mcp: &McpHost, action: JobAction) -> Result<JobAction, String> {
    Ok(match action {
        JobAction::Notify { message, task_id } => JobAction::Notify {
            message: clean_text("message", &message, MAX_TITLE_CHARS, false)?,
            task_id,
        },
        JobAction::RunPrompt { prompt, domains } => JobAction::RunPrompt {
            prompt: clean_text("prompt", &prompt, MAX_PROMPT_CHARS, true)?,
            domains,
        },
        JobAction::InvokeTool {
            server_id,
            tool_name,
            arguments_json,
        } => {
            if server_id == SCHEDULES_SERVER_ID {
                return Err("A schedule cannot create or change schedules.".to_owned());
            }
            let known = mcp
                .tools()
                .iter()
                .any(|tool| tool.server_id == server_id && tool.name == tool_name);
            if !known {
                return Err(format!(
                    "There is no tool {server_id}__{tool_name} right now; nothing was scheduled."
                ));
            }
            if mcp.refuses_unattended(&server_id, &tool_name) {
                return Err(format!(
                    "{server_id}__{tool_name} cannot be scheduled to run unattended; nothing was scheduled."
                ));
            }
            let arguments: Map<String, Value> = serde_json::from_str(&arguments_json)
                .map_err(|_| "The tool arguments must be a JSON object.".to_owned())?;
            let call = McpToolCall::new(&server_id, &tool_name, &arguments)
                .map_err(|_| "The tool arguments are too large.".to_owned())?;
            JobAction::InvokeTool {
                server_id,
                tool_name,
                arguments_json: call.arguments_json().to_owned(),
            }
        }
        other => other,
    })
}

/// Whether a scheduled call of `server_id`/`tool_name` by a schedule of `trust` would run on its
/// own when it fires (else it waits for an approval each time). Mirrors
/// `McpHost::invoke_scheduled`; only used to tell the user which it will be.
pub(crate) fn runs_unattended(
    mcp: &McpHost,
    server_id: &str,
    tool_name: &str,
    trust: TrustTaint,
) -> bool {
    let local = mcp.locality(server_id) == Some(McpServerLocality::LocalStdio);
    mcp.tools()
        .iter()
        .find(|tool| tool.server_id == server_id && tool.name == tool_name)
        .is_some_and(|tool| {
            !tool.refuse_unattended
                && match tool.effect {
                    EffectClass::ReadOnly => true,
                    EffectClass::LowRiskLocal => local && trust == TrustTaint::TrustedUser,
                    EffectClass::LowRisk | EffectClass::Mutating => false,
                }
        })
}

/// This machine's IANA time zone, for local wall-clock schedules.
fn host_timezone() -> Option<String> {
    iana_time_zone::get_timezone().ok()
}

/// The in-process transport behind the `schedules` tools. Holds the host and the scheduler only
/// weakly: both (through the job runner) hold this transport.
pub struct ScheduleTools {
    store: Arc<SqliteStore>,
    scheduler: Weak<SchedulerEngine>,
    mcp: WeakMcpHost,
    /// Held from the first read to the last write of every call, so caps and duplicate checks
    /// cannot be raced by a concurrent call.
    write: Mutex<()>,
}

impl fmt::Debug for ScheduleTools {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScheduleTools").finish_non_exhaustive()
    }
}

impl ScheduleTools {
    #[must_use]
    pub fn new(store: Arc<SqliteStore>, scheduler: Weak<SchedulerEngine>, mcp: WeakMcpHost) -> Self {
        Self {
            store,
            scheduler,
            mcp,
            write: Mutex::new(()),
        }
    }

    fn scheduler(&self) -> Result<Arc<SchedulerEngine>, String> {
        self.scheduler
            .upgrade()
            .ok_or_else(|| "The scheduler is shutting down; nothing was changed.".to_owned())
    }

    fn host(&self) -> Result<McpHost, String> {
        self.mcp
            .upgrade()
            .ok_or_else(|| "The tool host is shutting down; nothing was changed.".to_owned())
    }
}

fn descriptors() -> Vec<ToolDescriptor> {
    let tool = |name: &str, description: &str, schema: Value| ToolDescriptor {
        name: name.to_owned(),
        description: description.to_owned(),
        input_schema: schema,
    };
    vec![
        tool(
            CREATE_SCHEDULE,
            "Schedule something on this device at a time or on a repeating schedule: a reminder \
             (notify), a prompt answered on this device (run_prompt), or a call of another tool \
             (invoke_tool, e.g. dimming lights). Give exactly one of at, in_minutes, time (with \
             days) or every_minutes.",
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["notify", "run_prompt", "invoke_tool"] },
                    "text": { "type": "string", "maxLength": MAX_PROMPT_CHARS, "description": "notify: the reminder; run_prompt: the prompt" },
                    "tool": { "type": "string", "description": "invoke_tool: the tool's full name, e.g. hue__set_room_light" },
                    "arguments": { "type": "object", "description": "invoke_tool: that tool's arguments" },
                    "name": { "type": "string", "maxLength": MAX_TITLE_CHARS },
                    "at": { "type": "string", "description": "Once, at a time with offset, e.g. 2026-12-24T17:30:00-06:00" },
                    "in_minutes": { "type": "integer", "minimum": 1, "description": "Once, this many minutes from now" },
                    "time": { "type": "string", "description": "Repeating, at this local time HH:MM (24h), e.g. 22:00" },
                    "days": { "type": "string", "description": "With time: daily (default), weekdays, weekends, or days like mon,wed,fri" },
                    "every_minutes": { "type": "integer", "minimum": 1, "description": "Repeating, every this many minutes" },
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        ),
        tool(
            LIST_SCHEDULES,
            "List the user's schedules and automations with their next time.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
        ),
        tool(
            CHANGE_SCHEDULE,
            "Pause, resume or delete one schedule.",
            json!({
                "type": "object",
                "properties": {
                    "schedule": { "type": "string", "description": "Its name (a unique part is enough) or id" },
                    "change": { "type": "string", "enum": ["pause", "resume", "delete"] },
                },
                "required": ["schedule", "change"],
                "additionalProperties": false
            }),
        ),
    ]
}

/// The arguments of `create_schedule`. No derived `Debug`: what the user wrote never reaches a
/// log.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateArgs {
    action: String,
    text: Option<String>,
    tool: Option<String>,
    arguments: Option<Map<String, Value>>,
    name: Option<String>,
    at: Option<String>,
    in_minutes: Option<u64>,
    time: Option<String>,
    days: Option<String>,
    every_minutes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChangeArgs {
    schedule: String,
    change: String,
}

impl fmt::Debug for CreateArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateArgs")
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ChangeArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangeArgs")
            .field("change", &self.change)
            .finish_non_exhaustive()
    }
}

/// `days` as the scheduler's weekday list (`0 = Sun ..= 6 = Sat`; empty: every day).
fn parse_days(raw: Option<&str>) -> Result<Vec<u8>, String> {
    let Some(raw) = raw.map(str::trim).filter(|d| !d.is_empty()) else {
        return Ok(Vec::new());
    };
    let lower = raw.to_lowercase();
    match lower.as_str() {
        "daily" | "every day" | "everyday" | "all" | "nightly" => return Ok(Vec::new()),
        "weekdays" | "weekday" => return Ok(vec![1, 2, 3, 4, 5]),
        "weekends" | "weekend" => return Ok(vec![0, 6]),
        _ => {}
    }
    let mut days = Vec::new();
    for part in lower.split([',', ' ', '/']).filter(|p| !p.is_empty()) {
        let day = match part.get(..3).unwrap_or(part) {
            "sun" => 0,
            "mon" => 1,
            "tue" => 2,
            "wed" => 3,
            "thu" => 4,
            "fri" => 5,
            "sat" => 6,
            _ => {
                return Err(
                    "days must be daily, weekdays, weekends, or days like mon,wed,fri.".to_owned(),
                )
            }
        };
        if !days.contains(&day) {
            days.push(day);
        }
    }
    days.sort_unstable();
    Ok(days)
}

/// `HH:MM`, 24-hour.
fn parse_time(raw: &str) -> Result<(u8, u8), String> {
    let invalid = || "time must be a local time like 22:00 or 07:30.".to_owned();
    let (h, m) = raw.trim().split_once(':').ok_or_else(invalid)?;
    let hour: u8 = h.parse().map_err(|_| invalid())?;
    let minute: u8 = m.parse().map_err(|_| invalid())?;
    if hour > 23 || minute > 59 || m.len() != 2 {
        return Err(invalid());
    }
    Ok((hour, minute))
}

/// The one trigger the arguments name.
fn trigger_of(args: &CreateArgs, now: DateTime<Utc>) -> Result<TriggerSpec, String> {
    let given = [
        args.at.is_some(),
        args.in_minutes.is_some(),
        args.time.is_some(),
        args.every_minutes.is_some(),
    ]
    .iter()
    .filter(|g| **g)
    .count();
    if given != 1 {
        return Err("Give exactly one of at, in_minutes, time or every_minutes.".to_owned());
    }
    if args.days.is_some() && args.time.is_none() {
        return Err("days goes with time.".to_owned());
    }
    let trigger = if let Some(at) = &args.at {
        TriggerSpec::Once {
            run_at: parse_remind_at(at, now)?,
        }
    } else if let Some(minutes) = args.in_minutes {
        if minutes == 0 || minutes > MAX_IN_MINUTES {
            return Err("in_minutes must be between 1 and a year.".to_owned());
        }
        let minutes = i64::try_from(minutes).map_err(|_| "in_minutes is too large.".to_owned())?;
        TriggerSpec::Once {
            run_at: now + Duration::minutes(minutes),
        }
    } else if let Some(time) = &args.time {
        let (hour, minute) = parse_time(time)?;
        let timezone = host_timezone().ok_or_else(|| {
            "This machine's time zone could not be read; nothing was scheduled.".to_owned()
        })?;
        TriggerSpec::WallClock {
            hour,
            minute,
            weekdays: parse_days(args.days.as_deref())?,
            timezone,
        }
    } else {
        let minutes = args.every_minutes.unwrap_or_default();
        if minutes == 0 || minutes > MAX_EVERY_MINUTES {
            return Err("every_minutes must be between 1 and a week (10080).".to_owned());
        }
        TriggerSpec::Interval {
            every_secs: minutes * 60,
        }
    };
    validate_trigger(&trigger).map_err(|err| err.to_string())?;
    Ok(trigger)
}

fn quoted(text: &str) -> String {
    let short: String = text.chars().take(60).collect();
    if text.chars().count() > 60 {
        format!("\"{short}…\"")
    } else {
        format!("\"{short}\"")
    }
}

fn when(at: DateTime<Utc>) -> String {
    at.with_timezone(&Local).format("%a %-d %b %Y, %H:%M").to_string()
}

const WEEKDAY_NAMES: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// "every day at 22:00", "weekdays at 08:00", "once at ...", "every 30 minutes".
fn describe(trigger: &TriggerSpec) -> String {
    match trigger {
        TriggerSpec::Once { run_at } => format!("once, {}", when(*run_at)),
        TriggerSpec::Interval { every_secs } => format!("every {} minutes", every_secs / 60),
        TriggerSpec::IdleMaintenance { .. } => "when the machine is idle".to_owned(),
        TriggerSpec::WallClock {
            hour,
            minute,
            weekdays,
            ..
        } => {
            let days = match weekdays.as_slice() {
                [] => "every day".to_owned(),
                [1, 2, 3, 4, 5] => "weekdays".to_owned(),
                [0, 6] => "weekends".to_owned(),
                days => days
                    .iter()
                    .filter_map(|d| WEEKDAY_NAMES.get(usize::from(*d)).copied())
                    .collect::<Vec<_>>()
                    .join(", "),
            };
            format!("{days} at {hour:02}:{minute:02}")
        }
    }
}

fn normalize(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// The one schedule named `wanted`: by id, an exact (normalized) name, else a unique name that
/// contains it.
fn pick<'a>(jobs: &'a [ScheduledJob], wanted: &str) -> Result<&'a ScheduledJob, String> {
    if let Ok(id) = Uuid::parse_str(wanted.trim()) {
        return jobs
            .iter()
            .find(|job| job.id == id)
            .ok_or_else(|| "No schedule has that id.".to_owned());
    }
    let wanted = normalize(wanted);
    if wanted.is_empty() {
        return Err("Name the schedule.".to_owned());
    }
    let exact: Vec<&ScheduledJob> = jobs.iter().filter(|j| normalize(&j.name) == wanted).collect();
    let matches: Vec<&ScheduledJob> = if exact.is_empty() {
        jobs.iter()
            .filter(|j| normalize(&j.name).contains(&wanted))
            .collect()
    } else {
        exact
    };
    let names = |list: &[&ScheduledJob]| {
        list.iter()
            .take(MAX_LISTED)
            .map(|j| format!("{} [id {}]", quoted(&j.name), j.id))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match matches.as_slice() {
        [one] => Ok(one),
        [] => {
            let all: Vec<&ScheduledJob> = jobs.iter().collect();
            Err(format!(
                "No schedule is called {}. There are: {}.",
                quoted(&wanted),
                if all.is_empty() { "none".to_owned() } else { names(&all) }
            ))
        }
        many => Err(format!(
            "More than one schedule matches {}: {}. Nothing was changed; say which one.",
            quoted(&wanted),
            names(many)
        )),
    }
}

impl ScheduleTools {
    async fn create(&self, call: &McpToolCall, origin: &CallOrigin<'_>) -> Result<String, String> {
        let args: CreateArgs = parse(call)?;
        let now = Utc::now();
        let host = self.host()?;
        let trust = origin.trust;
        let action = match args.action.as_str() {
            "notify" => JobAction::Notify {
                message: args.text.clone().unwrap_or_default(),
                task_id: None,
            },
            "run_prompt" => JobAction::RunPrompt {
                prompt: args.text.clone().unwrap_or_default(),
                domains: Vec::new(),
            },
            "invoke_tool" => {
                let tool = args.tool.as_deref().unwrap_or_default();
                let (server_id, tool_name) = tool
                    .split_once("__")
                    .ok_or_else(|| "tool must be a full tool name like hue__set_room_light.".to_owned())?;
                let arguments = args.arguments.clone().unwrap_or_default();
                let arguments_json = serde_json::to_string(&arguments)
                    .map_err(|_| "The tool arguments are not valid.".to_owned())?;
                JobAction::InvokeTool {
                    server_id: server_id.to_owned(),
                    tool_name: tool_name.to_owned(),
                    arguments_json,
                }
            }
            _ => return Err("action must be notify, run_prompt or invoke_tool.".to_owned()),
        };
        let action = normalize_user_action(&host, action)?;
        match &action {
            // Review B2: a reminder is stored under the strictest domain of its turn, so it can
            // never be saved from a turn locked to this device without a `LocalOnly` domain to
            // keep it there (the rule of the personal tools).
            JobAction::Notify { .. } => {
                storage_domain(DomainTag::Tasks, origin)?;
            }
            // Review B1: a turn locked to this device cannot schedule a call to another server.
            // (The call's arguments came from that turn; the gate refuses it when it fires too.)
            JobAction::InvokeTool { server_id, .. }
                if origin.force_local_only
                    && host.locality(server_id) != Some(McpServerLocality::LocalStdio) =>
            {
                return Err("This conversation is locked to this device only; a tool on another \
                            server cannot be scheduled from it. Nothing was scheduled."
                    .to_owned());
            }
            _ => {}
        }
        let trigger = trigger_of(&args, now)?;
        let name = match args.name.as_deref().filter(|n| !n.trim().is_empty()) {
            Some(name) => clean_text("name", name, MAX_TITLE_CHARS, false)?,
            None => match &action {
                JobAction::Notify { message, .. } => message.chars().take(60).collect(),
                JobAction::RunPrompt { prompt, .. } => prompt.chars().take(60).collect(),
                JobAction::InvokeTool {
                    server_id,
                    tool_name,
                    ..
                } => format!("{server_id}__{tool_name}"),
                other => other.kind().to_owned(),
            },
        };
        let scheduler = self.scheduler()?;

        let _write = self.write.lock().await;
        let existing = self
            .store
            .list_scheduled_jobs(true)
            .await
            .map_err(|err| store_error(&err))?;
        let active: Vec<&ScheduledJob> =
            existing.iter().filter(|j| j.action.is_user_action()).collect();
        if active
            .iter()
            .any(|j| j.action == action && j.trigger == trigger)
        {
            return Ok(format!(
                "That schedule already exists; nothing was added ({}).",
                describe(&trigger)
            ));
        }
        if active.len() >= MAX_ACTIVE_USER_SCHEDULES {
            return Err(format!(
                "There are already {MAX_ACTIVE_USER_SCHEDULES} active schedules; pause or delete \
                 some first. Nothing was added."
            ));
        }
        let mut job = ScheduledJob::new(name, trigger, action, now);
        job.misfire_policy = default_misfire_policy(&job.action);
        job.created_trust = trust;
        job.origin_domains = origin.domains.iter().copied().collect();
        job.origin_local_only = origin.force_local_only;
        let job = scheduler.schedule_job(job).await.map_err(|err| {
            tracing::warn!(error = %err, "a schedule could not be saved");
            "The schedule could not be saved; nothing was added.".to_owned()
        })?;

        let mut text = format!(
            "Scheduled {} ({}, {}).",
            quoted(&job.name),
            job.action.kind().replace('_', " "),
            describe(&job.trigger)
        );
        if let Some(next) = job.status.next_run_at {
            text.push_str(&format!(" Next: {}.", when(next)));
        }
        if let JobAction::InvokeTool {
            server_id,
            tool_name,
            ..
        } = &job.action
        {
            if !runs_unattended(&host, server_id, tool_name, trust) {
                text.push_str(" Each time, it will wait for your approval before it runs.");
            }
        }
        if matches!(job.action, JobAction::RunPrompt { .. }) {
            text.push_str(" It is answered on this device only.");
        }
        Ok(text)
    }

    /// The user's own schedules (review S1): the daemon's maintenance jobs (heartbeat,
    /// consolidation, briefings) are neither listed nor changed from a chat.
    async fn user_schedules(&self, enabled_only: bool) -> Result<Vec<ScheduledJob>, String> {
        let mut jobs = self
            .store
            .list_scheduled_jobs(enabled_only)
            .await
            .map_err(|err| store_error(&err))?;
        jobs.retain(|job| job.action.is_user_action());
        Ok(jobs)
    }

    async fn list(&self) -> Result<String, String> {
        let jobs = self.user_schedules(false).await?;
        if jobs.is_empty() {
            return Ok("There are no schedules.".to_owned());
        }
        let mut lines: Vec<String> = jobs
            .iter()
            .take(MAX_LISTED)
            .map(|job| {
                let state = match (job.status.enabled, job.status.next_run_at) {
                    (false, _) => "paused".to_owned(),
                    (true, Some(next)) => format!("next {}", when(next)),
                    (true, None) => "no next time".to_owned(),
                };
                format!(
                    "- {} [id {}]: {}, {}; {}",
                    quoted(&job.name),
                    job.id,
                    job.action.kind().replace('_', " "),
                    describe(&job.trigger),
                    state
                )
            })
            .collect();
        let more = jobs.len().saturating_sub(MAX_LISTED);
        if more > 0 {
            lines.push(format!("and {more} more"));
        }
        Ok(lines.join("\n"))
    }

    async fn change(&self, call: &McpToolCall) -> Result<String, String> {
        let args: ChangeArgs = parse(call)?;
        let wanted = clean_text("schedule", &args.schedule, MAX_TITLE_CHARS, false)?;
        let scheduler = self.scheduler()?;
        let _write = self.write.lock().await;
        let jobs = self.user_schedules(false).await?;
        let job = pick(&jobs, &wanted)?.clone();
        let name = quoted(&job.name);
        match args.change.as_str() {
            "pause" => {
                if !job.status.enabled {
                    return Ok(format!("{name} was already paused."));
                }
                let mut paused = job;
                paused.status.enabled = false;
                scheduler
                    .schedule_job(paused)
                    .await
                    .map_err(|_| "The schedule could not be paused.".to_owned())?;
                Ok(format!("Paused {name}."))
            }
            "resume" => {
                if job.status.enabled {
                    return Ok(format!("{name} is already on."));
                }
                if let TriggerSpec::Once { run_at } = job.trigger {
                    if run_at <= Utc::now() {
                        return Err(format!(
                            "{name} was a one-time schedule whose time has passed; nothing was changed."
                        ));
                    }
                }
                let active = jobs.iter().filter(|j| j.status.enabled).count();
                if active >= MAX_ACTIVE_USER_SCHEDULES {
                    return Err(format!(
                        "There are already {MAX_ACTIVE_USER_SCHEDULES} active schedules; pause or \
                         delete one first. Nothing was changed."
                    ));
                }
                let mut resumed = job;
                resumed.status.enabled = true;
                let resumed = scheduler
                    .schedule_job(resumed)
                    .await
                    .map_err(|_| "The schedule could not be resumed.".to_owned())?;
                Ok(match resumed.status.next_run_at {
                    Some(next) => format!("Resumed {name}. Next: {}.", when(next)),
                    None => format!("Resumed {name}."),
                })
            }
            "delete" => {
                self.store
                    .delete_scheduled_job(job.id)
                    .await
                    .map_err(|err| store_error(&err))?;
                Ok(format!("Deleted {name}."))
            }
            _ => Err("change must be pause, resume or delete.".to_owned()),
        }
    }

    async fn dispatch(
        &self,
        call: &McpToolCall,
        origin: &CallOrigin<'_>,
    ) -> McpResult<McpToolOutput> {
        let result = match call.tool_name() {
            CREATE_SCHEDULE => self.create(call, origin).await,
            LIST_SCHEDULES => self.list().await,
            CHANGE_SCHEDULE => self.change(call).await,
            _ => return Err(McpError::UnknownTool),
        };
        let (text, is_error) = match result {
            Ok(text) => (text, false),
            Err(text) => (text, true),
        };
        Ok(McpToolOutput {
            content: vec![json!({ "type": "text", "text": text })],
            structured_content: None,
            is_error,
        })
    }
}

fn store_error(err: &core_store::StoreError) -> String {
    tracing::warn!(error = %err, "a schedule tool could not use the store");
    "The local store could not be used just now; nothing was changed.".to_owned()
}

#[async_trait]
impl LocalMcpTransport for ScheduleTools {
    fn fingerprint(&self) -> String {
        "in-process:schedule-tools:v1".to_owned()
    }

    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Ok(descriptors())
    }

    /// Without its provenance, a call is assumed to come from untrusted content.
    async fn call_tool(&self, call: &McpToolCall) -> McpResult<McpToolOutput> {
        self.dispatch(call, &CallOrigin::untrusted_default()).await
    }

    /// The schedule keeps the call's trust and its turn's privacy taint, less only what the
    /// turn's admitted ambient status lines alone added (`ADR-038`, as for the personal tools).
    async fn call_tool_tainted(
        &self,
        call: &TaintedContext<McpToolCall>,
    ) -> McpResult<McpToolOutput> {
        let (domains, force_local_only) = storage_origin(call);
        let origin = CallOrigin {
            trust: call.trust(),
            domains: &domains,
            force_local_only,
        };
        self.dispatch(call.as_local_ref(), &origin).await
    }
}

#[cfg(test)]
#[path = "schedule_tools_tests.rs"]
mod tests;
