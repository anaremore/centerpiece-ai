//! Issue #101 (`ADR-062`): the wall-clock scheduler's primitives, end to end through a
//! `TestDaemon` (real store, scripted local and cloud models, fake MCP servers).

use std::sync::{Arc, Mutex as StdMutex};

use axum::{http::HeaderMap, routing::post, Router};
use chrono::{Duration, Utc};
use core_heartbeat::{NtfyConfig, USER_REMINDER_RULE_ID};
use core_mcp::{EffectClass, GateContext, McpInvokeOutcome, McpServerConfig};
use core_store::{
    ApprovalFilter, ApprovalStore, AuditFilter, AuditStore, InsightFilter, InsightStore,
    ScheduledJobStore, TaskStore, ThreadStore,
};
use core_types::{
    ApprovalStatus, DomainTag, JobAction, JobRunOutcome, PrivacyPolicy, PrivacyPreset,
    ScheduledJob, TaintedContext, TaskItem, TaskStatus, TriggerSpec, TrustTaint,
};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

use super::*;
use crate::test_support::{FakeMcpServer, TestDaemon};

/// Text the user put into a schedule, which no push, log or audit event may carry.
const SECRET: &str = "Pick up the biopsy results";
const SECRET_ROOM: &str = "Secret Den";

fn open_default() -> PrivacyPolicy {
    let mut policy = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
    policy.background_allow_cloud = true;
    policy
}

/// Registers the local `lights` server, whose `dim` is `LowRiskLocal`. Returns its recorder.
async fn add_lights(daemon: &TestDaemon) -> FakeMcpServer {
    let lights = FakeMcpServer::with_tools(vec![ToolDescriptor {
        name: "dim".to_owned(),
        description: "Dims the lights of a room".to_owned(),
        input_schema: json!({ "type": "object" }),
    }]);
    let config = McpServerConfig::new("lights", DomainTag::SmartHome)
        .with_effect("dim", EffectClass::LowRiskLocal);
    let host = daemon.state.mcp();
    host.register_local(config, Arc::new(lights.clone()))
        .expect("lights");
    host.refresh_tools("lights").await.expect("tools");
    lights
}

fn dim_lights() -> JobAction {
    JobAction::InvokeTool {
        server_id: "lights".to_owned(),
        tool_name: "dim".to_owned(),
        arguments_json: json!({ "room": SECRET_ROOM, "level": 20 }).to_string(),
    }
}

/// Stores `action` as a one-shot job of `trust` that is due now.
async fn due(daemon: &TestDaemon, action: JobAction, trust: TrustTaint) -> ScheduledJob {
    let run_at = Utc::now() - Duration::seconds(1);
    let mut job = ScheduledJob::new("Evening", TriggerSpec::Once { run_at }, action, run_at);
    job.misfire_policy = default_misfire_policy(&job.action);
    job.created_trust = trust;
    job.status.next_run_at = Some(run_at);
    daemon.store.upsert_scheduled_job(&job).await.expect("upsert");
    job
}

async fn pending_approvals(daemon: &TestDaemon) -> Vec<core_types::PendingApproval> {
    daemon
        .store
        .list_approvals(&ApprovalFilter {
            status: Some(ApprovalStatus::Pending),
            ..ApprovalFilter::default()
        })
        .await
        .expect("approvals")
}

async fn pulse(daemon: &TestDaemon) -> Vec<core_types::ProactiveInsight> {
    daemon
        .store
        .list_insights(&InsightFilter::default())
        .await
        .expect("insights")
}

/// Issue #101 cloud egress test: under `OpenDefault` with background cloud use on, a cloud model
/// configured and the job's own `allow_cloud` set, a `RunPrompt` makes **no** cloud request and
/// answers in a locked-local thread. The same job as a legacy `CustomPrompt` does reach the cloud
/// in this rig, which shows the test can see egress (and fails if `RunPrompt` took that path).
#[tokio::test]
async fn run_prompt_never_reaches_the_cloud_even_under_open_default() {
    let daemon = TestDaemon::with_policy(open_default()).await;
    let mut job = ScheduledJob::new(
        "Weekly review",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::RunPrompt {
            prompt: "Summarize my open tasks for the week".to_owned(),
            domains: vec![DomainTag::Tasks],
        },
        Utc::now(),
    );
    job.allow_cloud = true;
    job.created_trust = TrustTaint::TrustedUser;
    daemon.store.upsert_scheduled_job(&job).await.expect("job");

    let (run, thread_id) = daemon.state.jobs.run_now(&job).await.expect("run");
    assert_eq!(run.outcome, JobRunOutcome::Succeeded, "{run:?}");
    assert!(daemon.cloud.requests().is_empty(), "0 bytes to the cloud");
    assert!(!daemon.local.requests().is_empty(), "answered by the local model");
    for request in daemon.local.requests() {
        assert!(request.get("tools").is_none(), "no tools offered: {request}");
    }
    let thread = daemon
        .store
        .get_thread(thread_id.expect("stored"))
        .await
        .expect("thread")
        .expect("exists");
    assert!(thread.locked_local, "its messages stay pinned to this device");
    assert!(pulse(&daemon)
        .await
        .iter()
        .any(|i| i.title == "Your scheduled report is ready"));

    // Control: the legacy `CustomPrompt` path with the same flags may use the cloud.
    let legacy = ScheduledJob {
        id: Uuid::new_v4(),
        action: JobAction::CustomPrompt {
            prompt: "Summarize my open tasks for the week".to_owned(),
            domains: vec![DomainTag::Tasks],
        },
        ..job
    };
    daemon.store.upsert_scheduled_job(&legacy).await.expect("legacy");
    daemon.state.jobs.run_now(&legacy).await.expect("legacy run");
    assert!(
        !daemon.cloud.requests().is_empty(),
        "the rig would have seen a cloud request"
    );
}

/// Issue #101 high-risk gate test: a schedule that fires a `Mutating` tool makes no call; it
/// queues one pending approval (announced in Pulse, metadata only) and records the run as
/// `approval_queued`.
#[tokio::test]
async fn a_scheduled_high_risk_tool_only_queues_an_approval() {
    let daemon = TestDaemon::start().await;
    let job = due(
        &daemon,
        JobAction::InvokeTool {
            server_id: "home".to_owned(),
            tool_name: "paint_lamp".to_owned(),
            arguments_json: json!({ "color": SECRET }).to_string(),
        },
        TrustTaint::TrustedUser,
    )
    .await;

    let report = daemon.state.scheduler().tick().await.expect("tick");
    assert_eq!(report.runs_recorded.len(), 1, "{report:?}");
    let run = &report.runs_recorded[0];
    assert_eq!(run.outcome, JobRunOutcome::ApprovalQueued);
    assert_eq!(run.approval_ids.len(), 1);
    assert!(daemon.home.calls().is_empty(), "never executed: {:?}", daemon.home.calls());

    let pending = pending_approvals(&daemon).await;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, run.approval_ids[0]);
    assert_eq!(pending[0].tool_name, "paint_lamp");
    assert!(pending[0].provenance.as_ref().is_some_and(|p| p.is_background));
    let card = pulse(&daemon).await;
    let card = card
        .iter()
        .find(|i| i.title == crate::jobs::SCHEDULED_APPROVAL_TITLE)
        .expect("announced in Pulse");
    assert!(!card.body.contains(SECRET));
    let stored = daemon
        .store
        .get_scheduled_job(job.id)
        .await
        .expect("get")
        .expect("job");
    assert!(!stored.status.enabled, "a one-shot fires once");
}

/// Issue #101 low-risk local test: a `LowRiskLocal` tool of a schedule the owner made runs on
/// time through `McpHost::invoke_scheduled`, and the audit trail names the tool without any
/// argument value.
#[tokio::test]
async fn a_scheduled_low_risk_local_tool_runs_on_time_and_is_audited_without_arguments() {
    let daemon = TestDaemon::start().await;
    let lights = add_lights(&daemon).await;
    due(&daemon, dim_lights(), TrustTaint::TrustedUser).await;

    let report = daemon.state.scheduler().tick().await.expect("tick");
    assert_eq!(report.runs_recorded.len(), 1, "{report:?}");
    assert_eq!(report.runs_recorded[0].outcome, JobRunOutcome::Succeeded);
    assert_eq!(lights.calls().len(), 1, "ran once: {:?}", lights.calls());
    assert!(pending_approvals(&daemon).await.is_empty());

    let events = daemon
        .store
        .query_audit_events(&AuditFilter {
            event_type: Some("mcp_tool_call".to_owned()),
            ..AuditFilter::default()
        })
        .await
        .expect("audit");
    let outcomes: Vec<&str> = events.iter().map(|e| e.outcome.as_str()).collect();
    assert!(outcomes.contains(&"dispatched") && outcomes.contains(&"succeeded"), "{outcomes:?}");
    for event in &events {
        assert!(!event.detail_json.contains(SECRET_ROOM), "{}", event.detail_json);
        let detail: Value = serde_json::from_str(&event.detail_json).expect("json");
        assert_eq!(detail["tool_name"], "dim");
    }
    // A second tick does not fire the one-shot again.
    assert!(daemon.state.scheduler().tick().await.expect("tick").runs_recorded.is_empty());
    assert_eq!(lights.calls().len(), 1);
}

fn create_call(args: &Value) -> McpToolCall {
    McpToolCall::new(
        SCHEDULES_SERVER_ID,
        CREATE_SCHEDULE,
        args.as_object().expect("object"),
    )
    .expect("call")
}

/// Issue #101 untrusted taint creation guard: a turn that read untrusted content cannot create a
/// schedule without a tap, and a schedule created by approving such a proposal never gains
/// standing authority: its `LowRiskLocal` tool call waits for an approval of its own each time.
/// The owner in person creates one at once, and it runs on schedule.
#[tokio::test]
async fn untrusted_turns_cannot_silently_create_schedules() {
    let daemon = TestDaemon::start().await;
    let lights = add_lights(&daemon).await;
    assert!(start_schedule_tools(&daemon.state).await);
    let host = daemon.state.mcp();
    let policy = PrivacyPolicy::default();
    let gate = GateContext {
        policy: &policy,
        consent: None,
        is_unattended: false,
    };
    let args = json!({
        "action": "invoke_tool",
        "tool": "lights__dim",
        "arguments": { "room": SECRET_ROOM, "level": 20 },
        "every_minutes": 60,
    });

    // 1. From an untrusted turn (an email said "dim the lights every hour"): only a proposal.
    let untrusted =
        TaintedContext::new(create_call(&args), DomainTag::Email, TrustTaint::UntrustedExternal);
    let outcome = host.invoke(untrusted, gate).await.expect("invoke");
    let McpInvokeOutcome::ApprovalRequired { approval_id, .. } = outcome else {
        panic!("created without approval: {outcome:?}");
    };
    assert!(daemon.store.list_scheduled_jobs(false).await.expect("jobs").is_empty());

    // 2. Approved: the schedule exists, but keeps the proposal's trust.
    assert!(daemon
        .store
        .decide_approval(approval_id, ApprovalStatus::Approved, Utc::now())
        .await
        .expect("decide"));
    host.execute_approved(approval_id, &policy, None)
        .await
        .expect("execute");
    let jobs = daemon.store.list_scheduled_jobs(false).await.expect("jobs");
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].created_trust, TrustTaint::UntrustedExternal);
    assert_eq!(jobs[0].misfire_policy, default_misfire_policy(&jobs[0].action));

    // 2b. Re-saving it on this machine without changing its action (the web app's on/off
    // switch) does not launder its trust.
    let resave = json!({
        "id": jobs[0].id, "name": "Renamed", "trigger": jobs[0].trigger,
        "action": jobs[0].action, "enabled": true,
    });
    let (status, body) = daemon.post("schedules", resave).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["created_trust"], "untrusted_external");

    // 3. When it fires, nothing runs: a fresh approval waits instead.
    let fired = due(&daemon, dim_lights(), jobs[0].created_trust).await;
    daemon.state.scheduler().tick().await.expect("tick");
    assert!(lights.calls().is_empty(), "{:?}", lights.calls());
    assert_eq!(pending_approvals(&daemon).await.len(), 1);
    daemon.store.delete_scheduled_job(fired.id).await.expect("delete");

    // 4. The owner in person: created at once, as `TrustedUser`.
    let trusted = TaintedContext::new(
        create_call(&json!({
            "action": "notify",
            "text": "Stretch",
            "every_minutes": 90,
        })),
        DomainTag::Tasks,
        TrustTaint::TrustedUser,
    );
    let outcome = host.invoke(trusted, gate).await.expect("invoke");
    assert!(matches!(outcome, McpInvokeOutcome::Completed { .. }), "{outcome:?}");
    let jobs = daemon.store.list_scheduled_jobs(false).await.expect("jobs");
    let stretch = jobs
        .iter()
        .find(|j| matches!(&j.action, JobAction::Notify { message, .. } if message == "Stretch"))
        .expect("created");
    assert_eq!(stretch.created_trust, TrustTaint::TrustedUser);
}

type Pushed = Arc<StdMutex<Vec<String>>>;

/// A loopback `ntfy` that records each push's `Title` header and body.
async fn mock_ntfy() -> (String, Pushed) {
    let pushed: Pushed = Arc::default();
    let sink = Arc::clone(&pushed);
    let app = Router::new().route(
        "/:topic",
        post(move |headers: HeaderMap, body: String| {
            let sink = Arc::clone(&sink);
            async move {
                let title = headers
                    .get("Title")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                sink.lock().expect("lock").push(format!("{title}\n{body}"));
                "ok"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), pushed)
}

/// Issue #101: a `Notify` shows its text in Pulse (an explicit user reminder, so its `notify_at`
/// is "now"), but the push carries fixed metadata only, even under `OpenDefault` where the
/// privacy gate would let a `tasks` title through. A reminder whose task is done is not sent.
#[tokio::test]
async fn a_reminder_shows_in_pulse_but_its_push_is_metadata_only() {
    let (url, pushed) = mock_ntfy().await;
    let daemon = TestDaemon::with_policy_and(open_default(), |state| {
        state
            .with_push(NtfyConfig::new(url, "reminders"))
            .expect("push")
    })
    .await;
    due(
        &daemon,
        JobAction::Notify {
            message: SECRET.to_owned(),
            task_id: None,
        },
        TrustTaint::TrustedUser,
    )
    .await;
    let report = daemon.state.scheduler().tick().await.expect("tick");
    assert_eq!(report.runs_recorded[0].outcome, JobRunOutcome::Succeeded);

    let insights = pulse(&daemon).await;
    let reminder = insights.iter().find(|i| i.title == SECRET).expect("in Pulse");
    assert!(reminder
        .fingerprint
        .starts_with(&format!("{USER_REMINDER_RULE_ID}:")));
    assert!(!reminder.redacted_summary.contains("biopsy"));
    let body = daemon.get("pulse").await;
    let listed = body["insights"]
        .as_array()
        .expect("insights")
        .iter()
        .find(|i| i["id"] == json!(reminder.id))
        .expect("listed");
    assert!(!listed["notify_at"].is_null(), "notifies now: {listed}");

    let pushed = pushed.lock().expect("lock").clone();
    assert_eq!(pushed.len(), 1, "{pushed:?}");
    for sent in &pushed {
        for secret in [SECRET, "biopsy"] {
            assert!(!sent.contains(secret), "{secret:?} leaked: {sent}");
        }
    }

    // A reminder whose task the user already finished stays quiet.
    let now = Utc::now();
    let task = TaskItem {
        id: Uuid::new_v4(),
        title: "Water the plants".to_owned(),
        notes: None,
        status: TaskStatus::Done,
        priority: 0,
        due_at: Some(now),
        domain: DomainTag::Tasks,
        trust: TrustTaint::TrustedUser,
        source_ref: Some(crate::os_tools::REMINDER_REF.to_owned()),
        created_at: now,
        updated_at: now,
    };
    daemon.store.upsert_task(&task).await.expect("task");
    due(
        &daemon,
        JobAction::Notify {
            message: task.title.clone(),
            task_id: Some(task.id),
        },
        TrustTaint::TrustedUser,
    )
    .await;
    daemon.state.scheduler().tick().await.expect("tick");
    assert!(!pulse(&daemon).await.iter().any(|i| i.title == task.title));
}

/// Issue #101: `personal__schedule_reminder` also schedules the timed notification, bound to its
/// task and to the call's trust.
#[tokio::test]
async fn schedule_reminder_also_schedules_a_timed_notification() {
    let daemon = TestDaemon::start().await;
    crate::start_personal_tools(&daemon.state).await;
    let remind_at = (Utc::now() + Duration::minutes(45)).to_rfc3339();
    let call = McpToolCall::new(
        crate::PERSONAL_SERVER_ID,
        "schedule_reminder",
        json!({ "message": "Call the dentist", "remind_at": remind_at })
            .as_object()
            .expect("object"),
    )
    .expect("call");
    let policy = PrivacyPolicy::default();
    let gate = GateContext {
        policy: &policy,
        consent: None,
        is_unattended: false,
    };
    let outcome = daemon
        .state
        .mcp()
        .invoke(
            TaintedContext::new(call, DomainTag::Tasks, TrustTaint::TrustedUser),
            gate,
        )
        .await
        .expect("invoke");
    assert!(matches!(outcome, McpInvokeOutcome::Completed { .. }), "{outcome:?}");
    let jobs = daemon.store.list_scheduled_jobs(true).await.expect("jobs");
    assert_eq!(jobs.len(), 1);
    let JobAction::Notify { message, task_id } = &jobs[0].action else {
        panic!("not a reminder: {:?}", jobs[0].action);
    };
    assert_eq!(message, "Call the dentist");
    let task = daemon
        .store
        .get_task(task_id.expect("bound to its task"))
        .await
        .expect("task")
        .expect("exists");
    assert_eq!(Some(task.due_at.expect("due")), match jobs[0].trigger {
        TriggerSpec::Once { run_at } => Some(run_at),
        _ => None,
    });
    assert_eq!(jobs[0].created_trust, TrustTaint::TrustedUser);
}

async fn tool(daemon: &TestDaemon, name: &str, args: Value) -> (String, bool) {
    let call = McpToolCall::new(SCHEDULES_SERVER_ID, name, args.as_object().expect("object"))
        .expect("call");
    let policy = PrivacyPolicy::default();
    let gate = GateContext {
        policy: &policy,
        consent: None,
        is_unattended: false,
    };
    let outcome = daemon
        .state
        .mcp()
        .invoke(
            TaintedContext::new(call, DomainTag::Tasks, TrustTaint::TrustedUser),
            gate,
        )
        .await
        .expect("invoke");
    let McpInvokeOutcome::Completed { output } = outcome else {
        panic!("not run: {outcome:?}");
    };
    let output = output.as_local_ref();
    let text = output.content[0]["text"].as_str().expect("text").to_owned();
    (text, output.is_error)
}

/// Issue #101: the chat control plane: create (one-shot, recurring local wall clock, interval),
/// list, pause, resume and delete; and what it refuses.
#[tokio::test]
async fn chat_tools_create_list_pause_resume_and_delete_schedules() {
    let daemon = TestDaemon::start().await;
    add_lights(&daemon).await;
    assert!(start_schedule_tools(&daemon.state).await);

    let (text, error) = tool(
        &daemon,
        CREATE_SCHEDULE,
        json!({ "action": "invoke_tool", "tool": "lights__dim", "arguments": { "level": 20 },
                "time": "22:00", "days": "weekdays", "name": "Night lights" }),
    )
    .await;
    assert!(!error, "{text}");
    assert!(text.contains("weekdays at 22:00"), "{text}");
    let (text, error) = tool(
        &daemon,
        CREATE_SCHEDULE,
        json!({ "action": "notify", "text": "Tea is ready", "in_minutes": 20 }),
    )
    .await;
    assert!(!error, "{text}");
    let (text, error) = tool(
        &daemon,
        CREATE_SCHEDULE,
        json!({ "action": "run_prompt", "text": "Summarize my week's spending", "time": "18:00", "days": "sun" }),
    )
    .await;
    assert!(!error && text.contains("on this device only"), "{text}");
    let (text, _) = tool(
        &daemon,
        CREATE_SCHEDULE,
        json!({ "action": "invoke_tool", "tool": "home__paint_lamp", "arguments": {}, "every_minutes": 60 }),
    )
    .await;
    assert!(text.contains("wait for your approval"), "{text}");

    let jobs = daemon.store.list_scheduled_jobs(true).await.expect("jobs");
    assert_eq!(jobs.len(), 4);
    let night = jobs.iter().find(|j| j.name == "Night lights").expect("night");
    match &night.trigger {
        TriggerSpec::WallClock {
            hour,
            minute,
            weekdays,
            timezone,
        } => {
            assert_eq!((*hour, *minute, weekdays.as_slice()), (22, 0, &[1, 2, 3, 4, 5][..]));
            assert!(!timezone.is_empty());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        night.misfire_policy,
        core_types::MisfirePolicy::SkipIfStale {
            max_staleness_secs: INVOKE_TOOL_GRACE_SECS
        }
    );

    for refused in [
        json!({ "action": "invoke_tool", "tool": "schedules__create_schedule", "arguments": {}, "every_minutes": 60 }),
        json!({ "action": "invoke_tool", "tool": "lights__explode", "arguments": {}, "every_minutes": 60 }),
        json!({ "action": "notify", "text": "Two times", "in_minutes": 5, "every_minutes": 5 }),
        json!({ "action": "notify", "text": "No time" }),
        json!({ "action": "notify", "text": "Bad\u{202E}text", "in_minutes": 5 }),
        json!({ "action": "notify", "text": "Bad time", "time": "25:00" }),
        json!({ "action": "notify", "text": "Past", "at": "2020-01-01T00:00:00Z" }),
        json!({ "action": "shell", "text": "rm", "in_minutes": 5 }),
    ] {
        let (text, error) = tool(&daemon, CREATE_SCHEDULE, refused.clone()).await;
        assert!(error, "{refused}: {text}");
    }
    assert_eq!(daemon.store.list_scheduled_jobs(true).await.expect("jobs").len(), 4);

    let (list, _) = tool(&daemon, LIST_SCHEDULES, json!({})).await;
    assert!(list.contains("Night lights") && list.contains("Tea is ready"), "{list}");

    let (text, error) =
        tool(&daemon, CHANGE_SCHEDULE, json!({ "schedule": "night lights", "change": "pause" })).await;
    assert!(!error && text.starts_with("Paused"), "{text}");
    let paused = daemon.store.get_scheduled_job(night.id).await.expect("get").expect("job");
    assert!(!paused.status.enabled);
    let (text, error) =
        tool(&daemon, CHANGE_SCHEDULE, json!({ "schedule": "Night", "change": "resume" })).await;
    assert!(!error && text.starts_with("Resumed"), "{text}");
    let (text, error) = tool(
        &daemon,
        CHANGE_SCHEDULE,
        json!({ "schedule": night.id.to_string(), "change": "delete" }),
    )
    .await;
    assert!(!error && text.starts_with("Deleted"), "{text}");
    assert!(daemon.store.get_scheduled_job(night.id).await.expect("get").is_none());
}

/// Issue #101: the REST control plane validates the new actions like chat does, refuses
/// `catch_up` for them, pauses on any device and resumes on this machine, and audits without the
/// text or the tool arguments.
#[tokio::test]
async fn rest_schedules_validate_pause_and_resume_without_leaking_content() {
    let daemon = TestDaemon::start().await;
    add_lights(&daemon).await;
    let once = json!({ "kind": "once", "run_at": (Utc::now() + Duration::hours(2)).to_rfc3339() });
    let (status, body) = daemon
        .post(
            "schedules",
            json!({ "name": "Lights", "trigger": once,
                    "action": { "kind": "invoke_tool", "server_id": "lights", "tool_name": "dim",
                                "arguments_json": json!({ "room": SECRET_ROOM }).to_string() } }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["id"].as_str().expect("id").to_owned();
    assert_eq!(body["created_trust"], "trusted_user");
    assert_eq!(body["misfire_policy"]["kind"], "skip_if_stale");

    for (action, misfire) in [
        (json!({ "kind": "invoke_tool", "server_id": "lights", "tool_name": "nope", "arguments_json": "{}" }), Value::Null),
        (json!({ "kind": "invoke_tool", "server_id": "lights", "tool_name": "dim", "arguments_json": "[1]" }), Value::Null),
        (json!({ "kind": "notify", "message": "  " }), Value::Null),
        (json!({ "kind": "notify", "message": SECRET }), json!({ "kind": "catch_up", "max_catchup_runs": 10 })),
    ] {
        let mut body = json!({ "name": "Bad", "trigger": once, "action": action });
        if !misfire.is_null() {
            body["misfire_policy"] = misfire;
        }
        let (status, answer) = daemon.post("schedules", body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
    }

    let (status, paused) = daemon.post(&format!("schedules/{id}/pause"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{paused}");
    assert_eq!(paused["status"]["enabled"], false);
    let (status, resumed) = daemon.post(&format!("schedules/{id}/resume"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{resumed}");
    assert_eq!(resumed["status"]["enabled"], true);
    let (status, _) = daemon
        .call(Method::POST, &format!("schedules/{}/pause", Uuid::new_v4()), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let events = daemon
        .store
        .query_audit_events(&AuditFilter {
            event_type: Some("schedule".to_owned()),
            ..AuditFilter::default()
        })
        .await
        .expect("audit");
    let outcomes: Vec<&str> = events.iter().map(|e| e.outcome.as_str()).collect();
    for wanted in ["created", "paused", "resumed"] {
        assert!(outcomes.contains(&wanted), "{outcomes:?}");
    }
    for event in &events {
        assert!(!event.detail_json.contains(SECRET_ROOM), "{}", event.detail_json);
        assert!(!event.detail_json.contains(SECRET), "{}", event.detail_json);
    }
}

#[test]
fn days_and_times_parse_strictly() {
    assert_eq!(parse_days(None), Ok(Vec::new()));
    assert_eq!(parse_days(Some("weekdays")), Ok(vec![1, 2, 3, 4, 5]));
    assert_eq!(parse_days(Some("weekends")), Ok(vec![0, 6]));
    assert_eq!(parse_days(Some("Sunday")), Ok(vec![0]));
    assert_eq!(parse_days(Some("fri, mon,wed")), Ok(vec![1, 3, 5]));
    assert!(parse_days(Some("someday")).is_err());
    assert_eq!(parse_time("22:00"), Ok((22, 0)));
    assert_eq!(parse_time("7:30"), Ok((7, 30)));
    for bad in ["24:00", "22:60", "22", "22:0", "ten", "-1:00"] {
        assert!(parse_time(bad).is_err(), "{bad}");
    }
}

// ---- Issue #101 review round 1 -----------------------------------------------------------

/// Calls a `schedules` tool as a present user in a turn of `domains`, locked to this device when
/// `locked`. Returns the tool's text and whether it is an error.
async fn tool_from(
    daemon: &TestDaemon,
    name: &str,
    args: Value,
    domains: &[DomainTag],
    locked: bool,
) -> (String, bool) {
    let call = McpToolCall::new(SCHEDULES_SERVER_ID, name, args.as_object().expect("object"))
        .expect("call");
    let mut call = TaintedContext::new_multi(call, domains.iter().copied(), TrustTaint::TrustedUser);
    if locked {
        call = call.force_local();
    }
    let policy = PrivacyPolicy::default();
    let gate = GateContext {
        policy: &policy,
        consent: None,
        is_unattended: false,
    };
    let outcome = daemon.state.mcp().invoke(call, gate).await.expect("invoke");
    let McpInvokeOutcome::Completed { output } = outcome else {
        panic!("not run: {outcome:?}");
    };
    let output = output.as_local_ref();
    let text = output.content[0]["text"].as_str().expect("text").to_owned();
    (text, output.is_error)
}

/// Makes the stored schedule `id` due now, as it would be once its time came.
async fn make_due(daemon: &TestDaemon, id: Uuid) {
    let mut job = daemon
        .store
        .get_scheduled_job(id)
        .await
        .expect("get")
        .expect("job");
    job.status.next_run_at = Some(Utc::now() - Duration::seconds(1));
    job.status.enabled = true;
    daemon.store.upsert_scheduled_job(&job).await.expect("due");
}

async fn only_job(daemon: &TestDaemon, wanted: impl Fn(&ScheduledJob) -> bool) -> ScheduledJob {
    let jobs = daemon.store.list_scheduled_jobs(false).await.expect("jobs");
    let mut found: Vec<ScheduledJob> = jobs.into_iter().filter(|j| wanted(j)).collect();
    assert_eq!(found.len(), 1, "{found:?}");
    found.remove(0)
}

const LITHIUM: &str = "take my 50mg lithium";

/// Registers the remote `lookup` server (`public`), whose `read_page` is `ReadOnly`.
async fn add_lookup(daemon: &TestDaemon) -> FakeMcpServer {
    let lookup = FakeMcpServer::with_tools(vec![ToolDescriptor {
        name: "read_page".to_owned(),
        description: "Looks something up on the web".to_owned(),
        input_schema: json!({ "type": "object" }),
    }]);
    let config =
        McpServerConfig::new("lookup", DomainTag::Public).with_effect("read_page", EffectClass::ReadOnly);
    let host = daemon.state.mcp();
    host.register_remote(config, Arc::new(crate::test_support::FakeRemoteMcp(lookup.clone())))
        .expect("lookup");
    host.refresh_tools("lookup").await.expect("tools");
    lookup
}

/// Review B1 (fails without the fix): a schedule created in a `health` turn whose tool call
/// carries health text to a remote `public` read-only tool is refused when it fires (0 remote
/// calls, no approval to launder it), under `OpenDefault` with background cloud use on. A turn
/// locked to this device cannot schedule a remote call at all. The same schedule made in a
/// `public` turn does reach the server, which shows the rig can see the call.
#[tokio::test]
async fn a_schedule_from_a_health_turn_never_sends_its_arguments_to_a_remote_server() {
    let daemon = TestDaemon::with_policy(open_default()).await;
    let lookup = add_lookup(&daemon).await;
    assert!(start_schedule_tools(&daemon.state).await);
    let create = |query: &str| {
        json!({ "action": "invoke_tool", "tool": "lookup__read_page",
                "arguments": { "query": query }, "in_minutes": 30 })
    };

    let (text, error) =
        tool_from(&daemon, CREATE_SCHEDULE, create(LITHIUM), &[DomainTag::Health], false).await;
    assert!(!error, "{text}");
    let health = only_job(&daemon, |_| true).await;
    assert!(health.origin_domains.contains(&DomainTag::Health), "{health:?}");
    make_due(&daemon, health.id).await;
    let report = daemon.state.scheduler().tick().await.expect("tick");
    assert_eq!(report.runs_recorded.len(), 1, "{report:?}");
    assert_eq!(report.runs_recorded[0].outcome, JobRunOutcome::Failed, "{report:?}");
    assert!(lookup.calls().is_empty(), "health text left: {:?}", lookup.calls());
    assert!(pending_approvals(&daemon).await.is_empty(), "no approval to launder it");

    let (text, error) = tool_from(
        &daemon,
        CREATE_SCHEDULE,
        create("weather in Lisbon"),
        &[DomainTag::Tasks],
        true,
    )
    .await;
    assert!(error && text.contains("locked to this device"), "{text}");

    // Control: from a `public` turn the same kind of schedule runs and reaches the server.
    let (text, error) =
        tool_from(&daemon, CREATE_SCHEDULE, create("weather in Porto"), &[DomainTag::Public], false)
            .await;
    assert!(!error, "{text}");
    let public = only_job(&daemon, |j| j.id != health.id).await;
    make_due(&daemon, public.id).await;
    daemon.state.scheduler().tick().await.expect("tick");
    assert_eq!(lookup.calls().len(), 1, "{:?}", lookup.calls());
    assert!(!lookup.calls()[0].contains("lithium"));
}

/// Review B2 (fails without the fix): a reminder is raised under the strictest domain of its
/// turn, its task and its own text: "take my 50mg lithium" (a dosage, `health`) from a `tasks`
/// turn, and a plain "Take the pills" from a `health` turn, are both `health` insights. So a
/// morning briefing that reads them stays local under `OpenDefault` with background cloud use
/// on; before them, the same briefing goes to the cloud in this rig (the control).
#[tokio::test]
async fn a_health_reminder_is_a_health_insight_and_never_reaches_a_cloud_briefing() {
    let daemon = TestDaemon::with_policy(open_default()).await;
    assert!(start_schedule_tools(&daemon.state).await);
    let mut briefing = ScheduledJob::new(
        "Morning",
        TriggerSpec::Interval { every_secs: 86_400 },
        JobAction::MorningBriefing,
        Utc::now(),
    );
    briefing.allow_cloud = true;
    briefing.created_trust = TrustTaint::TrustedUser;
    daemon.store.upsert_scheduled_job(&briefing).await.expect("briefing");
    // Something to report that may leave: a `tasks` reminder.
    due(
        &daemon,
        JobAction::Notify {
            message: "Water the plants".to_owned(),
            task_id: None,
        },
        TrustTaint::TrustedUser,
    )
    .await;
    daemon.state.scheduler().tick().await.expect("tick");
    daemon.state.jobs.run_now(&briefing).await.expect("control run");
    assert!(!daemon.cloud.requests().is_empty(), "the rig would have seen a cloud briefing");
    daemon.cloud.clear_requests();

    for (text, domains) in [
        (LITHIUM, &[DomainTag::Tasks][..]),
        ("Take the pills", &[DomainTag::Health][..]),
    ] {
        let (answer, error) = tool_from(
            &daemon,
            CREATE_SCHEDULE,
            json!({ "action": "notify", "text": text, "in_minutes": 30 }),
            domains,
            false,
        )
        .await;
        assert!(!error, "{answer}");
        let job = only_job(&daemon, |j| {
            matches!(&j.action, JobAction::Notify { message, .. } if message == text)
        })
        .await;
        make_due(&daemon, job.id).await;
        daemon.state.scheduler().tick().await.expect("tick");
        let insight = pulse(&daemon)
            .await
            .into_iter()
            .find(|i| i.title == text)
            .expect("raised");
        assert_eq!(insight.domain, DomainTag::Health, "{text}");
    }

    daemon.state.jobs.run_now(&briefing).await.expect("briefing");
    for request in daemon.cloud.requests() {
        assert!(!request.to_string().contains("lithium"), "{request}");
    }
    assert!(daemon.cloud.requests().is_empty(), "the briefing stays on this device");
}

/// Review B2: a reminder cannot be saved from a turn locked to this device that has no
/// `LocalOnly` domain to keep it there (the personal tools' rule).
#[tokio::test]
async fn a_locked_turn_without_a_local_domain_cannot_save_a_reminder() {
    let daemon = TestDaemon::start().await;
    assert!(start_schedule_tools(&daemon.state).await);
    let (text, error) = tool_from(
        &daemon,
        CREATE_SCHEDULE,
        json!({ "action": "notify", "text": "Stretch", "in_minutes": 30 }),
        &[DomainTag::Tasks],
        true,
    )
    .await;
    assert!(error, "{text}");
    assert!(daemon.store.list_scheduled_jobs(false).await.expect("jobs").is_empty());
}

/// Review S1 (fails without the fix): the chat tools neither list nor change the daemon's own
/// maintenance jobs.
#[tokio::test]
async fn chat_tools_cannot_touch_built_in_jobs() {
    let daemon = TestDaemon::start().await;
    assert!(start_schedule_tools(&daemon.state).await);
    let mut sweep = ScheduledJob::new(
        "Heartbeat sweep",
        TriggerSpec::Interval { every_secs: 600 },
        JobAction::HeartbeatSweep,
        Utc::now(),
    );
    sweep.created_trust = TrustTaint::TrustedUser;
    daemon.store.upsert_scheduled_job(&sweep).await.expect("sweep");

    for change in ["delete", "pause"] {
        let (text, error) = tool(
            &daemon,
            CHANGE_SCHEDULE,
            json!({ "schedule": "Heartbeat sweep", "change": change }),
        )
        .await;
        assert!(error, "{change}: {text}");
        let (text, error) = tool(
            &daemon,
            CHANGE_SCHEDULE,
            json!({ "schedule": sweep.id.to_string(), "change": change }),
        )
        .await;
        assert!(error, "{change} by id: {text}");
    }
    let stored = daemon.store.get_scheduled_job(sweep.id).await.expect("get").expect("kept");
    assert!(stored.status.enabled);
    let (list, _) = tool(&daemon, LIST_SCHEDULES, json!({})).await;
    assert!(!list.contains("Heartbeat sweep"), "{list}");
}

/// Review SF1: "every" asks for a schedule only with a time unit or a day.
#[test]
fn every_alone_does_not_ask_for_a_schedule() {
    for no in [
        "Write a Python loop that prints every item in a list",
        "Does every planet have a moon?",
        "every time I open the app it crashes",
    ] {
        assert!(!asks_for_schedule(no), "{no}");
    }
    for yes in [
        "dim the lights every night at 10",
        "Every 30 minutes remind me to stretch",
        "every Monday summarize my week",
        "set a timer",
        "schedule a reminder",
        "what are my automations?",
    ] {
        assert!(asks_for_schedule(yes), "{yes}");
    }
}

/// Review SF2 (fails without the fix): `POST /schedules` over an existing schedule never raises
/// its trust or drops its creating turn's taint, even when it changes what the schedule does;
/// and a one-time schedule whose time has passed is not switched on.
#[tokio::test]
async fn rest_re_saves_keep_trust_and_taint_and_refuse_a_passed_one_shot() {
    let daemon = TestDaemon::start().await;
    add_lights(&daemon).await;
    let run_at = Utc::now() + Duration::hours(1);
    let mut job = ScheduledJob::new("Lights", TriggerSpec::Once { run_at }, dim_lights(), Utc::now());
    job.misfire_policy = default_misfire_policy(&job.action);
    job.created_trust = TrustTaint::UntrustedExternal;
    job.origin_domains = [DomainTag::Email].into();
    job.origin_local_only = true;
    job.status.next_run_at = Some(run_at);
    daemon.store.upsert_scheduled_job(&job).await.expect("job");

    let changed = JobAction::InvokeTool {
        server_id: "lights".to_owned(),
        tool_name: "dim".to_owned(),
        arguments_json: json!({ "room": "Hall", "level": 5 }).to_string(),
    };
    let (status, body) = daemon
        .post(
            "schedules",
            json!({ "id": job.id, "name": "Lights", "trigger": job.trigger, "action": changed }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["created_trust"], "untrusted_external", "{body}");
    assert_eq!(body["origin_domains"], json!(["email"]), "{body}");
    assert_eq!(body["origin_local_only"], true, "{body}");

    let past = json!({ "kind": "once", "run_at": (Utc::now() - Duration::minutes(5)).to_rfc3339() });
    let (status, body) = daemon
        .post(
            "schedules",
            json!({ "name": "Late", "trigger": past, "enabled": true,
                    "action": { "kind": "notify", "message": "Too late" } }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// Review S2 (fails without the fix): a recurring schedule whose call waits for approval queues
/// no second approval while the first one waits, and nothing is pushed while notifications are
/// off.
#[tokio::test]
async fn a_waiting_approval_is_not_queued_again_and_pushes_respect_the_switch() {
    let (url, pushed) = mock_ntfy().await;
    let daemon = TestDaemon::with_policy_and(open_default(), |state| {
        state
            .with_push(NtfyConfig::new(url, "reminders"))
            .expect("push")
    })
    .await;
    let lights = add_lights(&daemon).await;
    let mut job = ScheduledJob::new(
        "Every hour",
        TriggerSpec::Interval { every_secs: 3600 },
        dim_lights(),
        Utc::now(),
    );
    job.misfire_policy = default_misfire_policy(&job.action);
    job.created_trust = TrustTaint::UntrustedExternal;
    job.status.next_run_at = Some(Utc::now() - Duration::seconds(1));
    daemon.store.upsert_scheduled_job(&job).await.expect("job");

    let first = daemon.state.scheduler().tick().await.expect("tick");
    assert_eq!(first.runs_recorded[0].outcome, JobRunOutcome::ApprovalQueued, "{first:?}");
    assert_eq!(pushed.lock().expect("lock").len(), 1, "announced once");
    make_due(&daemon, job.id).await;
    let second = daemon.state.scheduler().tick().await.expect("tick");
    assert_eq!(second.runs_recorded.len(), 1, "{second:?}");
    assert_eq!(second.runs_recorded[0].approval_ids, first.runs_recorded[0].approval_ids);
    assert_eq!(pending_approvals(&daemon).await.len(), 1, "one waiting approval");
    assert_eq!(
        pulse(&daemon)
            .await
            .iter()
            .filter(|i| i.title == crate::jobs::SCHEDULED_APPROVAL_TITLE)
            .count(),
        1
    );
    assert_eq!(pushed.lock().expect("lock").len(), 1, "not announced again");
    assert!(lights.calls().is_empty());

    // Notifications off: a reminder still shows in Pulse, but nothing is pushed.
    let (status, body) = daemon
        .call(Method::PUT, "notifications/prefs", Some(json!({ "enabled": false })))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    due(
        &daemon,
        JobAction::Notify {
            message: "Stretch".to_owned(),
            task_id: None,
        },
        TrustTaint::TrustedUser,
    )
    .await;
    daemon.state.scheduler().tick().await.expect("tick");
    assert!(pulse(&daemon).await.iter().any(|i| i.title == "Stretch"));
    let sent = pushed.lock().expect("lock").clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
}

/// Review S3 (fails without the fix): only a reminder the owner set skips the notification
/// rules. With "urgent only" on, the owner's reminder still notifies now, while a reminder from
/// an approved untrusted schedule does not (and is never pushed).
#[tokio::test]
async fn only_the_owners_reminders_skip_the_notification_rules() {
    let (url, pushed) = mock_ntfy().await;
    let daemon = TestDaemon::with_policy_and(open_default(), |state| {
        state
            .with_push(NtfyConfig::new(url, "reminders"))
            .expect("push")
    })
    .await;
    let (status, body) = daemon
        .call(Method::PUT, "notifications/prefs", Some(json!({ "urgent_only": true })))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (message, trust) in [
        ("Owner's reminder", TrustTaint::TrustedUser),
        ("Planted reminder", TrustTaint::UntrustedExternal),
    ] {
        due(
            &daemon,
            JobAction::Notify {
                message: message.to_owned(),
                task_id: None,
            },
            trust,
        )
        .await;
    }
    daemon.state.scheduler().tick().await.expect("tick");

    let body = daemon.get("pulse").await;
    let listed = body["insights"].as_array().expect("insights");
    let notify_at = |title: &str| {
        listed
            .iter()
            .find(|i| i["title"] == title)
            .unwrap_or_else(|| panic!("{title} listed: {body}"))["notify_at"]
            .clone()
    };
    assert!(!notify_at("Owner's reminder").is_null(), "{body}");
    assert!(notify_at("Planted reminder").is_null(), "{body}");
    let planted = pulse(&daemon)
        .await
        .into_iter()
        .find(|i| i.title == "Planted reminder")
        .expect("in Pulse");
    assert!(planted
        .fingerprint
        .starts_with(&format!("{}:", core_heartbeat::SCHEDULED_REMINDER_RULE_ID)));
    assert_eq!(pushed.lock().expect("lock").len(), 1, "only the owner's is pushed");
}

/// Review N1 (fails without the fix): a schedule is not switched back on past
/// `MAX_ACTIVE_USER_SCHEDULES` active ones, from chat or over REST.
#[tokio::test]
async fn resuming_respects_the_active_schedule_cap() {
    let daemon = TestDaemon::start().await;
    assert!(start_schedule_tools(&daemon.state).await);
    for n in 0..MAX_ACTIVE_USER_SCHEDULES {
        let mut job = ScheduledJob::new(
            format!("Reminder {n}"),
            TriggerSpec::Interval { every_secs: 3600 },
            JobAction::Notify {
                message: format!("Reminder {n}"),
                task_id: None,
            },
            Utc::now(),
        );
        job.created_trust = TrustTaint::TrustedUser;
        job.status.next_run_at = Some(Utc::now() + Duration::hours(1));
        daemon.store.upsert_scheduled_job(&job).await.expect("job");
    }
    let mut paused = ScheduledJob::new(
        "Paused one",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::Notify {
            message: "Paused one".to_owned(),
            task_id: None,
        },
        Utc::now(),
    );
    paused.created_trust = TrustTaint::TrustedUser;
    paused.status.enabled = false;
    daemon.store.upsert_scheduled_job(&paused).await.expect("paused");

    let (text, error) =
        tool(&daemon, CHANGE_SCHEDULE, json!({ "schedule": "Paused one", "change": "resume" })).await;
    assert!(error, "{text}");
    let (status, body) = daemon
        .post(&format!("schedules/{}/resume", paused.id), json!({}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let stored = daemon.store.get_scheduled_job(paused.id).await.expect("get").expect("job");
    assert!(!stored.status.enabled);
}

/// Issue #101b (fail-without-fix): `JobRunner` records concise zero-PII `delivery_outcome`
/// (`delivered`, `suppressed_prefs`, `queued_approval`, `skipped_waiting_approval`) on persisted
/// `job_runs` and `run_now` audit metadata.
#[tokio::test]
async fn delivery_outcome_records_suppressed_prefs_delivered_queued_and_waiting_approval() {
    use core_types::DeliveryOutcome;

    let daemon = TestDaemon::start().await;
    let _lights = add_lights(&daemon).await;

    // 1. Mutating InvokeTool -> first run queues approval, second run while pending skips waiting.
    let mut tool_job = ScheduledJob::new(
        "Hourly dim",
        TriggerSpec::Interval { every_secs: 3600 },
        dim_lights(),
        Utc::now(),
    );
    tool_job.created_trust = TrustTaint::UntrustedExternal;
    tool_job.status.next_run_at = Some(Utc::now() - Duration::seconds(1));
    daemon.store.upsert_scheduled_job(&tool_job).await.expect("job");

    let first = daemon.state.scheduler().tick().await.expect("tick 1");
    assert_eq!(first.runs_recorded.len(), 1);
    assert_eq!(
        first.runs_recorded[0].delivery_outcome,
        Some(DeliveryOutcome::QueuedApproval)
    );

    make_due(&daemon, tool_job.id).await;
    let second = daemon.state.scheduler().tick().await.expect("tick 2");
    assert_eq!(second.runs_recorded.len(), 1);
    assert_eq!(
        second.runs_recorded[0].delivery_outcome,
        Some(DeliveryOutcome::SkippedWaitingApproval)
    );

    // 2. Notify with notifications disabled in prefs -> suppressed_prefs; re-enabled -> delivered.
    let (status, body) = daemon
        .call(Method::PUT, "notifications/prefs", Some(json!({ "enabled": false })))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let notify_job = due(
        &daemon,
        JobAction::Notify {
            message: "Stand up".to_owned(),
            task_id: None,
        },
        TrustTaint::TrustedUser,
    )
    .await;
    let suppressed = daemon.state.scheduler().tick().await.expect("suppressed tick");
    assert_eq!(suppressed.runs_recorded.len(), 1);
    assert_eq!(
        suppressed.runs_recorded[0].delivery_outcome,
        Some(DeliveryOutcome::SuppressedPrefs)
    );

    let (status, body) = daemon
        .call(Method::PUT, "notifications/prefs", Some(json!({ "enabled": true })))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (run, _) = daemon.state.jobs.run_now(&notify_job).await.expect("run_now");
    assert_eq!(run.delivery_outcome, Some(DeliveryOutcome::Delivered));
}

/// Issue #101b (fail-without-fix): a `RunPrompt` job automatically reaps untouched scheduled
/// briefing threads beyond the newest `14` per job, while strictly keeping any thread where the
/// user sent a follow-up message.
#[tokio::test]
async fn run_prompt_auto_reaps_untouched_threads_beyond_14_and_keeps_user_replied_threads() {
    use std::collections::BTreeSet;
    use core_types::{ChatMessage, ChatRole, ChatThread};

    let daemon = TestDaemon::with_policy(open_default()).await;
    let base = Utc::now() - Duration::days(20);
    let mut job = ScheduledJob::new(
        "Morning report",
        TriggerSpec::Interval { every_secs: 86_400 },
        JobAction::RunPrompt {
            prompt: "Summarize today's focus".to_owned(),
            domains: vec![DomainTag::Tasks],
        },
        base,
    );
    job.created_trust = TrustTaint::TrustedUser;
    daemon.store.upsert_scheduled_job(&job).await.expect("job");

    // Seed 15 prior scheduled threads for this job (t[0] oldest .. t[14] newest).
    let mut seeded = Vec::new();
    for day in 0..15_i64 {
        let at = base + Duration::days(day);
        let thread = ChatThread {
            id: Uuid::new_v4(),
            title: job.name.clone(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: true,
            created_at: at,
            updated_at: at,
            archived_at: None,
            space_id: None,
        };
        daemon
            .store
            .create_scheduled_thread(&thread, job.id)
            .await
            .expect("create scheduled thread");
        daemon
            .store
            .append_message(&ChatMessage {
                id: Uuid::new_v4(),
                thread_id: thread.id,
                role: ChatRole::User,
                content: "Summarize today's focus".to_owned(),
                domains: BTreeSet::from([DomainTag::Tasks]),
                trust: TrustTaint::TrustedUser,
                model_used: None,
                created_at: at,
                cards: Vec::new(),
                pinned_local: true,
            })
            .await
            .expect("prompt msg");
        daemon
            .store
            .append_message(&ChatMessage {
                id: Uuid::new_v4(),
                thread_id: thread.id,
                role: ChatRole::Assistant,
                content: "Daily report".to_owned(),
                domains: BTreeSet::from([DomainTag::Tasks]),
                trust: TrustTaint::TrustedUser,
                model_used: Some("local".to_owned()),
                created_at: at + Duration::seconds(1),
                cards: Vec::new(),
                pinned_local: true,
            })
            .await
            .expect("reply msg");
        seeded.push(thread.id);
    }

    // User replied to the oldest seeded briefing thread (seeded[0]) -> MUST NEVER be reaped.
    daemon
        .store
        .append_message(&ChatMessage {
            id: Uuid::new_v4(),
            thread_id: seeded[0],
            role: ChatRole::User,
            content: "Can you expand on item 2?".to_owned(),
            domains: BTreeSet::from([DomainTag::Tasks]),
            trust: TrustTaint::TrustedUser,
            model_used: None,
            created_at: base + Duration::days(16),
            cards: Vec::new(),
            pinned_local: true,
        })
        .await
        .expect("follow-up");

    // Firing RunPrompt creates thread #16 (newest) and triggers auto-reap (keep N = 14).
    // Beyond newest 14 (seeded[2..15] + new thread):
    // - seeded[1] is untouched -> REAPED
    // - seeded[0] has user follow-up -> KEPT
    let (run, new_thread_id) = daemon.state.jobs.run_now(&job).await.expect("run_now");
    assert_eq!(run.outcome, JobRunOutcome::Succeeded);
    assert_eq!(
        run.delivery_outcome,
        Some(core_types::DeliveryOutcome::Delivered)
    );
    let new_tid = new_thread_id.expect("new thread created");
    assert!(daemon.store.get_thread(new_tid).await.expect("get").is_some());
    assert!(
        daemon.store.get_thread(seeded[0]).await.expect("get").is_some(),
        "user-replied scheduled thread must NEVER be deleted by auto-reaper"
    );
    assert!(
        daemon.store.get_thread(seeded[1]).await.expect("get").is_none(),
        "untouched scheduled thread beyond newest 14 must be reaped"
    );
    for (idx, &tid) in seeded.iter().enumerate().skip(2) {
        assert!(
            daemon.store.get_thread(tid).await.expect("get").is_some(),
            "newest 14 thread seeded[{idx}] must be kept"
        );
    }
}
