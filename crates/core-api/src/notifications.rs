//! Issue #72: notification preferences, quiet hours and the fatigue guard.
//!
//! The preferences ([`NotificationPrefs`]) live encrypted in the vault under
//! [`NOTIFICATION_PREFS_KEY`]; no migration. `GET /api/v1/notifications/prefs` reads them and
//! `PUT` changes some of them (unknown fields, malformed times, a cap outside 1–50 and unregistered
//! rule ids are refused). Both are in `user_routes`, so this machine and paired devices alike.
//!
//! `GET /pulse` attaches `notify_at` to every insight: when the tray or a phone may raise a
//! notification for it (`null`: never), from the pure policy in `core_heartbeat::notify_policy`.
//! What a notification *says* is fixed in the tray and the phone (the app name and a count) and is
//! not a preference, so nothing here can make it say more.
//!
//! The fatigue guard: dismissing (`POST /insights/:id/acknowledge`) three insights of a rule in a
//! row demotes the rule to Pulse only; "Mark done" breaks the streak; Pulse offers an undo
//! (`POST /notifications/fatigue/:rule_id/undo`).

use std::collections::{BTreeMap, HashMap};

use axum::{extract::State, response::IntoResponse, Json};
use chrono::{DateTime, Duration, Local, Utc};
use core_heartbeat::{
    defer_past_quiet, rule_id_of_fingerprint, schedule_notifications, ClockTime,
    NotificationPrefs, NotifyCandidate, RuleOverride, DIGEST_TIME, FATIGUE_DISMISSALS,
    MAX_DAILY_CAP, MIN_DAILY_CAP, MIN_GAP_MINUTES,
};
use core_store::{
    AuditStore, InsightFilter, InsightStore, SecretVaultStore, SqliteStore, StoreResult,
};
use core_types::ProactiveInsight;
use serde::Deserialize;
use serde_json::{json, Value};
use tracing::warn;
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson, ApiPath},
    records::audit_event,
    to_completion, AppState,
};

/// Vault key of the notification preferences.
pub const NOTIFICATION_PREFS_KEY: &str = "notification_prefs_v1";
/// How far back `GET /pulse` looks (acknowledged insights included) to count the daily cap and
/// the minimum gap, so acknowledging an insight never moves another one's `notify_at`.
const PLAN_HISTORY: Duration = Duration::hours(48);
const PLAN_HISTORY_LIMIT: usize = 500;

/// The saved preferences, or the defaults. A stored copy that no longer reads is logged (without
/// its contents) and replaced by the defaults, so Pulse keeps working; the next `PUT` rewrites it.
pub async fn load_prefs(store: &SqliteStore) -> StoreResult<NotificationPrefs> {
    match store.get_secret(NOTIFICATION_PREFS_KEY).await? {
        Some(json) => Ok(serde_json::from_slice(&json).unwrap_or_else(|_| {
            warn!("the saved notification preferences do not read; using the defaults");
            NotificationPrefs::default()
        })),
        None => Ok(NotificationPrefs::default()),
    }
}

/// The saved preferences with each registered rule's own default (Issue #81: e.g. the general
/// spending-anomaly rule is Pulse only unless the user chooses otherwise).
async fn load_prefs_for(state: &AppState) -> StoreResult<NotificationPrefs> {
    Ok(load_prefs(&state.store)
        .await?
        .with_rule_defaults(state.heartbeat().registry().notify_defaults()))
}

async fn save_prefs(store: &SqliteStore, prefs: &NotificationPrefs) -> StoreResult<()> {
    store
        .put_secret(NOTIFICATION_PREFS_KEY, &serde_json::to_vec(prefs)?)
        .await
}

/// The registered heartbeat rules, `(id, name)`, in registration order.
fn registered_rules(state: &AppState) -> Vec<(String, String)> {
    state
        .heartbeat()
        .registry()
        .rules()
        .iter()
        .map(|rule| (rule.spec().id.clone(), rule.spec().name.clone()))
        .collect()
}

fn rule_name<'a>(rules: &'a [(String, String)], id: &str) -> Option<&'a str> {
    rules
        .iter()
        .find(|(rule, _)| rule == id)
        .map(|(_, name)| name.as_str())
}

/// What `GET` and `PUT` answer: the prefs, each registered rule with its mode, and the fixed
/// parts of the policy the settings panel explains.
fn prefs_body(state: &AppState, prefs: &NotificationPrefs) -> Value {
    let rules: Vec<Value> = registered_rules(state)
        .into_iter()
        .map(|(id, name)| {
            let fatigue = prefs.fatigue.get(&id).copied().unwrap_or_default();
            json!({
                "id": id,
                "name": name,
                "mode": prefs.rule_mode(&id),
                "override": prefs.rule_overrides.get(&id),
                // Issue #81: what "Default" means for this rule (`null`: the default policy).
                "default_mode": prefs.rule_defaults.get(&id),
                "demoted_at": fatigue.demoted_at,
                "consecutive_dismissals": fatigue.consecutive_dismissals,
            })
        })
        .collect();
    json!({
        "prefs": prefs,
        "rules": rules,
        "policy": {
            "daily_cap_min": MIN_DAILY_CAP,
            "daily_cap_max": MAX_DAILY_CAP,
            "min_gap_minutes": MIN_GAP_MINUTES,
            "digest_time": DIGEST_TIME,
            "fatigue_dismissals": FATIGUE_DISMISSALS,
        },
    })
}

/// `GET /notifications/prefs`.
pub async fn get_prefs(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let prefs = load_prefs_for(&state).await?;
    Ok(Json(prefs_body(&state, &prefs)))
}

/// `PUT /notifications/prefs`: the fields to change, every one optional. `rule_overrides` maps a
/// registered rule id to `off`, `pulse_only`, `digest` or `now`, or to `null` to clear the
/// override. There is deliberately no field about what a notification says, and the fatigue
/// state is the daemon's own: both are refused as unknown fields.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefsPatch {
    enabled: Option<bool>,
    urgent_only: Option<bool>,
    quiet_hours_enabled: Option<bool>,
    quiet_start: Option<String>,
    quiet_end: Option<String>,
    allow_urgent_in_quiet: Option<bool>,
    daily_cap: Option<i64>,
    rule_overrides: Option<BTreeMap<String, Option<RuleOverride>>>,
}

impl PrefsPatch {
    /// Applies the patch after validating all of it, so a refused patch changes nothing. Returns
    /// the names of the fields it set.
    fn apply(
        self,
        prefs: &mut NotificationPrefs,
        rules: &[(String, String)],
    ) -> Result<Vec<&'static str>, ApiError> {
        let quiet_start = self.quiet_start.as_deref().map(ClockTime::parse).transpose();
        let quiet_end = self.quiet_end.as_deref().map(ClockTime::parse).transpose();
        let (quiet_start, quiet_end) = (
            quiet_start.map_err(ApiError::invalid)?,
            quiet_end.map_err(ApiError::invalid)?,
        );
        let daily_cap = match self.daily_cap {
            Some(cap) => Some(
                u8::try_from(cap)
                    .ok()
                    .filter(|cap| (MIN_DAILY_CAP..=MAX_DAILY_CAP).contains(cap))
                    .ok_or_else(|| {
                        ApiError::invalid(format!(
                            "daily_cap must be {MIN_DAILY_CAP} to {MAX_DAILY_CAP}"
                        ))
                    })?,
            ),
            None => None,
        };
        if let Some(overrides) = &self.rule_overrides {
            if overrides.keys().any(|id| rule_name(rules, id).is_none()) {
                return Err(ApiError::invalid("rule_overrides names an unknown rule"));
            }
        }

        let mut fields = Vec::new();
        if let Some(value) = self.enabled {
            prefs.enabled = value;
            fields.push("enabled");
        }
        if let Some(value) = self.urgent_only {
            prefs.urgent_only = value;
            fields.push("urgent_only");
        }
        if let Some(value) = self.quiet_hours_enabled {
            prefs.quiet_hours_enabled = value;
            fields.push("quiet_hours_enabled");
        }
        if let Some(value) = quiet_start {
            prefs.quiet_start = value;
            fields.push("quiet_start");
        }
        if let Some(value) = quiet_end {
            prefs.quiet_end = value;
            fields.push("quiet_end");
        }
        if let Some(value) = self.allow_urgent_in_quiet {
            prefs.allow_urgent_in_quiet = value;
            fields.push("allow_urgent_in_quiet");
        }
        if let Some(value) = daily_cap {
            prefs.daily_cap = value;
            fields.push("daily_cap");
        }
        if let Some(overrides) = self.rule_overrides {
            for (id, choice) in overrides {
                match choice {
                    Some(choice) => {
                        prefs.rule_overrides.insert(id, choice);
                    }
                    None => {
                        prefs.rule_overrides.remove(&id);
                    }
                }
            }
            fields.push("rule_overrides");
        }
        Ok(fields)
    }
}

/// `PUT /notifications/prefs`. Answers like `GET`. The audit event names the changed fields
/// only, never their values.
pub async fn put_prefs(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(patch): ApiJson<PrefsPatch>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let rules = registered_rules(&state);
        let _ordered = state.notification_prefs_write.lock().await;
        let mut prefs = load_prefs_for(&state).await?;
        let fields = patch.apply(&mut prefs, &rules)?;
        if fields.is_empty() {
            return Err(ApiError::invalid("nothing to change"));
        }
        save_prefs(&state.store, &prefs).await?;
        let event = audit_event(
            actor,
            "notification_prefs_updated",
            "updated",
            json!({ "fields": fields }),
        );
        state.store.append_audit_event(&event).await?;
        Ok(Json(prefs_body(&state, &prefs)))
    })
    .await
}

/// `POST /notifications/fatigue/:rule_id/undo`: Pulse's "Undo" after the fatigue guard demoted a
/// rule. `404` for an unregistered rule; `{ rule_id, undone: false }` when it was not demoted.
pub async fn undo_fatigue(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(rule_id): ApiPath<String>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        if rule_name(&registered_rules(&state), &rule_id).is_none() {
            return Err(ApiError::not_found("rule"));
        }
        let _ordered = state.notification_prefs_write.lock().await;
        let mut prefs = load_prefs_for(&state).await?;
        let undone = prefs.undo_demotion(&rule_id);
        if undone {
            save_prefs(&state.store, &prefs).await?;
            let event = audit_event(
                actor,
                "notification_fatigue_undone",
                "undone",
                json!({ "rule_id": rule_id }),
            );
            state.store.append_audit_event(&event).await?;
        }
        Ok(Json(json!({ "rule_id": rule_id, "undone": undone })))
    })
    .await
}

/// What happened to an insight, for the fatigue guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InsightOutcome {
    /// Dismissed without acting on it.
    Dismissed,
    /// "Mark done".
    Done,
}

/// The fatigue guard's bookkeeping after an insight was dismissed or done. Only registered rules
/// are tracked. Best effort: the insight's own change already happened, so a failure here is
/// logged (kind only) rather than turned into an error for it.
pub(crate) async fn record_outcome(
    state: &AppState,
    actor: Actor,
    insight_id: Uuid,
    outcome: InsightOutcome,
) {
    if let Err(err) = try_record_outcome(state, actor, insight_id, outcome).await {
        warn!(error = %err, "could not update the notification fatigue guard");
    }
}

async fn try_record_outcome(
    state: &AppState,
    actor: Actor,
    insight_id: Uuid,
    outcome: InsightOutcome,
) -> StoreResult<()> {
    let Some(fingerprint) = state.store.insight_fingerprint(insight_id).await? else {
        return Ok(());
    };
    let rule_id = rule_id_of_fingerprint(&fingerprint);
    if rule_name(&registered_rules(state), rule_id).is_none() {
        return Ok(());
    }
    let _ordered = state.notification_prefs_write.lock().await;
    let mut prefs = load_prefs_for(state).await?;
    let before = prefs.clone();
    let demoted = match outcome {
        InsightOutcome::Dismissed => prefs.record_dismissal(rule_id, Utc::now()),
        InsightOutcome::Done => {
            prefs.record_engagement(rule_id);
            false
        }
    };
    if prefs == before {
        return Ok(());
    }
    save_prefs(&state.store, &prefs).await?;
    if demoted {
        let event = audit_event(
            actor,
            "notification_rule_demoted",
            "pulse_only",
            json!({ "rule_id": rule_id, "dismissals": FATIGUE_DISMISSALS }),
        );
        state.store.append_audit_event(&event).await?;
    }
    Ok(())
}

/// What `GET /pulse` adds for notifications: the insights to list (without those of rules turned
/// `off`), each with its `notify_at`, and the rules the fatigue guard demoted (for Pulse's undo).
pub(crate) async fn pulse_view(
    state: &AppState,
    insights: Vec<ProactiveInsight>,
    now: DateTime<Utc>,
) -> StoreResult<(Vec<Value>, Vec<Value>)> {
    let prefs = load_prefs_for(state).await?;
    let history = state
        .store
        .list_insights(&InsightFilter {
            since: Some(now - PLAN_HISTORY),
            limit: Some(PLAN_HISTORY_LIMIT),
            ..InsightFilter::default()
        })
        .await?;
    let listed: Vec<ProactiveInsight> = insights
        .into_iter()
        .filter(|insight| {
            prefs.rule_mode(rule_id_of_fingerprint(&insight.fingerprint))
                != core_heartbeat::RuleMode::Off
        })
        .collect();

    let mut candidates: HashMap<Uuid, NotifyCandidate<'_>> = HashMap::new();
    for insight in history.iter().chain(listed.iter()) {
        candidates.entry(insight.id).or_insert(NotifyCandidate {
            id: insight.id,
            rule_id: rule_id_of_fingerprint(&insight.fingerprint),
            severity: insight.severity,
            created_at: insight.created_at,
        });
    }
    let candidates: Vec<NotifyCandidate<'_>> = candidates.into_values().collect();
    let plan = schedule_notifications(&prefs, &candidates, &Local);

    let mut out = Vec::with_capacity(listed.len());
    for insight in &listed {
        let planned = plan.get(&insight.id).copied().flatten();
        // Back from a snooze: not before the snooze ended, and not into quiet hours.
        let notify_at = planned.map(|at| match insight.snoozed_until {
            Some(until) if until > at => {
                defer_past_quiet(&prefs, until, insight.severity, &Local)
            }
            _ => at,
        });
        let mut value = serde_json::to_value(insight).map_err(core_store::StoreError::from)?;
        if let Value::Object(map) = &mut value {
            map.insert("notify_at".to_owned(), json!(notify_at));
        }
        out.push(value);
    }

    let rules = registered_rules(state);
    let demoted = prefs
        .fatigue
        .iter()
        .filter_map(|(id, fatigue)| {
            let at = fatigue.demoted_at?;
            // Only while the demotion is what is in force (no explicit override on top).
            (!prefs.rule_overrides.contains_key(id)).then(|| {
                json!({
                    "rule_id": id,
                    "name": rule_name(&rules, id).unwrap_or(id),
                    "demoted_at": at,
                })
            })
        })
        .collect();
    Ok((out, demoted))
}

#[cfg(test)]
#[path = "notifications_tests.rs"]
mod tests;
