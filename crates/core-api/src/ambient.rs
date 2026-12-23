//! Issue #55 (`ADR-033`): the local-only ambient context of a chat turn, and the salient entity
//! carry of Layer B.
//!
//! - [`local_ambient`] builds the `<situational_awareness>` "LifeMap" (how many events are left
//!   today and when the next start, open and overdue task counts, lights on) and the
//!   `<recent_continuity>` digests of the user's other threads of the last 48 h, from local SQLite
//!   and in-RAM state only: zero network calls. It is wrapped in a `TaintedContext` forced local
//!   and handed to the router, which renders it only into a prompt of a turn already decided to
//!   run locally (`core_router::LocalAmbient`).
//!
//!   Issue #58: the tasks line names up to three open tasks, so a small local model asked "what's
//!   on my plate?" does not invent titles to match a bare count. Only `TrustedUser` tasks are
//!   named (the user's own words); an imported task is counted, never quoted.
//!
//!   Issue #57: the LifeMap never carries an outside party's words (an invite title is written by
//!   whoever sent the invite), and a turn that offers tools gets no `UntrustedExternal` part at
//!   all. Ambient context is background the user did not ask for: it must never turn the user's
//!   own "make it cozy in the office" into an untrusted turn whose `LowRiskLocal` tool calls wait
//!   for approval. Records retrieved *for* the turn (Layer B, cards) keep their trust as before.
//! - [`carried_tokens`] gives a follow-up that leans on the turn before ("how much did I spend
//!   there in October?") the salient words of the previous 1–2 user messages it may see, so Layer
//!   B finds "Costco".

use std::collections::BTreeSet;

use chrono::{DateTime, Local, Utc};
use core_connectors::HueSnapshot;
use core_heartbeat::{thread_digest_thread, THREAD_DISTILL_REF_PREFIX};
use core_router::{history_turns, project_cloud_history, LocalAmbient};
use core_store::{MemoryFilter, MemoryStore, ThreadStore};
use core_types::{
    back_reference, BackReference, ChatMessage, ChatRole, DomainTag, PrivacyPolicy, TaintedContext,
    TrustTaint, MAX_CALENDAR_EVENTS,
};
use uuid::Uuid;

use crate::{error::ApiError, AppState};

/// Start times of today's next events shown in the LifeMap.
const MAX_LIFEMAP_EVENTS: usize = 2;
/// Room names listed with the lights-on count.
const MAX_LIFEMAP_ROOMS: usize = 3;
/// Open task titles named in the LifeMap, and how long each may be (characters).
const MAX_LIFEMAP_TASK_TITLES: usize = 3;
const MAX_LIFEMAP_TASK_TITLE_CHARS: usize = 40;
/// Digests of other threads in `<recent_continuity>`, and how far back they are taken from.
const MAX_CONTINUITY_DIGESTS: usize = 3;
const CONTINUITY_WINDOW_HOURS: i64 = 48;
/// Digest rows read to choose them (the current thread's and deleted threads' are skipped).
const CONTINUITY_SCAN: usize = 12;
/// Messages read back for the salient carry, and how many earlier user messages it uses.
const CARRY_LOOKBACK_MESSAGES: usize = 12;
const CARRY_USER_TURNS: usize = 2;
/// Most words carried into one turn's Layer B query.
pub(crate) const MAX_CARRIED_TOKENS: usize = 6;

/// What a LifeMap or continuity line is about, and how far it may be trusted.
struct Tainted<T> {
    value: T,
    domains: BTreeSet<DomainTag>,
    trust: TrustTaint,
}

/// The turn's local-only ambient context, or `None` when there is nothing personal to show. Never
/// fails a turn: an unreadable source is left out.
///
/// Issue #57: when the turn `offers_tools`, every `UntrustedExternal` part (another thread's
/// digest of an email, a task count over imported tasks) is left out, so the context it gets is
/// `TrustedUser` and cannot make the gate ask before a `LowRiskLocal` call the user asked for.
/// Leaving context out never widens what a turn may do; a turn without tools keeps every part and
/// its trust as before.
pub(crate) async fn local_ambient(
    state: &AppState,
    thread_id: Uuid,
    now: DateTime<Utc>,
    offers_tools: bool,
) -> Option<TaintedContext<LocalAmbient>> {
    let mut status_parts: Vec<Tainted<String>> = Vec::new();
    let mut task_parts: Vec<Tainted<String>> = Vec::new();
    match next_events_line(state, now).await {
        Ok(line) => status_parts.extend(line),
        Err(_) => tracing::warn!("lifemap: calendar could not be read"),
    }
    match tasks_line(state, now, offers_tools).await {
        Ok(line) => task_parts.extend(line),
        Err(_) => tracing::warn!("lifemap: tasks could not be read"),
    }
    let snapshots: Vec<HueSnapshot> = state.hue.bridges().into_iter().map(|b| b.snapshot).collect();
    status_parts.extend(lights_line(&snapshots));
    let mut continuity = match recent_continuity(state, thread_id, now).await {
        Ok(items) => items,
        Err(_) => {
            tracing::warn!("lifemap: thread digests could not be read");
            Vec::new()
        }
    };
    if offers_tools {
        status_parts.retain(|part| !part.trust.is_untrusted());
        task_parts.retain(|part| !part.trust.is_untrusted());
        continuity.retain(|item| !item.tainted.trust.is_untrusted());
    }
    if status_parts.is_empty() && task_parts.is_empty() && continuity.is_empty() {
        return None;
    }
    let mut domains = BTreeSet::new();
    let mut status_domains = BTreeSet::new();
    let mut content_domains = BTreeSet::new();
    let mut trust = TrustTaint::TrustedUser;
    for part in &status_parts {
        domains.extend(part.domains.iter().copied());
        status_domains.extend(part.domains.iter().copied());
        trust = trust.combine(part.trust);
    }
    for part in &task_parts {
        domains.extend(part.domains.iter().copied());
        content_domains.extend(part.domains.iter().copied());
        trust = trust.combine(part.trust);
    }
    let mut has_pinned_continuity = false;
    for item in &continuity {
        domains.extend(item.tainted.domains.iter().copied());
        content_domains.extend(item.tainted.domains.iter().copied());
        trust = trust.combine(item.tainted.trust);
        has_pinned_continuity |= item.from_pinned_or_locked;
    }
    let status_only_domains = status_domains.difference(&content_domains).copied().collect();
    // Preserve the canonical LifeMap order: Calendar, Tasks, Lights.
    let mut parts: Vec<Tainted<String>> = Vec::with_capacity(status_parts.len() + task_parts.len());
    let mut status_iter = status_parts.into_iter();
    if let Some(first) = status_iter.next() {
        if first.domains.contains(&DomainTag::Calendar) {
            parts.push(first);
            parts.extend(task_parts);
            parts.extend(status_iter);
        } else {
            parts.extend(task_parts);
            parts.push(first);
            parts.extend(status_iter);
        }
    } else {
        parts.extend(task_parts);
    }
    // The wall-clock line is only worth its tokens next to something personal.
    let mut situational = Vec::new();
    if !parts.is_empty() {
        situational.push(format!(
            "Now: {}",
            now.with_timezone(&Local).format("%a %Y-%m-%d %H:%M (UTC%:z)")
        ));
    }
    situational.extend(parts.into_iter().map(|p| p.value));
    let ambient = LocalAmbient {
        situational,
        continuity: continuity.into_iter().map(|c| c.tainted.value).collect(),
        status_only_domains,
        has_pinned_continuity,
    };
    Some(
        TaintedContext::new_multi(ambient, domains, trust)
            .with_thread_id(thread_id)
            .force_local(),
    )
}

/// `Calendar: 2 events today (next at 10:00 AM, 2:00 PM)`, from the stored calendar captures:
/// how many events are not over yet today (at most `MAX_CALENDAR_EVENTS`, the calendar card's
/// bound) and when the next [`MAX_LIFEMAP_EVENTS`] start.
///
/// Issue #57: only a count and start times this code formats itself, never an event's title,
/// location or any other text of the capture (an invite's words are its sender's). The line
/// therefore carries `TrustedUser` whatever the captures' trust, and stays `calendar` (forced local
/// with the rest of the ambient context). The calendar card still shows the full events when the
/// user asks about the calendar.
async fn next_events_line(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<Option<Tainted<String>>, ApiError> {
    let (events, _captures_trust) =
        crate::cards::upcoming_events_today(&state.store, now, MAX_CALENDAR_EVENTS).await?;
    Ok(calendar_summary(&events).map(|value| Tainted {
        value,
        domains: BTreeSet::from([DomainTag::Calendar]),
        trust: TrustTaint::TrustedUser,
    }))
}

/// The structured LifeMap calendar line of today's remaining `events` (soonest first), or `None`
/// without any. Reads nothing but `all_day` and `start_utc`.
fn calendar_summary(events: &[core_types::CalendarCardItem]) -> Option<String> {
    if events.is_empty() {
        return None;
    }
    let times: Vec<String> = events
        .iter()
        .take(MAX_LIFEMAP_EVENTS)
        .map(|event| match (event.all_day, event.start_utc) {
            (false, Some(start)) => start.with_timezone(&Local).format("%-I:%M %p").to_string(),
            _ => "all day".to_owned(),
        })
        .collect();
    let count = events.len();
    let noun = if count == 1 { "event" } else { "events" };
    let next = if events.iter().take(MAX_LIFEMAP_EVENTS).all(|e| !e.all_day && e.start_utc.is_some()) {
        "next at"
    } else {
        "next:"
    };
    Some(format!("Calendar: {count} {noun} today ({next} {})", times.join(", ")))
}

/// `Tasks: 3 open (0 overdue): Pick up dry cleaning; Submit quarterly tax estimate; Buy coffee
/// beans`, over the open tasks of every domain (Issue #58). Every counted task's domain and trust
/// count for the line.
///
/// A turn that offers tools (`trusted_only`) counts only `TrustedUser` tasks, so the line stays
/// `TrustedUser` and is kept (Issue #57 leaves out every untrusted part of such a turn); any other
/// turn counts every task and takes their least trust, as before.
async fn tasks_line(
    state: &AppState,
    now: DateTime<Utc>,
    trusted_only: bool,
) -> Result<Option<Tainted<String>>, ApiError> {
    let mut open = crate::cards::open_tasks(&state.store).await?;
    if trusted_only {
        open.retain(|t| t.trust == TrustTaint::TrustedUser);
    }
    Ok(tasks_summary(open, now))
}

/// The LifeMap tasks line of the `open` tasks, or `None` without any. Names at most
/// [`MAX_LIFEMAP_TASK_TITLES`] of them, in the `tasks` card's order, and only `TrustedUser` ones:
/// the title of an `UntrustedExternal` task (an imported row, a task a tool wrote from an email)
/// is someone else's words and is never quoted, only counted in `(+N more)`. Each title is put on
/// one line, cut to [`MAX_LIFEMAP_TASK_TITLE_CHARS`] and escaped (`sanitize_context_data`), so it
/// cannot close the `<situational_awareness>` block.
fn tasks_summary(mut open: Vec<core_types::TaskItem>, now: DateTime<Utc>) -> Option<Tainted<String>> {
    if open.is_empty() {
        return None;
    }
    open.sort_by(|a, b| crate::cards::open_task_order(a, b, now));
    let overdue = open.iter().filter(|t| t.due_at.is_some_and(|due| due < now)).count();
    let named: Vec<String> = open
        .iter()
        .filter(|t| t.trust == TrustTaint::TrustedUser)
        .map(|t| lifemap_title(&t.title))
        .filter(|t| !t.is_empty())
        .take(MAX_LIFEMAP_TASK_TITLES)
        .collect();
    let mut value = format!("Tasks: {} open ({overdue} overdue)", open.len());
    if !named.is_empty() {
        value.push_str(": ");
        value.push_str(&named.join("; "));
        let more = open.len() - named.len();
        if more > 0 {
            value.push_str(&format!(" (+{more} more)"));
        }
    }
    Some(Tainted {
        value,
        domains: open.iter().map(|t| t.domain).collect(),
        trust: open.iter().fold(TrustTaint::TrustedUser, |acc, t| acc.combine(t.trust)),
    })
}

/// A task title as the LifeMap shows it: one line, `;` (the list separator) replaced, at most
/// [`MAX_LIFEMAP_TASK_TITLE_CHARS`] characters (cut ones end in `…`), angle brackets escaped.
fn lifemap_title(title: &str) -> String {
    let flat = title.replace(';', ",").split_whitespace().collect::<Vec<_>>().join(" ");
    let clipped = if flat.chars().count() > MAX_LIFEMAP_TASK_TITLE_CHARS {
        let cut: String = flat.chars().take(MAX_LIFEMAP_TASK_TITLE_CHARS - 1).collect();
        format!("{}…", cut.trim_end())
    } else {
        flat
    };
    core_router::sanitize_context_data(&clipped)
}

/// `Lights on: 3 (Office, Kitchen)`, from the bridges' in-RAM snapshots. `None` without a bridge.
fn lights_line(snapshots: &[HueSnapshot]) -> Option<Tainted<String>> {
    if snapshots.is_empty() {
        return None;
    }
    let mut on = 0;
    let mut rooms: BTreeSet<String> = BTreeSet::new();
    for snapshot in snapshots {
        for light in snapshot.lights.values().filter(|l| l.on && !l.is_plug()) {
            on += 1;
            let Some(owner) = light.owner.as_deref() else { continue };
            rooms.extend(
                snapshot
                    .rooms
                    .values()
                    .filter(|room| room.children.iter().any(|c| c.rid == owner))
                    .map(|room| room.name.clone()),
            );
        }
    }
    let rooms: Vec<String> = rooms.into_iter().take(MAX_LIFEMAP_ROOMS).collect();
    let value = if rooms.is_empty() {
        format!("Lights on: {on}")
    } else {
        format!("Lights on: {on} ({})", rooms.join(", "))
    };
    Some(Tainted {
        value,
        domains: BTreeSet::from([DomainTag::SmartHome]),
        trust: TrustTaint::TrustedUser,
    })
}

struct ContinuityItem {
    tainted: Tainted<String>,
    from_pinned_or_locked: bool,
}

/// Up to [`MAX_CONTINUITY_DIGESTS`] digests of the user's other threads, newest first, distilled in
/// the last [`CONTINUITY_WINDOW_HOURS`]: never the current thread's (its turns are in Zone 2), and
/// never one whose thread is gone. Each keeps its own stored domain and trust.
async fn recent_continuity(
    state: &AppState,
    thread_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Vec<ContinuityItem>, ApiError> {
    let filter = MemoryFilter {
        source_ref_prefix: Some(THREAD_DISTILL_REF_PREFIX.to_owned()),
        since: Some(now - chrono::Duration::hours(CONTINUITY_WINDOW_HOURS)),
        limit: Some(CONTINUITY_SCAN),
        ..MemoryFilter::default()
    };
    let mut out = Vec::new();
    for digest in state.store.list_memories(&filter).await? {
        if out.len() == MAX_CONTINUITY_DIGESTS {
            break;
        }
        let Some(source) = thread_digest_thread(&digest) else { continue };
        if source == thread_id {
            continue;
        }
        let Some(source_thread) = state.store.get_thread(source).await? else {
            continue;
        };
        let mut source_messages = state.store.list_messages(source, None).await?;
        core_router::relabel_instant_turns(&mut source_messages);
        let from_pinned_or_locked = source_thread.locked_local
            || digest
                .source_refs
                .iter()
                .any(|r| r == core_heartbeat::THREAD_DISTILL_PINNED_REF)
            || source_messages.iter().any(|m| m.pinned_local);
        let title = digest
            .title
            .strip_prefix("Thread digest: ")
            .unwrap_or(&digest.title);
        let body = digest
            .content
            .lines()
            .map(|l| l.trim_start_matches("- ").trim())
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("; ");
        out.push(ContinuityItem {
            tainted: Tainted {
                value: format!(
                    "[{title} · {}] {body}",
                    digest.updated_at.with_timezone(&Local).format("%a %H:%M")
                ),
                domains: BTreeSet::from([digest.domain]),
                trust: digest.trust,
            },
            from_pinned_or_locked,
        });
    }
    Ok(out)
}

/// Layer B's salient entity carry (Issue #55): when `message` leans on the turn before
/// ([`back_reference`]), the retrieval words of the previous [`CARRY_USER_TURNS`] user messages of
/// its thread that are not already in `own`, at most [`MAX_CARRIED_TOKENS`], newest message first.
///
/// Only from messages this turn may see. Unless the caller knows the turn stays on this device
/// (`may_read_local`), that is the clean-room projection (`project_cloud_history`, no consent):
/// not one word of a pinned, unclassified, `LocalOnly` or `AskBeforeCloud` turn goes into the
/// query of a turn that may reach the cloud, so a record matched by such a word can never ride a
/// cloud prompt.
pub(crate) async fn carried_tokens(
    state: &AppState,
    thread_id: Uuid,
    message: &str,
    own: &[String],
    may_read_local: bool,
    policy: &PrivacyPolicy,
) -> Result<Vec<String>, ApiError> {
    if back_reference(message) == BackReference::None {
        return Ok(Vec::new());
    }
    let history = state
        .store
        .list_messages(thread_id, Some(CARRY_LOOKBACK_MESSAGES))
        .await?;
    let visible: Vec<ChatMessage> = if may_read_local {
        history
    } else {
        project_cloud_history(&history, policy, None, thread_id, Utc::now()).messages
    };
    Ok(carry_from(&visible, own))
}

/// The carried words of `visible` (chronological, already limited to what the turn may see).
fn carry_from(visible: &[ChatMessage], own: &[String]) -> Vec<String> {
    let mut carried: Vec<String> = Vec::new();
    for msg in history_turns(visible)
        .into_iter()
        .rev()
        .filter_map(|turn| turn.iter().find(|m| m.role == ChatRole::User))
        .take(CARRY_USER_TURNS)
    {
        for token in crate::cards::retrieval_tokens(&msg.content) {
            if carried.len() == MAX_CARRIED_TOKENS {
                return carried;
            }
            let known = own.iter().chain(&carried).any(|t| core_store::salient::same_word(t, &token));
            if !known {
                carried.push(token);
            }
        }
    }
    carried
}

#[cfg(test)]
#[path = "ambient_tests.rs"]
mod tests;
