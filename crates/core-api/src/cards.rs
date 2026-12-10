//! Deterministic structured domain cards for a chat turn (`card.v1`, Issue #17a).
//!
//! When a turn with `use_memory` (and no explicit `public` choice) is about `finance`, `email`,
//! `calendar`, `tasks`, `health`, `smart_home` or `media` (its own domains: the user's explicit
//! choice or Layer A; Issue #57: never only a short follow-up's carried topic), up to
//! [`MAX_TURN_CARDS`] cards are built here straight from the store. Issue #52: a retrieved record (Layer B) never chooses a card; it only
//! taints the turn, through `RouteRequest::retrieved_memories`. No model is involved: the
//! figures shown are the stored ones. Each card carries its own `(domain, trust)`; the router merges
//! them into the turn's taint before any privacy decision (`RouteRequest::verified_cards`).
//!
//! Retrieval blind spots fixed here (compared with Layer B):
//! - email, calendar and workout captures are read newest first and whether or not the
//!   consolidator has seen them (`consolidated = 1` rows are still the user's latest mail);
//! - generic intent words ("latest", "email", "schedule", "today", "open", "tasks", ...) are not
//!   used as a filter, so "whats my latest email?" lists the latest emails instead of searching
//!   for the word "latest".
//!
//! Only records stored under the card's own domain are shown, so a card can never carry data of
//! a domain it does not declare.
//!
//! Issue #25b: the `smart_home` card is not read from the store but from the live state (in RAM)
//! of the paired Hue bridges: rooms and zones, how many lights are on, and their brightness.
//!
//! Issue #26b: the `media` card reads Spotify's live player and Connect devices (bounded by
//! [`PLAYER_READ_TIMEOUT`]) and the plays the history poller stored. Plain text only: no image or
//! other URL is ever put into it.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Datelike, Duration, Local, NaiveDate, TimeZone, Utc};
use core_connectors::oauth::{google_of_vault_key, GoogleScope, GoogleTokenStatus, GoogleVaultPart};
use core_connectors::spotify_oauth::SpotifyTokenStatus;
use core_connectors::{google_photos_source, parse_simplefin_balance_memory, GoogleService};
use core_store::salient::{min_overlap, overlap, tokenize};
use core_store::{
    salient_tokens, CalendarEventFilter, CalendarEventStore, EmailFilter, EmailStore,
    HealthMetricFilter, LedgerFilter, LedgerStore, MemoryFilter, MemoryStore, RawCaptureFilter,
    RawCaptureStore, SecretVaultStore, SqliteStore, SyncCursorStore, TaskFilter, TaskStore,
    TimeSeriesStore, VaultPhotoFilter, VaultPhotoStore,
};
use core_types::{
    AccountBalanceItem, CalendarCardItem, CalendarEventRecord, DomainSyncState, DomainTag,
    EmailCardItem, EmailRecord, HealthMetricItem, HydratedCard, MediaDeviceItem, MediaTrackItem,
    RawCapture, ResponseCard, SmartHomeLightItem, SmartHomeRoomItem, TaskCardItem, TaskStatus,
    TransactionItem, TrustTaint, VaultPhotoCardItem, WorkoutCardItem, CARD_DOMAINS,
    MAX_CALENDAR_EVENTS, MAX_EMAIL_MESSAGES, MAX_EMAIL_SNIPPET_CHARS, MAX_FINANCE_BALANCES,
    MAX_FINANCE_TRANSACTIONS, MAX_HEALTH_METRICS, MAX_MEDIA_DEVICES, MAX_MEDIA_RECENT,
    MAX_SMARTHOME_ROOMS, MAX_SMARTHOME_ROOM_LIGHTS, MAX_TASK_ITEMS, MAX_TURN_CARDS,
    MAX_VAULT_PHOTOS,
};
use serde_json::Value;

use crate::{
    connectors::ConnectorSupervisor,
    error::ApiError,
    hue::{BridgeView, HueManager},
    spotify_player::{primary_slug, PLAYER_READ_TIMEOUT},
    AppState, GoogleOAuth, SpotifyOAuth,
};

/// Generic words that say which kind of record is wanted, not which record. They are dropped
/// before deciding between a filtered and a broad (latest records) query.
const INTENT_WORDS: &[&str] = &[
    "afternoon", "agenda", "anything", "calendar", "day", "days", "due", "email", "emails",
    "evening", "event", "events", "inbox", "latest", "mail", "mails", "meeting", "meetings",
    "message", "messages", "month", "months", "morning", "my", "newest", "open", "overdue",
    "past", "recent", "rest", "schedule", "show", "task", "tasks", "today", "todo", "todos",
    "tomorrow", "tonight", "upcoming", "week", "weekend", "weeks", "whats", "year", "years",
    "yesterday",
];

/// Maximum emails read from `emails` for one card (filtered queries scan more and keep matches).
const EMAIL_SCAN_LIMIT: usize = 200;
/// Health captures read to find the latest workout.
const WORKOUT_SCAN_LIMIT: usize = 100;
/// Tasks and balance memories read for one card.
const TASK_SCAN_LIMIT: usize = 500;
const BALANCE_SCAN_LIMIT: usize = 200;

/// The connectors and accounts behind a domain, for its [`DomainSyncState`].
#[derive(Default, Clone)]
pub struct SyncFacts {
    /// Slugs of the running connectors of the domain.
    pub running: Vec<String>,
    /// Last sync time of each slug that has a cursor.
    pub synced: BTreeMap<String, DateTime<Utc>>,
    /// A Google account whose grant covers the domain and needs reconnecting.
    pub reauth: Option<String>,
    /// The domain is fed by a source from `config.toml` (not tracked by slug).
    pub configured: bool,
}

/// The sync state of a domain: reconnect first, then synced, then waiting for a first sync; a
/// domain with records but no connector is a local store.
#[must_use]
pub fn resolve_sync_state(facts: &SyncFacts, has_records: bool) -> DomainSyncState {
    if let Some(source_label) = &facts.reauth {
        return DomainSyncState::ReauthRequired {
            source_label: source_label.clone(),
        };
    }
    let last = facts
        .running
        .iter()
        .filter_map(|slug| facts.synced.get(slug))
        .max()
        .copied();
    if let Some(last_synced_at) = last {
        return DomainSyncState::Synced {
            sources: facts.running.clone(),
            last_synced_at,
        };
    }
    if !facts.running.is_empty() {
        return DomainSyncState::PendingFirstSync {
            sources: facts.running.clone(),
        };
    }
    if has_records {
        DomainSyncState::LocalOnlyStore
    } else if facts.configured {
        DomainSyncState::PendingFirstSync {
            sources: Vec::new(),
        }
    } else {
        DomainSyncState::NotConnected
    }
}

/// Issue #37: action verbs that say what to do, never what to look for. They are not used to
/// match stored records, so "play it" never pulls up a "Google Play" email and "turn them off"
/// never a message that mentions a turn.
pub const GENERIC_ACTION_WORDS: &[&str] = &[
    "check", "next", "open", "pause", "play", "playing", "show", "skip", "start", "stop", "turn",
];

/// The salient words of `message` that may match stored records (Layer B): without the
/// [`GENERIC_ACTION_WORDS`].
#[must_use]
pub fn retrieval_tokens(message: &str) -> Vec<String> {
    salient_tokens(message)
        .into_iter()
        .filter(|tok| !GENERIC_ACTION_WORDS.contains(&tok.as_str()))
        .collect()
}

/// The salient words of `message` without the generic [`INTENT_WORDS`] and
/// [`GENERIC_ACTION_WORDS`]. Empty: a broad question.
#[must_use]
pub fn filter_tokens(message: &str) -> Vec<String> {
    retrieval_tokens(message)
        .into_iter()
        .filter(|tok| !INTENT_WORDS.contains(&tok.as_str()))
        .collect()
}

/// The card domains of a turn, in [`CARD_DOMAINS`] order, at most [`MAX_TURN_CARDS`]: only the
/// turn's own `domains` (the user's explicit choice or Layer A; Issue #57: the chat caller never
/// passes a topic a short follow-up only carries).
///
/// Issue #52: retrieved records (Layer B) never promote a card. Their matches are single salient
/// words over free text (a memory, a capture, a merchant name: "best" matches "BEST BUY"), so "what
/// skills are you best at?" hydrated a whole `email` card from one incidental email memory and
/// the model summarized shopping promotions. A retrieved record still taints the turn: it travels
/// in `RouteRequest::retrieved_memories` with its own domain and trust, which the router merges
/// before any cloud decision. It just does not decide what the turn is *about*. ("Costco totals?"
/// therefore stays `finance` and local through the ledger row it retrieves, and is answered from
/// that row, but shows no `finance` card; "how much did I spend at Costco?" names `finance`.)
#[cfg(test)]
#[must_use]
pub fn card_domains(domains: &BTreeSet<DomainTag>) -> Vec<DomainTag> {
    let mut out: Vec<DomainTag> = CARD_DOMAINS
        .into_iter()
        .filter(|d| domains.contains(d))
        .collect();
    out.truncate(MAX_TURN_CARDS);
    out
}

/// Normalized lowercase words of a message for surgical card-suppression intent checks.
fn intent_words(message: &str) -> Vec<String> {
    let normalized = message.replace(['\u{2019}', '\u{2018}'], "'");
    normalized
        .split(|c: char| !(c.is_alphanumeric() || c == '\''))
        .map(|w| w.trim_matches('\'').to_lowercase())
        .filter(|w| !w.is_empty())
        .collect()
}

/// Strips optional leading polite / modal prefixes (`please`, `can you`, `could you`, `would you`,
/// `will you`, `help me`, `i want to`, `i need to`, `i'd like to`, `let's`).
fn strip_polite_prefix(mut words: &[String]) -> &[String] {
    loop {
        if words.first().map(String::as_str) == Some("please") {
            words = &words[1..];
        } else if words.len() >= 2
            && matches!(
                (words[0].as_str(), words[1].as_str()),
                ("can", "you")
                    | ("could", "you")
                    | ("would", "you")
                    | ("will", "you")
                    | ("help", "me")
                    | ("let's", _)
                    | ("lets", _)
            )
        {
            words = if matches!(words[0].as_str(), "let's" | "lets") {
                &words[1..]
            } else {
                &words[2..]
            };
        } else if words.len() >= 3
            && matches!(
                (words[0].as_str(), words[1].as_str(), words[2].as_str()),
                ("i", "want", "to")
                    | ("i", "need", "to")
                    | ("i'd", "like", "to")
                    | ("id", "like", "to")
                    | ("i", "would", "like")
            )
        {
            words = &words[3..];
            if words.first().map(String::as_str) == Some("to") {
                words = &words[1..];
            }
        } else {
            break;
        }
    }
    words
}

/// Explicit cues that the user wants to read/search/check their inbox (overrides write suppression).
const EMAIL_READ_CUES: &[&str] = &[
    "check", "show", "read", "list", "find", "search", "latest", "recent", "unread", "summarize",
    "summary", "recap", "digest", "inbox",
];

/// Issue #115a (`ADR-063`): whether `message` is a compose/send/draft/reply email write intent
/// that should NOT hydrate an inbox-reading `EMAIL` card.
///
/// Surgical & fail-closed on privacy: only suppresses the card, NEVER suppresses `DomainTag::Email`
/// classification or privacy taint. Returns `false` when the user also explicitly asks to
/// read/check/show/search their emails, or asks a past-tense question ("did Sam send me an email?").
#[must_use]
pub(crate) fn is_email_write_intent(message: &str) -> bool {
    let words = intent_words(message);
    if words.is_empty() {
        return false;
    }
    if words.iter().any(|w| EMAIL_READ_CUES.contains(&w.as_str())) {
        return false;
    }
    // Past-tense / received-mail questions ("did Sam send me an email?", "has Alice sent...")
    if matches!(
        words.first().map(String::as_str),
        Some("did" | "has" | "have" | "who" | "when" | "where" | "what" | "whats" | "what's" | "any" | "are" | "is")
    ) {
        return false;
    }
    let trimmed = strip_polite_prefix(&words);
    if trimmed.is_empty() {
        return false;
    }
    // `"email"` is only an imperative compose verb when followed by a recipient/target, NOT a
    // noun-phrase read query like `"email from Sam"` or `"email about the flight"` (SF5).
    let starts_write_verb = match trimmed[0].as_str() {
        "send" | "draft" | "compose" | "write" | "reply" | "respond" | "forward" => true,
        "email" => trimmed.get(1).is_some_and(|next| {
            !matches!(
                next.as_str(),
                "from" | "about" | "by" | "regarding" | "with" | "on" | "received" | "sent"
            )
        }),
        _ => false,
    };
    if starts_write_verb {
        return true;
    }
    // Embedded compose/send phrases ("draft an email", "send an email", "write an email", "reply to")
    let has_pair = |a: &str, b: &str| words.windows(2).any(|w| w[0] == a && w[1] == b);
    let has_triple = |a: &str, b: &str, c: &str| {
        words.windows(3).any(|w| w[0] == a && w[1] == b && w[2] == c)
    };
    has_triple("send", "an", "email")
        || has_triple("draft", "an", "email")
        || has_triple("write", "an", "email")
        || has_triple("compose", "an", "email")
        || has_pair("send", "email")
        || has_pair("draft", "email")
        || has_pair("write", "email")
        || has_pair("compose", "email")
        || has_triple("draft", "a", "reply")
        || has_pair("reply", "to")
}

/// Issue #115b review (B4): whether `message` asks to send, draft, compose, or reply to an email,
/// for offering `email__send` / `email__reply` on scope-granted local turns.
///
/// Unlike [`is_email_write_intent`] (which yields to `EMAIL_READ_CUES` so combined prompts like
/// `"reply to Sam's latest email"` still hydrate the inbox card), this still matches explicit
/// compose/reply imperatives when words like `"latest"`, `"recent"`, `"unread"`, or `"inbox"`
/// describe which email to reply to.
#[must_use]
pub(crate) fn asks_for_email_write(message: &str) -> bool {
    let words = intent_words(message);
    if words.is_empty() {
        return false;
    }
    if matches!(
        words.first().map(String::as_str),
        Some(
            "did" | "has" | "have" | "do" | "does" | "who" | "when" | "where" | "what"
                | "whats" | "what's" | "any" | "are" | "is"
        )
    ) {
        return false;
    }
    let trimmed = strip_polite_prefix(&words);
    if trimmed.is_empty() {
        return false;
    }
    let starts_write_verb = match trimmed[0].as_str() {
        "send" | "draft" | "compose" | "write" | "reply" | "respond" | "forward" => true,
        "email" => trimmed.get(1).is_some_and(|next| {
            !matches!(
                next.as_str(),
                "from" | "about" | "by" | "regarding" | "with" | "on" | "received" | "sent"
            )
        }),
        _ => false,
    };
    if starts_write_verb {
        return true;
    }
    let has_pair = |a: &str, b: &str| words.windows(2).any(|w| w[0] == a && w[1] == b);
    let has_triple = |a: &str, b: &str, c: &str| {
        words.windows(3).any(|w| w[0] == a && w[1] == b && w[2] == c)
    };
    has_triple("send", "an", "email")
        || has_triple("draft", "an", "email")
        || has_triple("write", "an", "email")
        || has_triple("compose", "an", "email")
        || has_pair("send", "email")
        || has_pair("draft", "email")
        || has_pair("write", "email")
        || has_pair("compose", "email")
        || has_triple("draft", "a", "reply")
        || has_pair("reply", "to")
        || has_pair("respond", "to")
}

/// Issue #115a (`ADR-063`): whether `message` is creating/setting a reminder or recurring schedule
/// (e.g. `"Remind me every weekday at 7:30am to check my calendar"`), so unrelated `CALENDAR` /
/// `TASKS` / `EMAIL` read cards are not hydrated on top of the schedule-creation turn.
///
/// Surgical & fail-closed on privacy: only suppresses cards, NEVER suppresses domain classification
/// or privacy taint. Questions like `"Remind me what's on my calendar today?"` or `"What's on my
/// schedule today?"` return `false`.
#[must_use]
pub(crate) fn is_reminder_schedule_creation(message: &str) -> bool {
    let words = intent_words(message);
    if words.is_empty() {
        return false;
    }
    let trimmed = strip_polite_prefix(&words);
    if trimmed.is_empty() {
        return false;
    }
    // "remind me ..." — distinguish setting a reminder from asking a question ("remind me what's on my calendar").
    if trimmed.len() >= 2 && trimmed[0] == "remind" && trimmed[1] == "me" {
        let third = trimmed.get(2).map(String::as_str);
        if matches!(
            third,
            Some("what" | "whats" | "what's" | "who" | "when" | "where" | "which" | "how" | "why" | "if" | "whether" | "about")
        ) {
            return false;
        }
        return crate::schedule_tools::asks_for_schedule(message)
            || matches!(third, Some("to" | "at" | "in" | "every" | "tomorrow" | "tonight" | "on"));
    }
    // "set/create/add/schedule a reminder ..."
    if trimmed.len() >= 3
        && matches!(trimmed[0].as_str(), "set" | "create" | "add" | "schedule" | "make")
        && (trimmed[1] == "reminder"
            || (matches!(trimmed[1].as_str(), "a" | "an" | "up")
                && trimmed.get(2).is_some_and(|w| {
                    matches!(
                        w.as_str(),
                        "reminder" | "schedule" | "timer" | "automation" | "daily" | "weekly" | "nightly" | "hourly" | "recurring"
                    )
                })))
    {
        return true;
    }
    // Starts with recurring cadence ("every weekday at 7:30am ...", "daily at 8am ...")
    if matches!(
        trimmed[0].as_str(),
        "every" | "daily" | "weekly" | "nightly" | "hourly" | "weekdays" | "weekends"
    ) && crate::schedule_tools::asks_for_schedule(message)
    {
        return true;
    }
    false
}

/// Issue #115b (`ADR-064`): whether `message` asks to create, schedule, add, move, or update a
/// calendar event (e.g. `"add dentist tomorrow at 2pm to my calendar"`, `"schedule a meeting with
/// Sam"`, `"reschedule my dentist appointment to 4pm"`).
///
/// Excludes read-only calendar questions (`"what's on my calendar tomorrow?"`) and recurring
/// daemon reminder/schedule creation (`is_reminder_schedule_creation`).
#[must_use]
pub(crate) fn is_calendar_write_intent(message: &str) -> bool {
    if is_reminder_schedule_creation(message) {
        return false;
    }
    let words = intent_words(message);
    if words.is_empty() {
        return false;
    }
    // Past-tense / read-only calendar questions ("what's on my calendar?", "do I have meetings?")
    if matches!(
        words.first().map(String::as_str),
        Some(
            "what" | "whats" | "what's" | "when" | "where" | "who" | "which" | "do" | "does"
                | "did" | "is" | "are" | "have" | "has" | "any" | "show" | "list" | "check"
        )
    ) {
        return false;
    }
    let trimmed = strip_polite_prefix(&words);
    if trimmed.is_empty() {
        return false;
    }
    let mentions_calendar_target = words.iter().any(|w| {
        matches!(
            w.as_str(),
            "calendar"
                | "event"
                | "events"
                | "meeting"
                | "meetings"
                | "appointment"
                | "appointments"
                | "invite"
                | "standup"
                | "call"
                | "dentist"
                | "doctor"
                | "lunch"
                | "dinner"
                | "session"
        )
    });
    let starts_write_verb = matches!(
        trimmed[0].as_str(),
        "add"
            | "create"
            | "schedule"
            | "book"
            | "put"
            | "move"
            | "reschedule"
            | "update"
            | "change"
            | "edit"
            | "rename"
            | "postpone"
            | "shift"
    );
    if starts_write_verb && mentions_calendar_target {
        // Avoid matching explicit task creation ("add a task to call dentist") unless calendar/event is named.
        let explicit_task_only = words.iter().any(|w| matches!(w.as_str(), "task" | "tasks" | "todo"))
            && !words
                .iter()
                .any(|w| matches!(w.as_str(), "calendar" | "event" | "meeting" | "appointment"));
        if !explicit_task_only {
            return true;
        }
    }
    let has_pair = |a: &str, b: &str| words.windows(2).any(|w| w[0] == a && w[1] == b);
    let has_triple = |a: &str, b: &str, c: &str| {
        words.windows(3).any(|w| w[0] == a && w[1] == b && w[2] == c)
    };
    has_triple("to", "my", "calendar")
        || has_triple("on", "my", "calendar")
        || has_triple("add", "to", "calendar")
        || has_triple("create", "an", "event")
        || has_triple("create", "a", "meeting")
        || has_triple("schedule", "a", "meeting")
        || has_triple("book", "a", "meeting")
        || has_pair("create", "event")
        || has_pair("schedule", "meeting")
        || has_pair("update", "event")
        || has_pair("reschedule", "my")
        || has_pair("reschedule", "the")
}

/// Card domains for a turn after surgical write-intent / reminder-creation suppression (Issue #115a).
/// Never alters the turn's privacy taint domains.
#[must_use]
pub fn card_domains_for_message(domains: &BTreeSet<DomainTag>, message: &str) -> Vec<DomainTag> {
    let suppress_email_write = is_email_write_intent(message);
    let suppress_reminder_create = is_reminder_schedule_creation(message);
    let mut out: Vec<DomainTag> = CARD_DOMAINS
        .into_iter()
        .filter(|d| domains.contains(d))
        .filter(|d| match d {
            DomainTag::Email => !suppress_email_write && !suppress_reminder_create,
            DomainTag::Calendar | DomainTag::Tasks => !suppress_reminder_create,
            _ => true,
        })
        .collect();
    out.truncate(MAX_TURN_CARDS);
    out
}

/// What card hydration reads besides the records: which connectors run and which Google accounts
/// need re-authorization. Borrowed from [`AppState`] in a chat turn and from the job runner in a
/// scheduled briefing (Issue #22), which exists before any `AppState` does.
#[derive(Clone, Copy)]
pub struct CardSources<'a> {
    pub store: &'a SqliteStore,
    pub connectors: &'a ConnectorSupervisor,
    pub google: &'a GoogleOAuth,
    /// The paired Hue bridges, for the `smart_home` card (Issue #25b). `None` where they are not
    /// known (a scheduled briefing): no `smart_home` card is built then.
    pub hue: Option<&'a HueManager>,
    /// Spotify, for the `media` card (Issue #26b). `None` where it is not known (a scheduled
    /// briefing): no `media` card is built then.
    pub spotify: Option<&'a SpotifyOAuth>,
}

/// Builds the cards of a turn. Never called for an explicit `public` choice.
pub async fn hydrate_turn_cards(
    state: &AppState,
    message: &str,
    domains: &BTreeSet<DomainTag>,
) -> Result<Vec<HydratedCard>, ApiError> {
    let sources = CardSources {
        store: &state.store,
        connectors: state.connectors(),
        google: &state.google,
        hue: Some(state.hue.as_ref()),
        spotify: Some(state.spotify.as_ref()),
    };
    hydrate_cards(sources, message, domains).await
}

/// [`hydrate_turn_cards`] from its parts. Never called for an explicit `public` choice.
pub async fn hydrate_cards(
    sources: CardSources<'_>,
    message: &str,
    domains: &BTreeSet<DomainTag>,
) -> Result<Vec<HydratedCard>, ApiError> {
    let wanted = card_domains_for_message(domains, message);
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let now = Utc::now();
    // Hoist store-wide sync cursors and Google OAuth summaries once per turn instead of once per
    // card, and only when at least one store-backed card domain is requested.
    let needs_sync_snapshot = wanted.iter().any(|d| {
        !matches!(
            d,
            DomainTag::SmartHome | DomainTag::Media | DomainTag::Vision
        )
    });
    let sync_snapshot = if needs_sync_snapshot {
        Some(load_sync_snapshot(sources).await?)
    } else {
        None
    };

    let futs = wanted.into_iter().map(|domain| {
        let snap = sync_snapshot.as_ref();
        async move {
            if domain == DomainTag::SmartHome {
                return Ok(sources.hue.map(|hue| {
                    let mut card = smart_home_card(&hue.bridges());
                    card.enforce_bounds();
                    card
                }));
            }
            if domain == DomainTag::Media {
                return match sources.spotify {
                    Some(spotify) => {
                        let mut card = media_card(sources, spotify).await?;
                        card.enforce_bounds();
                        Ok(Some(card))
                    }
                    None => Ok(None),
                };
            }
            if domain == DomainTag::Vision {
                return match vault_photos_card(sources, message).await? {
                    Some(mut card) => {
                        card.enforce_bounds();
                        Ok(Some(card))
                    }
                    None => Ok(None),
                };
            }
            let (card, trust) = build_card(sources.store, domain, message, now).await?;
            let facts = snap
                .ok_or_else(|| ApiError::internal("missing sync snapshot for store-backed card"))?
                .facts_for(sources, domain);
            let mut card = HydratedCard {
                domain,
                trust,
                sync: resolve_sync_state(&facts, !card.is_empty()),
                card,
            };
            card.enforce_bounds();
            Ok::<Option<HydratedCard>, ApiError>(Some(card))
        }
    });
    let hydrated: Vec<Option<HydratedCard>> = futures_util::future::try_join_all(futs).await?;
    Ok(hydrated.into_iter().flatten().collect())
}

/// The card of `domain` and the least trust of what it shows.
pub async fn build_card(
    store: &SqliteStore,
    domain: DomainTag,
    message: &str,
    now: DateTime<Utc>,
) -> Result<(ResponseCard, TrustTaint), ApiError> {
    let tokens = filter_tokens(message);
    Ok(match domain {
        DomainTag::Finance => finance_card(store, &tokens).await?,
        DomainTag::Email => email_card(store, &tokens).await?,
        DomainTag::Calendar => calendar_card(store, &tokens, message, now).await?,
        DomainTag::Tasks => tasks_card(store, &tokens, now).await?,
        DomainTag::Health => health_card(store, message).await?,
        other => {
            return Err(ApiError::internal(format!(
                "no card kind for domain {}",
                other.as_str()
            )))
        }
    })
}

struct SyncSnapshot {
    cursors: Vec<(String, DateTime<Utc>)>,
    google_reauth: Vec<(String, Vec<DomainTag>)>,
}

impl SyncSnapshot {
    fn facts_for(&self, sources: CardSources<'_>, domain: DomainTag) -> SyncFacts {
        let running = sources.connectors.sources_for(domain);
        let synced = self
            .cursors
            .iter()
            .filter(|(slug, _)| running.contains(slug))
            .cloned()
            .collect();
        let reauth = self
            .google_reauth
            .iter()
            .find(|(_, domains)| domains.contains(&domain))
            .map(|(slug, _)| slug.clone());
        let configured = sources.connectors.is_base_domain(domain);
        SyncFacts {
            running,
            synced,
            reauth,
            configured,
        }
    }
}

async fn load_sync_snapshot(sources: CardSources<'_>) -> Result<SyncSnapshot, ApiError> {
    let (cursors_res, keys_res) = tokio::join!(
        sources.store.list_sync_cursor_statuses(),
        sources.store.list_secret_keys(),
    );
    let cursors = cursors_res?
        .into_iter()
        .map(|s| (s.source_slug, s.last_synced_at))
        .collect();
    let accounts: BTreeSet<String> = keys_res?
        .iter()
        .filter_map(|key| match google_of_vault_key(key) {
            Some((slug, GoogleVaultPart::Tokens)) => Some(slug.to_owned()),
            _ => None,
        })
        .collect();
    let mut google_reauth = Vec::new();
    for slug in accounts {
        let Ok(Some(summary)) = sources.google.provider.summary(&slug).await else {
            continue;
        };
        if summary.status == GoogleTokenStatus::ReauthRequired {
            let domains = GoogleService::granted(&summary.scopes)
                .into_iter()
                .map(GoogleService::domain)
                .collect();
            google_reauth.push((slug, domains));
        }
    }
    Ok(SyncSnapshot {
        cursors,
        google_reauth,
    })
}

// ---------------------------------------------------------------------------------------------
// Vault photos (Issue #114, ADR-067)
// ---------------------------------------------------------------------------------------------

/// Maximum encrypted photo metadata rows read for one `vault_photos` card.
const VAULT_PHOTOS_SCAN_LIMIT: usize = 200;

/// Generic words for photo queries that ask for imported photos broadly rather than filtering by
/// a specific filename, camera, or date token.
const PHOTO_INTENT_WORDS: &[&str] = &[
    "photo", "photos", "picture", "pictures", "pic", "pics", "image", "images", "imported",
    "import", "google", "vault", "album", "albums", "gallery", "camera", "roll", "library",
    "libraries", "thumbnail", "thumbnails", "saved", "one", "two", "three", "all", "last",
    "first",
];

fn photo_filter_tokens(message: &str) -> Vec<String> {
    filter_tokens(message)
        .into_iter()
        .filter(|tok| {
            !PHOTO_INTENT_WORDS.contains(&tok.as_str())
                && !(tok.len() <= 2 && tok.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect()
}

/// Issue #114 (`ADR-067`): hydrates a `ResponseCard::VaultPhotos` card (`DomainTag::Vision`,
/// `TrustTaint::UntrustedExternal`) from `VaultPhotoStore`.
///
/// Follows the exact `DomainSyncState` pattern of other cards while returning `Ok(None)` when
/// `VaultPhotoStore` is empty AND no Google account has `PhotosPicker` connected (so the `#112`
/// empty-vault Vision guide continues to run without an empty card).
pub(crate) async fn vault_photos_card(
    sources: CardSources<'_>,
    message: &str,
) -> Result<Option<HydratedCard>, ApiError> {
    let rows = sources
        .store
        .list_vault_photos(&VaultPhotoFilter {
            source: None,
            limit: Some(VAULT_PHOTOS_SCAN_LIMIT),
        })
        .await?;

    let accounts: BTreeSet<String> = sources
        .store
        .list_secret_keys()
        .await?
        .iter()
        .filter_map(|key| match google_of_vault_key(key) {
            Some((slug, GoogleVaultPart::Tokens)) => Some(slug.to_owned()),
            _ => None,
        })
        .collect();
    let mut active_sources = Vec::new();
    let mut reauth = None;
    for slug in accounts {
        let Ok(Some(summary)) = sources.google.provider.summary(&slug).await else {
            continue;
        };
        if !summary.scopes.contains(&GoogleScope::PhotosPicker) {
            continue;
        }
        match summary.status {
            GoogleTokenStatus::Active => active_sources.push(google_photos_source(&slug)),
            GoogleTokenStatus::ReauthRequired => {
                if reauth.is_none() {
                    reauth = Some(slug);
                }
            }
        }
    }

    if rows.is_empty() {
        // Issue #114 (SF-3): Google Photos Picker is on-demand with no background poller, so
        // never emit `PendingFirstSync` ("The first sync is still running") when no photos have
        // been picked yet; emit only `ReauthRequired` if an existing grant needs reconnection.
        let Some(source_label) = reauth else {
            return Ok(None);
        };
        return Ok(Some(HydratedCard {
            domain: DomainTag::Vision,
            trust: TrustTaint::UntrustedExternal,
            sync: DomainSyncState::ReauthRequired { source_label },
            card: ResponseCard::VaultPhotos {
                items: Vec::new(),
                total_stored: None,
            },
        }));
    }

    let total_stored = rows.len();
    let max_ingested_at = rows.iter().map(|r| r.ingested_at).max().unwrap_or_else(Utc::now);
    let tokens = photo_filter_tokens(message);
    let selected: Vec<_> = if tokens.is_empty() {
        rows.iter().take(MAX_VAULT_PHOTOS).collect()
    } else {
        let matched: Vec<_> = rows
            .iter()
            .filter(|r| {
                let searchable = format!(
                    "{} {} {}",
                    r.filename,
                    r.taken_at.format("%Y-%m-%d"),
                    r.camera.as_deref().unwrap_or_default()
                );
                matches_tokens(&tokens, &searchable)
            })
            .take(MAX_VAULT_PHOTOS)
            .collect();
        if matched.is_empty() {
            rows.iter().take(MAX_VAULT_PHOTOS).collect()
        } else {
            matched
        }
    };

    let items = selected
        .into_iter()
        .map(|row| VaultPhotoCardItem {
            id: row.id.to_string(),
            filename: row.filename.clone(),
            taken_at: row.taken_at,
            width: row.width,
            height: row.height,
            camera: row.camera.clone(),
            source_label: Some(row.source.clone()),
        })
        .collect();

    let sync = if let Some(source_label) = reauth {
        DomainSyncState::ReauthRequired { source_label }
    } else if !active_sources.is_empty() {
        DomainSyncState::Synced {
            sources: active_sources,
            last_synced_at: max_ingested_at,
        }
    } else {
        DomainSyncState::LocalOnlyStore
    };

    Ok(Some(HydratedCard {
        domain: DomainTag::Vision,
        trust: TrustTaint::UntrustedExternal,
        sync,
        card: ResponseCard::VaultPhotos {
            items,
            total_stored: Some(total_stored),
        },
    }))
}

// ---------------------------------------------------------------------------------------------
// Smart home (Issue #25b)
// ---------------------------------------------------------------------------------------------

/// The `smart_home` card of the running bridges: rooms, then zones, of every bridge in slug
/// order, at most [`MAX_SMARTHOME_ROOMS`]. Smart plugs are not lights and are not counted.
///
/// Its trust is `TrustedUser`: the names are the user's own Hue configuration, read over the LAN
/// from the bridge whose certificate the pairing pinned, and the digest escapes every one. Sync:
/// `not_connected` without a bridge, `synced` once a bridge's state was read, else pending.
#[must_use]
pub(crate) fn smart_home_card(bridges: &[BridgeView]) -> HydratedCard {
    let mut rooms = Vec::new();
    let mut total_on = 0;
    let mut total_lights = 0;
    for view in bridges {
        let snapshot = &view.snapshot;
        let is_light = |light: &&core_connectors::hue::HueLight| !light.is_plug();
        let lights = snapshot.lights.values().filter(is_light);
        total_lights += lights.clone().count();
        total_on += lights.filter(|light| light.on).count();
        for group in snapshot.rooms.values().chain(snapshot.zones.values()) {
            if rooms.len() >= MAX_SMARTHOME_ROOMS {
                break;
            }
            let members: Vec<_> = snapshot
                .lights_in(&group.id)
                .into_iter()
                .filter(is_light)
                .collect();
            let on: Vec<_> = members.iter().filter(|light| light.on).collect();
            let levels: Vec<f64> = on.iter().filter_map(|light| light.brightness).collect();
            let brightness_pct = (!levels.is_empty()).then(|| {
                let mean = levels.iter().sum::<f64>() / levels.len() as f64;
                // Clamped to 1..=100 first, so the cast is exact.
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let pct = mean.round().clamp(1.0, 100.0) as u8;
                pct
            });
            // Issue #32: each light of the room for the tile's drawer, plugs left out.
            let lights = members
                .iter()
                .take(MAX_SMARTHOME_ROOM_LIGHTS)
                .map(|light| SmartHomeLightItem {
                    id: light.id.clone(),
                    name: light.name.clone(),
                    on: light.on,
                    // Clamped to 0..=100 first, so the cast is exact.
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    brightness: light.brightness.map(|b| b.round().clamp(0.0, 100.0) as u8),
                    supports_color: light.supports_color,
                })
                .collect();
            rooms.push(SmartHomeRoomItem {
                name: group.name.clone(),
                on: !on.is_empty(),
                lights_on: on.len(),
                lights_total: members.len(),
                brightness_pct,
                grouped_light_id: group.grouped_light.clone(),
                lights,
            });
        }
    }
    let sync = if bridges.is_empty() {
        DomainSyncState::NotConnected
    } else {
        let sources: Vec<String> = bridges.iter().map(|view| format!("hue:{}", view.slug)).collect();
        match bridges.iter().filter_map(|view| view.snapshot.updated_at).max() {
            Some(last_synced_at) => DomainSyncState::Synced { sources, last_synced_at },
            None => DomainSyncState::PendingFirstSync { sources },
        }
    };
    HydratedCard {
        domain: DomainTag::SmartHome,
        trust: TrustTaint::TrustedUser,
        sync,
        card: ResponseCard::SmartHome {
            rooms,
            total_on,
            total_lights,
        },
    }
}

// ---------------------------------------------------------------------------------------------
// Media (Issue #26b)
// ---------------------------------------------------------------------------------------------

/// Media captures read for the recently played list.
const MEDIA_SCAN_LIMIT: usize = 50;

/// The plays the history poller stored, newest first, at most [`MAX_MEDIA_RECENT`].
async fn recent_plays(store: &SqliteStore) -> Result<Vec<MediaTrackItem>, ApiError> {
    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Media),
            limit: Some(MEDIA_SCAN_LIMIT),
            newest_first: true,
            ..RawCaptureFilter::default()
        })
        .await?;
    Ok(captures
        .iter()
        .filter_map(core_connectors::spotify::play_of_capture)
        .take(MAX_MEDIA_RECENT)
        .map(|play| MediaTrackItem {
            name: play.track_name,
            artists: play.artists,
            album: play.album,
            played_at: Some(play.played_at),
        })
        .collect())
}

/// The `media` card: what plays now on the connected Spotify account and its Connect devices
/// (live, within [`PLAYER_READ_TIMEOUT`]; left out if Spotify does not answer), and the plays
/// stored by the history poller. Its trust is `untrusted_external`: names come from Spotify.
pub(crate) async fn media_card(
    sources: CardSources<'_>,
    spotify: &SpotifyOAuth,
) -> Result<HydratedCard, ApiError> {
    let recent = recent_plays(sources.store).await?;
    let slug = primary_slug(sources.store).await?;
    let status = match &slug {
        Some(slug) => spotify
            .provider
            .summary(slug)
            .await
            .map_err(ApiError::internal)?
            .map(|summary| summary.status),
        None => None,
    };
    let mut card = ResponseCard::Media {
        now_playing: None,
        is_playing: false,
        progress_ms: None,
        duration_ms: None,
        device_name: None,
        volume_percent: None,
        devices: Vec::new(),
        recent,
        premium_required: status == Some(SpotifyTokenStatus::PremiumRequired),
    };
    if let (Some(slug), Some(status)) = (&slug, status) {
        if status != SpotifyTokenStatus::ReauthRequired {
            let read = async { tokio::join!(spotify.api.playback(slug), spotify.api.devices(slug)) };
            if let Ok((playback, devices)) = tokio::time::timeout(PLAYER_READ_TIMEOUT, read).await {
                fill_live(&mut card, playback.ok().flatten(), devices.unwrap_or_default());
            }
        }
    }
    let running = sources.connectors.sources_for(DomainTag::Media);
    let synced = sources
        .store
        .list_sync_cursor_statuses()
        .await?
        .into_iter()
        .filter(|status| running.contains(&status.source_slug))
        .map(|status| (status.source_slug, status.last_synced_at))
        .collect();
    let facts = SyncFacts {
        running,
        synced,
        reauth: slug
            .as_ref()
            .filter(|_| status == Some(SpotifyTokenStatus::ReauthRequired))
            .map(|slug| format!("spotify:{slug}")),
        configured: false,
    };
    let sync = if slug.is_none() && card.is_empty() {
        DomainSyncState::NotConnected
    } else {
        resolve_sync_state(&facts, !card.is_empty())
    };
    Ok(HydratedCard {
        domain: DomainTag::Media,
        trust: if card.is_empty() {
            TrustTaint::TrustedUser
        } else {
            TrustTaint::UntrustedExternal
        },
        sync,
        card,
    })
}

/// Puts the live player state into a `media` card.
fn fill_live(
    card: &mut ResponseCard,
    playback: Option<core_connectors::SpotifyPlayback>,
    devices: Vec<core_connectors::SpotifyDevice>,
) {
    let ResponseCard::Media {
        now_playing,
        is_playing,
        progress_ms,
        duration_ms,
        device_name,
        volume_percent,
        devices: listed,
        ..
    } = card
    else {
        return;
    };
    if let Some(playback) = playback {
        *is_playing = playback.is_playing;
        *progress_ms = playback.progress_ms;
        if let Some(track) = playback.track {
            *duration_ms = track.duration_ms;
            *now_playing = Some(MediaTrackItem {
                artists: track.artists_text(),
                name: track.name,
                album: track.album,
                played_at: None,
            });
        }
        if let Some(device) = playback.device {
            *device_name = Some(device.name);
            *volume_percent = device.volume_percent;
        }
    }
    *listed = devices
        .into_iter()
        .take(MAX_MEDIA_DEVICES)
        .map(|d| MediaDeviceItem {
            name: d.name,
            device_type: d.device_type,
            is_active: d.is_active,
            volume_percent: d.volume_percent,
        })
        .collect();
}

// ---------------------------------------------------------------------------------------------
// Finance
// ---------------------------------------------------------------------------------------------

/// `-8412` -> `-84.12`. Exact: integer cents, no floating point.
#[must_use]
pub fn format_cents(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let abs = cents.unsigned_abs();
    format!("{sign}{}.{:02}", abs / 100, abs % 100)
}

async fn finance_card(
    store: &SqliteStore,
    tokens: &[String],
) -> Result<(ResponseCard, TrustTaint), ApiError> {
    let mut trust = TrustTaint::TrustedUser;
    let filter = MemoryFilter {
        domain: Some(DomainTag::Finance),
        source_ref_prefix: Some(core_connectors::SIMPLEFIN_BALANCE_REF_PREFIX.to_owned()),
        limit: Some(BALANCE_SCAN_LIMIT),
        ..MemoryFilter::default()
    };
    let mut balances = Vec::new();
    for entry in store.list_memories(&filter).await? {
        if balances.len() >= MAX_FINANCE_BALANCES || entry.domain != DomainTag::Finance {
            continue;
        }
        if let Some(parsed) = parse_simplefin_balance_memory(&entry) {
            trust = trust.combine(entry.trust);
            balances.push(AccountBalanceItem {
                institution: parsed.institution,
                account: parsed.account,
                currency: parsed.currency,
                balance: parsed.balance,
                available: parsed.available,
                updated: parsed.updated,
                source_label: parsed.source_slug,
            });
        }
    }

    let mut rows = if tokens.is_empty() {
        Vec::new()
    } else {
        store
            .search_transactions_salient(tokens, MAX_FINANCE_TRANSACTIONS)
            .await?
    };
    if rows.is_empty() {
        let filter = LedgerFilter {
            domain: Some(DomainTag::Finance),
            limit: Some(MAX_FINANCE_TRANSACTIONS),
            ..LedgerFilter::default()
        };
        rows = store.query_transactions(&filter).await?;
    }
    rows.retain(|tx| tx.domain == DomainTag::Finance);
    rows.truncate(MAX_FINANCE_TRANSACTIONS);
    let mut net: BTreeMap<String, i64> = BTreeMap::new();
    let mut transactions = Vec::new();
    for tx in &rows {
        trust = trust.combine(tx.trust);
        let total = net.entry(tx.currency.clone()).or_default();
        *total = total.saturating_add(tx.amount_cents);
        transactions.push(TransactionItem {
            merchant: tx.merchant.clone(),
            amount: format_cents(tx.amount_cents),
            currency: tx.currency.clone(),
            date: tx.transacted_at.format("%Y-%m-%d").to_string(),
            category: tx.category.clone(),
            account: tx.account.clone(),
        });
    }
    let period_net = net
        .iter()
        .map(|(currency, cents)| format!("{} {currency}", format_cents(*cents)))
        .collect();
    Ok((
        ResponseCard::Finance {
            balances,
            transactions,
            period_net,
        },
        trust,
    ))
}

// ---------------------------------------------------------------------------------------------
// Email
// ---------------------------------------------------------------------------------------------

fn metadata(capture: &RawCapture) -> Value {
    capture
        .metadata_json
        .as_deref()
        .and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or(Value::Null)
}

fn meta_str(meta: &Value, key: &str) -> Option<String> {
    meta.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn meta_time(meta: &Value, key: &str) -> Option<DateTime<Utc>> {
    meta_str(meta, key)
        .and_then(|raw| DateTime::parse_from_rfc3339(&raw).ok())
        .map(|at| at.with_timezone(&Utc))
}

/// One-line plain text of an email's body (after the header block), at most
/// [`MAX_EMAIL_SNIPPET_CHARS`] characters, with `…` when cut.
#[must_use]
pub fn email_snippet(content: &str) -> String {
    let body = content.split_once("\n\n").map_or("", |(_, body)| body);
    // Issue #20: mail stored before the IMAP poller read MIME still holds the raw structure
    // (preamble, `--boundary` lines, part headers, quoted-printable). Show its readable part.
    let cleaned = core_connectors::clean_stored_mime_body(body);
    let body = cleaned.as_deref().unwrap_or(body);
    let flat: String = body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    // Cut only when longer than the limit: a snippet of exactly the limit is kept whole.
    if flat.char_indices().nth(MAX_EMAIL_SNIPPET_CHARS).is_none() {
        return flat;
    }
    match flat.char_indices().nth(MAX_EMAIL_SNIPPET_CHARS - 1) {
        None => flat,
        Some((end, _)) => format!("{}…", &flat[..end]),
    }
}

/// The short account name of an email capture's source: `google:work:gmail` -> `work`,
/// `imap:personal` -> `personal`, `jmap:fastmail` -> `fastmail`.
fn email_account(source: &str) -> String {
    let account = if let Some(rest) = source.strip_prefix("google:") {
        rest.strip_suffix(":gmail").unwrap_or(rest)
    } else {
        source
            .strip_prefix("imap:")
            .or_else(|| source.strip_prefix("jmap:"))
            .unwrap_or(source)
    };
    account.to_owned()
}

/// Issue #20: tags every message with its account, only when the card mixes two or more
/// accounts; a single-account card stays untagged.
fn tag_email_accounts(messages: &mut [EmailCardItem]) {
    let accounts: BTreeSet<String> = messages.iter().map(|m| email_account(&m.source_label)).collect();
    if accounts.len() < 2 {
        return;
    }
    for message in messages {
        message.account = Some(email_account(&message.source_label));
    }
}

fn matches_tokens(tokens: &[String], text: &str) -> bool {
    tokens.is_empty() || overlap(tokens, &tokenize(text)) >= min_overlap(tokens.len())
}

/// Deduplicates identical emails synced across overlapping connectors (e.g. `gmail` and
/// `google:google:gmail`, or `imap:personal` and `google:personal:gmail`). Messages from the SAME
/// connector source are already keyed by `(source, external_id_index)` in SQLite and are never
/// collapsed against each other here.
///
/// Issue #115a review SF2: when two messages BOTH carry non-empty, distinct RFC 5322
/// `Message-ID`s, they are guaranteed to be distinct emails (e.g. two 2FA codes in the same minute)
/// and are NEVER collapsed by the `(from, subject, minute, snippet)` fallback. The fallback only
/// applies when at least one message lacks a `Message-ID`.
pub(crate) fn dedup_emails_across_sources(emails: Vec<EmailRecord>) -> Vec<EmailRecord> {
    type Sig = (String, String, i64, String);
    let mut seen_msg_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_any_sigs: BTreeMap<Sig, String> = BTreeMap::new();
    let mut seen_no_mid_sigs: BTreeMap<Sig, String> = BTreeMap::new();
    let mut out = Vec::with_capacity(emails.len());
    for email in emails {
        let norm_msg_id = email
            .message_id
            .as_deref()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        let sig: Sig = (
            email.from.trim().to_lowercase(),
            email.subject.trim().to_lowercase(),
            email.received_at.timestamp().div_euclid(60),
            email.snippet.trim().to_lowercase(),
        );
        if let Some(ref mid) = norm_msg_id {
            if let Some(prev_source) = seen_msg_ids.get(mid) {
                if prev_source != &email.source {
                    continue;
                }
            }
            // Only fall back to signature comparison against earlier messages that lacked a
            // Message-ID (e.g. JMAP without Message-ID vs Gmail with Message-ID).
            if let Some(prev_source) = seen_no_mid_sigs.get(&sig) {
                if prev_source != &email.source {
                    continue;
                }
            }
            seen_msg_ids
                .entry(mid.clone())
                .or_insert_with(|| email.source.clone());
            seen_any_sigs
                .entry(sig)
                .or_insert_with(|| email.source.clone());
        } else {
            if let Some(prev_source) = seen_any_sigs.get(&sig) {
                if prev_source != &email.source {
                    continue;
                }
            }
            seen_no_mid_sigs
                .entry(sig.clone())
                .or_insert_with(|| email.source.clone());
            seen_any_sigs
                .entry(sig)
                .or_insert_with(|| email.source.clone());
        }
        out.push(email);
    }
    out
}

fn email_searchable_text(email: &EmailRecord) -> String {
    format!(
        "{}\n{}\n{}\n{}",
        email.from, email.subject, email.snippet, email.body_preview
    )
}

async fn email_card(
    store: &SqliteStore,
    tokens: &[String],
) -> Result<(ResponseCard, TrustTaint), ApiError> {
    let filter = EmailFilter {
        limit: Some(EMAIL_SCAN_LIMIT),
        ..EmailFilter::default()
    };
    let rows = dedup_emails_across_sources(store.list_emails(&filter).await?);
    let mut trust = TrustTaint::TrustedUser;
    let mut messages = Vec::new();
    let mut total_matched = 0usize;
    for email in rows {
        if !tokens.is_empty() && !matches_tokens(tokens, &email_searchable_text(&email)) {
            continue;
        }
        total_matched += 1;
        if messages.len() >= MAX_EMAIL_MESSAGES {
            continue;
        }
        trust = trust.combine(email.trust);
        let snippet = if email.snippet.is_empty() {
            email_snippet(&format!("\n\n{}", email.body_preview))
        } else {
            email.snippet
        };
        messages.push(EmailCardItem {
            sender: email.from,
            subject: if email.subject.is_empty() {
                "(No subject)".to_owned()
            } else {
                email.subject
            },
            received_at: email.received_at,
            snippet,
            source_label: email.source,
            has_attachment: email.has_attachment,
            account: None,
        });
    }
    tag_email_accounts(&mut messages);
    Ok((
        ResponseCard::Email {
            messages,
            total_matched: Some(total_matched),
        },
        trust,
    ))
}

// ---------------------------------------------------------------------------------------------
// Calendar
// ---------------------------------------------------------------------------------------------

/// Normalized lowercase words of a calendar query, stripping trailing possessive `'s` / `’s`
/// so phrases like `"next month's schedule"` or `"last month’s events"` match cleanly.
fn calendar_words(message: &str) -> Vec<String> {
    let normalized = message.replace('\u{2019}', "'");
    tokenize(&normalized)
        .into_iter()
        .map(|w| w.strip_suffix("'s").map(str::to_owned).unwrap_or(w))
        .collect()
}

/// Honest coverage note when `message` asks about a timeframe outside the card's forward window
/// (e.g. `"last month"`, `"last week"`, `"yesterday"`, or `"year"` / `"years"`).
///
/// Google Calendar syncs with `timeMin = now - 30d` and `timeMax = now + 180d` on full syncs,
/// so past lookback is capped at 30 days and upcoming events are synced up to 180 days ahead.
fn calendar_coverage_note(message: &str) -> Option<&'static str> {
    let words = calendar_words(message);
    let has = |w: &str| words.iter().any(|t| t == w);
    let has_pair = |a: &str, b: &str| words.windows(2).any(|pair| pair[0] == a && pair[1] == b);
    let asks_last_month = has_pair("last", "month");
    let asks_other_past = has_pair("last", "week") || has("yesterday");
    let asks_year = has("year") || has("years");
    if asks_last_month {
        Some("synced calendar lookback covers past 30 days; older events may not be synced")
    } else if asks_other_past {
        Some("card shows only the window above (not past dates); synced calendar lookback covers past 30 days")
    } else if asks_year {
        Some("card shows only the window above; synced calendar covers past 30 days and up to 180 days ahead")
    } else {
        None
    }
}

/// Last valid calendar date of `(year, month)` (handles Dec → Jan and Feb leap years).
fn last_day_of_month(year: i32, month: u32) -> NaiveDate {
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    NaiveDate::from_ymd_opt(next_year, next_month, 1)
        .and_then(|d| d.pred_opt())
        .unwrap_or_else(|| NaiveDate::from_ymd_opt(year, month, 28).expect("valid date"))
}

/// Human-readable local date range for a calendar card header: `"Dec 8"`, `"Dec 8–14"`,
/// `"Mar 30–Apr 5"`, or `"Dec 29, 2026–Jan 4, 2027"` across a year boundary.
fn format_date_range(first: NaiveDate, last: NaiveDate) -> String {
    if first == last {
        format!("{} {}", first.format("%b"), first.day())
    } else if first.year() == last.year() && first.month() == last.month() {
        format!("{} {}–{}", first.format("%b"), first.day(), last.day())
    } else if first.year() == last.year() {
        format!(
            "{} {}–{} {}",
            first.format("%b"),
            first.day(),
            last.format("%b"),
            last.day()
        )
    } else {
        format!(
            "{} {}, {}–{} {}, {}",
            first.format("%b"),
            first.day(),
            first.year(),
            last.format("%b"),
            last.day(),
            last.year()
        )
    }
}

/// The window a calendar question asks about, in the daemon's local time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalendarWindow {
    Today,
    Tomorrow,
    /// Upcoming Saturday–Sunday (or Sunday only when today is Sunday).
    ThisWeekend,
    /// From the start of today, seven days.
    Week,
    /// Next Monday through next Sunday.
    NextWeek,
    /// Today through the last day of the current local month.
    ThisMonth,
    /// The 1st through the last day of the next local month.
    NextMonth,
    /// The 1st through the last day of the previous local month (Issue #115a).
    LastMonth,
}

impl CalendarWindow {
    #[must_use]
    pub fn of(message: &str) -> Self {
        let words = calendar_words(message);
        let has = |w: &str| words.iter().any(|t| t == w);
        let has_pair =
            |a: &str, b: &str| words.windows(2).any(|pair| pair[0] == a && pair[1] == b);
        if has("tomorrow") {
            Self::Tomorrow
        } else if has("today") || has("tonight") {
            Self::Today
        } else if has_pair("last", "month") {
            Self::LastMonth
        } else if has_pair("next", "month") {
            Self::NextMonth
        } else if has_pair("this", "month")
            || has_pair("the", "month")
            || words.windows(4).any(|w| w == ["rest", "of", "the", "month"])
        {
            Self::ThisMonth
        } else if has_pair("next", "week") {
            Self::NextWeek
        } else if has_pair("this", "weekend") || has("weekend") {
            Self::ThisWeekend
        } else {
            Self::Week
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Today => "Today",
            Self::Tomorrow => "Tomorrow",
            Self::ThisWeekend => "This weekend",
            Self::Week => "Next 7 days",
            Self::NextWeek => "Next week",
            Self::ThisMonth => "This month",
            Self::NextMonth => "Next month",
            Self::LastMonth => "Last month",
        }
    }

    /// Explicit local window label including the date span (e.g. `"Today (Dec 8)"`,
    /// `"This month (Dec 8–31)"`).
    #[must_use]
    pub fn label_for(self, today: NaiveDate) -> String {
        let (first, last) = self.dates(today);
        format!("{} ({})", self.label(), format_date_range(first, last))
    }

    /// First and last local date of the window.
    #[must_use]
    pub fn dates(self, today: NaiveDate) -> (NaiveDate, NaiveDate) {
        match self {
            Self::Today => (today, today),
            Self::Tomorrow => {
                let t = today.succ_opt().unwrap_or(today);
                (t, t)
            }
            Self::ThisWeekend => {
                let dow = today.weekday().num_days_from_monday();
                if dow <= 5 {
                    let sat = today + Duration::days(i64::from(5 - dow));
                    (sat, sat + Duration::days(1))
                } else {
                    (today, today)
                }
            }
            Self::Week => (today, today + Duration::days(6)),
            Self::NextWeek => {
                let days_until_next_monday = 7 - i64::from(today.weekday().num_days_from_monday());
                let start = today + Duration::days(days_until_next_monday);
                (start, start + Duration::days(6))
            }
            Self::ThisMonth => (today, last_day_of_month(today.year(), today.month())),
            Self::NextMonth => {
                let (next_year, next_month) = if today.month() == 12 {
                    (today.year() + 1, 1)
                } else {
                    (today.year(), today.month() + 1)
                };
                let first = NaiveDate::from_ymd_opt(next_year, next_month, 1).unwrap_or(today);
                let last = last_day_of_month(next_year, next_month);
                (first, last)
            }
            Self::LastMonth => {
                let (prev_year, prev_month) = if today.month() == 1 {
                    (today.year() - 1, 12)
                } else {
                    (today.year(), today.month() - 1)
                };
                let first = NaiveDate::from_ymd_opt(prev_year, prev_month, 1).unwrap_or(today);
                let last = last_day_of_month(prev_year, prev_month);
                (first, last)
            }
        }
    }
}

fn local_midnight_utc(date: NaiveDate) -> DateTime<Utc> {
    date.and_hms_opt(0, 0, 0)
        .and_then(|naive| Local.from_local_datetime(&naive).earliest())
        .map_or_else(
            || date.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc(),
            |at| at.with_timezone(&Utc),
        )
}

fn record_to_calendar_card_item(
    record: CalendarEventRecord,
    fallback_date: NaiveDate,
) -> (DateTime<Utc>, CalendarCardItem, TrustTaint) {
    let local_date = record
        .local_date
        .clone()
        .unwrap_or_else(|| record.starts_at.with_timezone(&Local).format("%Y-%m-%d").to_string());
    let sort_at = if record.all_day {
        NaiveDate::parse_from_str(&local_date, "%Y-%m-%d")
            .ok()
            .map(local_midnight_utc)
            .unwrap_or_else(|| local_midnight_utc(fallback_date))
    } else {
        record.starts_at
    };
    let item = CalendarCardItem {
        title: record.title,
        start_utc: (!record.all_day).then_some(record.starts_at),
        end_utc: (!record.all_day).then_some(record.ends_at),
        local_date,
        tzid: record.tzid,
        all_day: record.all_day,
        location: record.location,
        source_label: record.source,
    };
    (sort_at, item, record.trust)
}

async fn calendar_card(
    store: &SqliteStore,
    tokens: &[String],
    message: &str,
    now: DateTime<Utc>,
) -> Result<(ResponseCard, TrustTaint), ApiError> {
    let window = CalendarWindow::of(message);
    let today = now.with_timezone(&Local).date_naive();
    let (first, last) = window.dates(today);
    let from = local_midnight_utc(first);
    let until = local_midnight_utc(last + Duration::days(1));

    let filter = CalendarEventFilter {
        from: Some(from),
        to: Some(until),
        local_date_range: Some((first, last)),
        include_cancelled: false,
        ..CalendarEventFilter::default()
    };
    let records = store.list_calendar_events(&filter).await?;
    let mut trust = TrustTaint::TrustedUser;
    let mut matched: Vec<(DateTime<Utc>, CalendarCardItem)> = Vec::new();
    for record in records {
        if !tokens.is_empty() && !matches_tokens(tokens, &record.title) {
            continue;
        }
        let (sort_at, item, item_trust) = record_to_calendar_card_item(record, first);
        trust = trust.combine(item_trust);
        matched.push((sort_at, item));
    }
    matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.title.cmp(&b.1.title)));
    let total_in_window = matched.len();
    matched.truncate(MAX_CALENDAR_EVENTS);
    let events: Vec<CalendarCardItem> = matched.into_iter().map(|(_, item)| item).collect();
    let total_in_window = (total_in_window > events.len()).then_some(total_in_window);
    let coverage_note = calendar_coverage_note(message).map(str::to_owned);
    Ok((
        ResponseCard::Calendar {
            window_label: window.label_for(today),
            events,
            total_in_window,
            coverage_note,
        },
        trust,
    ))
}

/// Issue #55 (`ADR-033`) / #115a (`ADR-063`): today's local events that have not ended yet (all-day
/// ones included), earliest first, at most `max`, and the least trust of those returned. Read from
/// the indexed encrypted `calendar_events` table; no network call.
pub(crate) async fn upcoming_events_today(
    store: &SqliteStore,
    now: DateTime<Utc>,
    max: usize,
) -> Result<(Vec<CalendarCardItem>, TrustTaint), ApiError> {
    let today = now.with_timezone(&Local).date_naive();
    let filter = CalendarEventFilter {
        from: Some(now),
        to: Some(local_midnight_utc(today + Duration::days(1))),
        local_date_range: Some((today, today)),
        include_cancelled: false,
        ..CalendarEventFilter::default()
    };
    let records = store.list_calendar_events(&filter).await?;
    let mut trust = TrustTaint::TrustedUser;
    let mut events: Vec<(DateTime<Utc>, CalendarCardItem)> = Vec::new();
    for record in records {
        let (sort_at, item, item_trust) = record_to_calendar_card_item(record, today);
        trust = trust.combine(item_trust);
        events.push((sort_at, item));
    }
    events.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.title.cmp(&b.1.title)));
    Ok((events.into_iter().take(max).map(|(_, item)| item).collect(), trust))
}

// ---------------------------------------------------------------------------------------------
// Tasks
// ---------------------------------------------------------------------------------------------

/// The order open tasks are shown in, on the `tasks` card and in the LifeMap: overdue first, then
/// by due date (undated last), higher priority, older first.
pub(crate) fn open_task_order(
    a: &core_types::TaskItem,
    b: &core_types::TaskItem,
    now: DateTime<Utc>,
) -> std::cmp::Ordering {
    let overdue = |t: &core_types::TaskItem| t.due_at.is_some_and(|due| due < now);
    overdue(b)
        .cmp(&overdue(a))
        .then_with(|| match (a.due_at, b.due_at) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        })
        .then_with(|| b.priority.cmp(&a.priority))
        .then_with(|| a.created_at.cmp(&b.created_at))
}

/// Every open (or in-progress) task of every domain, at most [`TASK_SCAN_LIMIT`] of each status,
/// filtered by status in SQL so finished tasks never use up the scan.
pub(crate) async fn open_tasks(store: &SqliteStore) -> Result<Vec<core_types::TaskItem>, ApiError> {
    let mut open = Vec::new();
    for status in [TaskStatus::Open, TaskStatus::InProgress] {
        let filter = TaskFilter {
            status: Some(status),
            limit: Some(TASK_SCAN_LIMIT),
            ..TaskFilter::default()
        };
        open.extend(
            store
                .list_tasks(&filter)
                .await?
                .into_iter()
                .filter(|t| t.status == status),
        );
    }
    Ok(open)
}

/// The `tasks` card: the user's open tasks of every domain (Issue #58).
///
/// The list is one list. A `finance` task, or a reminder `personal__schedule_reminder` stored
/// under a stricter domain because its turn was tainted so, is still an open task of the user's,
/// and the LifeMap counts it; a card of `domain == tasks` rows only said "Open: 1" next to a
/// LifeMap of three. Every open task counted taints the card: its trust, and its domain through
/// `task_domains` ([`core_types::HydratedCard::taint_domains`]), so a card showing a `finance`
/// title makes the turn a `finance` turn and it never reaches a cloud model.
async fn tasks_card(
    store: &SqliteStore,
    tokens: &[String],
    now: DateTime<Utc>,
) -> Result<(ResponseCard, TrustTaint), ApiError> {
    let open = open_tasks(store).await?;
    let total_open = open.len();
    let overdue = |t: &core_types::TaskItem| t.due_at.is_some_and(|due| due < now);
    let overdue_count = open.iter().filter(|t| overdue(t)).count();
    // The counts are figures about every open task, so all of them count for the trust and the
    // domains.
    let trust = open
        .iter()
        .fold(TrustTaint::TrustedUser, |trust, t| trust.combine(t.trust));
    let task_domains: Vec<DomainTag> = open
        .iter()
        .map(|t| t.domain)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut shown: Vec<_> = open
        .into_iter()
        .filter(|t| matches_tokens(tokens, &t.title))
        .collect();
    shown.sort_by(|a, b| open_task_order(a, b, now));
    let items = shown
        .iter()
        .take(MAX_TASK_ITEMS)
        .map(|t| TaskCardItem {
            id: Some(t.id),
            title: t.title.clone(),
            status: t.status,
            priority: t.priority,
            due_at: t.due_at,
            overdue: overdue(t),
            source_label: t.source_ref.clone(),
        })
        .collect();
    Ok((
        ResponseCard::Tasks {
            total_open,
            overdue_count,
            items,
            task_domains,
        },
        trust,
    ))
}

// ---------------------------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------------------------

/// `8123.0 count` -> `8123`, `72.46 kg` -> `72.5 kg`. Pre-formatted once, so the card and the
/// model see the same figure.
#[must_use]
pub fn format_reading(value: f64, unit: &str) -> String {
    let number = if value.is_finite() && value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{value:.0}")
    } else {
        format!("{value:.1}")
    };
    match unit.trim() {
        "" | "count" => number,
        unit => format!("{number} {unit}"),
    }
}

/// Issue #75: day totals a food diary app (e.g. MyFitnessPal) shares through Health Connect, summed
/// on the phone (`packages/mobile-bridge/src/nutritionBridge.ts`): the newest reading of each is
/// the latest total of its day.
const NUTRITION_TOTALS: [&str; 4] = [
    "calories_eaten",
    "protein_eaten",
    "carbs_eaten",
    "fat_eaten",
];
/// The calories of each meal, by day, from the same sync.
const MEAL_METRICS: [&str; 4] = ["breakfast", "lunch", "dinner", "snacks"];
/// Words that make a health question a nutrition one: the card then leads with the day totals.
const NUTRITION_WORDS: &[&str] = &[
    "ate",
    "calorie",
    "calories",
    "carb",
    "carbs",
    "carbohydrate",
    "carbohydrates",
    "diet",
    "eat",
    "eaten",
    "eating",
    "fat",
    "fats",
    "food",
    "intake",
    "kcal",
    "macro",
    "macros",
    "meal",
    "meals",
    "nutrition",
    "protein",
    "breakfast",
    "lunch",
    "dinner",
    "snack",
    "snacks",
];
/// More readings than [`MAX_HEALTH_METRICS`] are never shown, but this many types are considered.
const MAX_HEALTH_TYPES_SCANNED: usize = 64;

/// Whether `metric_type` is a detail shown only when asked for: the macros and the meals.
fn is_nutrition_detail(metric_type: &str) -> bool {
    NUTRITION_TOTALS[1..].contains(&metric_type) || MEAL_METRICS.contains(&metric_type)
}

/// Lowercase words of `message`, a plural `s` also tried bare.
fn health_words(message: &str) -> Vec<String> {
    message
        .to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The metric types `message` asks about, most specific first: a named meal, then the nutrition
/// totals for a nutrition question, then any stored type one of its words names (`weight`).
fn focused_metric_types(message: &str, stored: &[String]) -> Vec<String> {
    let words = health_words(message);
    let has = |w: &str| words.iter().any(|x| x == w);
    let mut out: Vec<String> = Vec::new();
    let mut push = |t: &str| {
        if stored.iter().any(|s| s == t) && !out.iter().any(|o| o == t) {
            out.push(t.to_owned());
        }
    };
    for meal in MEAL_METRICS {
        if has(meal) || (meal == "snacks" && has("snack")) {
            push(meal);
        }
    }
    if NUTRITION_WORDS.iter().any(|w| has(w)) {
        for total in NUTRITION_TOTALS {
            push(total);
        }
    }
    if has("weigh") || has("weighed") || has("weight") {
        push("weight");
    }
    for metric in stored {
        let named = metric
            .split('_')
            .filter(|part| part.len() >= 4)
            .any(|part| {
                words
                    .iter()
                    .any(|w| w == part || w.strip_suffix('s') == Some(part))
            });
        if named {
            push(metric);
        }
    }
    out
}

async fn health_card(
    store: &SqliteStore,
    message: &str,
) -> Result<(ResponseCard, TrustTaint), ApiError> {
    let mut stored = store.list_health_metric_types().await?;
    stored.truncate(MAX_HEALTH_TYPES_SCANNED);
    let focused = focused_metric_types(message, &stored);
    // The newest reading of every stored type: one indexed query each, run concurrently so a
    // vault with dozens of metric types does not serialize up to 64 awaits.
    let metric_futs = stored.iter().map(|metric_type| async move {
        let filter = HealthMetricFilter {
            metric_type: Some(metric_type.clone()),
            domain: Some(DomainTag::Health),
            limit: Some(1),
            ..HealthMetricFilter::default()
        };
        let reading = store
            .query_health_metrics(&filter)
            .await?
            .into_iter()
            .next()
            .filter(|r| r.domain == DomainTag::Health);
        Ok::<Option<_>, ApiError>(reading)
    });
    let mut latest: Vec<_> = futures_util::future::try_join_all(metric_futs)
        .await?
        .into_iter()
        .flatten()
        .collect();
    // What was asked about first, in that order; then the rest, newest first, without the
    // nutrition details nobody asked for (they would crowd out sleep and steps).
    let rank = |metric_type: &str| focused.iter().position(|f| f == metric_type);
    latest.retain(|r| rank(&r.metric_type).is_some() || !is_nutrition_detail(&r.metric_type));
    latest.sort_by(|a, b| match (rank(&a.metric_type), rank(&b.metric_type)) {
        (Some(x), Some(y)) => x.cmp(&y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => b.recorded_at.cmp(&a.recorded_at),
    });
    let mut trust = TrustTaint::TrustedUser;
    let mut metrics = Vec::new();
    let mut newest: Option<DateTime<Utc>> = None;
    for reading in latest.into_iter().take(MAX_HEALTH_METRICS) {
        trust = trust.combine(reading.trust);
        newest = newest.max(Some(reading.recorded_at));
        metrics.push(HealthMetricItem {
            label: reading.metric_type.replace('_', " "),
            value: format_reading(reading.value, &reading.unit),
            // The user's own day: a day total stamped 20:00 in New York is not "tomorrow".
            recorded_date: reading
                .recorded_at
                .with_timezone(&Local)
                .format("%Y-%m-%d")
                .to_string(),
        });
    }

    let filter = RawCaptureFilter {
        domain: Some(DomainTag::Health),
        unconsolidated_only: false,
        newest_first: true,
        limit: Some(WORKOUT_SCAN_LIMIT),
        ..RawCaptureFilter::default()
    };
    let mut latest_workout = None;
    for capture in store.list_raw_captures(&filter).await? {
        let meta = metadata(&capture);
        if capture.domain != DomainTag::Health
            || meta.get("data_type").and_then(Value::as_str) != Some("exercise")
        {
            continue;
        }
        trust = trust.combine(capture.trust);
        let number = |key: &str| {
            meta.get(key)
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
        };
        let label = meta_str(&meta, "display_name")
            .or_else(|| {
                meta_str(&meta, "exercise_type").map(|k| k.to_ascii_lowercase().replace('_', " "))
            })
            .unwrap_or_else(|| "Workout".to_owned());
        let start_utc = meta_time(&meta, "start");
        newest = newest.max(start_utc);
        latest_workout = Some(WorkoutCardItem {
            label,
            start_utc,
            end_utc: meta_time(&meta, "end"),
            active_minutes: number("active_minutes")
                .map_or_else(String::new, |m| format!("{m:.0}")),
            distance: number("distance_km").map(|km| format!("{km:.2} km")),
            calories: number("calories_kcal").map(|kcal| format!("{kcal:.0} kcal")),
        });
        break;
    }
    Ok((
        ResponseCard::Health {
            as_of_date: newest
                .map(|at| at.with_timezone(&Local).format("%Y-%m-%d").to_string())
                .unwrap_or_default(),
            metrics,
            latest_workout,
        },
        trust,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_intent_words_never_become_a_filter() {
        for broad in [
            "whats my latest email?",
            "what's on my schedule today?",
            "what are my open tasks?",
            "show my recent emails",
            "what's on my calendar tomorrow",
        ] {
            assert!(
                filter_tokens(broad).is_empty(),
                "{broad}: {:?}",
                filter_tokens(broad)
            );
        }
        assert_eq!(filter_tokens("latest email from Alice"), ["alice"]);
    }

    /// Issue #37: generic action verbs never match stored records, so "play it" finds nothing
    /// (and so never a "Google Play" email), while a real name next to them still does.
    #[test]
    fn generic_action_verbs_are_not_retrieval_words() {
        for text in ["play it", "skip it", "turn them off", "stop", "pause it", "show me", "check it"] {
            assert!(retrieval_tokens(text).is_empty(), "{text}: {:?}", retrieval_tokens(text));
            assert!(filter_tokens(text).is_empty(), "{text}");
        }
        assert_eq!(retrieval_tokens("play it on google play"), ["google"]);
        assert_eq!(filter_tokens("check the email from Alice"), ["alice"]);
    }

    #[test]
    fn sync_state_prefers_reauth_then_synced_then_pending() {
        let at = Utc::now();
        let mut facts = SyncFacts {
            running: vec!["google:me:gmail".to_owned()],
            ..SyncFacts::default()
        };
        assert_eq!(
            resolve_sync_state(&facts, true),
            DomainSyncState::PendingFirstSync {
                sources: vec!["google:me:gmail".to_owned()]
            }
        );
        facts.synced.insert("google:me:gmail".to_owned(), at);
        assert_eq!(
            resolve_sync_state(&facts, false),
            DomainSyncState::Synced {
                sources: vec!["google:me:gmail".to_owned()],
                last_synced_at: at
            }
        );
        facts.reauth = Some("me".to_owned());
        assert_eq!(
            resolve_sync_state(&facts, true),
            DomainSyncState::ReauthRequired {
                source_label: "me".to_owned()
            }
        );
        let none = SyncFacts::default();
        assert_eq!(
            resolve_sync_state(&none, false),
            DomainSyncState::NotConnected
        );
        assert_eq!(
            resolve_sync_state(&none, true),
            DomainSyncState::LocalOnlyStore
        );
    }

    /// Issue #52: cards come only from the turn's own domains, bounded, in `CARD_DOMAINS`
    /// order. There is no way to pass retrieved records in any more: before, a `public` or
    /// `notes` turn promoted a card for every domain its Layer B hits carried.
    #[test]
    fn card_domains_come_only_from_the_turn_and_are_bounded() {
        assert_eq!(
            card_domains(&BTreeSet::from([DomainTag::Finance])),
            [DomainTag::Finance]
        );
        assert!(card_domains(&BTreeSet::from([DomainTag::Public])).is_empty());
        assert!(card_domains(&BTreeSet::from([DomainTag::Notes])).is_empty());
        assert_eq!(
            card_domains(&BTreeSet::from([DomainTag::SmartHome])),
            [DomainTag::SmartHome]
        );
        let all: BTreeSet<DomainTag> = DomainTag::ALL.into_iter().collect();
        let wanted = card_domains(&all);
        assert_eq!(wanted.len(), MAX_TURN_CARDS);
        assert_eq!(wanted, CARD_DOMAINS[..MAX_TURN_CARDS]);
    }

    /// Issue #25b: without a paired bridge the card says `not_connected` and shows nothing.
    #[test]
    fn smart_home_card_without_a_bridge_is_not_connected() {
        let card = smart_home_card(&[]);
        assert_eq!(card.sync, DomainSyncState::NotConnected);
        assert_eq!(card.domain, DomainTag::SmartHome);
        assert!(card.card.is_empty());
    }

    /// Issue #25b: the card is hydrated from the live state of a running bridge: rooms and zones
    /// with their lights on and mean brightness, plugs left out, totals across the bridge.
    #[tokio::test]
    async fn smart_home_card_hydrates_live_rooms_and_lights() {
        use core_connectors::hue::test_bridge::{test_anchors, TestBridge, TestCert, SOFA_LAMP};
        let bridge = TestBridge::start(TestCert::SelfSigned).await;
        let hue = HueManager::new(crate::hue::HueNet::for_tests(test_anchors(), bridge.addr));
        hue.start_test_bridge("hue").await;

        let card = smart_home_card(&hue.bridges());
        assert_eq!(card.trust, TrustTaint::TrustedUser);
        assert!(
            matches!(&card.sync, DomainSyncState::Synced { sources, .. } if sources == &["hue:hue".to_owned()]),
            "{:?}",
            card.sync
        );
        let ResponseCard::SmartHome { rooms, total_on, total_lights } = &card.card else {
            panic!("smart home card");
        };
        // Sofa lamp (on, 80%) and desk lamp (off); the coffee plug is not a light.
        assert_eq!((*total_on, *total_lights), (1, 2));
        let shown: Vec<(&str, bool, usize, usize, Option<u8>)> = rooms
            .iter()
            .map(|r| (r.name.as_str(), r.on, r.lights_on, r.lights_total, r.brightness_pct))
            .collect();
        assert_eq!(
            shown,
            [("Living room", true, 1, 1, Some(80)), ("Upstairs", false, 0, 1, None)]
        );
        // Issue #29b: each tile carries its room's grouped-light id for the 1-tap toggle.
        assert_eq!(
            rooms.iter().map(|r| r.grouped_light_id.as_deref()).collect::<Vec<_>>(),
            [
                Some(core_connectors::hue::test_bridge::LIVING_ROOM_LIGHTS),
                Some(core_connectors::hue::test_bridge::UPSTAIRS_LIGHTS)
            ]
        );

        // Issue #32: each room lists its lights (never the coffee plug) for the drawer.
        type Row<'a> = (&'a str, &'a str, bool, Option<u8>, bool);
        let listed: Vec<Vec<Row>> = rooms
            .iter()
            .map(|r| {
                r.lights
                    .iter()
                    .map(|l| (l.id.as_str(), l.name.as_str(), l.on, l.brightness, l.supports_color))
                    .collect()
            })
            .collect();
        assert_eq!(
            listed,
            [
                vec![(SOFA_LAMP, "Sofa lamp", true, Some(80), true)],
                vec![(core_connectors::hue::test_bridge::DESK_LAMP, "Desk lamp", false, Some(20), false)],
            ]
        );

        // A live event switches the sofa lamp off: the next card shows the room off.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while bridge.open_streams() == 0 {
            assert!(std::time::Instant::now() < deadline, "the event stream never opened");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        bridge.push_event(&serde_json::json!([{ "type": "update", "data": [
            { "id": SOFA_LAMP, "type": "light", "on": { "on": false } }
        ] }]));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let card = smart_home_card(&hue.bridges());
            if let ResponseCard::SmartHome { total_on: 0, rooms, .. } = &card.card {
                assert!(!rooms[0].on && rooms[0].brightness_pct.is_none());
                break;
            }
            assert!(std::time::Instant::now() < deadline, "the event never arrived");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        hue.shutdown().await;
    }

    #[test]
    fn figures_are_formatted_exactly() {
        assert_eq!(format_cents(-8412), "-84.12");
        assert_eq!(format_cents(5), "0.05");
        assert_eq!(format_cents(i64::MIN), "-92233720368547758.08");
        assert_eq!(format_reading(8123.0, "count"), "8123");
        assert_eq!(format_reading(72.46, "kg"), "72.5 kg");
        assert_eq!(format_reading(f64::NAN, "bpm"), "NaN bpm");
    }

    #[test]
    fn snippets_are_plain_one_line_and_bounded() {
        let content = format!(
            "Subject: Hi\nFrom: a\n\nLine one\r\n\tline\u{7} two {}",
            "x".repeat(400)
        );
        let snippet = email_snippet(&content);
        assert!(snippet.starts_with("Line one line two "), "{snippet}");
        assert_eq!(snippet.chars().count(), MAX_EMAIL_SNIPPET_CHARS);
        assert!(snippet.ends_with('…'));
        assert_eq!(email_snippet("Subject: only headers"), "");
    }

    /// Issue #20 (live dogfood): an email stored as raw MIME before the IMAP fix shows its
    /// readable text, not `This is a multi-part message in MIME format. --boundary Content-Type:`.
    /// Fails without the cleanup in `email_snippet`.
    #[test]
    fn snippets_of_stored_raw_mime_are_clean() {
        let content = "Subject: Order\nFrom: shop@example.com\nTo: me\nDate: x\n\n\
            This is a multi-part message in MIME format.\n--gwDazufcWIdD=_?:\n\
            Content-Type: text/plain; charset=\"utf-8\"\nContent-Transfer-Encoding: quoted-printable\n\n\
            Your order =E2=80=94 #42 =3D shipped, see you =\nsoon.\n--gwDazufcWIdD=_?:\n\
            Content-Type: text/html; charset=\"utf-8\"\n\n<p>Your order";
        let snippet = email_snippet(content);
        assert_eq!(snippet, "Your order — #42 = shipped, see you soon.");
        let single = "Subject: s\n\nContent-Type: text/html\nContent-Transfer-Encoding: 7bit\n\n<p>Hi &amp; bye</p>";
        assert_eq!(email_snippet(single), "Hi & bye");
        // Ordinary bodies are untouched.
        assert_eq!(email_snippet("Subject: s\n\n-- \nNot MIME at all"), "-- Not MIME at all");
    }

    fn email_item(source: &str) -> EmailCardItem {
        EmailCardItem {
            sender: "a".to_owned(),
            subject: "s".to_owned(),
            received_at: Utc::now(),
            snippet: String::new(),
            source_label: source.to_owned(),
            has_attachment: false,
            account: None,
        }
    }

    #[test]
    fn accounts_are_tagged_only_when_the_card_mixes_accounts() {
        let mut single = vec![email_item("google:work:gmail"), email_item("google:work:gmail")];
        tag_email_accounts(&mut single);
        assert!(single.iter().all(|m| m.account.is_none()));

        let mut mixed = vec![
            email_item("google:work:gmail"),
            email_item("google:google:gmail"),
            email_item("imap:personal"),
            email_item("jmap:fastmail"),
            email_item("webhook:odd"),
        ];
        tag_email_accounts(&mut mixed);
        let accounts: Vec<Option<&str>> = mixed.iter().map(|m| m.account.as_deref()).collect();
        assert_eq!(
            accounts,
            [Some("work"), Some("google"), Some("personal"), Some("fastmail"), Some("webhook:odd")]
        );
    }

    fn stored_email(source: &str, minutes_ago: i64) -> EmailRecord {
        let now = Utc::now();
        let received_at = now - Duration::minutes(minutes_ago);
        EmailRecord {
            id: uuid::Uuid::new_v4(),
            source: source.to_owned(),
            external_id: format!("msg-{source}-{minutes_ago}"),
            thread_key: None,
            message_id: None,
            from: "x".to_owned(),
            to: vec![],
            cc: vec![],
            subject: format!("from {source} #{minutes_ago}"),
            snippet: "Body".to_owned(),
            body_preview: "Body".to_owned(),
            labels: vec![],
            account_label: None,
            received_at,
            is_unread: false,
            has_attachment: false,
            trust: TrustTaint::UntrustedExternal,
            updated_at: received_at,
            deleted_at: None,
        }
    }

    /// Issue #20: `email_card` tags messages with their account only when two or more accounts
    /// feed the card.
    /// Issue #75: one health reading as the companion ingest stores it.
    async fn reading(
        store: &SqliteStore,
        metric_type: &str,
        value: f64,
        unit: &str,
        minutes_ago: i64,
    ) {
        let metric = core_types::HealthMetric {
            id: uuid::Uuid::new_v4(),
            metric_type: metric_type.to_owned(),
            value,
            unit: unit.to_owned(),
            source: "companion:phone".to_owned(),
            recorded_at: Utc::now() - Duration::minutes(minutes_ago),
            domain: DomainTag::Health,
            trust: TrustTaint::UntrustedExternal,
        };
        store.insert_health_metric(&metric).await.expect("metric");
    }

    fn health_rows(card: &ResponseCard) -> Vec<(String, String)> {
        let ResponseCard::Health { metrics, .. } = card else {
            panic!("health card");
        };
        metrics
            .iter()
            .map(|m| (m.label.clone(), m.value.clone()))
            .collect()
    }

    #[test]
    fn nutrition_and_weight_questions_focus_the_health_card() {
        let stored: Vec<String> = [
            "breakfast",
            "calories_eaten",
            "carbs_eaten",
            "dinner",
            "fat_eaten",
            "protein_eaten",
            "resting_heart_rate",
            "sleep_minutes",
            "steps",
            "weight",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(
            focused_metric_types("How many calories did I eat today?", &stored),
            [
                "calories_eaten",
                "protein_eaten",
                "carbs_eaten",
                "fat_eaten"
            ]
        );
        assert_eq!(
            focused_metric_types("what did I have for breakfast?", &stored)[0],
            "breakfast"
        );
        assert_eq!(
            focused_metric_types("how much do I weigh", &stored),
            ["weight"]
        );
        assert_eq!(
            focused_metric_types("how has my sleep been", &stored),
            ["sleep_minutes"]
        );
        assert!(focused_metric_types("how am I doing?", &stored).is_empty());
        // Only stored types are ever named.
        assert!(focused_metric_types("calories?", &["steps".to_owned()]).is_empty());
    }

    /// Issue #75: the card answers nutrition and weight questions from the phone's day totals,
    /// newest total first, and a flood of phone step samples never hides the other readings.
    /// Fails with the old 200-row newest-first scan (weight and calories fall out) and without
    /// the focus (macros never shown; a broad card is all macros).
    #[tokio::test]
    async fn health_card_answers_calories_macros_and_weight() {
        let store =
            SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([75; 32])).expect("store");
        reading(&store, "weight", 72.4, "kg", 600).await;
        reading(&store, "sleep_minutes", 431.0, "min", 500).await;
        reading(&store, "calories_eaten", 500.0, "kcal", 300).await;
        reading(&store, "calories_eaten", 1250.0, "kcal", 240).await;
        reading(&store, "protein_eaten", 80.0, "g", 240).await;
        reading(&store, "carbs_eaten", 140.0, "g", 240).await;
        reading(&store, "fat_eaten", 40.0, "g", 240).await;
        reading(&store, "breakfast", 450.0, "kcal", 240).await;
        for minute in 0..250 {
            reading(&store, "steps", 12.0, "count", minute).await;
        }

        let (card, trust) = health_card(&store, "How many calories did I eat today?")
            .await
            .expect("card");
        assert_eq!(trust, TrustTaint::UntrustedExternal);
        assert_eq!(
            health_rows(&card),
            [
                ("calories eaten".to_owned(), "1250 kcal".to_owned()),
                ("protein eaten".to_owned(), "80 g".to_owned()),
                ("carbs eaten".to_owned(), "140 g".to_owned()),
                ("fat eaten".to_owned(), "40 g".to_owned()),
            ]
        );

        let (card, _) = health_card(&store, "what's my weight?")
            .await
            .expect("card");
        assert_eq!(
            health_rows(&card)[0],
            ("weight".to_owned(), "72.4 kg".to_owned())
        );

        let (card, _) = health_card(&store, "how much did I eat at breakfast")
            .await
            .expect("card");
        assert_eq!(
            health_rows(&card)[0],
            ("breakfast".to_owned(), "450 kcal".to_owned())
        );

        // A broad question: newest first, nutrition details left out, weight not hidden by steps.
        let (card, _) = health_card(&store, "how am I doing?").await.expect("card");
        let labels: Vec<String> = health_rows(&card).into_iter().map(|(l, _)| l).collect();
        assert_eq!(
            labels,
            ["steps", "calories eaten", "sleep minutes", "weight"]
        );
    }

    #[tokio::test]
    async fn email_card_tags_accounts_only_for_mixed_inboxes() {
        let store = SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([9; 32])).expect("store");
        store.upsert_emails(&[stored_email("google:work:gmail", 1), stored_email("google:work:gmail", 2)]).await.expect("insert");
        let (card, _) = email_card(&store, &[]).await.expect("card");
        let ResponseCard::Email { messages, .. } = card else { panic!("email card") };
        assert_eq!(messages.len(), 2);
        assert!(messages.iter().all(|m| m.account.is_none()));

        store.upsert_emails(&[stored_email("imap:personal", 3)]).await.expect("insert");
        let (card, _) = email_card(&store, &[]).await.expect("card");
        let ResponseCard::Email { messages, .. } = card else { panic!("email card") };
        let accounts: Vec<Option<&str>> = messages.iter().map(|m| m.account.as_deref()).collect();
        assert_eq!(accounts, [Some("work"), Some("work"), Some("personal")]);
    }

    /// Issue #29b: each task on the card carries its id, so the card can complete it in one tap.
    #[tokio::test]
    async fn tasks_card_items_carry_their_ids() {
        use core_store::TaskStore;
        let store = SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([8; 32])).expect("store");
        let now = Utc::now();
        let task = core_types::TaskItem {
            id: uuid::Uuid::new_v4(),
            title: "Water the plants".to_owned(),
            notes: None,
            status: core_types::TaskStatus::Open,
            priority: 0,
            due_at: None,
            domain: DomainTag::Tasks,
            trust: TrustTaint::TrustedUser,
            source_ref: None,
            created_at: now,
            updated_at: now,
        };
        store.upsert_task(&task).await.expect("task");
        let (card, _) = tasks_card(&store, &[], now).await.expect("card");
        let ResponseCard::Tasks { items, .. } = card else { panic!("tasks card") };
        assert_eq!(items.iter().map(|t| t.id).collect::<Vec<_>>(), [Some(task.id)]);
    }

    /// Issue #58: the `tasks` card lists the open tasks of every domain (a `finance` task, a
    /// reminder stored under `smart_home`), never a finished one, and names every counted task's
    /// domain in `task_domains`, with the least trust of them all. Fails with the old
    /// `domain == tasks` filter (one task, no `task_domains`).
    #[tokio::test]
    async fn tasks_card_lists_open_tasks_of_every_domain_and_carries_their_domains() {
        use core_store::TaskStore;
        let store = SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([58; 32])).expect("store");
        let now = Utc::now();
        let task = |title: &str, domain: DomainTag, status: TaskStatus, trust: TrustTaint| core_types::TaskItem {
            id: uuid::Uuid::new_v4(),
            title: title.to_owned(),
            notes: None,
            status,
            priority: 0,
            due_at: None,
            domain,
            trust,
            source_ref: None,
            created_at: now,
            updated_at: now,
        };
        for t in [
            task("Pick up dry cleaning", DomainTag::Tasks, TaskStatus::Open, TrustTaint::TrustedUser),
            task("Submit quarterly tax estimate", DomainTag::Finance, TaskStatus::Open, TrustTaint::TrustedUser),
            task("Buy coffee beans", DomainTag::SmartHome, TaskStatus::InProgress, TrustTaint::TrustedUser),
            task("Old health task", DomainTag::Health, TaskStatus::Done, TrustTaint::TrustedUser),
        ] {
            store.upsert_task(&t).await.expect("task");
        }
        let (card, trust) = tasks_card(&store, &[], now).await.expect("card");
        let ResponseCard::Tasks { total_open, items, task_domains, .. } = &card else { panic!("tasks card") };
        assert_eq!(*total_open, 3);
        let mut titles: Vec<&str> = items.iter().map(|t| t.title.as_str()).collect();
        titles.sort_unstable();
        assert_eq!(titles, ["Buy coffee beans", "Pick up dry cleaning", "Submit quarterly tax estimate"]);
        assert_eq!(
            task_domains.iter().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([DomainTag::Tasks, DomainTag::Finance, DomainTag::SmartHome]),
            "a finished task's domain is not counted"
        );
        assert_eq!(trust, TrustTaint::TrustedUser);
        let hydrated = HydratedCard {
            domain: DomainTag::Tasks,
            trust,
            sync: DomainSyncState::LocalOnlyStore,
            card: card.clone(),
        };
        assert!(core_types::PrivacyPolicy::default().contains_local_only(&hydrated.taint_domains()));

        // An imported open task lowers the trust of the whole card, as before.
        store
            .upsert_task(&task("Imported", DomainTag::Email, TaskStatus::Open, TrustTaint::UntrustedExternal))
            .await
            .expect("task");
        let (_, trust) = tasks_card(&store, &[], now).await.expect("card");
        assert_eq!(trust, TrustTaint::UntrustedExternal);
    }

    #[test]
    fn calendar_window_follows_the_question() {
        assert_eq!(
            CalendarWindow::of("what's on my schedule today?"),
            CalendarWindow::Today
        );
        assert_eq!(
            CalendarWindow::of("Anything tomorrow?"),
            CalendarWindow::Tomorrow
        );
        assert_eq!(CalendarWindow::of("my agenda"), CalendarWindow::Week);
    }

    #[test]
    fn a_snippet_of_exactly_the_limit_is_kept_whole() {
        let exact = "y".repeat(MAX_EMAIL_SNIPPET_CHARS);
        assert_eq!(email_snippet(&format!("H: x\n\n{exact}")), exact);
        let longer = "y".repeat(MAX_EMAIL_SNIPPET_CHARS + 1);
        let cut = email_snippet(&format!("H: x\n\n{longer}"));
        assert_eq!(cut.chars().count(), MAX_EMAIL_SNIPPET_CHARS);
        assert!(cut.ends_with('…'));
    }

    fn stored_event(
        external_id: &str,
        title: &str,
        starts_at: DateTime<Utc>,
        ends_at: DateTime<Utc>,
    ) -> CalendarEventRecord {
        CalendarEventRecord {
            id: uuid::Uuid::new_v4(),
            source: "google:me:calendar".to_owned(),
            external_id: external_id.to_owned(),
            calendar_id: "primary".to_owned(),
            starts_at,
            ends_at,
            all_day: false,
            local_date: Some(starts_at.with_timezone(&Local).format("%Y-%m-%d").to_string()),
            tzid: None,
            status: core_types::CalendarEventStatus::Confirmed,
            trust: TrustTaint::UntrustedExternal,
            title: title.to_owned(),
            location: None,
            description_preview: None,
            attendees: vec![],
            organizer: None,
            html_link: None,
            recurrence_id: None,
            updated_at: Utc::now(),
        }
    }

    /// Review S3 / Issue #115a: a bare Google cancellation tombstone marks the existing row
    /// `cancelled` in `calendar_events` so the cancelled event never appears on the calendar card.
    #[tokio::test]
    async fn a_cancelled_tombstone_hides_older_captures_of_its_event() {
        let store =
            SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([17; 32])).expect("store");
        let now = Utc::now();
        let start = now + Duration::hours(2);
        store
            .upsert_calendar_events(&[
                stored_event("e1", "Dentist", start, start + Duration::hours(1)),
                stored_event("e2", "Standup", start, start + Duration::hours(1)),
            ])
            .await
            .expect("seed");

        // Before tombstone: both events show.
        let (card, trust) = calendar_card(&store, &[], "what's on my calendar this week?", now)
            .await
            .expect("card");
        let ResponseCard::Calendar { events, .. } = card else {
            panic!("calendar card");
        };
        let titles: Vec<&str> = events.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(titles, ["Dentist", "Standup"]);
        assert_eq!(trust, TrustTaint::UntrustedExternal);

        // Bare cancellation tombstone for e1 hides it.
        let mut tombstone = stored_event("e1", "", now, now);
        tombstone.status = core_types::CalendarEventStatus::Cancelled;
        store
            .upsert_calendar_events(&[tombstone])
            .await
            .expect("tombstone");
        let (card, trust) = calendar_card(&store, &[], "what's on my calendar this week?", now)
            .await
            .expect("card");
        let ResponseCard::Calendar { events, .. } = card else {
            panic!("calendar card");
        };
        let titles: Vec<&str> = events.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(titles, ["Standup"]);
        assert_eq!(trust, TrustTaint::UntrustedExternal);
    }

    /// Issue #113: `INTENT_WORDS` stays sorted and strips temporal/status words so time-bounded
    /// calendar, email and task questions never filter record titles for literal `"month"`/`"week"`.
    #[test]
    fn intent_words_stay_sorted_and_drop_temporal_and_status_tokens() {
        assert!(
            INTENT_WORDS.windows(2).all(|w| w[0] < w[1]),
            "INTENT_WORDS must stay sorted"
        );
        for broad in [
            "whats on my calendar this month?",
            "whats on my calendar this week?",
            "what's on my schedule tonight?",
            "what's on my calendar this weekend?",
            "what's on my calendar next month?",
            "emails from this week",
            "emails from yesterday",
            "tasks due this week",
            "show overdue tasks",
            "calendar this morning afternoon evening",
            "calendar for the next few days and months and years",
            "schedule for this day and year",
            "anything on my calendar this weekend?",
            "any meetings next week?",
            "what events do I have next week",
            "what's on my calendar for the rest of the month",
            "emails from the past week",
        ] {
            assert!(
                filter_tokens(broad).is_empty(),
                "{broad}: {:?}",
                filter_tokens(broad)
            );
        }
        // Specific subjects still filter cleanly.
        assert_eq!(filter_tokens("emails from Alice this week"), ["alice"]);
        assert_eq!(filter_tokens("dentist on my calendar this month"), ["dentist"]);
        assert_eq!(filter_tokens("tasks due this week for taxes"), ["taxes"]);
    }

    /// Issue #113: `CalendarWindow::of`, `dates()`, and `label_for()` cover all 7 windows, check
    /// multi-word phrases before single-word fallbacks, and handle Dec -> Jan & Feb leap years.
    #[test]
    fn calendar_window_parses_expanded_phrases_and_computes_exact_date_ranges() {
        assert_eq!(
            CalendarWindow::of("what's on my calendar next week?"),
            CalendarWindow::NextWeek
        );
        assert_eq!(
            CalendarWindow::of("what's on my calendar next month?"),
            CalendarWindow::NextMonth
        );
        assert_eq!(
            CalendarWindow::of("what's on next month's schedule?"),
            CalendarWindow::NextMonth
        );
        assert_eq!(
            CalendarWindow::of("what's on my calendar this weekend?"),
            CalendarWindow::ThisWeekend
        );
        assert_eq!(
            CalendarWindow::of("plans for the weekend"),
            CalendarWindow::ThisWeekend
        );
        assert_eq!(
            CalendarWindow::of("whats on my calendar this month?"),
            CalendarWindow::ThisMonth
        );
        assert_eq!(
            CalendarWindow::of("calendar for the month"),
            CalendarWindow::ThisMonth
        );
        assert_eq!(
            CalendarWindow::of("what's on my schedule tonight?"),
            CalendarWindow::Today
        );
        assert_eq!(
            CalendarWindow::of("what's on my calendar this week?"),
            CalendarWindow::Week
        );
        // Compound briefings & backward-looking queries (SF2 / SF3):
        assert_eq!(
            CalendarWindow::of(
                "Give me an evening recap covering tomorrow's calendar and month-to-date spending"
            ),
            CalendarWindow::Tomorrow
        );
        assert_eq!(
            CalendarWindow::of("what do I have today, and how much have I spent this month?"),
            CalendarWindow::Today
        );
        assert_eq!(
            CalendarWindow::of("what was on my calendar last month?"),
            CalendarWindow::LastMonth
        );
        assert_eq!(
            CalendarWindow::of("what's on my calendar for the rest of the month"),
            CalendarWindow::ThisMonth
        );

        let dec8 = NaiveDate::from_ymd_opt(2026, 12, 8).expect("Tue Dec 8 2026");
        assert_eq!(CalendarWindow::Today.dates(dec8), (dec8, dec8));
        assert_eq!(CalendarWindow::Today.label_for(dec8), "Today (Dec 8)");

        let dec9 = NaiveDate::from_ymd_opt(2026, 12, 9).expect("date");
        assert_eq!(CalendarWindow::Tomorrow.dates(dec8), (dec9, dec9));
        assert_eq!(CalendarWindow::Tomorrow.label_for(dec8), "Tomorrow (Dec 9)");

        let dec14 = NaiveDate::from_ymd_opt(2026, 12, 14).expect("date");
        assert_eq!(CalendarWindow::Week.dates(dec8), (dec8, dec14));
        assert_eq!(CalendarWindow::Week.label_for(dec8), "Next 7 days (Dec 8–14)");

        let dec12 = NaiveDate::from_ymd_opt(2026, 12, 12).expect("Sat");
        let dec13 = NaiveDate::from_ymd_opt(2026, 12, 13).expect("Sun");
        assert_eq!(CalendarWindow::ThisWeekend.dates(dec8), (dec12, dec13));
        assert_eq!(
            CalendarWindow::ThisWeekend.label_for(dec8),
            "This weekend (Dec 12–13)"
        );
        // When today is Sunday, "this weekend" covers today only (not yesterday).
        assert_eq!(CalendarWindow::ThisWeekend.dates(dec13), (dec13, dec13));
        assert_eq!(
            CalendarWindow::ThisWeekend.label_for(dec13),
            "This weekend (Dec 13)"
        );

        let dec20 = NaiveDate::from_ymd_opt(2026, 12, 20).expect("Sun");
        assert_eq!(CalendarWindow::NextWeek.dates(dec8), (dec14, dec20));
        assert_eq!(
            CalendarWindow::NextWeek.label_for(dec8),
            "Next week (Dec 14–20)"
        );

        let dec31 = NaiveDate::from_ymd_opt(2026, 12, 31).expect("date");
        assert_eq!(CalendarWindow::ThisMonth.dates(dec8), (dec8, dec31));
        assert_eq!(
            CalendarWindow::ThisMonth.label_for(dec8),
            "This month (Dec 8–31)"
        );

        // Dec -> Jan year rollover.
        let jan1 = NaiveDate::from_ymd_opt(2027, 1, 1).expect("date");
        let jan31 = NaiveDate::from_ymd_opt(2027, 1, 31).expect("date");
        assert_eq!(CalendarWindow::NextMonth.dates(dec8), (jan1, jan31));
        assert_eq!(
            CalendarWindow::NextMonth.label_for(dec8),
            "Next month (Jan 1–31)"
        );

        // Cross-year Next 7 days.
        let dec29 = NaiveDate::from_ymd_opt(2026, 12, 29).expect("date");
        let jan4 = NaiveDate::from_ymd_opt(2027, 1, 4).expect("date");
        assert_eq!(CalendarWindow::Week.dates(dec29), (dec29, jan4));
        assert_eq!(
            CalendarWindow::Week.label_for(dec29),
            "Next 7 days (Dec 29, 2026–Jan 4, 2027)"
        );

        // Leap year February (2024) vs non-leap year February (2026).
        let jan15_leap = NaiveDate::from_ymd_opt(2024, 1, 15).expect("date");
        assert_eq!(
            CalendarWindow::NextMonth.dates(jan15_leap),
            (
                NaiveDate::from_ymd_opt(2024, 2, 1).expect("date"),
                NaiveDate::from_ymd_opt(2024, 2, 29).expect("date"),
            )
        );
        assert_eq!(
            CalendarWindow::NextMonth.label_for(jan15_leap),
            "Next month (Feb 1–29)"
        );
        let feb10_leap = NaiveDate::from_ymd_opt(2024, 2, 10).expect("date");
        assert_eq!(
            CalendarWindow::ThisMonth.dates(feb10_leap),
            (feb10_leap, NaiveDate::from_ymd_opt(2024, 2, 29).expect("date"))
        );

        let jan15_non_leap = NaiveDate::from_ymd_opt(2026, 1, 15).expect("date");
        assert_eq!(
            CalendarWindow::NextMonth.dates(jan15_non_leap),
            (
                NaiveDate::from_ymd_opt(2026, 2, 1).expect("date"),
                NaiveDate::from_ymd_opt(2026, 2, 28).expect("date"),
            )
        );
        assert_eq!(
            CalendarWindow::NextMonth.label_for(jan15_non_leap),
            "Next month (Feb 1–28)"
        );
    }

    /// Issue #113: time-bounded calendar, email, and task queries return matching records whose
    /// titles do NOT contain `"month"`, `"week"`, `"tonight"`, or `"due"`. Fails without adding
    /// those temporal/status words to `INTENT_WORDS`.
    #[tokio::test]
    async fn temporal_queries_return_events_emails_and_tasks_without_literal_word_match() {
        let store =
            SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([113; 32])).expect("store");
        // Pick a mid-month local date so today, +2d, and +12d all fall inside the same local month.
        let today = NaiveDate::from_ymd_opt(2026, 12, 8).expect("date");
        let now = Local
            .from_local_datetime(&today.and_hms_opt(10, 0, 0).expect("hms"))
            .earliest()
            .map_or_else(
                || today.and_hms_opt(10, 0, 0).expect("hms").and_utc(),
                |dt| dt.with_timezone(&Utc),
            );
        let put_event = |id: &str, title: &str, day_offset: i64, hour: u32| {
            let d = today + Duration::days(day_offset);
            let start = Local
                .from_local_datetime(&d.and_hms_opt(hour, 0, 0).expect("hms"))
                .earliest()
                .map_or_else(
                    || d.and_hms_opt(hour, 0, 0).expect("hms").and_utc(),
                    |dt| dt.with_timezone(&Utc),
                );
            stored_event(id, title, start, start + Duration::hours(1))
        };
        store
            .upsert_calendar_events(&[
                put_event("e-tonight", "Dinner with Sam", 0, 19),
                put_event("e-week", "Dentist checkup", 2, 14),
                put_event("e-month", "Flight to Austin", 12, 9),
            ])
            .await
            .expect("insert");

        // "whats on my calendar this month?" -> all 3 events in Dec 8–31.
        let (card, _) = build_card(
            &store,
            DomainTag::Calendar,
            "whats on my calendar this month?",
            now,
        )
        .await
        .expect("calendar month");
        let ResponseCard::Calendar {
            window_label,
            events,
            total_in_window,
            coverage_note,
        } = card
        else {
            panic!("calendar card");
        };
        assert_eq!(window_label, "This month (Dec 8–31)");
        let titles: Vec<&str> = events.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(
            titles,
            ["Dinner with Sam", "Dentist checkup", "Flight to Austin"]
        );
        assert_eq!(total_in_window, None);
        assert_eq!(coverage_note, None);

        // "whats on my calendar this week?" -> Dec 8–14 (2 events).
        let (card, _) = build_card(
            &store,
            DomainTag::Calendar,
            "whats on my calendar this week?",
            now,
        )
        .await
        .expect("calendar week");
        let ResponseCard::Calendar {
            window_label,
            events,
            ..
        } = card
        else {
            panic!("calendar card");
        };
        assert_eq!(window_label, "Next 7 days (Dec 8–14)");
        let titles: Vec<&str> = events.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(titles, ["Dinner with Sam", "Dentist checkup"]);

        // "what's on my schedule tonight?" -> Dec 8 (1 event).
        let (card, _) = build_card(
            &store,
            DomainTag::Calendar,
            "what's on my schedule tonight?",
            now,
        )
        .await
        .expect("calendar tonight");
        let ResponseCard::Calendar {
            window_label,
            events,
            ..
        } = card
        else {
            panic!("calendar card");
        };
        assert_eq!(window_label, "Today (Dec 8)");
        let titles: Vec<&str> = events.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(titles, ["Dinner with Sam"]);

        // "emails from this week" returns stored email without `"week"` in subject/body.
        let mut lease_email = stored_email("google:me:gmail", 120);
        lease_email.from = "landlord@example.com".to_owned();
        lease_email.subject = "Lease renewal".to_owned();
        lease_email.snippet = "Please sign.".to_owned();
        lease_email.body_preview = "Please sign.".to_owned();
        lease_email.received_at = now - Duration::hours(2);
        store.upsert_emails(&[lease_email]).await.expect("email");
        let (card, _) = build_card(&store, DomainTag::Email, "emails from this week", now)
            .await
            .expect("email card");
        let ResponseCard::Email {
            messages,
            total_matched,
        } = card
        else {
            panic!("email card");
        };
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].subject, "Lease renewal");
        assert_eq!(total_matched, Some(1));

        // "tasks due this week" returns open task without `"due"` or `"week"` in title.
        store
            .upsert_task(&core_types::TaskItem {
                id: uuid::Uuid::new_v4(),
                title: "Renew car registration".to_owned(),
                notes: None,
                status: TaskStatus::Open,
                priority: 1,
                due_at: Some(now + Duration::days(3)),
                domain: DomainTag::Tasks,
                trust: TrustTaint::TrustedUser,
                source_ref: None,
                created_at: now,
                updated_at: now,
            })
            .await
            .expect("task");
        let (card, _) = build_card(&store, DomainTag::Tasks, "tasks due this week", now)
            .await
            .expect("tasks card");
        let ResponseCard::Tasks { items, .. } = card else {
            panic!("tasks card");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "Renew car registration");
    }

    /// Issue #113: calendar truncation sets `total_in_window`, wider queries ("year" /
    /// "last month") set the 30-day horizon `coverage_note`, and email cards report `total_matched`.
    #[tokio::test]
    async fn calendar_and_email_cards_populate_coverage_and_truncation_metadata() {
        let store =
            SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([114; 32])).expect("store");
        let today = NaiveDate::from_ymd_opt(2026, 12, 8).expect("date");
        let now = Local
            .from_local_datetime(&today.and_hms_opt(8, 0, 0).expect("hms"))
            .earliest()
            .map_or_else(
                || today.and_hms_opt(8, 0, 0).expect("hms").and_utc(),
                |dt| dt.with_timezone(&Utc),
            );
        // Seed 9 events inside this month (exceeds MAX_CALENDAR_EVENTS = 6).
        for i in 0..9_i64 {
            let d = today + Duration::days(i + 1);
            let start = Local
                .from_local_datetime(&d.and_hms_opt(10, 0, 0).expect("hms"))
                .earliest()
                .map_or_else(
                    || d.and_hms_opt(10, 0, 0).expect("hms").and_utc(),
                    |dt| dt.with_timezone(&Utc),
                );
            store
                .upsert_calendar_events(&[stored_event(
                    &format!("ev-{i}"),
                    &format!("Meeting {i}"),
                    start,
                    start + Duration::hours(1),
                )])
                .await
                .expect("event");
        }
        let (card, _) = build_card(
            &store,
            DomainTag::Calendar,
            "what's on my calendar this month?",
            now,
        )
        .await
        .expect("calendar");
        let ResponseCard::Calendar {
            events,
            total_in_window,
            coverage_note,
            ..
        } = card
        else {
            panic!("calendar");
        };
        assert_eq!(events.len(), MAX_CALENDAR_EVENTS);
        assert_eq!(total_in_window, Some(9));
        assert_eq!(coverage_note, None);

        // Queries naming "year" or past windows ("last month", "last week", "yesterday")
        // attach accurate coverage notes reflecting real sync/window limits (SF1 / SF2).
        for (query, expected_substr) in [
            (
                "what's on my calendar this year?",
                "up to 180 days ahead",
            ),
            (
                "what was on my calendar last month?",
                "past 30 days",
            ),
            (
                "what did I have last week?",
                "not past dates",
            ),
            (
                "what's on my calendar yesterday?",
                "not past dates",
            ),
        ] {
            let (card, _) = build_card(&store, DomainTag::Calendar, query, now)
                .await
                .expect("calendar");
            let ResponseCard::Calendar { coverage_note, .. } = card else {
                panic!("calendar");
            };
            let note = coverage_note.as_deref().unwrap_or("");
            assert!(
                note.contains(expected_substr),
                "{query}: expected {expected_substr:?} in {note:?}"
            );
        }

        // Seed 8 emails (exceeds MAX_EMAIL_MESSAGES = 5) and verify `total_matched == Some(8)`.
        for i in 0..8_i64 {
            store
                .upsert_emails(&[stored_email("google:me:gmail", i + 1)])
                .await
                .expect("email");
        }
        let (card, _) = build_card(&store, DomainTag::Email, "whats my latest email?", now)
            .await
            .expect("email");
        let ResponseCard::Email {
            messages,
            total_matched,
        } = card
        else {
            panic!("email");
        };
        assert_eq!(messages.len(), MAX_EMAIL_MESSAGES);
        assert_eq!(total_matched, Some(8));

        // Unmatched filter still reports `total_matched == Some(0)`.
        let (card, _) = build_card(&store, DomainTag::Email, "emails about xylophone", now)
            .await
            .expect("email");
        let ResponseCard::Email {
            messages,
            total_matched,
        } = card
        else {
            panic!("email");
        };
        assert!(messages.is_empty());
        assert_eq!(total_matched, Some(0));
    }

    /// Issue #115a (`ADR-063`): write-intent email prompts and recurring reminder/schedule
    /// creation prompts suppress irrelevant read cards while NEVER altering domain classification
    /// or privacy taint.
    #[test]
    fn write_intent_and_reminder_creation_suppress_read_cards_without_weakening_taint() {
        // 1. Email compose/send/draft suppresses EMAIL card, still classifies as Email!
        for prompt in [
            "send an email to Sam saying I'm running late",
            "Can you draft an email to my boss about Friday?",
            "Reply to Sam's email saying I'll be there at 5",
            "Write an email to Alice about the invoice",
        ] {
            let classified = core_types::classify_floor(prompt);
            assert!(
                classified.domains.contains(&DomainTag::Email),
                "taint must remain Email for {prompt:?}: {:?}",
                classified.domains
            );
            let domains: BTreeSet<DomainTag> = classified.domains.into_iter().collect();
            let cards = card_domains_for_message(&domains, prompt);
            assert!(
                !cards.contains(&DomainTag::Email),
                "EMAIL card must be suppressed for write-intent {prompt:?}: {cards:?}"
            );
        }

        // Negative controls for email: reading, past-tense questions, noun-phrase queries ("email
        // from Sam", "email about the flight" — SF5), or read+draft keep EMAIL card.
        for prompt in [
            "check my latest emails",
            "did Sam send me an email?",
            "check my inbox and draft a reply to Sam",
            "show my unread emails",
            "email from Sam",
            "email about the flight",
            "email received yesterday",
            "email",
        ] {
            let domains = BTreeSet::from([DomainTag::Email]);
            let cards = card_domains_for_message(&domains, prompt);
            assert!(
                cards.contains(&DomainTag::Email),
                "EMAIL card must NOT be suppressed for {prompt:?}: {cards:?}"
            );
        }
        // Imperative `"email <recipient> ..."` STILL suppresses the inbox-reading card.
        let email_sam_cards = card_domains_for_message(
            &BTreeSet::from([DomainTag::Email]),
            "email Sam saying I'm running late",
        );
        assert!(!email_sam_cards.contains(&DomainTag::Email));

        // 2. Recurring reminder / schedule creation suppresses CALENDAR and TASKS read cards,
        //    while preserving Calendar + Tasks domains in classification/taint.
        let reminder = "Remind me every weekday at 7:30am to check my calendar";
        let classified = core_types::classify_floor(reminder);
        assert!(classified.domains.contains(&DomainTag::Calendar));
        assert!(classified.domains.contains(&DomainTag::Tasks));
        let domains: BTreeSet<DomainTag> = classified.domains.into_iter().collect();
        let cards = card_domains_for_message(&domains, reminder);
        assert!(
            cards.is_empty(),
            "CALENDAR and TASKS cards must be suppressed for reminder creation: {cards:?}"
        );

        // Negative controls for calendar/tasks: viewing questions keep their cards.
        for (prompt, expected) in [
            ("what's on my schedule today?", DomainTag::Calendar),
            ("remind me what's on my calendar today?", DomainTag::Calendar),
            ("show my tasks due this week", DomainTag::Tasks),
        ] {
            let domains = BTreeSet::from([expected]);
            let cards = card_domains_for_message(&domains, prompt);
            assert!(
                cards.contains(&expected),
                "{expected:?} card must NOT be suppressed for {prompt:?}: {cards:?}"
            );
        }
    }

    /// Issue #115a: identical emails synced by overlapping connectors (`gmail` and
    /// `google:google:gmail`) are deduplicated on the email card, while distinct emails on the
    /// same connector are preserved.
    #[tokio::test]
    async fn email_card_deduplicates_overlapping_connectors_and_supports_last_month_calendar() {
        let store =
            SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([115; 32])).expect("store");
        let now = Utc::now();
        let mut a = stored_email("gmail", 5);
        a.from = "alice@example.com".to_owned();
        a.subject = "Quarterly Update".to_owned();
        a.message_id = Some("<msg-q4@example.com>".to_owned());
        a.received_at = now - Duration::minutes(5);
        let mut b = a.clone();
        b.id = uuid::Uuid::new_v4();
        b.source = "google:google:gmail".to_owned();
        b.external_id = "gmail-dup-1".to_owned();
        store.upsert_emails(&[a, b]).await.expect("upsert");

        let (card, _) = email_card(&store, &[]).await.expect("email card");
        let ResponseCard::Email {
            messages,
            total_matched,
        } = card
        else {
            panic!("email");
        };
        assert_eq!(messages.len(), 1, "overlapping connectors deduplicated");
        assert_eq!(total_matched, Some(1));

        // Review SF2: two distinct emails in the SAME minute with identical from/subject across
        // two connectors that BOTH carry non-empty, DISTINCT RFC 5322 Message-IDs MUST NOT collapse.
        let mut otp1 = stored_email("google:a:gmail", 10);
        otp1.from = "noreply@github.com".to_owned();
        otp1.subject = "Your GitHub verification code".to_owned();
        otp1.snippet = "Use code 111111".to_owned();
        otp1.message_id = Some("<otp-111@github.com>".to_owned());
        otp1.received_at = now - Duration::minutes(1);
        let mut otp2 = otp1.clone();
        otp2.id = uuid::Uuid::new_v4();
        otp2.source = "imap:b".to_owned();
        otp2.external_id = "otp-2".to_owned();
        otp2.message_id = Some("<otp-222@github.com>".to_owned());
        let both = dedup_emails_across_sources(vec![otp1, otp2]);
        assert_eq!(
            both.len(),
            2,
            "distinct RFC 5322 Message-IDs in the same minute must NEVER be collapsed"
        );

        // LastMonth calendar window queries the previous local month directly.
        let jan10 = NaiveDate::from_ymd_opt(2027, 1, 10).expect("d");
        let (first, last) = CalendarWindow::LastMonth.dates(jan10);
        assert_eq!(
            (first, last),
            (
                NaiveDate::from_ymd_opt(2026, 12, 1).expect("d"),
                NaiveDate::from_ymd_opt(2026, 12, 31).expect("d"),
            )
        );
        assert_eq!(
            CalendarWindow::LastMonth.label_for(jan10),
            "Last month (Dec 1–31)"
        );
    }
}
