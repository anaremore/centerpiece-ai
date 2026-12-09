//! Stage 2 of the monotonic intent and privacy router (Issue #99, `ADR-060`): the vault entity
//! index.
//!
//! A bounded, RAM-only set of the **structured** personal names this hub holds: contact names,
//! e-mail addresses and organizations, the correspondents of non-bulk mail, calendar event titles,
//! the titles of the user's own (`TrustedUser`) memories and open tasks, paired Hue room and light
//! names, and distinctive ledger merchants. A message that names one of them ("what is zephyrine
//! okafor?") is personal whatever the local intent router (Stage 3) thinks: the entity's stored
//! domain joins the turn's floor and its vault recall runs.
//!
//! What it deliberately never indexes:
//! - the body text of any record, above all `UntrustedExternal` newsletters, captures and mail
//!   bodies (an 8 KiB AI newsletter must not make "what's the latest ai news?" personal);
//! - anything stored as `public`;
//! - one-word names, except a ledger merchant that is not an everyday word or brand
//!   ([`COMMON_WORDS`]: `apple`, `shell`, `target`, ...);
//! - names made only of everyday words ("living room", "shell oil", "whole foods").
//!
//! Matching is a lookup of the message's 1..=[`MAX_PHRASE_TOKENS`]-word windows in a hash map
//! (plus e-mail addresses), so it stays well under 2 ms. The set is rebuilt from the encrypted
//! store at most every [`ENTITY_TTL`] (or after [`VaultEntityIndex::invalidate`]); nothing of it
//! is persisted, logged or sent anywhere.

use std::{
    collections::{BTreeSet, HashMap},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use core_store::{
    LedgerFilter, LedgerStore, MemoryFilter, MemoryStore, RawCaptureFilter, RawCaptureStore,
    TaskFilter, TaskStore,
};
use core_types::{DomainTag, TaskStatus, TrustTaint};

use crate::{error::ApiError, AppState};

/// How long a built index is used before it is rebuilt. Short: a new contact or memory counts
/// within half a minute even when nothing called [`VaultEntityIndex::invalidate`].
#[cfg(not(any(test, feature = "test-support")))]
pub const ENTITY_TTL: Duration = Duration::from_secs(30);
/// Tests (and the `test-support` daemon of the eval harness) seed records right before a turn.
#[cfg(any(test, feature = "test-support"))]
pub const ENTITY_TTL: Duration = Duration::ZERO;

/// Longest entity phrase, in words. Longer titles are cut to their first words.
pub const MAX_PHRASE_TOKENS: usize = 4;
/// Most entities kept. A hub with more keeps the first ones read (contacts and memories first).
pub const MAX_ENTITIES: usize = 20_000;
/// Records read per source when the index is built. Bounds the cost of a rebuild.
const SCAN_LIMIT: usize = 2_000;
/// Shortest one-word merchant indexed.
const MIN_SINGLE_WORD_CHARS: usize = 4;

/// Everyday English words and brand words that also name merchants, rooms or titles. A one-word
/// merchant from this list is never indexed, and a phrase made only of them is not either.
pub const COMMON_WORDS: &[&str] = &[
    // The Issue #99 brief's ledger coincidences.
    "apple", "shell", "target", "amazon", "best", "delta", "chase", "uber", "prime", "home",
    "square", "mint", "coach", "gap", "whole", "fresh", "gas", "coffee", "park", "star", "metro",
    "union", "united", "frontier", "spirit", "express", "direct", "plus", "store", "market", "shop",
    "club", "box", "bank", "card",
    // More of the same kind.
    "oil", "foods", "food", "buy", "pay", "paypal", "google", "microsoft", "meta", "netflix",
    "spotify", "lyft", "walmart", "dollar", "general", "city",
    "state", "national", "american", "first", "new", "big", "little", "one", "the", "and", "of",
    "co", "inc", "llc", "ltd", "corp", "company", "online", "web", "app", "apps", "digital",
    "service", "services", "center", "centre", "station", "mart", "depot", "outlet", "supply",
    "pharmacy", "drug", "drugs", "health", "care", "auto", "car", "wash", "pizza", "burger",
    "grill", "bar", "cafe", "restaurant", "kitchen", "bakery", "deli", "taco", "sushi", "tea",
    "juice", "water", "power", "energy", "electric", "light", "lights", "lamp", "room", "living",
    "dining", "bed", "bedroom", "bath", "bathroom", "office", "garage", "hall", "hallway",
    "porch", "yard", "garden", "front", "back", "door", "upstairs", "downstairs", "main", "zone",
    "all", "my", "our", "your", "group", "family", "news", "daily", "weekly", "digest", "update",
    "updates", "team", "meeting", "call", "sync", "lunch", "dinner", "breakfast", "gym", "work",
    "project", "notes", "note", "todo", "list", "ideas", "plan", "plans", "trip", "travel",
    "book", "books", "music", "movie", "movies", "game", "games", "ai", "tech", "latest",
    "world", "today", "week", "month", "year", "time", "day", "night", "morning", "evening",
    "red", "blue", "green", "white", "black", "gold", "silver", "sun", "moon", "sky", "ocean",
    "river", "mountain", "lake", "north", "south", "east", "west", "global", "international",
    "local", "community", "public", "free", "open", "smart", "pro", "max", "mini", "air",
];

/// Local parts and words of bulk senders whose correspondents are never indexed.
const BULK_SENDER_WORDS: &[&str] = &[
    "noreply", "no-reply", "donotreply", "do-not-reply", "newsletter", "newsletters", "digest",
    "notifications", "notification", "notify", "news", "updates", "marketing", "mailer-daemon",
    "bounce", "alerts", "promo", "promotions", "info", "hello", "team", "support",
];

/// Where an entity came from (for tests and diagnostics; never logged with its name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntityKind {
    Contact,
    Correspondent,
    CalendarEvent,
    Memory,
    Task,
    HueName,
    Merchant,
}

/// What an indexed entity stands for: its stored domain and trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityTag {
    pub domain: DomainTag,
    pub trust: TrustTaint,
    pub kind: EntityKind,
}

/// The entities a message names. Empty when it names none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntityMatch {
    /// The stored domains of the entities named, never `public`.
    pub domains: BTreeSet<DomainTag>,
    /// The kinds of entities named.
    pub kinds: BTreeSet<EntityKind>,
    /// The least trust of the entities named (`None` without a hit).
    pub trust: Option<TrustTaint>,
}

impl EntityMatch {
    /// Whether the message named any entity.
    #[must_use]
    pub fn is_hit(&self) -> bool {
        !self.domains.is_empty()
    }
}

/// The raw names an index is built from, read from the store and live state.
#[derive(Debug, Default)]
pub struct EntitySources {
    /// `(name, domain, trust, kind)`: a phrase (contact, title, room, merchant).
    pub names: Vec<(String, DomainTag, TrustTaint, EntityKind)>,
    /// `(address, domain, trust, kind)`: an e-mail address.
    pub emails: Vec<(String, DomainTag, TrustTaint, EntityKind)>,
}

/// Everyday English stop-words ignored by the Layer 2 de-identification dictionary scanner
/// (`ADR-074`) so single-word vault tokens do not false-positive on ordinary prose.
const DEIDENTIFY_STOP_WORDS: &[&str] = &[
    "about", "after", "again", "also", "and", "any", "are", "because", "been", "before", "being",
    "between", "both", "but", "can", "could", "did", "does", "doing", "done", "down", "during",
    "each", "few", "for", "from", "get", "got", "had", "has", "have", "her", "here", "hers", "him",
    "his", "how", "into", "its", "just", "like", "make", "many", "may", "more", "most", "much",
    "must", "need", "not", "now", "off", "once", "only", "other", "out", "over", "own", "same",
    "see", "she", "should", "some", "such", "take", "than", "that", "their", "theirs", "them",
    "then", "there", "these", "they", "this", "those", "through", "too", "under", "until", "very",
    "want", "was", "way", "were", "what", "when", "where", "which", "while", "who", "whom", "why",
    "will", "with", "would", "you", "your", "yours",
    // Common titles / domain words
    "mrs", "miss", "prof", "doctor", "clinic", "hospital", "medical", "check", "checking",
    "savings", "account", "balance", "payment", "invoice", "budget", "salary", "income", "taxes",
    "tax", "blood", "pressure", "test", "results", "lab", "labs", "appointment", "follow", "visit",
    "call", "email", "mail", "message", "letter", "draft", "reply", "question", "help", "advice",
    "general", "normal", "high", "low", "good", "bad", "best", "better", "worse", "review",
];

/// A built index. See the module documentation.
#[derive(Debug, Default)]
pub struct EntitySet {
    phrases: HashMap<String, EntityTag>,
    emails: HashMap<String, EntityTag>,
    /// Issue #91 (`ADR-074`): additional case-insensitive terms (distinctive single-word contact /
    /// organization / merchant / account tokens >= 3 chars) for Layer 2 de-identification scanning.
    /// Deliberately separate from `phrases` so Stage 2 intent routing (`Self::matches` / `count`)
    /// keeps its exact Issue #99 semantics.
    deidentify_terms: HashMap<String, EntityTag>,
}

/// The lowercase word tokens of `text`: runs of letters and digits, a possessive `'s` cut off.
fn words(text: &str) -> Vec<String> {
    text.to_lowercase()
        .replace(['\u{2018}', '\u{2019}'], "'")
        .split(|c: char| !(c.is_alphanumeric() || c == '\''))
        .map(|t| t.trim_matches('\'').trim_end_matches("'s").to_owned())
        .filter(|t| !t.is_empty())
        .collect()
}

fn is_common(word: &str) -> bool {
    COMMON_WORDS.contains(&word)
}

/// The indexable phrase of a name: at most [`MAX_PHRASE_TOKENS`] words, at least two (one for a
/// distinctive merchant), not all everyday words, and none of them a number.
fn phrase_of(name: &str, kind: EntityKind) -> Option<String> {
    let mut tokens: Vec<String> = words(name)
        .into_iter()
        .filter(|t| !t.chars().any(|c| c.is_ascii_digit()))
        .collect();
    if kind == EntityKind::Merchant {
        // `APPLE.COM/BILL`, `SHELL OIL 1234`, `SQ *BLUE BOTTLE`: drop the legal and web noise.
        tokens.retain(|t| !matches!(t.as_str(), "com" | "net" | "www" | "sq" | "tst" | "pos" | "bill" | "purchase" | "debit" | "payment"));
    }
    tokens.truncate(MAX_PHRASE_TOKENS);
    if tokens.iter().all(|t| is_common(t)) {
        return None;
    }
    match tokens.len() {
        0 => None,
        1 => {
            let only = &tokens[0];
            (kind == EntityKind::Merchant
                && only.chars().count() >= MIN_SINGLE_WORD_CHARS
                && only.chars().all(char::is_alphabetic))
            .then(|| only.clone())
        }
        _ => Some(tokens.join(" ")),
    }
}

/// Whether `address` (lowercase) looks like a bulk sender's.
fn is_bulk_address(address: &str) -> bool {
    let local = address.split('@').next().unwrap_or_default();
    BULK_SENDER_WORDS
        .iter()
        .any(|word| local == *word || local.split(['.', '-', '_', '+']).any(|part| part == *word))
        || address.contains("newsletter")
        || address.contains("noreply")
        || address.contains("no-reply")
}

/// `Name <addr@example.com>` or `addr@example.com` as `(name, address)`.
fn parse_mailbox(from: &str) -> (Option<String>, Option<String>) {
    let from = from.trim();
    if let (Some(open), Some(close)) = (from.rfind('<'), from.rfind('>')) {
        if open < close {
            let address = from[open + 1..close].trim().to_lowercase();
            let name = from[..open].trim().trim_matches('"').trim();
            let name = (!name.is_empty()).then(|| name.to_owned());
            let address = address.contains('@').then_some(address);
            return (name, address);
        }
    }
    let address = from.to_lowercase();
    (None, address.contains('@').then_some(address))
}

fn is_deidentify_stop_word(word: &str) -> bool {
    word.chars().count() < 3 || is_common(word) || DEIDENTIFY_STOP_WORDS.contains(&word)
}

impl EntitySet {
    /// Builds an index of at most [`MAX_ENTITIES`] entries. A name stored under several domains
    /// keeps the first one read; `public` entries are skipped.
    #[must_use]
    pub fn build(sources: EntitySources) -> Self {
        let mut set = Self::default();
        for (name, domain, trust, kind) in sources.names {
            if domain == DomainTag::Public || set.count() >= MAX_ENTITIES {
                continue;
            }
            let tag = EntityTag { domain, trust, kind };
            if let Some(phrase) = phrase_of(&name, kind) {
                // A merchant is named by its first two words too ("blue bottle" for
                // `SQ *BLUE BOTTLE COFFEE`), unless they are everyday words.
                // Its first word alone too ("costco" for `COSTCO WHSE #0123`) when that word is
                // distinctive on its own.
                if kind == EntityKind::Merchant && phrase.contains(' ') {
                    let words: Vec<&str> = phrase.split(' ').collect();
                    if words.len() >= 3 && !words[..2].iter().all(|t| is_common(t)) {
                        set.phrases.entry(words[..2].join(" ")).or_insert(tag);
                    }
                    if let Some(first) = phrase_of(words[0], EntityKind::Merchant) {
                        set.phrases.entry(first).or_insert(tag);
                    }
                }
                set.phrases.entry(phrase).or_insert(tag);
            }
            // Issue #91 (`ADR-074`): populate Layer 2 de-identification dictionary with both full
            // distinctive phrases and distinctive single words (>= 3 chars) from contacts,
            // correspondents, merchants, and single-word vault titles/orgs/locations.
            if set.deidentify_terms.len() < MAX_ENTITIES {
                let raw_tokens: Vec<String> = words(&name)
                    .into_iter()
                    .filter(|t| !t.chars().any(|c| c.is_ascii_digit()))
                    .collect();
                if raw_tokens.len() == 1 {
                    let only = &raw_tokens[0];
                    if only.chars().all(char::is_alphabetic) && !is_deidentify_stop_word(only) {
                        set.deidentify_terms.entry(only.clone()).or_insert(tag);
                    }
                } else if matches!(kind, EntityKind::Contact | EntityKind::Correspondent) {
                    for token in &raw_tokens {
                        if set.deidentify_terms.len() >= MAX_ENTITIES {
                            break;
                        }
                        if token.chars().all(char::is_alphabetic) && !is_deidentify_stop_word(token)
                        {
                            set.deidentify_terms.entry(token.clone()).or_insert(tag);
                        }
                    }
                }
            }
        }
        for (address, domain, trust, kind) in sources.emails {
            if domain == DomainTag::Public || set.count() >= MAX_ENTITIES {
                continue;
            }
            let address = address.trim().to_lowercase();
            if address.contains('@') && address.len() <= 254 {
                set.emails.entry(address).or_insert(EntityTag { domain, trust, kind });
            }
        }
        set
    }

    /// Issue #91 (`ADR-074`): case-insensitive word-boundary scan of `text` against live vault
    /// entities (people, organizations, correspondents, merchants, accounts, locations/titles),
    /// ignoring short stop-words (`< 3` chars). Returns deduplicated `(matched_term, EntityTag)`
    /// pairs preferring longer multi-word phrase matches over constituent single-word hits.
    #[must_use]
    pub fn deidentify_hits(&self, text: &str) -> Vec<(String, EntityTag)> {
        let mut phrase_hits: Vec<(String, EntityTag)> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

        let tokens = words(text);
        if !self.phrases.is_empty() && !tokens.is_empty() {
            let mut window = String::new();
            // Longest phrase match first so "zephyrine okafor" wins before single-word hits.
            for len in (1..=MAX_PHRASE_TOKENS).rev() {
                if tokens.len() < len {
                    continue;
                }
                for start in 0..=tokens.len() - len {
                    window.clear();
                    for (n, token) in tokens[start..start + len].iter().enumerate() {
                        if n > 0 {
                            window.push(' ');
                        }
                        window.push_str(token);
                    }
                    if window.chars().count() < 3 {
                        continue;
                    }
                    if let Some(tag) = self.phrases.get(&window) {
                        if seen.insert(window.clone()) {
                            phrase_hits.push((window.clone(), *tag));
                        }
                    }
                }
            }
        }

        if !self.deidentify_terms.is_empty() && !tokens.is_empty() {
            for token in &tokens {
                if is_deidentify_stop_word(token) {
                    continue;
                }
                // Skip single-word warning if already covered inside a matched multi-word phrase.
                let covered_by_phrase = phrase_hits
                    .iter()
                    .any(|(phrase, _)| phrase.split(' ').any(|part| part == token));
                if covered_by_phrase {
                    continue;
                }
                if let Some(tag) = self.deidentify_terms.get(token) {
                    if seen.insert(token.clone()) {
                        phrase_hits.push((token.clone(), *tag));
                    }
                }
            }
        }

        if !self.emails.is_empty() && text.contains('@') {
            for word in text.split_whitespace() {
                let word = word
                    .trim_matches(|c: char| {
                        !(c.is_alphanumeric()
                            || c == '@'
                            || c == '.'
                            || c == '_'
                            || c == '-'
                            || c == '+')
                    })
                    .trim_end_matches('.')
                    .to_lowercase();
                if let Some(tag) = self.emails.get(&word) {
                    if seen.insert(word.clone()) {
                        phrase_hits.push((word, *tag));
                    }
                }
            }
        }

        phrase_hits
    }

    /// How many entities the index holds.
    #[must_use]
    pub fn count(&self) -> usize {
        self.phrases.len() + self.emails.len()
    }

    /// The entities `message` names: every 1..=[`MAX_PHRASE_TOKENS`]-word window of its words,
    /// and every e-mail address in it. Linear in the message.
    #[must_use]
    pub fn matches(&self, message: &str) -> EntityMatch {
        let mut found = EntityMatch::default();
        let mut add = |tag: &EntityTag| {
            found.domains.insert(tag.domain);
            found.kinds.insert(tag.kind);
            found.trust = Some(found.trust.map_or(tag.trust, |t| t.combine(tag.trust)));
        };
        if !self.phrases.is_empty() {
            let tokens = words(message);
            let mut window = String::new();
            for start in 0..tokens.len() {
                window.clear();
                for (n, token) in tokens[start..].iter().take(MAX_PHRASE_TOKENS).enumerate() {
                    if n > 0 {
                        window.push(' ');
                    }
                    window.push_str(token);
                    if let Some(tag) = self.phrases.get(&window) {
                        add(tag);
                    }
                }
            }
        }
        if !self.emails.is_empty() && message.contains('@') {
            for word in message.split_whitespace() {
                let word = word
                    .trim_matches(|c: char| !(c.is_alphanumeric() || c == '@' || c == '.' || c == '_' || c == '-' || c == '+'))
                    .trim_end_matches('.')
                    .to_lowercase();
                if let Some(tag) = self.emails.get(&word) {
                    add(tag);
                }
            }
        }
        found
    }
}

/// The built index and when it was built.
struct Cached {
    built_at: Instant,
    generation: u64,
    set: std::sync::Arc<EntitySet>,
}

/// The vault entity index of a hub: built lazily, kept in RAM for [`ENTITY_TTL`].
///
/// Issue #99 review (SF1/SF4): [`Self::invalidate`] drops the built index from RAM at once (the
/// names in it are plaintext), and a build an invalidation overtook is used for its own turn but
/// never kept.
pub struct VaultEntityIndex {
    ttl: Duration,
    generation: AtomicU64,
    /// Never held across an `await`, so [`Self::invalidate`] (sync) can always clear it.
    cached: std::sync::Mutex<Option<Cached>>,
    /// One rebuild at a time; the others wait for it and read its result.
    building: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for VaultEntityIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultEntityIndex")
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl Default for VaultEntityIndex {
    fn default() -> Self {
        Self::with_ttl(ENTITY_TTL)
    }
}

impl VaultEntityIndex {
    /// An empty index rebuilt at most every `ttl`.
    #[must_use]
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl,
            generation: AtomicU64::new(0),
            cached: std::sync::Mutex::new(None),
            building: tokio::sync::Mutex::new(()),
        }
    }

    /// Drops the built index from RAM now and makes the next turn rebuild it (after a write or
    /// delete of anything it reads: a memory, task, ledger row or contact, or `forget-recent`).
    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        *self.lock_cached() = None;
    }

    fn lock_cached(&self) -> std::sync::MutexGuard<'_, Option<Cached>> {
        self.cached.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The kept index, if it is still current for `generation`.
    fn fresh(&self, generation: u64) -> Option<std::sync::Arc<EntitySet>> {
        self.lock_cached()
            .as_ref()
            .filter(|hit| hit.generation == generation && hit.built_at.elapsed() < self.ttl)
            .map(|hit| std::sync::Arc::clone(&hit.set))
    }

    /// Whether a built index is held in RAM (tests).
    #[cfg(test)]
    pub(crate) fn is_cached(&self) -> bool {
        self.lock_cached().is_some()
    }

    /// The current index, rebuilt with `load` when it is older than the TTL or invalidated.
    async fn current<F, Fut>(&self, load: F) -> Result<std::sync::Arc<EntitySet>, ApiError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<EntitySources, ApiError>>,
    {
        if let Some(set) = self.fresh(self.generation.load(Ordering::SeqCst)) {
            return Ok(set);
        }
        let _building = self.building.lock().await;
        let generation = self.generation.load(Ordering::SeqCst);
        if let Some(set) = self.fresh(generation) {
            return Ok(set);
        }
        let set = std::sync::Arc::new(EntitySet::build(load().await?));
        let mut cached = self.lock_cached();
        // Invalidated while it was built: it may hold a deleted name, so it is not kept.
        if self.generation.load(Ordering::SeqCst) == generation {
            *cached = Some(Cached {
                built_at: Instant::now(),
                generation,
                set: std::sync::Arc::clone(&set),
            });
        }
        Ok(set)
    }

    /// The vault entities `message` names on this hub.
    ///
    /// # Errors
    /// If the store cannot be read to build the index.
    pub async fn matches(&self, state: &AppState, message: &str) -> Result<EntityMatch, ApiError> {
        let set = self.current(|| load_sources(state)).await?;
        Ok(set.matches(message))
    }

    /// Issue #91 (`ADR-074`): returns the current [`EntitySet`] snapshot for Layer 2 scanning.
    ///
    /// # Errors
    /// If the store cannot be read to build the index.
    pub async fn snapshot(&self, state: &AppState) -> Result<std::sync::Arc<EntitySet>, ApiError> {
        self.current(|| load_sources(state)).await
    }

    /// Returns the currently cached [`EntitySet`] without touching the store, if one is warm.
    #[must_use]
    pub fn cached_snapshot(&self) -> Option<std::sync::Arc<EntitySet>> {
        self.lock_cached()
            .as_ref()
            .map(|hit| std::sync::Arc::clone(&hit.set))
    }

    /// Seeds a built [`EntitySet`] directly in RAM (tests).
    #[cfg(test)]
    pub(crate) fn seed_for_tests(&self, sources: EntitySources) {
        let generation = self.generation.load(Ordering::SeqCst);
        let set = std::sync::Arc::new(EntitySet::build(sources));
        *self.lock_cached() = Some(Cached {
            built_at: Instant::now(),
            generation,
            set,
        });
    }

    /// The entities `message` names in an index built from `sources` (tests).
    #[cfg(test)]
    pub(crate) async fn matches_from(
        &self,
        sources: impl FnOnce() -> EntitySources,
        message: &str,
    ) -> EntityMatch {
        let set = self
            .current(|| async { Ok(sources()) })
            .await
            .unwrap_or_default();
        set.matches(message)
    }
}

/// Whether a memory is a Google contact (`Contact: <name>` from the contacts poller).
fn is_contact(content: &str, source_refs: &[String]) -> bool {
    content.starts_with("Contact: ")
        && source_refs
            .iter()
            .any(|r| r.starts_with("google:") && r.contains(":contacts:"))
}

/// The values of a `Label: a, b` line of a contact memory.
fn contact_values<'a>(content: &'a str, label: &str) -> Vec<&'a str> {
    content
        .lines()
        .find_map(|line| line.strip_prefix(label)?.strip_prefix(": "))
        .map(|values| values.split(", ").map(str::trim).filter(|v| !v.is_empty()).collect())
        .unwrap_or_default()
}

/// Reads the names the index is built from. Bounded per source by [`SCAN_LIMIT`].
async fn load_sources(state: &AppState) -> Result<EntitySources, ApiError> {
    let store = &state.store;
    let mut sources = EntitySources::default();

    // Contacts (stored `UntrustedExternal` by the Google contacts poller): names, addresses and
    // organizations, from their structured lines only.
    let contacts = store
        .list_memories(&MemoryFilter {
            source_ref_prefix: Some("google:".to_owned()),
            limit: Some(SCAN_LIMIT),
            ..MemoryFilter::default()
        })
        .await?;
    for entry in contacts.iter().filter(|e| is_contact(&e.content, &e.source_refs)) {
        let tag = (entry.domain, entry.trust, EntityKind::Contact);
        sources.names.push((entry.title.clone(), tag.0, tag.1, tag.2));
        for address in contact_values(&entry.content, "Email") {
            sources.emails.push((address.to_owned(), tag.0, tag.1, tag.2));
        }
        for org in contact_values(&entry.content, "Organization") {
            sources.names.push((org.to_owned(), tag.0, tag.1, tag.2));
        }
    }

    // The user's own memories: titles only.
    let own = store
        .list_memories(&MemoryFilter {
            trust: Some(TrustTaint::TrustedUser),
            exclude_source_ref_prefix: Some(core_heartbeat::THREAD_DISTILL_REF_PREFIX.to_owned()),
            limit: Some(SCAN_LIMIT),
            ..MemoryFilter::default()
        })
        .await?;
    for entry in own {
        sources.names.push((entry.title, entry.domain, entry.trust, EntityKind::Memory));
    }

    // Open tasks: titles only.
    let tasks = store
        .list_tasks(&TaskFilter {
            limit: Some(SCAN_LIMIT),
            ..TaskFilter::default()
        })
        .await?;
    for task in tasks {
        if matches!(task.status, TaskStatus::Open | TaskStatus::InProgress) {
            sources.names.push((task.title, task.domain, task.trust, EntityKind::Task));
        }
    }

    // Mail and calendar captures: the structured `from` and `summary` metadata only, never a body.
    for (domain, kind) in [
        (DomainTag::Email, EntityKind::Correspondent),
        (DomainTag::Calendar, EntityKind::CalendarEvent),
    ] {
        let captures = store
            .list_raw_captures(&RawCaptureFilter {
                domain: Some(domain),
                limit: Some(SCAN_LIMIT),
                newest_first: true,
                ..RawCaptureFilter::default()
            })
            .await?;
        for capture in captures {
            let Some(meta) = capture
                .metadata_json
                .as_deref()
                .and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok())
            else {
                continue;
            };
            match kind {
                EntityKind::Correspondent => {
                    let from = meta.get("from").and_then(serde_json::Value::as_str).unwrap_or_default();
                    let (name, address) = parse_mailbox(from);
                    let Some(address) = address.filter(|a| !is_bulk_address(a)) else {
                        continue;
                    };
                    if let Some(name) = name {
                        sources.names.push((name, capture.domain, capture.trust, kind));
                    }
                    sources.emails.push((address, capture.domain, capture.trust, kind));
                }
                _ => {
                    if let Some(summary) = meta.get("summary").and_then(serde_json::Value::as_str) {
                        sources.names.push((summary.to_owned(), capture.domain, capture.trust, kind));
                    }
                }
            }
        }
    }

    // Paired Hue rooms, zones and lights.
    for slug in state.hue.slugs() {
        if let Some(snapshot) = state.hue.snapshot(&slug) {
            let names = snapshot
                .rooms
                .values()
                .chain(snapshot.zones.values())
                .map(|group| group.name.clone())
                .chain(snapshot.lights.values().map(|light| light.name.clone()));
            for name in names {
                sources.names.push((name, DomainTag::SmartHome, TrustTaint::TrustedUser, EntityKind::HueName));
            }
        }
    }

    // Ledger merchants: one-word everyday words and brands are dropped by `phrase_of`.
    let transactions = store
        .query_transactions(&LedgerFilter {
            limit: Some(SCAN_LIMIT),
            ..LedgerFilter::default()
        })
        .await?;
    for tx in transactions {
        sources.names.push((tx.merchant, tx.domain, tx.trust, EntityKind::Merchant));
    }
    Ok(sources)
}

#[cfg(test)]
#[path = "entities_tests.rs"]
mod tests;
