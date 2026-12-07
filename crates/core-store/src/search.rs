//! Issue #68: full-text search of chat threads and messages, and the thread list's cursor.
//!
//! Message bodies are `VaultCipher`-encrypted at rest, so there is no plaintext full-text index on
//! disk (an FTS5 table of bodies would undo encryption at rest). Instead
//! [`crate::ThreadStore::search_messages`] decrypts a bounded window of the most recent messages
//! in RAM ([`MAX_SEARCH_SCAN_MESSAGES`]) and matches them here: case-insensitive, the whole query
//! as a phrase first, else every word of it. Host `[Action run: …]` breadcrumb lines (Issue #50)
//! are not searched and never appear in a snippet.

use std::fmt;

use chrono::{DateTime, Utc};
use core_types::ChatRole;
use serde::Serialize;
use uuid::Uuid;

/// Most recent messages one search decrypts and matches, newest first. Older ones are not found.
pub const MAX_SEARCH_SCAN_MESSAGES: usize = 5_000;
/// Most recently updated threads whose titles one search matches.
pub const MAX_SEARCH_SCAN_THREADS: usize = 2_000;
/// Longest snippet, in characters, ellipses excluded.
pub const SEARCH_SNIPPET_CHARS: usize = 140;
/// Most message hits from one thread, so one long chat does not fill the results.
pub const MAX_HITS_PER_THREAD: usize = 3;
/// How every host breadcrumb line starts (`core_router::breadcrumb::ACTION_BREADCRUMB_PREFIX`).
const ACTION_BREADCRUMB_PREFIX: &str = "[Action run: ";
/// Characters of context kept before the match in a snippet.
const SNIPPET_LEAD_CHARS: usize = 40;
const ELLIPSIS: char = '…';

/// One result of [`crate::ThreadStore::search_messages`]: a thread whose title matched
/// (`message_id: None`), or one of its messages.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct MessageSearchHit {
    pub thread_id: Uuid,
    pub thread_title: String,
    /// `None` when the thread's title matched rather than a message.
    pub message_id: Option<Uuid>,
    pub role: Option<ChatRole>,
    /// Up to [`SEARCH_SNIPPET_CHARS`] characters around the match, whitespace collapsed, with `…`
    /// where it was cut. Plain text: clients must not render it as HTML.
    pub snippet: String,
    /// The message's time, or the thread's `updated_at` for a title hit.
    pub created_at: DateTime<Utc>,
    pub archived: bool,
    /// The message never leaves the device (or, for a title hit, the thread is locked local).
    pub pinned_local: bool,
}

impl fmt::Debug for MessageSearchHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageSearchHit")
            .field("thread_id", &self.thread_id)
            .field("thread_title", &"[REDACTED]")
            .field("message_id", &self.message_id)
            .field("role", &self.role)
            .field("snippet", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("archived", &self.archived)
            .field("pinned_local", &self.pinned_local)
            .finish()
    }
}

/// Where [`crate::ThreadStore::list_threads_page`] continues: after the thread with this
/// `updated_at` (as stored) and id, in `updated_at DESC, id DESC` order. The `id` breaks ties, so
/// threads with equal timestamps are neither skipped nor repeated across pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadCursor {
    pub(crate) updated_at: String,
    pub(crate) id: Uuid,
}

impl ThreadCursor {
    /// Longest `updated_at` part a cursor may have.
    const MAX_TIMESTAMP_LEN: usize = 64;

    /// The opaque text form clients send back: `<updated_at>~<id>`.
    #[must_use]
    pub fn encode(&self) -> String {
        format!("{}~{}", self.updated_at, self.id)
    }

    /// Reads [`Self::encode`]'s form; `None` for anything else.
    #[must_use]
    pub fn decode(raw: &str) -> Option<Self> {
        let (updated_at, id) = raw.split_once('~')?;
        if updated_at.len() > Self::MAX_TIMESTAMP_LEN
            || DateTime::parse_from_rfc3339(updated_at).is_err()
        {
            return None;
        }
        Some(Self {
            updated_at: updated_at.to_owned(),
            id: Uuid::parse_str(id).ok()?,
        })
    }
}

/// One page of threads, newest first, and where the next one starts (`None`: this was the last).
#[derive(Debug, Clone)]
pub struct ThreadPage {
    pub threads: Vec<core_types::ChatThread>,
    pub next_cursor: Option<ThreadCursor>,
}

/// Lower case, character by character, so a folded query and a folded text agree.
fn fold(text: &str) -> String {
    text.chars().flat_map(char::to_lowercase).collect()
}

/// A normalized query: the folded phrase with single spaces, and its words.
#[derive(Debug, Clone)]
pub(crate) struct SearchQuery {
    phrase: String,
    words: Vec<String>,
}

impl SearchQuery {
    /// `None` for a query with no words.
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let words: Vec<String> = raw.split_whitespace().map(fold).collect();
        if words.is_empty() {
            return None;
        }
        Some(Self { phrase: words.join(" "), words })
    }

    /// Where the query matches `text`, as a range of `text`'s characters: the phrase, else the
    /// earliest word when every word appears. `text` should already be [`searchable_text`].
    pub(crate) fn find(&self, text: &str) -> Option<(usize, usize)> {
        // Folded bytes, and for each folded byte the index of the character it came from.
        let mut folded = String::with_capacity(text.len());
        let mut source: Vec<usize> = Vec::with_capacity(text.len() + 1);
        let mut count = 0;
        for (index, c) in text.chars().enumerate() {
            for lower in c.to_lowercase() {
                folded.push(lower);
                source.resize(folded.len(), index);
            }
            count = index + 1;
        }
        source.push(count);
        let span = |at: usize, len: usize| {
            let start = source[at];
            // The character after the last folded byte of the match.
            let end = source[at + len - 1] + 1;
            (start, end.max(start + 1).min(count))
        };
        if let Some(at) = folded.find(&self.phrase) {
            return Some(span(at, self.phrase.len()));
        }
        if self.words.len() < 2 {
            return None;
        }
        let mut first: Option<(usize, usize)> = None;
        for word in &self.words {
            let at = folded.find(word.as_str())?;
            if first.is_none_or(|(best, _)| at < best) {
                first = Some((at, word.len()));
            }
        }
        first.map(|(at, len)| span(at, len))
    }
}

/// What is searched of a message: its lines without host breadcrumbs, whitespace collapsed.
pub(crate) fn searchable_text(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    for line in content.lines() {
        if line.trim_start().starts_with(ACTION_BREADCRUMB_PREFIX) {
            continue;
        }
        for word in line.split_whitespace() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(word);
        }
    }
    out
}

/// Up to [`SEARCH_SNIPPET_CHARS`] characters of `text` around `(start, end)` (character indices),
/// with `…` on each side that was cut.
pub(crate) fn snippet(text: &str, (start, end): (usize, usize)) -> String {
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();
    if len <= SEARCH_SNIPPET_CHARS {
        return text.to_owned();
    }
    let mut from = start.saturating_sub(SNIPPET_LEAD_CHARS);
    if end.saturating_sub(from) > SEARCH_SNIPPET_CHARS {
        from = start;
    }
    let from = from.min(len - SEARCH_SNIPPET_CHARS);
    let to = from + SEARCH_SNIPPET_CHARS;
    let mut out = String::with_capacity(SEARCH_SNIPPET_CHARS * 4 + 6);
    if from > 0 {
        out.push(ELLIPSIS);
    }
    out.extend(&chars[from..to]);
    if to < len {
        out.push(ELLIPSIS);
    }
    out
}

/// Title hits first, but never more than leave half the results to messages when there are
/// enough of them; then message hits, newest first. At most `limit` in all.
pub(crate) fn merge_hits(
    titles: Vec<MessageSearchHit>,
    messages: Vec<MessageSearchHit>,
    limit: usize,
) -> Vec<MessageSearchHit> {
    let reserved = messages.len().min(limit / 2);
    let title_room = limit.saturating_sub(reserved);
    let mut out: Vec<MessageSearchHit> = titles.into_iter().take(title_room).collect();
    let room = limit.saturating_sub(out.len());
    out.extend(messages.into_iter().take(room));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(query: &str, text: &str) -> Option<String> {
        let (start, end) = SearchQuery::parse(query)?.find(text)?;
        Some(text.chars().skip(start).take(end - start).collect())
    }

    #[test]
    fn matches_are_case_insensitive_phrases_or_every_word() {
        assert_eq!(found("PASSPORT", "My Passport renewal").as_deref(), Some("Passport"));
        assert_eq!(found("  passport   renewal ", "my passport renewal form").as_deref(), Some("passport renewal"));
        // Every word, in any order: the span is the earliest word.
        assert_eq!(found("renewal passport", "passport needs a renewal").as_deref(), Some("passport"));
        assert_eq!(found("passport visa", "passport needs a renewal"), None);
        assert_eq!(found("   ", "anything"), None);
    }

    #[test]
    fn spans_are_characters_of_the_original_text() {
        // `İ` lowercases to two characters: the span still maps back onto the original.
        assert_eq!(found("straße", "Zur İstanbul STRASSE und Straße").as_deref(), Some("Straße"));
        assert_eq!(found("istanbul", "Zur İstanbul").as_deref(), None);
        assert_eq!(found("café", "Ein CAFÉ, bitte").as_deref(), Some("CAFÉ"));
    }

    #[test]
    fn breadcrumbs_are_not_searched() {
        let content = "The lights are purple.\n\n[Action run: hue__set_room_light(color=\"purple\", room=\"Office\")]";
        let text = searchable_text(content);
        assert_eq!(text, "The lights are purple.");
        assert!(found("hue__set_room_light", &text).is_none());
        assert!(found("office", &text).is_none());
    }

    #[test]
    fn snippets_are_bounded_and_centred_on_the_match() {
        let long = format!("{} needle {}", "a ".repeat(200), "b ".repeat(200));
        let text = searchable_text(&long);
        let span = SearchQuery::parse("needle").expect("query").find(&text).expect("match");
        let cut = snippet(&text, span);
        assert!(cut.contains("needle"));
        assert!(cut.starts_with(ELLIPSIS) && cut.ends_with(ELLIPSIS));
        assert_eq!(cut.chars().count(), SEARCH_SNIPPET_CHARS + 2);
        // Near the end: the window slides back so it is still full.
        let tail = format!("{} needle", "a ".repeat(200));
        let span = SearchQuery::parse("needle").expect("query").find(&tail).expect("match");
        let cut = snippet(&tail, span);
        assert!(cut.ends_with("needle") && cut.starts_with(ELLIPSIS));
        assert_eq!(snippet("short", (0, 5)), "short");
    }

    #[test]
    fn cursors_round_trip_and_refuse_anything_else() {
        let cursor = ThreadCursor {
            updated_at: "2026-12-07T10:00:00.000000000Z".to_owned(),
            id: Uuid::new_v4(),
        };
        assert_eq!(ThreadCursor::decode(&cursor.encode()), Some(cursor.clone()));
        for bad in [
            "",
            "~",
            "nope",
            "2026-12-07T10:00:00Z",
            "yesterday~00000000-0000-0000-0000-000000000000",
            "2026-12-07T10:00:00Z~not-a-uuid",
            "2026-12-07T10:00:00Z' OR 1=1 --~00000000-0000-0000-0000-000000000000",
        ] {
            assert_eq!(ThreadCursor::decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn merged_hits_leave_room_for_messages() {
        let hit = |message: bool| MessageSearchHit {
            thread_id: Uuid::new_v4(),
            thread_title: String::new(),
            message_id: message.then(Uuid::new_v4),
            role: None,
            snippet: String::new(),
            created_at: Utc::now(),
            archived: false,
            pinned_local: false,
        };
        let titles: Vec<_> = (0..10).map(|_| hit(false)).collect();
        let messages: Vec<_> = (0..10).map(|_| hit(true)).collect();
        let merged = merge_hits(titles.clone(), messages.clone(), 6);
        assert_eq!(merged.iter().filter(|h| h.message_id.is_none()).count(), 3);
        assert_eq!(merged.len(), 6);
        // Few messages: titles take the rest.
        let merged = merge_hits(titles, messages[..1].to_vec(), 6);
        assert_eq!(merged.iter().filter(|h| h.message_id.is_none()).count(), 5);
        assert_eq!(merged.len(), 6);
    }
}
