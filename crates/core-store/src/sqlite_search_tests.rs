//! Issue #68: encrypted-safe chat search and the thread list's keyset cursor.
//!
//! Each test fails if search writes plaintext to disk, stops finding decrypted content, ignores
//! the archive filter, shows host breadcrumbs, errors on (instead of skipping) a tampered row, or
//! if the cursor skips or repeats threads whose `updated_at` is equal.

use std::collections::{BTreeSet, HashSet};

use chrono::{DateTime, Duration, Utc};
use core_types::{ChatMessage, ChatRole, ChatThread, DomainTag, TrustTaint};
use rusqlite::params;
use tempfile::TempDir;
use uuid::Uuid;

use super::SqliteStore;
use crate::crypto::StoreKey;
use crate::search::{ThreadCursor, MAX_HITS_PER_THREAD, SEARCH_SNIPPET_CHARS};
use crate::traits::{ThreadArchiveFilter, ThreadStore};

const SENTINEL: &str = "ZebraquokkaPassportSentinel";

fn disk_bytes(dir: &TempDir) -> Vec<u8> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(dir.path()).expect("dir") {
        let path = entry.expect("entry").path();
        if path.is_file() {
            all.extend(std::fs::read(&path).expect("read"));
        }
    }
    all
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

async fn thread_at(store: &SqliteStore, title: &str, at: DateTime<Utc>) -> ChatThread {
    let thread = ChatThread {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        taint_domains: BTreeSet::new(),
        trust: TrustTaint::TrustedUser,
        locked_local: false,
        created_at: at,
        updated_at: at,
        archived_at: None,
        space_id: None,
    };
    store.create_thread(&thread).await.expect("thread");
    thread
}

async fn say(store: &SqliteStore, thread: Uuid, role: ChatRole, content: &str, at: DateTime<Utc>) -> Uuid {
    let message = ChatMessage {
        id: Uuid::new_v4(),
        thread_id: thread,
        role,
        content: content.to_owned(),
        domains: BTreeSet::from([DomainTag::Notes]),
        trust: TrustTaint::TrustedUser,
        model_used: None,
        created_at: at,
        cards: Vec::new(),
        pinned_local: false,
    };
    store.append_message(&message).await.expect("message");
    message.id
}

#[tokio::test]
async fn search_finds_encrypted_messages_without_plaintext_on_disk() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("search.db"), StoreKey::generate()).expect("open");
    let now = Utc::now();
    let thread = thread_at(&store, "Travel plans", now).await;
    let long_tail = "lorem ipsum ".repeat(40);
    let hit_id = say(
        &store,
        thread.id,
        ChatRole::User,
        &format!("{long_tail}remind me to renew my {SENTINEL} before March {long_tail}"),
        now,
    )
    .await;
    say(&store, thread.id, ChatRole::Assistant, "Unrelated answer.", now + Duration::seconds(1)).await;

    let hits = store
        .search_messages("zebraquokkapassportsentinel", ThreadArchiveFilter::Active, 20)
        .await
        .expect("search");
    assert_eq!(hits.len(), 1, "{hits:?}");
    let hit = &hits[0];
    assert_eq!((hit.thread_id, hit.message_id, hit.role), (thread.id, Some(hit_id), Some(ChatRole::User)));
    assert_eq!(hit.thread_title, "Travel plans");
    assert!(hit.snippet.contains(SENTINEL), "{}", hit.snippet);
    assert!(hit.snippet.starts_with('…') && hit.snippet.ends_with('…'));
    assert!(hit.snippet.chars().count() <= SEARCH_SNIPPET_CHARS + 2);
    assert!(!hit.archived);

    // Searching wrote nothing readable: neither the content nor the query is on disk.
    store
        .with_writer(|conn, _| {
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            Ok(())
        })
        .await
        .expect("checkpoint");
    let bytes = disk_bytes(&dir);
    assert!(!contains(&bytes, SENTINEL.as_bytes()));
    assert!(!contains(&bytes, SENTINEL.to_lowercase().as_bytes()));
    // And no full-text table was created for it (the only one is memories' salted-token index).
    let fts: i64 = store
        .with_reader(|conn, _| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE (sql LIKE '%fts5%' OR name LIKE '%fts%') AND name NOT LIKE 'memories_fts%'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("fts");
    assert_eq!(fts, 0);
}

#[tokio::test]
async fn search_matches_titles_and_every_word_case_insensitively() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("store");
    let now = Utc::now();
    let gardening = thread_at(&store, "Gardening Ideas", now).await;
    let other = thread_at(&store, "Other", now).await;
    say(&store, other.id, ChatRole::Assistant, "Tomatoes need full SUN and deep watering.", now).await;

    let hits = store.search_messages("garden", ThreadArchiveFilter::Active, 20).await.expect("search");
    assert_eq!(hits.len(), 1);
    assert_eq!((hits[0].thread_id, hits[0].message_id), (gardening.id, None));
    assert_eq!(hits[0].snippet, "Gardening Ideas");

    let hits = store.search_messages("watering tomatoes", ThreadArchiveFilter::Active, 20).await.expect("search");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].thread_id, other.id);
    assert_eq!(hits[0].role, Some(ChatRole::Assistant));
    assert!(store.search_messages("tomatoes rain", ThreadArchiveFilter::Active, 20).await.expect("search").is_empty());
    assert!(store.search_messages("   ", ThreadArchiveFilter::Active, 20).await.expect("search").is_empty());
}

#[tokio::test]
async fn search_honours_the_archive_filter() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("store");
    let now = Utc::now();
    let kept = thread_at(&store, "Kept", now).await;
    let gone = thread_at(&store, "Gone", now).await;
    say(&store, kept.id, ChatRole::User, "the blue umbrella", now).await;
    say(&store, gone.id, ChatRole::User, "the red umbrella", now).await;
    store.set_thread_archived(gone.id, Some(now)).await.expect("archive");

    let threads = |hits: Vec<crate::search::MessageSearchHit>| -> HashSet<(Uuid, bool)> {
        hits.into_iter().map(|h| (h.thread_id, h.archived)).collect()
    };
    let active = store.search_messages("umbrella", ThreadArchiveFilter::Active, 20).await.expect("search");
    assert_eq!(threads(active), HashSet::from([(kept.id, false)]));
    let archived = store.search_messages("umbrella", ThreadArchiveFilter::Archived, 20).await.expect("search");
    assert_eq!(threads(archived), HashSet::from([(gone.id, true)]));
    let all = store.search_messages("umbrella", ThreadArchiveFilter::All, 20).await.expect("search");
    assert_eq!(threads(all), HashSet::from([(kept.id, false), (gone.id, true)]));
    // Archived titles stay out of the active search too.
    assert!(store.search_messages("gone", ThreadArchiveFilter::Active, 20).await.expect("search").is_empty());
}

#[tokio::test]
async fn search_never_shows_or_matches_host_breadcrumbs() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("store");
    let now = Utc::now();
    let thread = thread_at(&store, "Lights", now).await;
    say(
        &store,
        thread.id,
        ChatRole::Assistant,
        "The office lights are purple now.\n\n[Action run: hue__set_room_light(color=\"purple\", room=\"Office\")]",
        now,
    )
    .await;
    assert!(store.search_messages("hue__set_room_light", ThreadArchiveFilter::Active, 20).await.expect("search").is_empty());
    assert!(store.search_messages("action run", ThreadArchiveFilter::Active, 20).await.expect("search").is_empty());
    let hits = store.search_messages("purple", ThreadArchiveFilter::Active, 20).await.expect("search");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].snippet, "The office lights are purple now.");
}

#[tokio::test]
async fn search_skips_tampered_rows_and_other_roles_and_caps_hits() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("store");
    let now = Utc::now();
    let thread = thread_at(&store, "Notes", now).await;
    let tampered = say(&store, thread.id, ChatRole::User, "kiwi one", now).await;
    say(&store, thread.id, ChatRole::Tool, "kiwi tool output", now + Duration::seconds(1)).await;
    say(&store, thread.id, ChatRole::System, "kiwi system", now + Duration::seconds(2)).await;
    for n in 0..5 {
        say(&store, thread.id, ChatRole::Assistant, &format!("kiwi {n}"), now + Duration::seconds(10 + n)).await;
    }
    // Un-pinning a row outside the store breaks its AAD: search leaves it out, it does not fail.
    store
        .with_writer(move |conn, _| {
            conn.execute(
                "UPDATE chat_messages SET pinned_local = 1 WHERE id = ?1",
                params![tampered.to_string()],
            )?;
            Ok(())
        })
        .await
        .expect("tamper");
    let hits = store.search_messages("kiwi", ThreadArchiveFilter::Active, 20).await.expect("search");
    assert_eq!(hits.len(), MAX_HITS_PER_THREAD, "{hits:?}");
    assert!(hits.iter().all(|h| h.role == Some(ChatRole::Assistant)));
    // Newest first.
    assert_eq!(hits[0].snippet, "kiwi 4");

    let other = thread_at(&store, "Other", now).await;
    for n in 0..3 {
        say(&store, other.id, ChatRole::User, &format!("kiwi again {n}"), now + Duration::seconds(30 + n)).await;
    }
    assert_eq!(store.search_messages("kiwi", ThreadArchiveFilter::Active, 4).await.expect("search").len(), 4);
}

async fn all_pages(store: &SqliteStore, limit: usize, filter: ThreadArchiveFilter) -> (Vec<Uuid>, usize) {
    let mut ids = Vec::new();
    let mut cursor: Option<ThreadCursor> = None;
    let mut pages = 0;
    loop {
        let page = store.list_threads_page(limit, filter, cursor.take()).await.expect("page");
        pages += 1;
        assert!(page.threads.len() <= limit);
        ids.extend(page.threads.iter().map(|t| t.id));
        // The cursor survives the trip through its text form, as clients send it back.
        match page.next_cursor {
            Some(next) => cursor = Some(ThreadCursor::decode(&next.encode()).expect("decode")),
            None => break,
        }
        assert!(pages < 100, "pagination did not end");
    }
    (ids, pages)
}

#[tokio::test]
async fn cursor_pages_neither_skip_nor_repeat_threads_with_equal_timestamps() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("store");
    let tie = Utc::now() - Duration::minutes(5);
    let mut expected = Vec::new();
    // Seven threads at the very same instant, between a newer and an older one.
    let newest = thread_at(&store, "newest", tie + Duration::minutes(1)).await;
    let mut tied = Vec::new();
    for n in 0..7 {
        tied.push(thread_at(&store, &format!("tied {n}"), tie).await.id);
    }
    tied.sort_unstable_by_key(|id| std::cmp::Reverse(id.to_string()));
    let oldest = thread_at(&store, "oldest", tie - Duration::minutes(1)).await;
    expected.push(newest.id);
    expected.extend(&tied);
    expected.push(oldest.id);

    for limit in [1, 2, 3, 4, 9, 50] {
        let (ids, pages) = all_pages(&store, limit, ThreadArchiveFilter::Active).await;
        assert_eq!(ids, expected, "limit {limit}");
        assert_eq!(pages, expected.len().div_ceil(limit).max(1), "limit {limit}");
    }
    // The archive filter applies on every page.
    store.set_thread_archived(tied[2], Some(Utc::now())).await.expect("archive");
    let (active, _) = all_pages(&store, 2, ThreadArchiveFilter::Active).await;
    assert!(!active.contains(&tied[2]));
    assert_eq!(active.len(), expected.len() - 1);
    let (archived, _) = all_pages(&store, 2, ThreadArchiveFilter::Archived).await;
    assert_eq!(archived, [tied[2]]);
    // The old unpaged list keeps the same order.
    let listed: Vec<Uuid> = store
        .list_threads_filtered(50, ThreadArchiveFilter::All)
        .await
        .expect("list")
        .iter()
        .map(|t| t.id)
        .collect();
    assert_eq!(listed, expected);
}

#[tokio::test]
async fn an_empty_list_has_no_cursor() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("store");
    let page = store.list_threads_page(10, ThreadArchiveFilter::Active, None).await.expect("page");
    assert!(page.threads.is_empty() && page.next_cursor.is_none());
    let exactly = thread_at(&store, "one", Utc::now()).await;
    let page = store.list_threads_page(1, ThreadArchiveFilter::Active, None).await.expect("page");
    assert_eq!(page.threads.iter().map(|t| t.id).collect::<Vec<_>>(), [exactly.id]);
    assert!(page.next_cursor.is_none(), "a full last page has no next one");
}
