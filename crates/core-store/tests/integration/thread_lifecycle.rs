//! Issue #21: archiving, renaming and permanently deleting chat threads (`MIGRATION_V9`).

use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use core_store::{SqliteStore, StoreKey, ThreadArchiveFilter, ThreadStore};
use core_types::{
    ChatMessage, ChatRole, ChatThread, DomainSyncState, DomainTag, HydratedCard, ResponseCard,
    TransactionItem, TrustTaint,
};
use rusqlite::{params, Connection};
use tempfile::TempDir;
use uuid::Uuid;

const SECRET_TITLE: &str = "RenamedSecretTitleSentinel";
const MERCHANT: &str = "DeletedThreadMerchantSentinel";

fn open(dir: &TempDir) -> (SqliteStore, std::path::PathBuf) {
    let path = dir.path().join("store.db");
    let store = SqliteStore::open(&path, StoreKey::from_bytes([7; 32])).expect("open");
    (store, path)
}

fn raw(path: &std::path::Path) -> Connection {
    Connection::open(path).expect("raw open")
}

async fn thread(store: &SqliteStore, title: &str, age_minutes: i64) -> ChatThread {
    let at = Utc::now() - Duration::minutes(age_minutes);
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

fn card() -> HydratedCard {
    HydratedCard {
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
        sync: DomainSyncState::NotConnected,
        card: ResponseCard::Finance {
            balances: Vec::new(),
            transactions: vec![TransactionItem {
                merchant: MERCHANT.to_owned(),
                amount: "-12.00".to_owned(),
                currency: "USD".to_owned(),
                date: "2026-12-01".to_owned(),
                category: None,
                account: "Checking".to_owned(),
            }],
            period_net: vec!["-12.00 USD".to_owned()],
        },
    }
}

async fn message(store: &SqliteStore, thread_id: Uuid, role: ChatRole, cards: Vec<HydratedCard>) {
    store
        .append_message(&ChatMessage {
            id: Uuid::new_v4(),
            thread_id,
            role,
            content: "hello".to_owned(),
            domains: BTreeSet::from([DomainTag::Finance]),
            trust: TrustTaint::UntrustedExternal,
            model_used: None,
            created_at: Utc::now(),
            cards,
            pinned_local: false,
        })
        .await
        .expect("message");
}

fn ids(threads: &[ChatThread]) -> Vec<Uuid> {
    threads.iter().map(|t| t.id).collect()
}

#[tokio::test]
async fn archiving_moves_a_thread_between_the_active_and_archived_lists() {
    let dir = TempDir::new().expect("tempdir");
    let (store, _) = open(&dir);
    let old = thread(&store, "old", 30).await;
    let newer = thread(&store, "newer", 10).await;
    let newest = thread(&store, "newest", 1).await;

    let at = Utc::now();
    let archived = store
        .set_thread_archived(newer.id, Some(at))
        .await
        .expect("archive")
        .expect("exists");
    assert_eq!(
        archived.archived_at.map(|a| a.timestamp_millis()),
        Some(at.timestamp_millis())
    );
    // Archiving does not move the thread in time.
    assert_eq!(archived.updated_at, newer.updated_at);
    assert_eq!(archived.title, "newer");

    let active = store.list_threads(50).await.expect("active");
    assert_eq!(ids(&active), [newest.id, old.id]);
    assert!(active.iter().all(|t| t.archived_at.is_none()));
    let only_archived = store
        .list_threads_filtered(50, ThreadArchiveFilter::Archived)
        .await
        .expect("archived");
    assert_eq!(ids(&only_archived), [newer.id]);
    let all = store
        .list_threads_filtered(50, ThreadArchiveFilter::All)
        .await
        .expect("all");
    assert_eq!(ids(&all), [newest.id, newer.id, old.id]);

    let restored = store
        .set_thread_archived(newer.id, None)
        .await
        .expect("unarchive")
        .expect("exists");
    assert_eq!(restored.archived_at, None);
    assert_eq!(
        ids(&store.list_threads(50).await.expect("active")),
        [newest.id, newer.id, old.id]
    );
    assert!(store
        .list_threads_filtered(50, ThreadArchiveFilter::Archived)
        .await
        .expect("archived")
        .is_empty());

    assert!(store
        .set_thread_archived(Uuid::new_v4(), Some(at))
        .await
        .expect("unknown")
        .is_none());
}

/// The new title is encrypted with the thread's own row-bound AAD: it is not on disk in the
/// clear, and copied onto another thread it does not decrypt.
#[tokio::test]
async fn rename_reencrypts_with_the_row_bound_aad() {
    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    let a = thread(&store, "auto title", 5).await;
    let b = thread(&store, "other", 4).await;

    let renamed = store
        .rename_thread(a.id, SECRET_TITLE)
        .await
        .expect("rename")
        .expect("exists");
    assert_eq!(renamed.title, SECRET_TITLE);
    assert_eq!(renamed.updated_at, a.updated_at, "renaming does not reorder");
    assert_eq!(
        store.get_thread(a.id).await.expect("get").expect("a").title,
        SECRET_TITLE
    );
    assert!(store.rename_thread(Uuid::new_v4(), "x").await.expect("unknown").is_none());

    let conn = raw(&path);
    let blob: Vec<u8> = conn
        .query_row(
            "SELECT title_enc FROM chat_threads WHERE id = ?1",
            params![a.id.to_string()],
            |r| r.get(0),
        )
        .expect("blob");
    assert!(!blob
        .windows(SECRET_TITLE.len())
        .any(|w| w == SECRET_TITLE.as_bytes()));

    conn.execute(
        "UPDATE chat_threads SET title_enc = ?1 WHERE id = ?2",
        params![blob, b.id.to_string()],
    )
    .expect("move title");
    assert!(
        store.get_thread(b.id).await.is_err(),
        "a title moved to another row must fail closed"
    );
}

/// Permanent delete removes the thread, every message of it and their encrypted cards, and
/// nothing of any other thread.
#[tokio::test]
async fn delete_thread_cascades_to_messages_and_cards() {
    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    let doomed = thread(&store, "doomed", 5).await;
    let kept = thread(&store, "kept", 4).await;
    message(&store, doomed.id, ChatRole::User, Vec::new()).await;
    message(&store, doomed.id, ChatRole::Assistant, vec![card()]).await;
    message(&store, kept.id, ChatRole::User, Vec::new()).await;

    let count = |sql: &str, id: Uuid| -> i64 {
        raw(&path)
            .query_row(sql, params![id.to_string()], |r| r.get(0))
            .expect("count")
    };
    let messages_of = "SELECT count(*) FROM chat_messages WHERE thread_id = ?1";
    let cards_of = "SELECT count(*) FROM chat_messages WHERE thread_id = ?1 AND cards_enc IS NOT NULL";
    assert_eq!(count(messages_of, doomed.id), 2);
    assert_eq!(count(cards_of, doomed.id), 1);

    assert!(store.delete_thread(doomed.id).await.expect("delete"));

    assert!(store.get_thread(doomed.id).await.expect("get").is_none());
    assert_eq!(count(messages_of, doomed.id), 0, "messages cascade");
    assert_eq!(count(cards_of, doomed.id), 0, "cards go with their messages");
    assert!(store
        .list_messages(doomed.id, None)
        .await
        .expect("list")
        .is_empty());
    assert_eq!(count(messages_of, kept.id), 1, "other threads are untouched");
    assert_eq!(ids(&store.list_threads(50).await.expect("list")), [kept.id]);

    assert!(!store.delete_thread(doomed.id).await.expect("again"));
    // A late write for the deleted thread fails instead of resurrecting it.
    let late = store
        .append_message(&ChatMessage {
            id: Uuid::new_v4(),
            thread_id: doomed.id,
            role: ChatRole::Assistant,
            content: "late".to_owned(),
            domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            model_used: None,
            created_at: Utc::now(),
            cards: Vec::new(),
            pinned_local: false,
        })
        .await;
    assert!(late.is_err());
    assert_eq!(count(messages_of, doomed.id), 0);
}
