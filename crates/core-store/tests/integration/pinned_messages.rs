//! Issue #38: `chat_messages.pinned_local` and `domains_json` are bound into the row's AEAD
//! associated data (`aad_version = 1`). A raw `UPDATE` that un-pins a row, relabels its domains,
//! or rolls its `aad_version` back fails closed instead of letting the row reach a cloud prompt.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use core_store::{SqliteStore, StoreError, StoreKey, ThreadStore};
use core_types::{
    ChatMessage, ChatRole, ChatThread, DomainSyncState, DomainTag, HydratedCard, ResponseCard,
    TrustTaint,
};
use rusqlite::{params, Connection};
use tempfile::TempDir;
use uuid::Uuid;

fn open(dir: &TempDir) -> (SqliteStore, std::path::PathBuf) {
    let path = dir.path().join("store.db");
    let store = SqliteStore::open(&path, StoreKey::from_bytes([38; 32])).expect("open");
    (store, path)
}

async fn thread(store: &SqliteStore) -> Uuid {
    let id = Uuid::new_v4();
    let now = Utc::now();
    store
        .create_thread(&ChatThread {
            id,
            title: "Pinned".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("thread");
    id
}

fn message(thread_id: Uuid, at: DateTime<Utc>, pinned_local: bool, cards: Vec<HydratedCard>) -> ChatMessage {
    ChatMessage {
        id: Uuid::new_v4(),
        thread_id,
        role: ChatRole::Assistant,
        content: "Your A1C_SECRET_64 is noted.".to_owned(),
        domains: BTreeSet::from([DomainTag::Health]),
        trust: TrustTaint::TrustedUser,
        model_used: Some("qwen3.5:9b".to_owned()),
        created_at: at,
        cards,
        pinned_local,
    }
}

fn finance_card() -> HydratedCard {
    HydratedCard {
        domain: DomainTag::Finance,
        trust: TrustTaint::TrustedUser,
        sync: DomainSyncState::NotConnected,
        card: ResponseCard::Finance {
            balances: Vec::new(),
            transactions: Vec::new(),
            period_net: vec!["-84.12 USD".to_owned()],
        },
    }
}

/// A pinned row round-trips with its pin and domains, as `aad_version = 1`, and its thread is not
/// latched local.
#[tokio::test]
async fn pinned_rows_round_trip_as_aad_version_1() {
    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    let thread_id = thread(&store).await;
    let now = Utc::now();
    let pinned = message(thread_id, now, true, vec![finance_card()]);
    let plain = message(thread_id, now + Duration::seconds(1), false, Vec::new());
    store.append_message(&pinned).await.expect("pinned");
    store.append_message(&plain).await.expect("plain");

    let stored = store.list_messages(thread_id, None).await.expect("list");
    assert_eq!(stored, [pinned, plain]);
    let versions: Vec<(i64, i64)> = Connection::open(&path)
        .expect("raw")
        .prepare("SELECT pinned_local, aad_version FROM chat_messages ORDER BY created_at")
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(versions, [(1, 1), (0, 1)]);
    let thread = store.get_thread(thread_id).await.expect("get").expect("thread");
    assert!(!thread.locked_local, "a health message no longer latches its thread");
    assert!(thread.taint_domains.contains(&DomainTag::Health));
}

/// Each raw tamper of a V10 row makes the whole thread unreadable (`StoreError::Crypto`), never a
/// silently un-pinned or relabelled message.
#[tokio::test]
async fn tampering_with_the_pin_the_domains_or_the_aad_version_fails_closed() {
    for (column_sql, with_cards) in [
        ("UPDATE chat_messages SET pinned_local = 0", false),
        ("UPDATE chat_messages SET pinned_local = 0", true),
        (r#"UPDATE chat_messages SET domains_json = '["public"]'"#, false),
        (r#"UPDATE chat_messages SET domains_json = '["health","public"]'"#, false),
        ("UPDATE chat_messages SET aad_version = 0", false),
        ("UPDATE chat_messages SET aad_version = 0", true),
        ("UPDATE chat_messages SET aad_version = 2", false),
    ] {
        let dir = TempDir::new().expect("tempdir");
        let (store, path) = open(&dir);
        let thread_id = thread(&store).await;
        let cards = if with_cards { vec![finance_card()] } else { Vec::new() };
        store
            .append_message(&message(thread_id, Utc::now(), true, cards))
            .await
            .expect("append");
        assert_eq!(store.list_messages(thread_id, None).await.expect("before").len(), 1);

        let changed = Connection::open(&path)
            .expect("raw")
            .execute(column_sql, params![])
            .expect("tamper");
        assert_eq!(changed, 1);
        let err = store
            .list_messages(thread_id, None)
            .await
            .expect_err(column_sql);
        assert!(matches!(err, StoreError::Crypto(_)), "{column_sql}: {err:?}");
    }
}
