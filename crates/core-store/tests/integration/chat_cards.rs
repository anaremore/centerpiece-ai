//! Issue #17a: structured domain cards stored with assistant replies (`chat_messages.cards_enc`).

use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use core_store::{ForgetStore, SqliteStore, StoreKey, ThreadStore};
use core_types::{
    ChatMessage, ChatRole, ChatThread, DomainSyncState, DomainTag, HydratedCard, ResponseCard,
    TransactionItem, TrustTaint,
};
use rusqlite::{params, Connection};
use tempfile::TempDir;
use uuid::Uuid;

const MERCHANT: &str = "CostcoSecretMerchant";

fn open(dir: &TempDir) -> (SqliteStore, std::path::PathBuf) {
    let path = dir.path().join("store.db");
    let store = SqliteStore::open(&path, StoreKey::from_bytes([9; 32])).expect("open");
    (store, path)
}

fn raw(path: &std::path::Path) -> Connection {
    Connection::open(path).expect("raw open")
}

fn card(merchant: &str) -> HydratedCard {
    HydratedCard {
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
        sync: DomainSyncState::NotConnected,
        card: ResponseCard::Finance {
            balances: Vec::new(),
            transactions: vec![TransactionItem {
                merchant: merchant.to_owned(),
                amount: "-84.12".to_owned(),
                currency: "USD".to_owned(),
                date: "2026-12-01".to_owned(),
                category: None,
                account: "Checking".to_owned(),
            }],
            period_net: vec!["-84.12 USD".to_owned()],
        },
    }
}

async fn thread(store: &SqliteStore) -> Uuid {
    let id = Uuid::new_v4();
    let now = Utc::now();
    store
        .create_thread(&ChatThread {
            id,
            title: "t".to_owned(),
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

async fn reply(store: &SqliteStore, thread_id: Uuid, cards: Vec<HydratedCard>) -> Uuid {
    let id = Uuid::new_v4();
    store
        .append_message(&ChatMessage {
            id,
            thread_id,
            role: ChatRole::Assistant,
            content: "Your spending is shown above.".to_owned(),
            domains: BTreeSet::from([DomainTag::Finance]),
            trust: TrustTaint::UntrustedExternal,
            model_used: Some("m".to_owned()),
            created_at: Utc::now(),
            cards,
            pinned_local: false,
        })
        .await
        .expect("message");
    id
}

#[tokio::test]
async fn cards_round_trip_encrypted() {
    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    let thread_id = thread(&store).await;
    reply(&store, thread_id, vec![card(MERCHANT)]).await;
    reply(&store, thread_id, Vec::new()).await;

    let messages = store.list_messages(thread_id, None).await.expect("list");
    assert_eq!(messages[0].cards, vec![card(MERCHANT)]);
    assert!(messages[1].cards.is_empty());

    // At rest: one encrypted blob, no plaintext; the card-less reply stores `NULL`.
    let conn = raw(&path);
    let blobs: Vec<Option<Vec<u8>>> = conn
        .prepare("SELECT cards_enc FROM chat_messages ORDER BY rowid")
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(blobs.len(), 2);
    let blob = blobs[0].as_ref().expect("cards blob");
    assert!(!blob
        .windows(MERCHANT.len())
        .any(|w| w == MERCHANT.as_bytes()));
    assert!(blobs[1].is_none());
}

/// The AAD binds the cards to their row: moved to another message, or kept on a row whose trust
/// was lowered, they do not decrypt and the thread fails closed instead of showing them.
#[tokio::test]
async fn cards_moved_between_rows_fail_closed() {
    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    let thread_id = thread(&store).await;
    let a = reply(&store, thread_id, vec![card(MERCHANT)]).await;
    let b = reply(&store, thread_id, Vec::new()).await;
    let conn = raw(&path);
    conn.execute(
        "UPDATE chat_messages SET cards_enc = (SELECT cards_enc FROM chat_messages WHERE id = ?1)
         WHERE id = ?2",
        params![a.to_string(), b.to_string()],
    )
    .expect("copy");
    assert!(store.list_messages(thread_id, None).await.is_err());

    // Moved to a message of another thread.
    let other = thread(&store).await;
    let c = reply(&store, other, Vec::new()).await;
    conn.execute(
        "UPDATE chat_messages SET cards_enc = NULL WHERE id = ?1",
        params![b.to_string()],
    )
    .expect("undo");
    store
        .list_messages(thread_id, None)
        .await
        .expect("honest rows read");
    conn.execute(
        "UPDATE chat_messages SET cards_enc = (SELECT cards_enc FROM chat_messages WHERE id = ?1)
         WHERE id = ?2",
        params![a.to_string(), c.to_string()],
    )
    .expect("copy across threads");
    assert!(store.list_messages(other, None).await.is_err());
}

/// "Forget the last 15 min" takes a reply's cards with it.
#[tokio::test]
async fn forget_since_deletes_cards_with_their_message() {
    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    let thread_id = thread(&store).await;
    reply(&store, thread_id, vec![card(MERCHANT)]).await;
    let conn = raw(&path);
    let count = || -> i64 {
        conn.query_row(
            "SELECT count(*) FROM chat_messages WHERE cards_enc IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .expect("count")
    };
    assert_eq!(count(), 1);
    store
        .forget_since(Utc::now() - Duration::minutes(15))
        .await
        .expect("forget");
    assert_eq!(count(), 0);
}

/// `newest_first` keeps the most recent captures under a `limit` (cards), while the default stays
/// oldest first for the consolidator.
#[tokio::test]
async fn raw_captures_can_be_read_newest_first() {
    use core_store::{RawCaptureFilter, RawCaptureStore};
    use core_types::RawCapture;

    let dir = TempDir::new().expect("tempdir");
    let (store, _) = open(&dir);
    let now = Utc::now();
    let mut ids = Vec::new();
    for minutes in [30, 20, 10] {
        let capture = RawCapture {
            id: Uuid::new_v4(),
            source: "imap".to_owned(),
            content: format!("mail {minutes}"),
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: None,
            captured_at: now - Duration::minutes(minutes),
            expires_at: now + Duration::days(1),
            consolidated: false,
        };
        store.insert_raw_capture(&capture).await.expect("insert");
        ids.push(capture.id);
    }
    let filter = |newest_first| RawCaptureFilter {
        limit: Some(1),
        newest_first,
        ..RawCaptureFilter::default()
    };
    let oldest = store.list_raw_captures(&filter(false)).await.expect("asc");
    assert_eq!(oldest[0].id, ids[0]);
    let newest = store.list_raw_captures(&filter(true)).await.expect("desc");
    assert_eq!(newest[0].id, ids[2]);
}
