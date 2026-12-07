//! Issue #83 (ADR-051): encrypted custom views, their revision history and `forget_since`.

use chrono::{Duration, Utc};
use core_store::{
    CustomViewStore, ForgetStore, SqliteStore, StoreError, StoreKey, MAX_CUSTOM_VIEWS,
    MAX_CUSTOM_VIEW_REVISIONS,
};
use core_types::SurfaceSpec;
use serde_json::json;
use tempfile::TempDir;

fn open(dir: &TempDir) -> (SqliteStore, std::path::PathBuf) {
    let path = dir.path().join("store.db");
    let store = SqliteStore::open(&path, StoreKey::from_bytes([9; 32])).expect("open");
    (store, path)
}

fn spec(title: &str, category: &str) -> SurfaceSpec {
    SurfaceSpec::from_json(
        &json!({
            "schema": "surface.v1",
            "title": title,
            "widgets": [{
                "type": "bar_chart", "id": "spend", "title": format!("{title} spend"),
                "query": {"source": "ledger_transactions", "range": {"last_days": 30},
                          "filter": {"category": category}, "group_by": "day", "aggregate": "sum"}
            }]
        })
        .to_string(),
    )
    .expect("valid spec")
}

#[tokio::test]
async fn views_keep_an_append_only_history_and_restore_as_a_new_revision() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("store");
    let t0 = Utc::now() - Duration::hours(3);
    let v1 = spec("First", "food");
    let created = store.create_custom_view(&v1, t0).await.expect("create");
    assert_eq!(created.rev, 1);
    assert_eq!(
        store.get_custom_view(created.id).await.expect("get"),
        Some(created.clone())
    );

    let v2 = spec("Second", "rent");
    let v3 = spec("Third", "fuel");
    let updated = store
        .update_custom_view(created.id, &v2, t0 + Duration::hours(1))
        .await
        .expect("update")
        .expect("exists");
    assert_eq!((updated.rev, &updated.spec), (2, &v2));
    store
        .update_custom_view(created.id, &v3, t0 + Duration::hours(2))
        .await
        .expect("update")
        .expect("exists");

    let history = store
        .list_custom_view_revisions(created.id)
        .await
        .expect("history");
    let revs: Vec<(u32, &str)> = history
        .iter()
        .map(|r| (r.rev, r.spec.title.as_str()))
        .collect();
    assert_eq!(revs, [(3, "Third"), (2, "Second"), (1, "First")]);

    let restored = store
        .restore_custom_view_revision(created.id, 1, t0 + Duration::hours(3))
        .await
        .expect("restore")
        .expect("exists");
    assert_eq!((restored.rev, &restored.spec), (4, &v1));
    assert_eq!(
        store
            .list_custom_view_revisions(created.id)
            .await
            .expect("h")
            .len(),
        4
    );
    assert!(store
        .restore_custom_view_revision(created.id, 99, Utc::now())
        .await
        .expect("missing rev")
        .is_none());
    assert_eq!(
        store.list_custom_views().await.expect("list"),
        vec![restored]
    );

    assert!(store.delete_custom_view(created.id).await.expect("delete"));
    assert!(store
        .get_custom_view(created.id)
        .await
        .expect("get")
        .is_none());
    assert!(store
        .list_custom_view_revisions(created.id)
        .await
        .expect("h")
        .is_empty());
    assert!(store
        .update_custom_view(created.id, &v2, Utc::now())
        .await
        .expect("update gone")
        .is_none());
}

#[tokio::test]
async fn invalid_specs_caps_and_pruning_are_enforced() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("store");
    // A spec built in code (not parsed) that breaks a rule is still refused before sealing.
    let mut bad = spec("Bad", "food");
    bad.widgets = vec![bad.widgets[0].clone(); 13];
    assert!(matches!(
        store.create_custom_view(&bad, Utc::now()).await,
        Err(StoreError::InvalidData(_))
    ));
    let view = store
        .create_custom_view(&spec("Ok", "food"), Utc::now())
        .await
        .expect("create");
    assert!(matches!(
        store.update_custom_view(view.id, &bad, Utc::now()).await,
        Err(StoreError::InvalidData(_))
    ));

    for i in 0..40 {
        store
            .update_custom_view(view.id, &spec(&format!("Rev {i}"), "food"), Utc::now())
            .await
            .expect("update")
            .expect("exists");
    }
    let history = store
        .list_custom_view_revisions(view.id)
        .await
        .expect("history");
    assert_eq!(history.len(), MAX_CUSTOM_VIEW_REVISIONS);
    assert_eq!(history[0].rev, 41);
    assert!(store
        .restore_custom_view_revision(view.id, 1, Utc::now())
        .await
        .expect("pruned")
        .is_none());

    for i in 1..MAX_CUSTOM_VIEWS {
        store
            .create_custom_view(&spec(&format!("View {i}"), "food"), Utc::now())
            .await
            .expect("under the cap");
    }
    assert!(matches!(
        store
            .create_custom_view(&spec("One too many", "food"), Utc::now())
            .await,
        Err(StoreError::LimitReached(_))
    ));
}

/// The panic button: a view created inside the window goes with its history; an older view
/// edited inside the window goes back to its last earlier revision (its current copy must not
/// keep the forgotten spec); an untouched older view stays. Fails without the `forget_since`
/// wiring (all three survive, and view A still shows "Edited").
#[tokio::test]
async fn forget_since_wipes_recent_views_and_rolls_back_recent_edits() {
    let dir = TempDir::new().expect("tempdir");
    let (store, _) = open(&dir);
    let now = Utc::now();
    let old = now - Duration::days(2);
    let a = store
        .create_custom_view(&spec("Original", "food"), old)
        .await
        .expect("a");
    store
        .update_custom_view(a.id, &spec("Edited", "rent"), now - Duration::minutes(5))
        .await
        .expect("edit")
        .expect("exists");
    let b = store
        .create_custom_view(&spec("Brand new", "fuel"), now - Duration::minutes(3))
        .await
        .expect("b");
    store
        .update_custom_view(
            b.id,
            &spec("Brand new 2", "fuel"),
            now - Duration::minutes(2),
        )
        .await
        .expect("edit b")
        .expect("exists");
    let c = store
        .create_custom_view(&spec("Untouched", "food"), old)
        .await
        .expect("c");

    let counts = store
        .forget_since(now - Duration::minutes(15))
        .await
        .expect("forget");
    assert_eq!(counts.custom_views, 1);
    assert_eq!(counts.custom_view_revisions, 3, "b's two and a's edit");

    let a_now = store
        .get_custom_view(a.id)
        .await
        .expect("a")
        .expect("a stays");
    assert_eq!((a_now.rev, a_now.spec.title.as_str()), (1, "Original"));
    assert_eq!(a_now.updated_at, a.created_at);
    assert_eq!(
        store
            .list_custom_view_revisions(a.id)
            .await
            .expect("h")
            .len(),
        1
    );
    assert!(store.get_custom_view(b.id).await.expect("b").is_none());
    assert!(store
        .list_custom_view_revisions(b.id)
        .await
        .expect("h")
        .is_empty());
    assert_eq!(store.get_custom_view(c.id).await.expect("c"), Some(c));

    // A later edit continues the history after the surviving revision.
    let next = store
        .update_custom_view(a.id, &spec("After", "food"), Utc::now())
        .await
        .expect("edit")
        .expect("exists");
    assert_eq!(next.rev, 2);
}

#[cfg(not(feature = "sqlcipher"))]
mod on_disk {
    use super::*;
    use rusqlite::{params, Connection};

    fn raw(path: &std::path::Path) -> Connection {
        Connection::open(path).expect("raw open")
    }

    fn file_contains(path: &std::path::Path, needle: &[u8]) -> bool {
        let mut hit = false;
        for suffix in ["", "-wal", "-shm"] {
            let file = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
            if let Ok(bytes) = std::fs::read(&file) {
                hit |= bytes.windows(needle.len()).any(|w| w == needle);
            }
        }
        hit
    }

    /// Titles and filter values exist only as `VaultCipher` blobs, in the database and its WAL.
    #[tokio::test]
    async fn specs_and_titles_are_never_plaintext_on_disk() {
        let dir = TempDir::new().expect("tempdir");
        let (store, path) = open(&dir);
        let view = store
            .create_custom_view(&spec("ZebraInsulinBoard", "QuokkaPharmacy"), Utc::now())
            .await
            .expect("create");
        store
            .update_custom_view(
                view.id,
                &spec("ZebraInsulinBoard2", "QuokkaPharmacy"),
                Utc::now(),
            )
            .await
            .expect("update");
        store.checkpoint_wal().await.expect("checkpoint");
        assert!(!file_contains(&path, b"ZebraInsulin"));
        assert!(!file_contains(&path, b"QuokkaPharmacy"));
        assert!(
            !file_contains(&path, b"last_days"),
            "even the query is sealed"
        );
        let magic: Vec<u8> = raw(&path)
            .query_row("SELECT substr(spec_enc, 1, 4) FROM custom_views", [], |r| {
                r.get(0)
            })
            .expect("blob");
        assert_eq!(magic, b"CPV2");
    }

    fn is_crypto<T: std::fmt::Debug>(result: &Result<T, StoreError>) -> bool {
        matches!(result, Err(StoreError::Crypto(_)))
    }

    /// Someone holding the file but not the key cannot change, move, swap or relabel a spec:
    /// every such row fails authentication instead of being shown.
    #[tokio::test]
    async fn tampered_moved_or_relabelled_specs_fail_closed() {
        let dir = TempDir::new().expect("tempdir");
        let (store, path) = open(&dir);
        let a = store
            .create_custom_view(&spec("Alpha", "food"), Utc::now())
            .await
            .expect("a");
        let b = store
            .create_custom_view(&spec("Beta", "rent"), Utc::now())
            .await
            .expect("b");
        store
            .update_custom_view(a.id, &spec("Alpha 2", "food"), Utc::now())
            .await
            .expect("a2");
        let conn = raw(&path);
        let (a_id, b_id) = (a.id.to_string(), b.id.to_string());

        // 1. One flipped ciphertext bit.
        let mut blob: Vec<u8> = conn
            .query_row(
                "SELECT spec_enc FROM custom_views WHERE id = ?1",
                params![&b_id],
                |r| r.get(0),
            )
            .expect("b blob");
        *blob.last_mut().expect("non-empty") ^= 0x01;
        conn.execute(
            "UPDATE custom_views SET spec_enc = ?1 WHERE id = ?2",
            params![blob, &b_id],
        )
        .expect("flip");
        assert!(store.get_custom_view(b.id).await.is_err());
        assert!(
            store.list_custom_views().await.is_err(),
            "list never skips a bad row silently"
        );
        conn.execute("DELETE FROM custom_views WHERE id = ?1", params![&b_id])
            .expect("drop b");
        let b = store
            .create_custom_view(&spec("Beta", "rent"), Utc::now())
            .await
            .expect("b again");
        let b_id = b.id.to_string();

        // 2. Another view's valid blob moved onto this row.
        let original_a: Vec<u8> = conn
            .query_row(
                "SELECT spec_enc FROM custom_views WHERE id = ?1",
                params![&a_id],
                |r| r.get(0),
            )
            .expect("a blob");
        conn.execute(
            "UPDATE custom_views SET spec_enc = (SELECT spec_enc FROM custom_views WHERE id = ?1) WHERE id = ?2",
            params![&b_id, &a_id],
        )
        .expect("swap");
        assert!(is_crypto(&store.get_custom_view(a.id).await));

        // 3. The view's own revision blob copied into the current copy (cross-table move).
        conn.execute(
            "UPDATE custom_views SET spec_enc = (SELECT spec_enc FROM custom_view_revisions WHERE view_id = ?1 AND rev = 2) WHERE id = ?1",
            params![&a_id],
        )
        .expect("cross-table");
        assert!(is_crypto(&store.get_custom_view(a.id).await));

        // 4. The genuine blob back, but relabelled as another revision.
        conn.execute(
            "UPDATE custom_views SET spec_enc = ?1, current_rev = 1 WHERE id = ?2",
            params![&original_a, &a_id],
        )
        .expect("relabel");
        assert!(is_crypto(&store.get_custom_view(a.id).await));
        conn.execute(
            "UPDATE custom_views SET current_rev = 2 WHERE id = ?1",
            params![&a_id],
        )
        .expect("put back");
        assert_eq!(
            store
                .get_custom_view(a.id)
                .await
                .expect("intact")
                .expect("a")
                .rev,
            2
        );

        // 5. An old revision's blob replayed under a newer revision number.
        conn.execute(
            "UPDATE custom_view_revisions SET spec_enc = (SELECT spec_enc FROM custom_view_revisions WHERE view_id = ?1 AND rev = 1) WHERE view_id = ?1 AND rev = 2",
            params![&a_id],
        )
        .expect("replay");
        assert!(is_crypto(&store.list_custom_view_revisions(a.id).await));
        assert!(is_crypto(
            &store
                .restore_custom_view_revision(a.id, 2, Utc::now())
                .await
        ));

        // A different key opens nothing.
        drop(store);
        let other = SqliteStore::open(&path, StoreKey::from_bytes([10; 32])).expect("reopen");
        assert!(is_crypto(&other.get_custom_view(b.id).await));
    }
}
