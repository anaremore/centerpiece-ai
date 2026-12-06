//! Issue #12d: encrypted profile storage (`MIGRATION_V6`), proposals and the undo ring.

use chrono::{Duration, TimeZone, Utc};
use core_store::{GoalFilter, ProfileStore, SqliteStore, StoreKey, UndoOutcome, UndoScope};
use core_types::{
    DomainTag, ProfileChangeKind, ProposalDecision, ProposalDraft, ProposalKind, ProposalStatus,
    TrustTaint, TrustedProposalSource, MAX_PROFILE_REVISIONS, PROPOSAL_TTL_DAYS,
};
use rusqlite::Connection;
use tempfile::TempDir;

fn witness() -> TrustedProposalSource {
    TrustedProposalSource::from_loopback_chat(TrustTaint::TrustedUser).expect("trusted")
}

fn t0() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 4, 9, 0, 0).unwrap()
}

fn undone(outcome: UndoOutcome) -> core_types::ProfileRevision {
    match outcome {
        UndoOutcome::Undone(rev) => rev,
        other => panic!("expected an undo, got {other:?}"),
    }
}

fn open() -> (TempDir, SqliteStore, std::path::PathBuf) {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("profile.db");
    let store = SqliteStore::open(&path, StoreKey::from_bytes([7; 32])).expect("open");
    (dir, store, path)
}

#[tokio::test]
async fn profile_text_is_encrypted_at_rest_and_bound_to_its_row() {
    let (_dir, store, path) = open();
    let (a, _) = store
        .create_user_goal(
            &witness(),
            DomainTag::Finance,
            "keep dining out under $400/mo",
            t0(),
        )
        .await
        .expect("goal")
        .expect("new");
    let (b, _) = store
        .create_user_goal(&witness(), DomainTag::Health, "walk 8000 steps a day", t0())
        .await
        .expect("goal")
        .expect("new");
    store
        .add_style_directive(&witness(), "Keep QuickChat answers brief", t0())
        .await
        .expect("style")
        .expect("new");

    // Without sqlcipher pages are readable; the columns must still not be.
    #[cfg(not(feature = "sqlcipher"))]
    {
        let raw = std::fs::read(&path).expect("db bytes");
        let wal = std::fs::read(path.with_extension("db-wal")).unwrap_or_default();
        for needle in [
            "dining out",
            "8000 steps",
            "QuickChat answers",
            "Finance goal",
        ] {
            let n = needle.as_bytes();
            assert!(!raw.windows(n.len()).any(|w| w == n), "{needle} in db");
            assert!(!wal.windows(n.len()).any(|w| w == n), "{needle} in wal");
        }

        // Row-bound AAD: a ciphertext swapped into another row (or domain) does not decrypt.
        let conn = Connection::open(&path).expect("raw conn");
        let enc_a: Vec<u8> = conn
            .query_row(
                "SELECT text_enc FROM user_goals WHERE id = ?1",
                [a.id.to_string()],
                |row| row.get(0),
            )
            .expect("enc");
        conn.execute(
            "UPDATE user_goals SET text_enc = ?1 WHERE id = ?2",
            rusqlite::params![enc_a, b.id.to_string()],
        )
        .expect("swap");
        drop(conn);
        assert!(store.list_user_goals(&GoalFilter::default()).await.is_err());
    }
    #[cfg(feature = "sqlcipher")]
    let _ = (&path, a, b);
}

#[tokio::test]
async fn goals_filter_by_domain_and_status_and_never_public() {
    let (_dir, store, _) = open();
    let (finance, _) = store
        .create_user_goal(&witness(), DomainTag::Finance, "save for a mortgage", t0())
        .await
        .unwrap()
        .unwrap();
    store
        .create_user_goal(&witness(), DomainTag::Health, "sleep by 11", t0())
        .await
        .unwrap()
        .unwrap();
    // Duplicate active goal: nothing new.
    assert!(store
        .create_user_goal(
            &witness(),
            DomainTag::Finance,
            "Save for a  mortgage.",
            t0()
        )
        .await
        .unwrap()
        .is_none());
    assert!(store
        .create_user_goal(&witness(), DomainTag::Public, "learn the piano", t0())
        .await
        .is_err());

    let only_finance = GoalFilter {
        domain: Some(DomainTag::Finance),
        active_only: true,
    };
    assert_eq!(store.list_user_goals(&only_finance).await.unwrap().len(), 1);
    store
        .archive_user_goal(finance.id, t0())
        .await
        .unwrap()
        .unwrap();
    assert!(store
        .list_user_goals(&only_finance)
        .await
        .unwrap()
        .is_empty());
    assert!(store
        .archive_user_goal(finance.id, t0())
        .await
        .unwrap()
        .is_none());
    let all = store.list_user_goals(&GoalFilter::default()).await.unwrap();
    assert_eq!(all.len(), 2);
}

/// Invariant: `undo` restores exactly the state before the latest change, one step at a time.
#[tokio::test]
async fn undo_rolls_back_each_change_atomically() {
    let (_dir, store, _) = open();
    let active = GoalFilter {
        domain: None,
        active_only: true,
    };
    let s1 = store
        .add_style_directive(&witness(), "Use bullet points", t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.kind, ProfileChangeKind::StyleAdded);
    let (goal, _) = store
        .create_user_goal(&witness(), DomainTag::Finance, "pay off the car loan", t0())
        .await
        .unwrap()
        .unwrap();
    store
        .archive_user_goal(goal.id, t0())
        .await
        .unwrap()
        .unwrap();
    assert!(store.list_user_goals(&active).await.unwrap().is_empty());

    // Undo the archive: the goal is active again.
    let rev = undone(
        store
            .undo_last_profile_change(UndoScope::Latest, t0())
            .await
            .unwrap(),
    );
    assert_eq!(rev.kind, ProfileChangeKind::GoalArchived);
    let goals = store.list_user_goals(&active).await.unwrap();
    assert_eq!(goals.len(), 1);
    assert_eq!(goals[0].id, goal.id);

    // Undo the creation: the goal is gone, not just archived.
    let rev = undone(
        store
            .undo_last_profile_change(UndoScope::Latest, t0())
            .await
            .unwrap(),
    );
    assert_eq!(rev.kind, ProfileChangeKind::GoalAdded);
    assert!(store
        .list_user_goals(&GoalFilter::default())
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        store.get_user_profile().await.unwrap().style,
        ["Use bullet points"]
    );

    // Undo the style.
    undone(
        store
            .undo_last_profile_change(UndoScope::Latest, t0())
            .await
            .unwrap(),
    );
    assert!(store.get_user_profile().await.unwrap().style.is_empty());
    assert_eq!(
        store
            .undo_last_profile_change(UndoScope::Latest, t0())
            .await
            .unwrap(),
        UndoOutcome::Nothing
    );
    assert!(store.latest_profile_revision().await.unwrap().is_none());
}

#[tokio::test]
async fn revisions_are_a_bounded_ring() {
    let (_dir, store, path) = open();
    for i in 0..(MAX_PROFILE_REVISIONS + 7) {
        let (goal, _) = store
            .create_user_goal(
                &witness(),
                DomainTag::Notes,
                &format!("goal number {i}"),
                t0(),
            )
            .await
            .unwrap()
            .unwrap();
        store
            .archive_user_goal(goal.id, t0())
            .await
            .unwrap()
            .unwrap();
    }
    drop(store);
    let conn = Connection::open(&path).expect("raw");
    let count: i64 = conn
        .query_row("SELECT count(*) FROM profile_revisions", [], |r| r.get(0))
        .expect("count");
    assert_eq!(count as usize, MAX_PROFILE_REVISIONS);
}

#[tokio::test]
async fn proposals_deduplicate_expire_after_14_days_and_apply_on_approval() {
    let (_dir, store, _) = open();
    let draft = ProposalDraft {
        kind: ProposalKind::Goal,
        domain: DomainTag::Finance,
        text: "save for a mortgage".to_owned(),
    };
    let p = store
        .create_profile_proposal(&witness(), &draft, t0())
        .await
        .unwrap()
        .expect("created");
    assert_eq!(p.expires_at, t0() + Duration::days(PROPOSAL_TTL_DAYS));
    // Same text again: deduplicated.
    assert!(store
        .create_profile_proposal(&witness(), &draft, t0())
        .await
        .unwrap()
        .is_none());

    // Still pending the day before it expires, gone after.
    let day13 = t0() + Duration::days(PROPOSAL_TTL_DAYS - 1);
    assert_eq!(
        store
            .list_profile_proposals(day13, true)
            .await
            .unwrap()
            .len(),
        1
    );
    let day14 = t0() + Duration::days(PROPOSAL_TTL_DAYS);
    assert!(store
        .list_profile_proposals(day14, true)
        .await
        .unwrap()
        .is_empty());
    assert!(store
        .decide_profile_proposal(p.id, ProposalDecision::Approve, day14)
        .await
        .unwrap()
        .is_none());
    assert_eq!(store.expire_profile_proposals(day14).await.unwrap(), 1);

    // An expired proposal may come back; approving it adds the goal with a revision.
    let again = store
        .create_profile_proposal(&witness(), &draft, day14)
        .await
        .unwrap()
        .expect("re-proposed");
    let outcome = store
        .decide_profile_proposal(again.id, ProposalDecision::Approve, day14)
        .await
        .unwrap()
        .expect("decided");
    assert_eq!(outcome.proposal.status, ProposalStatus::Approved);
    assert_eq!(
        outcome.revision.expect("revision").kind,
        ProfileChangeKind::GoalAdded
    );
    assert!(store
        .decide_profile_proposal(again.id, ProposalDecision::Dismiss, day14)
        .await
        .unwrap()
        .is_none());

    // Dismissed style suggestions do not come back.
    let style = ProposalDraft {
        kind: ProposalKind::Style,
        domain: DomainTag::Public,
        text: "Prefer short answers".to_owned(),
    };
    let s = store
        .create_profile_proposal(&witness(), &style, day14)
        .await
        .unwrap()
        .unwrap();
    let dismissed = store
        .decide_profile_proposal(s.id, ProposalDecision::Dismiss, day14)
        .await
        .unwrap()
        .unwrap();
    assert!(dismissed.revision.is_none());
    assert!(store
        .create_profile_proposal(&witness(), &style, day14)
        .await
        .unwrap()
        .is_none());
    assert!(store.get_user_profile().await.unwrap().style.is_empty());
}

/// Review S2/S3: a scoped undo checks the latest revision inside the transaction and changes
/// nothing when the scope does not match.
#[tokio::test]
async fn scoped_undo_never_rolls_back_a_different_or_old_change() {
    let (_dir, store, _) = open();
    let older = store
        .add_style_directive(&witness(), "Use bullet points", t0())
        .await
        .unwrap()
        .unwrap();
    let later = t0() + Duration::minutes(11);
    let newer = store
        .add_style_directive(&witness(), "Keep answers brief", later)
        .await
        .unwrap()
        .unwrap();

    // An [Undo] for the older change: stale, nothing rolled back.
    assert_eq!(
        store
            .undo_last_profile_change(UndoScope::Revision(older.id), later)
            .await
            .unwrap(),
        UndoOutcome::Stale
    );
    assert_eq!(
        store.latest_profile_revision().await.unwrap().map(|r| r.id),
        Some(newer.id)
    );
    assert_eq!(store.get_user_profile().await.unwrap().style.len(), 2);

    // "Undo that" 11 minutes after the newest change, with a 10-minute window: nothing.
    let much_later = later + Duration::minutes(11);
    assert_eq!(
        store
            .undo_last_profile_change(
                UndoScope::CreatedSince(much_later - Duration::minutes(10)),
                much_later
            )
            .await
            .unwrap(),
        UndoOutcome::Nothing
    );
    assert_eq!(store.get_user_profile().await.unwrap().style.len(), 2);

    // The matching revision id, or a recent enough change, is undone.
    let rev = undone(
        store
            .undo_last_profile_change(UndoScope::Revision(newer.id), later)
            .await
            .unwrap(),
    );
    assert_eq!(rev.id, newer.id);
    let rev = undone(
        store
            .undo_last_profile_change(UndoScope::CreatedSince(t0()), later)
            .await
            .unwrap(),
    );
    assert_eq!(rev.id, older.id);
    assert_eq!(
        store
            .undo_last_profile_change(UndoScope::Revision(older.id), later)
            .await
            .unwrap(),
        UndoOutcome::Stale
    );
}

/// Review S1: one style rule can be removed, and the removal is undoable.
#[tokio::test]
async fn a_single_style_directive_can_be_removed_and_restored() {
    let (_dir, store, _) = open();
    for text in ["Use bullet points", "Keep answers brief"] {
        store
            .add_style_directive(&witness(), text, t0())
            .await
            .unwrap()
            .unwrap();
    }
    let removed = store
        .remove_style_directive("use bullet points.", t0())
        .await
        .unwrap()
        .expect("removed");
    assert_eq!(removed.kind, ProfileChangeKind::StyleRemoved);
    assert_eq!(
        store.get_user_profile().await.unwrap().style,
        ["Keep answers brief"]
    );
    assert!(store
        .remove_style_directive("Use bullet points", t0())
        .await
        .unwrap()
        .is_none());
    undone(
        store
            .undo_last_profile_change(UndoScope::Revision(removed.id), t0())
            .await
            .unwrap(),
    );
    assert_eq!(
        store.get_user_profile().await.unwrap().style,
        ["Use bullet points", "Keep answers brief"]
    );
}
