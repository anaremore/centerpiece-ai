//! Tier A unit & adversarial tests for Issue #115a (`ADR-063`): first-class encrypted `emails`
//! and `calendar_events` tables, row-bound AEAD tamper resistance, `forget_since` / disconnect
//! erasure, and idempotent `raw_captures` backfill with cancelled tombstones.

use chrono::{Duration, NaiveDate, Utc};
use core_types::{
    CalendarEventRecord, CalendarEventStatus, DomainTag, EmailRecord, RawCapture, TrustTaint,
};
use rusqlite::params;
use serde_json::json;
use uuid::Uuid;

use super::calendar_events::calendar_event_embedding_aad;
use super::emails::email_embedding_aad;
use super::memory_search::open_embedding;
use super::{fmt_ts, SqliteStore};
use crate::{
    BackfillCounts, CalendarEventFilter, CalendarEventStore, EmailFilter, EmailStore, ForgetStore,
    RawCaptureStore, StoreError, StoreKey, VaultCipher,
};

fn sample_email(source: &str, ext: &str, subject: &str, from: &str, received_at: chrono::DateTime<Utc>) -> EmailRecord {
    EmailRecord {
        id: Uuid::new_v4(),
        source: source.to_owned(),
        external_id: ext.to_owned(),
        thread_key: Some(format!("thr-{ext}")),
        message_id: Some(format!("<{ext}@example.com>")),
        from: from.to_owned(),
        to: vec!["owner@example.com".to_owned()],
        cc: vec![],
        subject: subject.to_owned(),
        snippet: format!("Snippet for {subject}"),
        body_preview: format!("Full body preview for {subject} from {from}"),
        labels: vec!["INBOX".to_owned()],
        account_label: Some("personal".to_owned()),
        received_at,
        is_unread: true,
        has_attachment: false,
        trust: TrustTaint::UntrustedExternal,
        updated_at: received_at,
        deleted_at: None,
    }
}

fn sample_event(
    source: &str,
    cal: &str,
    ext: &str,
    title: &str,
    starts_at: chrono::DateTime<Utc>,
    ends_at: chrono::DateTime<Utc>,
) -> CalendarEventRecord {
    CalendarEventRecord {
        id: Uuid::new_v4(),
        source: source.to_owned(),
        external_id: ext.to_owned(),
        calendar_id: cal.to_owned(),
        starts_at,
        ends_at,
        all_day: false,
        local_date: Some(starts_at.format("%Y-%m-%d").to_string()),
        tzid: Some("America/Chicago".to_owned()),
        status: CalendarEventStatus::Confirmed,
        trust: TrustTaint::UntrustedExternal,
        title: title.to_owned(),
        location: Some("Room 4B".to_owned()),
        description_preview: Some("Quarterly planning".to_owned()),
        attendees: vec!["sam@example.com".to_owned()],
        organizer: Some("alex@example.com".to_owned()),
        html_link: Some("https://calendar.example/event/1".to_owned()),
        recurrence_id: None,
        updated_at: Utc::now(),
    }
}

#[tokio::test]
async fn email_and_calendar_roundtrip_enforces_untrusted_and_zero_plaintext_on_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("vault.db");
    let key = StoreKey::from_bytes([115; 32]);
    let store = SqliteStore::open(&db_path, key.clone()).expect("open");
    let now = Utc::now();

    let mut email = sample_email(
        "imap:personal",
        "Divorce-Lawyer-Canary:1:42",
        "SECRET_SUBJECT_CANARY_88",
        "SECRET_SENDER_CANARY_88 <alice@example.com>",
        now,
    );
    email.thread_key = Some("<jsmith-canary@lawfirm.example>".to_owned());
    email.message_id = Some("<jsmith-canary@lawfirm.example>".to_owned());
    // Attempt to smuggle `TrustedUser`: store MUST force `UntrustedExternal`.
    email.trust = TrustTaint::TrustedUser;
    store.upsert_emails(std::slice::from_ref(&email)).await.expect("upsert email");

    let mut event = sample_event(
        "google:personal:calendar",
        "alice.canary@example.com",
        "caldav-uid-canary@corp.example",
        "SECRET_EVENT_TITLE_CANARY_99",
        now + Duration::hours(2),
        now + Duration::hours(3),
    );
    event.location = Some("SECRET_LOCATION_CANARY_99".to_owned());
    event.recurrence_id = Some("rec-canary-99".to_owned());
    event.trust = TrustTaint::TrustedUser;
    store.upsert_calendar_events(std::slice::from_ref(&event)).await.expect("upsert event");

    let emails = store.list_emails(&EmailFilter::default()).await.expect("list emails");
    assert_eq!(emails.len(), 1);
    assert_eq!(emails[0].subject, "SECRET_SUBJECT_CANARY_88");
    assert_eq!(emails[0].external_id, "Divorce-Lawyer-Canary:1:42");
    assert_eq!(emails[0].thread_key.as_deref(), Some("<jsmith-canary@lawfirm.example>"));
    assert_eq!(emails[0].trust, TrustTaint::UntrustedExternal);

    let events = store
        .list_calendar_events(&CalendarEventFilter::default())
        .await
        .expect("list events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].title, "SECRET_EVENT_TITLE_CANARY_99");
    assert_eq!(events[0].calendar_id, "alice.canary@example.com");
    assert_eq!(events[0].external_id, "caldav-uid-canary@corp.example");
    assert_eq!(events[0].trust, TrustTaint::UntrustedExternal);

    // Checkpoint WAL (TRUNCATE) and verify zero plaintext PII — including calendar_id email,
    // IMAP folder name in external_id, RFC 5322 Message-ID, CalDAV UID, and recurrence_id —
    // exists anywhere in the raw SQLite file bytes OR in `Debug` output (B1).
    store.checkpoint_wal().await.expect("checkpoint");
    let raw_bytes = std::fs::read(&db_path).expect("read db");
    let email_dbg = format!("{:?}", emails[0]);
    let event_dbg = format!("{:?}", events[0]);
    for canary in [
        "SECRET_SUBJECT_CANARY_88",
        "SECRET_SENDER_CANARY_88",
        "SECRET_EVENT_TITLE_CANARY_99",
        "SECRET_LOCATION_CANARY_99",
        "alice.canary@example.com",
        "Divorce-Lawyer-Canary",
        "jsmith-canary@lawfirm.example",
        "caldav-uid-canary@corp.example",
        "rec-canary-99",
    ] {
        assert!(
            !raw_bytes.windows(canary.len()).any(|w| w == canary.as_bytes()),
            "plaintext PII canary {canary:?} leaked onto disk"
        );
        assert!(
            !email_dbg.contains(canary),
            "plaintext PII canary {canary:?} leaked in EmailRecord::Debug: {email_dbg}"
        );
        assert!(
            !event_dbg.contains(canary),
            "plaintext PII canary {canary:?} leaked in CalendarEventRecord::Debug: {event_dbg}"
        );
    }

    // Encrypted embeddings round-trip via CAS and verify row-bound AAD.
    let vec_data = [0.25_f32, -0.5, 0.75, 1.0];
    assert!(
        store
            .set_email_embedding_if_unchanged(emails[0].id, "nomic-embed", &vec_data, emails[0].updated_at)
            .await
            .expect("email embed")
    );
    assert!(
        !store
            .set_email_embedding_if_unchanged(
                emails[0].id,
                "nomic-embed",
                &vec_data,
                emails[0].updated_at - Duration::seconds(1),
            )
            .await
            .expect("stale cas")
    );
    assert!(
        store
            .set_calendar_event_embedding_if_unchanged(
                events[0].id,
                "nomic-embed",
                &vec_data,
                events[0].updated_at,
            )
            .await
            .expect("cal embed")
    );
    let cipher = VaultCipher::new(key);
    let email_id_s = emails[0].id.to_string();
    let event_id_s = events[0].id.to_string();
    let (e_blob, c_blob): (Vec<u8>, Vec<u8>) = store
        .with_reader(move |conn, _| {
            let e: Vec<u8> = conn.query_row(
                "SELECT embedding_enc FROM emails WHERE id = ?1",
                params![email_id_s],
                |r| r.get(0),
            )?;
            let c: Vec<u8> = conn.query_row(
                "SELECT embedding_enc FROM calendar_events WHERE id = ?1",
                params![event_id_s],
                |r| r.get(0),
            )?;
            Ok((e, c))
        })
        .await
        .expect("blobs");
    let e_aad = email_embedding_aad(
        &emails[0].id.to_string(),
        &emails[0].source,
        "untrusted_external",
        "nomic-embed",
    );
    let c_aad = calendar_event_embedding_aad(
        &events[0].id.to_string(),
        &events[0].source,
        "untrusted_external",
        "nomic-embed",
    );
    assert_eq!(open_embedding(&cipher, &e_aad, &e_blob).as_deref().map(Vec::as_slice), Some(&vec_data[..]));
    assert_eq!(open_embedding(&cipher, &c_aad, &c_blob).as_deref().map(Vec::as_slice), Some(&vec_data[..]));
    // Cross-table / tampered model AAD fails closed.
    assert!(open_embedding(&cipher, &c_aad, &e_blob).is_none());
    assert!(open_embedding(&cipher, &e_aad, &c_blob).is_none());
}

/// Adversarial test: mutating any bound metadata column (`id`, `source`, `external_id`,
/// `calendar_id`, `trust`) or swapping `payload_enc` between two rows MUST fail decryption with
/// `StoreError::Crypto`.
#[tokio::test]
async fn row_bound_aad_rejects_metadata_tampering_and_cross_row_payload_swap() {
    let now = Utc::now();

    // 1. Emails metadata tampers (B1 + SF3: blind indexes + query-critical columns bound in AAD).
    let email_tampers: &[(&str, &str)] = &[
        ("source", "UPDATE emails SET source = 'imap:spoofed' WHERE id = ?1"),
        ("external_id_index", "UPDATE emails SET external_id_index = 'spoofed-ext' WHERE id = ?1"),
        ("thread_key_index", "UPDATE emails SET thread_key_index = 'spoofed-tk' WHERE id = ?1"),
        ("received_at", "UPDATE emails SET received_at = '2020-01-01T00:00:00Z' WHERE id = ?1"),
        ("is_unread", "UPDATE emails SET is_unread = 0 WHERE id = ?1"),
        ("deleted_at", "UPDATE emails SET deleted_at = '2026-12-09T00:00:00Z' WHERE id = ?1"),
        ("id", "UPDATE emails SET id = '00000000-0000-0000-0000-000000000001' WHERE id = ?1"),
    ];
    for (label, sql) in email_tampers {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([21; 32])).expect("store");
        let e = sample_email("google:me:gmail", "m1", "Hi", "a@b.com", now);
        store.upsert_emails(std::slice::from_ref(&e)).await.expect("upsert");
        let id = e.id.to_string();
        let sql = (*sql).to_owned();
        store
            .with_writer(move |conn, _| {
                conn.execute(&sql, params![id])?;
                Ok(())
            })
            .await
            .expect("tamper");
        let err = store
            .list_emails(&EmailFilter {
                include_deleted: true,
                ..EmailFilter::default()
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, StoreError::Crypto(_)),
            "email tamper ({label}) must fail with Crypto, got {err:?}"
        );
    }
    // `CHECK (trust = 'untrusted_external')` rejects trust elevation at the SQLite layer itself.
    {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([21; 32])).expect("store");
        let e = sample_email("google:me:gmail", "m1", "Hi", "a@b.com", now);
        store.upsert_emails(std::slice::from_ref(&e)).await.expect("upsert");
        let id = e.id.to_string();
        let err = store
            .with_writer(move |conn, _| {
                conn.execute("UPDATE emails SET trust = 'trusted_user' WHERE id = ?1", params![id])?;
                Ok(())
            })
            .await;
        assert!(err.is_err(), "emails CHECK constraint must reject trust='trusted_user'");
    }

    // 2. Emails cross-row ciphertext swap.
    {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([22; 32])).expect("store");
        let e1 = sample_email("google:me:gmail", "m1", "First", "a@b.com", now);
        let e2 = sample_email("google:me:gmail", "m2", "Second", "c@d.com", now);
        store.upsert_emails(&[e1.clone(), e2.clone()]).await.expect("upsert");
        let (id1, id2) = (e1.id.to_string(), e2.id.to_string());
        store
            .with_writer(move |conn, _| {
                let blob2: Vec<u8> = conn.query_row(
                    "SELECT payload_enc FROM emails WHERE id = ?1",
                    params![&id2],
                    |r| r.get(0),
                )?;
                conn.execute(
                    "UPDATE emails SET payload_enc = ?1 WHERE id = ?2",
                    params![blob2, &id1],
                )?;
                Ok(())
            })
            .await
            .expect("swap");
        let err = store.list_emails(&EmailFilter::default()).await.unwrap_err();
        assert!(matches!(err, StoreError::Crypto(_)), "swap must fail: {err:?}");
    }

    // 3. Calendar events metadata tampers (B1 + SF3: blind indexes + query-critical columns,
    //    including flipping `status` from `'cancelled'` back to `'confirmed'`).
    let cal_tampers: &[(&str, &str)] = &[
        ("source", "UPDATE calendar_events SET source = 'caldav:spoofed' WHERE id = ?1"),
        ("calendar_id_index", "UPDATE calendar_events SET calendar_id_index = 'other' WHERE id = ?1"),
        ("external_id_index", "UPDATE calendar_events SET external_id_index = 'spoofed-ev' WHERE id = ?1"),
        ("starts_at", "UPDATE calendar_events SET starts_at = '2020-01-01T00:00:00Z' WHERE id = ?1"),
        ("ends_at", "UPDATE calendar_events SET ends_at = '2020-01-01T01:00:00Z' WHERE id = ?1"),
        ("all_day", "UPDATE calendar_events SET all_day = 1 WHERE id = ?1"),
        ("status", "UPDATE calendar_events SET status = 'confirmed' WHERE id = ?1"),
        ("id", "UPDATE calendar_events SET id = '00000000-0000-0000-0000-000000000002' WHERE id = ?1"),
    ];
    for (label, sql) in cal_tampers {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([23; 32])).expect("store");
        let mut ev = sample_event("google:me:calendar", "primary", "e1", "Dentist", now, now + Duration::hours(1));
        if *label == "status" {
            ev.status = CalendarEventStatus::Cancelled;
        }
        store.upsert_calendar_events(std::slice::from_ref(&ev)).await.expect("upsert");
        let id = ev.id.to_string();
        let sql = (*sql).to_owned();
        store
            .with_writer(move |conn, _| {
                conn.execute(&sql, params![id])?;
                Ok(())
            })
            .await
            .expect("tamper");
        let err = store
            .list_calendar_events(&CalendarEventFilter {
                include_cancelled: true,
                ..CalendarEventFilter::default()
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, StoreError::Crypto(_)),
            "calendar tamper ({label}) must fail with Crypto, got {err:?}"
        );
    }
    // `CHECK (trust = 'untrusted_external')` rejects trust elevation at the SQLite layer itself.
    {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([23; 32])).expect("store");
        let ev = sample_event("google:me:calendar", "primary", "e1", "Dentist", now, now + Duration::hours(1));
        store.upsert_calendar_events(std::slice::from_ref(&ev)).await.expect("upsert");
        let id = ev.id.to_string();
        let err = store
            .with_writer(move |conn, _| {
                conn.execute("UPDATE calendar_events SET trust = 'trusted_user' WHERE id = ?1", params![id])?;
                Ok(())
            })
            .await;
        assert!(err.is_err(), "calendar_events CHECK constraint must reject trust='trusted_user'");
    }

    // 4. Calendar cross-row swap.
    {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([24; 32])).expect("store");
        let ev1 = sample_event("google:me:calendar", "primary", "e1", "One", now, now + Duration::hours(1));
        let ev2 = sample_event("google:me:calendar", "primary", "e2", "Two", now, now + Duration::hours(1));
        store.upsert_calendar_events(&[ev1.clone(), ev2.clone()]).await.expect("upsert");
        let (id1, id2) = (ev1.id.to_string(), ev2.id.to_string());
        store
            .with_writer(move |conn, _| {
                let blob2: Vec<u8> = conn.query_row(
                    "SELECT payload_enc FROM calendar_events WHERE id = ?1",
                    params![&id2],
                    |r| r.get(0),
                )?;
                conn.execute(
                    "UPDATE calendar_events SET payload_enc = ?1 WHERE id = ?2",
                    params![blob2, &id1],
                )?;
                Ok(())
            })
            .await
            .expect("swap");
        let err = store
            .list_calendar_events(&CalendarEventFilter::default())
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::Crypto(_)), "swap must fail: {err:?}");
    }
}

#[tokio::test]
async fn forget_since_and_delete_by_source_erase_emails_and_calendar_events() {
    let store = SqliteStore::open_in_memory(StoreKey::from_bytes([31; 32])).expect("store");
    let now = Utc::now();
    let old_ts = now - Duration::hours(3);

    // Seed an older email + older future calendar event (backdated ingested_at/updated_at).
    let old_email = sample_email("google:a:gmail", "m-old", "Old mail", "old@example.com", old_ts);
    let new_email = sample_email("google:a:gmail", "m-new", "New mail", "new@example.com", now);
    let other_email = sample_email("imap:work", "m-work", "Work mail", "boss@work.example", old_ts);
    store
        .upsert_emails(&[old_email.clone(), new_email.clone(), other_email.clone()])
        .await
        .expect("emails");

    let mut old_future_event = sample_event(
        "google:a:calendar",
        "primary",
        "ev-future",
        "Next Month Conference",
        now + Duration::days(30),
        now + Duration::days(31),
    );
    old_future_event.updated_at = old_ts;
    let recent_event = sample_event(
        "google:a:calendar",
        "primary",
        "ev-recent",
        "Just Synced Standup",
        now + Duration::hours(2),
        now + Duration::hours(3),
    );
    let mut other_cal = sample_event(
        "caldav:work",
        "primary",
        "ev-work",
        "Work Review",
        now + Duration::days(1),
        now + Duration::days(1) + Duration::hours(1),
    );
    other_cal.updated_at = old_ts;
    store
        .upsert_calendar_events(&[old_future_event.clone(), recent_event.clone(), other_cal.clone()])
        .await
        .expect("events");

    // Backdate `ingested_at` for the older rows so `forget_since(now - 1h)` distinguishes them.
    let old_ids = (
        old_email.id.to_string(),
        other_email.id.to_string(),
        old_future_event.id.to_string(),
        other_cal.id.to_string(),
        fmt_ts(old_ts),
    );
    store
        .with_writer(move |conn, _| {
            conn.execute("UPDATE emails SET ingested_at = ?1 WHERE id IN (?2, ?3)", params![&old_ids.4, &old_ids.0, &old_ids.1])?;
            conn.execute("UPDATE calendar_events SET ingested_at = ?1 WHERE id IN (?2, ?3)", params![&old_ids.4, &old_ids.2, &old_ids.3])?;
            Ok(())
        })
        .await
        .expect("backdate");

    // 1. `forget_since(now - 1h)` erases only the recent email and recent calendar event,
    //    preserving older emails AND older-synced future calendar events.
    let counts = store
        .forget_since(now - Duration::hours(1))
        .await
        .expect("forget");
    assert_eq!(counts.emails, 1);
    assert_eq!(counts.calendar_events, 1);

    let remaining_emails = store.list_emails(&EmailFilter::default()).await.expect("emails");
    assert_eq!(remaining_emails.len(), 2);
    assert!(remaining_emails.iter().all(|e| e.external_id != "m-new"));

    let remaining_events = store
        .list_calendar_events(&CalendarEventFilter::default())
        .await
        .expect("events");
    assert_eq!(remaining_events.len(), 2);
    assert!(remaining_events.iter().any(|e| e.external_id == "ev-future"));
    assert!(remaining_events.iter().all(|e| e.external_id != "ev-recent"));

    // 2. Connector disconnect cleanup removes only the disconnected source.
    assert_eq!(store.delete_emails_by_source("google:a:gmail").await.expect("del mail"), 1);
    assert_eq!(store.delete_calendar_events_by_source("google:a:calendar").await.expect("del cal"), 1);

    let after_emails = store.list_emails(&EmailFilter::default()).await.expect("emails");
    assert_eq!(after_emails.len(), 1);
    assert_eq!(after_emails[0].source, "imap:work");

    let after_events = store
        .list_calendar_events(&CalendarEventFilter::default())
        .await
        .expect("events");
    assert_eq!(after_events.len(), 1);
    assert_eq!(after_events[0].source, "caldav:work");
}

#[tokio::test]
async fn backfill_from_raw_captures_is_idempotent_and_applies_cancelled_tombstones() {
    let store = SqliteStore::open_in_memory(StoreKey::from_bytes([41; 32])).expect("store");
    let now = Utc::now();
    let t1 = now - Duration::hours(4);
    let t2 = now - Duration::hours(2);

    // Seed an email raw capture.
    store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "google:me:gmail".to_owned(),
            content: "Subject: Flight Confirmation\nFrom: airline@example.com\nDate: 2026-12-09T00:00:00Z\n\nGate B12 boarding at 08:30.".to_owned(),
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(
                json!({
                    "message_id": "gmail-msg-42",
                    "thread_id": "thr-42",
                    "subject": "Flight Confirmation",
                    "from": "airline@example.com",
                    "received_at": t1.to_rfc3339(),
                })
                .to_string(),
            ),
            captured_at: t1,
            expires_at: now + Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("email capture");

    // Seed two calendar raw captures: one stays confirmed, one gets cancelled by a bare tombstone.
    let start_active = now + Duration::days(2);
    let start_cancelled = now + Duration::days(3);
    store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "google:me:calendar".to_owned(),
            content: "Dentist\nStart: ...".to_owned(),
            domain: DomainTag::Calendar,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(
                json!({
                    "calendar_id": "primary",
                    "event_id": "ev-active",
                    "status": "confirmed",
                    "cancelled": false,
                    "summary": "Dentist",
                    "start_utc": start_active.to_rfc3339(),
                    "end_utc": (start_active + Duration::hours(1)).to_rfc3339(),
                    "all_day": false,
                    "location": "Main St Dental",
                })
                .to_string(),
            ),
            captured_at: t1,
            expires_at: now + Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("active event capture");

    store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "google:me:calendar".to_owned(),
            content: "Cancelled Sync".to_owned(),
            domain: DomainTag::Calendar,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(
                json!({
                    "calendar_id": "primary",
                    "event_id": "ev-cancel",
                    "status": "confirmed",
                    "cancelled": false,
                    "summary": "Cancelled Sync",
                    "start_utc": start_cancelled.to_rfc3339(),
                    "end_utc": (start_cancelled + Duration::hours(1)).to_rfc3339(),
                    "all_day": false,
                })
                .to_string(),
            ),
            captured_at: t1,
            expires_at: now + Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("ev-cancel v1");

    // Bare Google Calendar tombstone arriving later (no summary, no start/end).
    store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "google:me:calendar".to_owned(),
            content: "[CANCELLED] (No title)".to_owned(),
            domain: DomainTag::Calendar,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(
                json!({
                    "calendar_id": "primary",
                    "event_id": "ev-cancel",
                    "status": "cancelled",
                    "cancelled": true,
                })
                .to_string(),
            ),
            captured_at: t2,
            expires_at: now + Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("ev-cancel tombstone");

    let first = store
        .backfill_email_and_calendar_from_raw_captures()
        .await
        .expect("backfill 1");
    assert_eq!(
        first,
        BackfillCounts {
            emails_backfilled: 1,
            calendar_events_backfilled: 2,
            calendar_tombstones_applied: 1,
            skipped_malformed: 0,
        }
    );

    // Second run is a strict no-op (idempotent, never resurrects cancelled event).
    let second = store
        .backfill_email_and_calendar_from_raw_captures()
        .await
        .expect("backfill 2");
    assert_eq!(second, BackfillCounts::default());

    let emails = store.list_emails(&EmailFilter::default()).await.expect("emails");
    assert_eq!(emails.len(), 1);
    assert_eq!(emails[0].subject, "Flight Confirmation");
    assert_eq!(emails[0].snippet, "Gate B12 boarding at 08:30.");

    // Default calendar listing excludes the cancelled event!
    let active_events = store
        .list_calendar_events(&CalendarEventFilter::default())
        .await
        .expect("active");
    assert_eq!(active_events.len(), 1);
    assert_eq!(active_events[0].external_id, "ev-active");
    assert_eq!(active_events[0].title, "Dentist");

    // `include_cancelled: true` sees the tombstone preserved with `Cancelled` status.
    let all_events = store
        .list_calendar_events(&CalendarEventFilter {
            include_cancelled: true,
            ..CalendarEventFilter::default()
        })
        .await
        .expect("all");
    assert_eq!(all_events.len(), 2);
    let tomb = all_events
        .iter()
        .find(|e| e.external_id == "ev-cancel")
        .expect("tombstone");
    assert_eq!(tomb.status, CalendarEventStatus::Cancelled);
    assert_eq!(tomb.title, "Cancelled Sync", "bare tombstone keeps original event title");
}

#[tokio::test]
async fn ram_query_filters_and_all_day_local_date_range_are_exact() {
    let store = SqliteStore::open_in_memory(StoreKey::from_bytes([51; 32])).expect("store");
    let now = Utc::now();

    let mut e1 = sample_email("google:me:gmail", "1", "Invoice #402", "billing@acme.example", now - Duration::hours(1));
    e1.is_unread = true;
    let mut e2 = sample_email("google:me:gmail", "2", "Weekend Plans", "sam@friends.example", now - Duration::hours(2));
    e2.is_unread = false;
    store.upsert_emails(&[e1, e2]).await.expect("upsert");

    let filtered = store
        .list_emails(&EmailFilter {
            query: Some("acme invoice".to_owned()),
            from_filter: Some("billing@acme".to_owned()),
            unread_only: true,
            ..EmailFilter::default()
        })
        .await
        .expect("filtered");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].subject, "Invoice #402");

    // All-day event on Dec 8 must match Dec 8 local date range and NOT bleed into Dec 7 or Dec 9.
    let dec7 = NaiveDate::from_ymd_opt(2026, 12, 7).expect("d7");
    let dec8 = NaiveDate::from_ymd_opt(2026, 12, 8).expect("d8");
    let dec9 = NaiveDate::from_ymd_opt(2026, 12, 9).expect("d9");
    let mut all_day = sample_event(
        "google:me:calendar",
        "primary",
        "allday-dec8",
        "Company Holiday",
        dec8.and_hms_opt(0, 0, 0).expect("hms").and_utc(),
        dec9.and_hms_opt(0, 0, 0).expect("hms").and_utc(),
    );
    all_day.all_day = true;
    all_day.local_date = Some("2026-12-08".to_owned());
    store.upsert_calendar_events(&[all_day]).await.expect("upsert all-day");

    // Simulate UTC-6 day bounds for Dec 7, Dec 8, Dec 9.
    let utc6_day = |d: NaiveDate| {
        let start = d.and_hms_opt(6, 0, 0).expect("hms").and_utc();
        (start, start + Duration::days(1))
    };
    let (from7, to7) = utc6_day(dec7);
    let hits7 = store
        .list_calendar_events(&CalendarEventFilter {
            from: Some(from7),
            to: Some(to7),
            local_date_range: Some((dec7, dec7)),
            ..CalendarEventFilter::default()
        })
        .await
        .expect("dec7");
    assert!(hits7.is_empty(), "Dec 8 all-day must not bleed into Dec 7 in UTC-6");

    let (from8, to8) = utc6_day(dec8);
    let hits8 = store
        .list_calendar_events(&CalendarEventFilter {
            from: Some(from8),
            to: Some(to8),
            local_date_range: Some((dec8, dec8)),
            ..CalendarEventFilter::default()
        })
        .await
        .expect("dec8");
    assert_eq!(hits8.len(), 1);
    assert_eq!(hits8[0].title, "Company Holiday");

    let (from9, to9) = utc6_day(dec9);
    let hits9 = store
        .list_calendar_events(&CalendarEventFilter {
            from: Some(from9),
            to: Some(to9),
            local_date_range: Some((dec9, dec9)),
            ..CalendarEventFilter::default()
        })
        .await
        .expect("dec9");
    assert!(hits9.is_empty(), "Dec 8 all-day must not bleed into Dec 9 in UTC-6");
}

/// Review B2a/B2b adversarial test: once the one-shot backfill completes, disconnecting a source
/// or running `forget_since` MUST NEVER resurrect erased rows on subsequent restarts/backfill calls.
#[tokio::test]
async fn one_shot_backfill_never_resurrects_disconnected_or_forgotten_rows() {
    let store = SqliteStore::open_in_memory(StoreKey::from_bytes([61; 32])).expect("store");
    let now = Utc::now();
    let old = now - Duration::hours(3);

    store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "google:me:gmail".to_owned(),
            content: "Subject: Old Secret\nFrom: a@example.com\n\nBody".to_owned(),
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(
                json!({
                    "message_id": "g-secret",
                    "subject": "Old Secret",
                    "from": "a@example.com",
                    "received_at": old.to_rfc3339(),
                })
                .to_string(),
            ),
            captured_at: old,
            expires_at: now + Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("email capture");
    store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "google:me:calendar".to_owned(),
            content: "Secret Meeting".to_owned(),
            domain: DomainTag::Calendar,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(
                json!({
                    "calendar_id": "primary",
                    "event_id": "ev-secret",
                    "status": "confirmed",
                    "summary": "Secret Meeting",
                    "start_utc": (now + Duration::days(1)).to_rfc3339(),
                    "end_utc": (now + Duration::days(1) + Duration::hours(1)).to_rfc3339(),
                })
                .to_string(),
            ),
            captured_at: old,
            expires_at: now + Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("cal capture");

    let first = store
        .backfill_email_and_calendar_from_raw_captures()
        .await
        .expect("first backfill");
    assert_eq!(first.emails_backfilled, 1);
    assert_eq!(first.calendar_events_backfilled, 1);

    // Erase first-class rows (even if legacy `raw_captures` were still present) and simulate restart.
    assert_eq!(store.delete_emails_by_source("google:me:gmail").await.expect("del"), 1);
    assert_eq!(store.delete_calendar_events_by_source("google:me:calendar").await.expect("del"), 1);

    let restart = store
        .backfill_email_and_calendar_from_raw_captures()
        .await
        .expect("restart backfill");
    assert_eq!(restart, BackfillCounts::default());
    assert!(store.list_emails(&EmailFilter::default()).await.expect("emails").is_empty());
    assert!(store
        .list_calendar_events(&CalendarEventFilter::default())
        .await
        .expect("events")
        .is_empty());
}

/// Review B2c/B2d adversarial test:
/// - Re-polling an unchanged CalDAV event with `updated_at = Utc::now()` skips the write so
///   `forget_since(now - 15m)` does NOT wipe it (B2d).
/// - Syncing an actual edit to an existing event (even if the server stamps `updated_at = now - 2h`)
///   bumps `ingested_at = now` so `forget_since(now - 15m)` DOES erase it (B2c).
#[tokio::test]
async fn upsert_bumps_ingested_at_only_when_changed_for_forget_since() {
    let store = SqliteStore::open_in_memory(StoreKey::from_bytes([62; 32])).expect("store");
    let now = Utc::now();
    let two_hours_ago = now - Duration::hours(2);

    let mut unchanged = sample_event(
        "caldav:work",
        "primary",
        "ev-unchanged",
        "Standing Weekly Sync",
        now + Duration::days(2),
        now + Duration::days(2) + Duration::hours(1),
    );
    unchanged.updated_at = two_hours_ago;
    let mut edited = sample_event(
        "caldav:work",
        "primary",
        "ev-edited",
        "Original Title",
        now + Duration::days(3),
        now + Duration::days(3) + Duration::hours(1),
    );
    edited.updated_at = two_hours_ago;

    store
        .upsert_calendar_events(&[unchanged.clone(), edited.clone()])
        .await
        .expect("initial upsert");

    // Backdate `ingested_at` to 2 hours ago to simulate earlier sync.
    let old_s = fmt_ts(two_hours_ago);
    store
        .with_writer(move |conn, _| {
            conn.execute("UPDATE calendar_events SET ingested_at = ?1", params![old_s])?;
            Ok(())
        })
        .await
        .expect("backdate");

    // 1. Re-poll `unchanged` with `updated_at = now` (CalDAV stamps now on every poll):
    //    because payload/times/status did not change, the write is skipped and original
    //    `ingested_at` / `updated_at` are preserved.
    let mut repolled_unchanged = unchanged.clone();
    repolled_unchanged.updated_at = now;
    store
        .upsert_calendar_events(&[repolled_unchanged])
        .await
        .expect("repoll unchanged");

    // 2. Sync an actual title edit for `edited`, with server `updated_at` still 2 hours ago:
    //    because payload changed, `ingested_at` MUST bump to `now`.
    let mut modified = edited.clone();
    modified.title = "Secret Newly Edited Title".to_owned();
    modified.updated_at = two_hours_ago;
    store
        .upsert_calendar_events(&[modified])
        .await
        .expect("upsert edit");

    // Now click "Forget last 15 min": `edited` MUST be erased, `unchanged` MUST survive!
    let forgotten = store
        .forget_since(now - Duration::minutes(15))
        .await
        .expect("forget");
    assert_eq!(forgotten.calendar_events, 1);
    let remaining = store
        .list_calendar_events(&CalendarEventFilter::default())
        .await
        .expect("remaining");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].external_id, "ev-unchanged");
}

/// Review B3 adversarial test: JMAP `external_id` format differences (`{account_id}:{email_id}` vs
/// legacy `{email_id}`) and IMAP mailbox whitespace MUST NEVER trigger `UNIQUE constraint failed:
/// emails.id` in either ordering (live sync -> backfill OR backfill -> live sync with new mail).
#[tokio::test]
async fn jmap_and_imap_id_collision_across_backfill_and_live_sync_never_fails() {
    let now = Utc::now();
    let shared_id = Uuid::new_v4();

    // Ordering 1: live JMAP sync writes `{account_id}:{email_id}`, legacy capture lacks `account_id`,
    // then one-shot backfill runs -> zero PK collision, 1 row preserved.
    {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([63; 32])).expect("store");
        let mut live = sample_email("jmap:fm", "acc1:M1", "Hello JMAP", "a@example.com", now);
        live.id = shared_id;
        store.upsert_emails(&[live]).await.expect("live jmap");
        store
            .insert_raw_capture(&RawCapture {
                id: shared_id,
                source: "jmap:fm".to_owned(),
                content: "Subject: Hello JMAP\nFrom: a@example.com\n\nHi".to_owned(),
                domain: DomainTag::Email,
                trust: TrustTaint::UntrustedExternal,
                metadata_json: Some(
                    json!({
                        "email_id": "M1",
                        "subject": "Hello JMAP",
                        "from": "a@example.com",
                        "received_at": now.to_rfc3339(),
                    })
                    .to_string(),
                ),
                captured_at: now - Duration::seconds(5),
                expires_at: now + Duration::days(30),
                consolidated: false,
            })
            .await
            .expect("raw capture");

        store
            .backfill_email_and_calendar_from_raw_captures()
            .await
            .expect("backfill after live");
        let rows = store.list_emails(&EmailFilter::default()).await.expect("list");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].external_id, "acc1:M1");
    }

    // Ordering 2: backfill runs first from legacy capture without `account_id` (`external_id = "M1"`),
    // then live JMAP sync upserts `M1` (`external_id = "acc1:M1"`) + new mail `M2` -> zero error,
    // both `M1` and `M2` persisted cleanly!
    {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([64; 32])).expect("store");
        store
            .insert_raw_capture(&RawCapture {
                id: shared_id,
                source: "jmap:fm".to_owned(),
                content: "Subject: Hello JMAP\nFrom: a@example.com\n\nHi".to_owned(),
                domain: DomainTag::Email,
                trust: TrustTaint::UntrustedExternal,
                metadata_json: Some(
                    json!({
                        "email_id": "M1",
                        "subject": "Hello JMAP",
                        "from": "a@example.com",
                        "received_at": (now - Duration::minutes(10)).to_rfc3339(),
                    })
                    .to_string(),
                ),
                captured_at: now - Duration::minutes(10),
                expires_at: now + Duration::days(30),
                consolidated: false,
            })
            .await
            .expect("legacy capture");

        let counts = store
            .backfill_email_and_calendar_from_raw_captures()
            .await
            .expect("backfill first");
        assert_eq!(counts.emails_backfilled, 1);

        let mut live_m1 = sample_email("jmap:fm", "acc1:M1", "Hello JMAP", "a@example.com", now - Duration::minutes(10));
        live_m1.id = shared_id;
        let live_m2 = sample_email("jmap:fm", "acc1:M2", "Second Mail", "b@example.com", now);
        store
            .upsert_emails(&[live_m1, live_m2])
            .await
            .expect("live sync after backfill must not collide on emails.id");

        let rows = store.list_emails(&EmailFilter::default()).await.expect("list");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|r| r.external_id == "acc1:M1"));
        assert!(rows.iter().any(|r| r.external_id == "acc1:M2"));
    }
}

/// Review SF4 test: a single corrupted/malformed `raw_captures` row is counted and skipped without
/// aborting the one-shot backfill of the remaining valid email and calendar captures.
#[tokio::test]
async fn backfill_skips_malformed_capture_without_aborting_valid_rows() {
    let store = SqliteStore::open_in_memory(StoreKey::from_bytes([65; 32])).expect("store");
    let now = Utc::now();
    let bad_id = Uuid::new_v4();

    store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "google:me:gmail".to_owned(),
            content: "Subject: Valid Mail\nFrom: ok@example.com\n\nBody".to_owned(),
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(json!({ "message_id": "ok-1", "subject": "Valid Mail", "from": "ok@example.com", "received_at": now.to_rfc3339() }).to_string()),
            captured_at: now - Duration::minutes(3),
            expires_at: now + Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("ok mail");
    store
        .insert_raw_capture(&RawCapture {
            id: bad_id,
            source: "google:me:gmail".to_owned(),
            content: "Subject: Corrupt\nFrom: bad@example.com\n\nBody".to_owned(),
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: None,
            captured_at: now - Duration::minutes(2),
            expires_at: now + Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("bad mail");
    store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "google:me:calendar".to_owned(),
            content: "Valid Event".to_owned(),
            domain: DomainTag::Calendar,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(json!({
                "calendar_id": "primary",
                "event_id": "ev-ok",
                "status": "confirmed",
                "summary": "Valid Event",
                "start_utc": (now + Duration::hours(2)).to_rfc3339(),
                "end_utc": (now + Duration::hours(3)).to_rfc3339(),
            }).to_string()),
            captured_at: now - Duration::minutes(1),
            expires_at: now + Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("ok cal");

    // Corrupt the middle row's AEAD blob directly in SQLite.
    let bad_s = bad_id.to_string();
    store
        .with_writer(move |conn, _| {
            conn.execute("UPDATE raw_captures SET content_enc = x'deadbeef' WHERE id = ?1", params![bad_s])?;
            Ok(())
        })
        .await
        .expect("corrupt");

    let counts = store
        .backfill_email_and_calendar_from_raw_captures()
        .await
        .expect("backfill must not abort on 1 corrupt row");
    assert_eq!(counts.emails_backfilled, 1);
    assert_eq!(counts.calendar_events_backfilled, 1);
    assert_eq!(counts.skipped_malformed, 1);
}

/// Review N2 test: keyword-only calendar search (`from: None, to: None, query: Some(...)`)
/// prioritizes upcoming events ahead of older historical matches.
#[tokio::test]
async fn calendar_keyword_query_without_date_bounds_prioritizes_upcoming_ahead_of_historical() {
    let store = SqliteStore::open_in_memory(StoreKey::from_bytes([66; 32])).expect("store");
    let now = Utc::now();

    let mut batch = Vec::new();
    for i in 1..=20_i64 {
        let start = now - Duration::days(365 + i);
        batch.push(sample_event(
            "google:me:calendar",
            "primary",
            &format!("old-dentist-{i}"),
            &format!("Dentist Visit 2024 #{i}"),
            start,
            start + Duration::hours(1),
        ));
    }
    let upcoming_start = now + Duration::days(7);
    batch.push(sample_event(
        "google:me:calendar",
        "primary",
        "upcoming-dentist",
        "Upcoming Dentist Checkup",
        upcoming_start,
        upcoming_start + Duration::hours(1),
    ));
    store.upsert_calendar_events(&batch).await.expect("seed");

    let hits = store
        .list_calendar_events(&CalendarEventFilter {
            query: Some("Dentist".to_owned()),
            limit: Some(1),
            ..CalendarEventFilter::default()
        })
        .await
        .expect("query");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].external_id, "upcoming-dentist");
}
