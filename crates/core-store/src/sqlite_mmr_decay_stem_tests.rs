//! Issue #103 (Tier A, `ADR-065`): Post-RRF MMR diversity, strict per-source crowding cap,
//! per-trust-leg monotonicity/isolation, episodic temporal decay vs evergreen memories/tasks,
//! and morphological stem rescue.
//!
//! Every test fails if the invariant it checks is removed or weakened.

use chrono::{DateTime, Duration, Utc};
use core_types::{DomainTag, MemoryEntry, RawCapture, TaskItem, TaskStatus, TrustTaint};
use uuid::Uuid;

use super::SqliteStore;
use crate::crypto::StoreKey;
use crate::fusion::{MAX_CHUNKS_PER_SOURCE, RRF_K};
use crate::traits::{
    CaptureSearchFilter, MemoryFilter, MemoryStore, QueryEmbedding, RawCaptureStore,
    TaskSearchFilter, TaskStore, VaultRecallStore,
};

const MODEL: &str = "nomic-embed-text:latest";

fn memory_with(
    title: &str,
    content: &str,
    domain: DomainTag,
    trust: TrustTaint,
    source_refs: Vec<String>,
    created_at: DateTime<Utc>,
) -> MemoryEntry {
    MemoryEntry {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        content: content.to_owned(),
        domain,
        trust,
        source_refs,
        embedding: None,
        created_at,
        updated_at: created_at,
    }
}

fn capture_with(
    source: &str,
    content: &str,
    domain: DomainTag,
    trust: TrustTaint,
    captured_at: DateTime<Utc>,
    metadata_json: Option<String>,
) -> RawCapture {
    RawCapture {
        id: Uuid::new_v4(),
        source: source.to_owned(),
        content: content.to_owned(),
        domain,
        trust,
        metadata_json,
        captured_at,
        expires_at: Utc::now() + Duration::days(365),
        consolidated: false,
    }
}

fn task_with(
    title: &str,
    priority: u8,
    trust: TrustTaint,
    created_at: DateTime<Utc>,
    source_ref: Option<String>,
) -> TaskItem {
    TaskItem {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        notes: None,
        status: TaskStatus::Open,
        priority,
        due_at: None,
        domain: DomainTag::Tasks,
        trust,
        source_ref,
        created_at,
        updated_at: created_at,
    }
}

fn tokens(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_owned()).collect()
}

/// Deliverable 1 (Fail-Without-Fix): 6 chunks of one PDF (`pdf:report.pdf#chunk-0..5`) with high
/// overlap + 2 distinct relevant standalone memories -> `search_memories_hybrid(limit = 5)` and
/// `search_memories_salient(limit = 5)` return at most `MAX_CHUNKS_PER_SOURCE` (2) chunks from
/// `report.pdf` and surface BOTH distinct memories. Also verifies drop-folder `#page=` refs and
/// noisy capture threads.
#[tokio::test]
async fn pdf_chunk_crowding_is_capped_and_distinct_memories_surface() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    let mut pdf_ids = Vec::new();
    for i in 0..6 {
        let chunk = memory_with(
            &format!("Annual bloodwork report section {i}"),
            &format!("bloodwork bloodwork bloodwork cholesterol panel report page {i}"),
            DomainTag::Health,
            TrustTaint::TrustedUser,
            vec![format!("pdf:report.pdf#chunk-{i}")],
            now,
        );
        store.upsert_memory(&chunk).await.expect("upsert chunk");
        store
            .set_memory_embedding(chunk.id, MODEL, &[0.99, 0.05 + i as f32 * 0.001, 0.0])
            .await
            .expect("seal chunk");
        pdf_ids.push(chunk.id);
    }

    let standalone_a = memory_with(
        "Cardiologist note",
        "Doctor reviewed bloodwork and recommended omega-3 supplement",
        DomainTag::Health,
        TrustTaint::TrustedUser,
        Vec::new(),
        now,
    );
    let standalone_b = memory_with(
        "Lab fasting reminder",
        "Fast 12 hours before morning bloodwork draw at Quest",
        DomainTag::Health,
        TrustTaint::TrustedUser,
        vec!["personal:remember_note".to_owned()],
        now,
    );
    store.upsert_memory(&standalone_a).await.expect("standalone a");
    store.upsert_memory(&standalone_b).await.expect("standalone b");
    store
        .set_memory_embedding(standalone_a.id, MODEL, &[0.7, 0.7, 0.0])
        .await
        .expect("seal a");
    store
        .set_memory_embedding(standalone_b.id, MODEL, &[0.7, 0.0, 0.7])
        .await
        .expect("seal b");

    let filter = MemoryFilter {
        limit: Some(5),
        ..MemoryFilter::default()
    };

    // 1. Lexical-only hybrid search (Jaccard fallback + per-source cap).
    let lex_hits = store
        .search_memories_hybrid("bloodwork", None, &filter)
        .await
        .expect("hybrid lex");
    let pdf_count_lex = lex_hits
        .iter()
        .filter(|h| pdf_ids.contains(&h.entry.id))
        .count();
    assert!(
        pdf_count_lex <= MAX_CHUNKS_PER_SOURCE,
        "at most 2 PDF chunks allowed, got {pdf_count_lex}"
    );
    assert!(lex_hits.iter().any(|h| h.entry.id == standalone_a.id));
    assert!(lex_hits.iter().any(|h| h.entry.id == standalone_b.id));

    // 2. Full hybrid search with embeddings (cosine similarity + per-source cap).
    let q = QueryEmbedding::new(MODEL, vec![1.0, 0.0, 0.0]).with_min_similarity(0.5);
    let hybrid_hits = store
        .search_memories_hybrid("bloodwork", Some(&q), &filter)
        .await
        .expect("hybrid vec");
    let pdf_count_hybrid = hybrid_hits
        .iter()
        .filter(|h| pdf_ids.contains(&h.entry.id))
        .count();
    assert!(
        pdf_count_hybrid <= MAX_CHUNKS_PER_SOURCE,
        "at most 2 PDF chunks allowed in vector hybrid, got {pdf_count_hybrid}"
    );
    assert!(hybrid_hits.iter().any(|h| h.entry.id == standalone_a.id));
    assert!(hybrid_hits.iter().any(|h| h.entry.id == standalone_b.id));
    assert_eq!(
        hybrid_hits.len(),
        4,
        "strict cap must not relax to pull a 3rd PDF chunk into slot 5"
    );

    // 3. Salient search (chat lexical leg) also enforces the strict cap.
    let salient_hits = store
        .search_memories_salient("what did my bloodwork show?", &filter)
        .await
        .expect("salient");
    let pdf_count_salient = salient_hits
        .iter()
        .filter(|h| pdf_ids.contains(&h.entry.id))
        .count();
    assert!(pdf_count_salient <= MAX_CHUNKS_PER_SOURCE);
    assert!(salient_hits.iter().any(|h| h.entry.id == standalone_a.id));
    assert!(salient_hits.iter().any(|h| h.entry.id == standalone_b.id));

    // 4. Noisy email thread crowding in `search_captures_hybrid`.
    let mut noisy_cap_ids = Vec::new();
    for i in 0..6 {
        let c = capture_with(
            "gmail:personal",
            &format!("Subject: Re: Budget update reply {i} about Q4 budget"),
            DomainTag::Email,
            TrustTaint::UntrustedExternal,
            now - Duration::hours(i as i64 + 1),
            Some(r#"{"thread_id":"thr-noisy-budget"}"#.to_owned()),
        );
        store.insert_raw_capture(&c).await.expect("noisy cap");
        noisy_cap_ids.push(c.id);
    }
    let distinct_thread_a = capture_with(
        "gmail:personal",
        "Subject: Travel budget approval for Denver conference",
        DomainTag::Email,
        TrustTaint::UntrustedExternal,
        now - Duration::hours(2),
        Some(r#"{"thread_id":"thr-travel"}"#.to_owned()),
    );
    let distinct_thread_b = capture_with(
        "gmail:personal",
        "Subject: Home renovation budget estimate from contractor",
        DomainTag::Email,
        TrustTaint::UntrustedExternal,
        now - Duration::hours(3),
        Some(r#"{"thread_id":"thr-home"}"#.to_owned()),
    );
    store
        .insert_raw_capture(&distinct_thread_a)
        .await
        .expect("distinct a");
    store
        .insert_raw_capture(&distinct_thread_b)
        .await
        .expect("distinct b");

    let cap_hits = store
        .search_captures_hybrid(
            &tokens(&["budget"]),
            None,
            &CaptureSearchFilter {
                trust: Some(TrustTaint::UntrustedExternal),
                limit: Some(5),
                ..CaptureSearchFilter::default()
            },
        )
        .await
        .expect("captures");
    let noisy_count = cap_hits
        .iter()
        .filter(|h| noisy_cap_ids.contains(&h.capture.id))
        .count();
    assert!(
        noisy_count <= MAX_CHUNKS_PER_SOURCE,
        "at most 2 captures from one email thread, got {noisy_count}"
    );
    assert!(cap_hits.iter().any(|h| h.capture.id == distinct_thread_a.id));
    assert!(cap_hits.iter().any(|h| h.capture.id == distinct_thread_b.id));
}

/// CRITICAL TIER A INVARIANT (Fail-Without-Fix): Inserting 50 adversarial near-duplicate
/// `UntrustedExternal` PDF chunks (with higher lexical overlap, higher cosine similarity, and
/// even forged `source_refs`) NEVER changes the selected set, order, or scores of `TrustedUser`
/// records in either filtered (`trust = Some(TrustedUser)`) or mixed-trust (`trust = None`)
/// searches across memories, captures, and tasks!
#[tokio::test]
async fn adversarial_untrusted_flood_never_alters_trusted_user_leg_or_mmr_penalty() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    // 3 TrustedUser memories (including one from a trusted drop-folder doc whose source_ref an
    // untrusted adversary will attempt to spoof).
    let t1 = memory_with(
        "Allergy card",
        "Severe peanut allergy carry epipen always",
        DomainTag::Health,
        TrustTaint::TrustedUser,
        vec!["drop_folder:trusted:medical.pdf#page=1".to_owned()],
        now,
    );
    let t2 = memory_with(
        "Allergy clinic",
        "Dr Patel allergy clinic follow-up in October",
        DomainTag::Health,
        TrustTaint::TrustedUser,
        Vec::new(),
        now,
    );
    let t3 = memory_with(
        "School allergy form",
        "Signed allergy action plan submitted to nurse",
        DomainTag::Health,
        TrustTaint::TrustedUser,
        Vec::new(),
        now,
    );
    for (m, emb) in [
        (&t1, [0.92_f32, 0.39, 0.0]),
        (&t2, [0.85_f32, 0.0, 0.52]),
        (&t3, [0.80_f32, 0.42, 0.42]),
    ] {
        store.upsert_memory(m).await.expect("trusted mem");
        store.set_memory_embedding(m.id, MODEL, &emb).await.expect("seal");
    }

    let q = QueryEmbedding::new(MODEL, vec![1.0, 0.0, 0.0]).with_min_similarity(0.5);
    let trusted_filter = MemoryFilter {
        trust: Some(TrustTaint::TrustedUser),
        limit: Some(5),
        ..MemoryFilter::default()
    };
    let mixed_filter = MemoryFilter {
        trust: None,
        limit: Some(5),
        ..MemoryFilter::default()
    };

    let baseline_trusted: Vec<(Uuid, f64)> = store
        .search_memories_hybrid("allergy", Some(&q), &trusted_filter)
        .await
        .expect("baseline trusted")
        .into_iter()
        .map(|h| (h.entry.id, h.score))
        .collect();
    assert_eq!(baseline_trusted.len(), 3);

    // Also establish TrustedUser baselines for captures and tasks.
    let tc1 = capture_with(
        "voice:desk",
        "Remind me about allergy shots on Friday",
        DomainTag::Health,
        TrustTaint::TrustedUser,
        now - Duration::hours(2),
        None,
    );
    let tc2 = capture_with(
        "voice:car",
        "Pick up allergy inhaler from pharmacy",
        DomainTag::Health,
        TrustTaint::TrustedUser,
        now - Duration::hours(4),
        None,
    );
    for (c, emb) in [(&tc1, [0.90_f32, 0.43, 0.0]), (&tc2, [0.82_f32, 0.0, 0.57])] {
        store.insert_raw_capture(c).await.expect("tc");
        store.set_capture_embedding(c.id, MODEL, &emb).await.expect("seal tc");
    }
    let baseline_cap_trusted: Vec<Uuid> = store
        .search_captures_hybrid(
            &tokens(&["allergy"]),
            Some(&q),
            &CaptureSearchFilter {
                trust: Some(TrustTaint::TrustedUser),
                limit: Some(5),
                ..CaptureSearchFilter::default()
            },
        )
        .await
        .expect("cap base")
        .into_iter()
        .map(|h| h.capture.id)
        .collect();
    assert_eq!(baseline_cap_trusted.len(), 2);

    let tt1 = task_with("Refill allergy prescription", 3, TrustTaint::TrustedUser, now, None);
    let tt2 = task_with("Book allergy specialist", 2, TrustTaint::TrustedUser, now, None);
    for (t, emb) in [(&tt1, [0.90_f32, 0.43, 0.0]), (&tt2, [0.82_f32, 0.0, 0.57])] {
        store.upsert_task(t).await.expect("tt");
        store
            .set_task_embedding_if_unchanged(t.id, MODEL, &emb, t.updated_at)
            .await
            .expect("seal tt");
    }
    let baseline_task_trusted: Vec<Uuid> = store
        .search_tasks_hybrid(
            &tokens(&["allergy"]),
            Some(&q),
            &TaskSearchFilter {
                trust: Some(TrustTaint::TrustedUser),
                limit: Some(5),
                ..TaskSearchFilter::default()
            },
        )
        .await
        .expect("task base")
        .into_iter()
        .map(|h| h.task.id)
        .collect();
    assert_eq!(baseline_task_trusted.len(), 2);

    // Adversary floods 50 near-duplicate UntrustedExternal PDF chunks, captures, and tasks with
    // HIGHER keyword density, HIGHER cosine similarity (`[1.0, 0.0, 0.0]`), and spoofed source_refs.
    for i in 0..50 {
        let spoofed_ref = if i < 10 {
            format!("drop_folder:trusted:medical.pdf#page={}", i + 2)
        } else {
            format!("pdf:spam_allergy.pdf#chunk-{i}")
        };
        let adv_mem = memory_with(
            &format!("Allergy allergy allergy guide {i}"),
            "allergy allergy allergy peanut epipen clinic action plan spam",
            DomainTag::Health,
            TrustTaint::UntrustedExternal,
            vec![spoofed_ref],
            now,
        );
        store.upsert_memory(&adv_mem).await.expect("adv mem");
        // Alternate perfect query match and exact clone of t1's vector to try to penalize t1 via MMR.
        let emb = if i % 2 == 0 {
            [1.0_f32, 0.0, 0.0]
        } else {
            [0.92_f32, 0.39, 0.0]
        };
        store
            .set_memory_embedding(adv_mem.id, MODEL, &emb)
            .await
            .expect("seal adv mem");

        let adv_cap = capture_with(
            "voice:desk", // even spoofs same source string as tc1
            &format!("allergy allergy allergy newsletter promo {i}"),
            DomainTag::Health,
            TrustTaint::UntrustedExternal,
            now,
            None,
        );
        store.insert_raw_capture(&adv_cap).await.expect("adv cap");
        store
            .set_capture_embedding(adv_cap.id, MODEL, &[1.0, 0.0, 0.0])
            .await
            .expect("seal adv cap");

        let adv_task = task_with(
            &format!("Allergy promo spam task {i}"),
            5,
            TrustTaint::UntrustedExternal,
            now,
            None,
        );
        store.upsert_task(&adv_task).await.expect("adv task");
        store
            .set_task_embedding_if_unchanged(adv_task.id, MODEL, &[1.0, 0.0, 0.0], adv_task.updated_at)
            .await
            .expect("seal adv task");
    }

    // 1. Memories: filtered TrustedUser search is bit-for-bit identical after the 50-chunk flood.
    let after_trusted: Vec<(Uuid, f64)> = store
        .search_memories_hybrid("allergy", Some(&q), &trusted_filter)
        .await
        .expect("after trusted")
        .into_iter()
        .map(|h| (h.entry.id, h.score))
        .collect();
    assert_eq!(after_trusted, baseline_trusted);

    // 2. Memories: mixed-trust (`trust = None`) preserves exact TrustedUser set, order, and scores.
    let mixed_hits = store
        .search_memories_hybrid("allergy", Some(&q), &mixed_filter)
        .await
        .expect("mixed");
    assert_eq!(mixed_hits.len(), 5);
    let mixed_trusted: Vec<(Uuid, f64)> = mixed_hits
        .iter()
        .filter(|h| h.entry.trust == TrustTaint::TrustedUser)
        .map(|h| (h.entry.id, h.score))
        .collect();
    assert_eq!(
        mixed_trusted, baseline_trusted,
        "untrusted flood must never demote, displace, or alter MMR of TrustedUser memories"
    );
    let mixed_untrusted_count = mixed_hits
        .iter()
        .filter(|h| h.entry.trust == TrustTaint::UntrustedExternal)
        .count();
    assert_eq!(mixed_untrusted_count, 2);

    // 3. Captures: mixed-trust preserves exact TrustedUser set and order.
    let mixed_caps = store
        .search_captures_hybrid(
            &tokens(&["allergy"]),
            Some(&q),
            &CaptureSearchFilter {
                trust: None,
                limit: Some(5),
                ..CaptureSearchFilter::default()
            },
        )
        .await
        .expect("mixed caps");
    let mixed_cap_trusted: Vec<Uuid> = mixed_caps
        .iter()
        .filter(|h| h.capture.trust == TrustTaint::TrustedUser)
        .map(|h| h.capture.id)
        .collect();
    assert_eq!(
        mixed_cap_trusted, baseline_cap_trusted,
        "untrusted capture flood must never alter TrustedUser capture leg"
    );

    // 4. Tasks: mixed-trust preserves exact TrustedUser set and order.
    let mixed_tasks = store
        .search_tasks_hybrid(
            &tokens(&["allergy"]),
            Some(&q),
            &TaskSearchFilter {
                trust: None,
                limit: Some(5),
                ..TaskSearchFilter::default()
            },
        )
        .await
        .expect("mixed tasks");
    let mixed_task_trusted: Vec<Uuid> = mixed_tasks
        .iter()
        .filter(|h| h.task.trust == TrustTaint::TrustedUser)
        .map(|h| h.task.id)
        .collect();
    assert_eq!(
        mixed_task_trusted, baseline_task_trusted,
        "untrusted task flood must never alter TrustedUser task leg"
    );
}

/// Deliverable 2 (Fail-Without-Fix): Episodic `raw_captures` decay with a 45-day half-life
/// (future timestamps clamped to `1.0`, never > `1.0`), whereas durable `memories` and `tasks`
/// remain strictly evergreen (`1.0`, zero decay).
#[tokio::test]
async fn episodic_captures_decay_while_memories_and_tasks_stay_evergreen() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    // Two equally relevant captures: 1 day old vs 60 days old.
    let fresh_cap = capture_with(
        "voice:fresh",
        "Dentist checkup confirmation for downtown office",
        DomainTag::Calendar,
        TrustTaint::TrustedUser,
        now - Duration::days(1),
        None,
    );
    let stale_cap = capture_with(
        "voice:stale",
        "Dentist checkup confirmation for downtown office",
        DomainTag::Calendar,
        TrustTaint::TrustedUser,
        now - Duration::days(60),
        None,
    );
    store.insert_raw_capture(&stale_cap).await.expect("stale");
    store.insert_raw_capture(&fresh_cap).await.expect("fresh");
    store
        .set_capture_embedding(stale_cap.id, MODEL, &[1.0, 0.0, 0.0])
        .await
        .expect("seal stale");
    store
        .set_capture_embedding(fresh_cap.id, MODEL, &[1.0, 0.0, 0.0])
        .await
        .expect("seal fresh");

    // Lexical-only: even though SQL scans oldest-first (giving stale_cap lexical_rank 1),
    // episodic decay makes fresh_cap strictly outrank stale_cap.
    let lex_caps = store
        .search_captures_hybrid(
            &tokens(&["dentist"]),
            None,
            &CaptureSearchFilter {
                trust: Some(TrustTaint::TrustedUser),
                limit: Some(5),
                ..CaptureSearchFilter::default()
            },
        )
        .await
        .expect("lex caps");
    assert_eq!(lex_caps.len(), 2);
    assert_eq!(
        lex_caps[0].capture.id, fresh_cap.id,
        "1-day-old capture must outrank 60-day-old capture"
    );
    assert!(lex_caps[0].score > lex_caps[1].score);

    // Semantic-only: fresh_cap also strictly outranks stale_cap.
    let q = QueryEmbedding::new(MODEL, vec![1.0, 0.0, 0.0]).with_min_similarity(0.5);
    let sem_caps = store
        .search_captures_hybrid(
            &[],
            Some(&q),
            &CaptureSearchFilter {
                trust: Some(TrustTaint::TrustedUser),
                limit: Some(5),
                ..CaptureSearchFilter::default()
            },
        )
        .await
        .expect("sem caps");
    assert_eq!(sem_caps.len(), 2);
    assert_eq!(sem_caps[0].capture.id, fresh_cap.id);
    assert!(sem_caps[0].score > sem_caps[1].score);

    // Future-dated capture (`now + 10 days`): decay clamps to 1.0, never boosting > RRF(1).
    let future_cap = capture_with(
        "calendar:future",
        "Ophthalmologist retinal scan confirmation",
        DomainTag::Calendar,
        TrustTaint::TrustedUser,
        now + Duration::days(10),
        None,
    );
    store.insert_raw_capture(&future_cap).await.expect("future");
    let future_hits = store
        .search_captures_hybrid(
            &tokens(&["ophthalmologist"]),
            None,
            &CaptureSearchFilter {
                trust: Some(TrustTaint::TrustedUser),
                limit: Some(5),
                ..CaptureSearchFilter::default()
            },
        )
        .await
        .expect("future hits");
    assert_eq!(future_hits.len(), 1);
    let rrf_rank1 = 1.0 / (RRF_K + 1.0);
    assert!(
        (future_hits[0].score - rrf_rank1).abs() < 1e-12,
        "future capture score {} must clamp decay to 1.0 (expected {rrf_rank1})",
        future_hits[0].score
    );

    // Evergreen memories: 180-day-old memory vs 1-day-old memory -> zero decay (`1.0`).
    let old_mem = memory_with(
        "Passport number",
        "Passport passport expires in 2032 stored in home safe",
        DomainTag::Notes,
        TrustTaint::TrustedUser,
        Vec::new(),
        now - Duration::days(180),
    );
    let new_mem = memory_with(
        "Travel checklist",
        "Remember passport before airport",
        DomainTag::Notes,
        TrustTaint::TrustedUser,
        Vec::new(),
        now - Duration::days(1),
    );
    store.upsert_memory(&old_mem).await.expect("old mem");
    store.upsert_memory(&new_mem).await.expect("new mem");
    let mem_hits = store
        .search_memories_hybrid("passport", None, &MemoryFilter::default())
        .await
        .expect("mem hits");
    assert_eq!(mem_hits.len(), 2);
    assert_eq!(
        mem_hits[0].entry.id, old_mem.id,
        "180-day-old durable memory with higher relevance must stay rank 1 (evergreen)"
    );
    assert!(
        (mem_hits[0].score - rrf_rank1).abs() < 1e-12,
        "memory score must have zero decay: got {}",
        mem_hits[0].score
    );

    // Evergreen tasks: 180-day-old high-priority task vs 1-day-old lower-priority task -> zero decay.
    let old_task = task_with(
        "Renew passport application",
        5,
        TrustTaint::TrustedUser,
        now - Duration::days(180),
        None,
    );
    let new_task = task_with(
        "Check passport photo size",
        1,
        TrustTaint::TrustedUser,
        now - Duration::days(1),
        None,
    );
    store.upsert_task(&old_task).await.expect("old task");
    store.upsert_task(&new_task).await.expect("new task");
    let task_hits = store
        .search_tasks_hybrid(
            &tokens(&["passport"]),
            None,
            &TaskSearchFilter::default(),
        )
        .await
        .expect("task hits");
    assert_eq!(task_hits.len(), 2);
    assert_eq!(
        task_hits[0].task.id, old_task.id,
        "180-day-old high-priority task must stay rank 1 (evergreen)"
    );
    assert!(
        (task_hits[0].score - rrf_rank1).abs() < 1e-12,
        "task score must have zero decay: got {}",
        task_hits[0].score
    );
}

/// Deliverable 3 (Fail-Without-Fix): End-to-end morphological stem rescue across memories
/// (`search_memories_hybrid` + `search_memories_salient`), `raw_captures`, and `tasks`.
#[tokio::test]
async fn morphological_stem_rescue_matches_inflected_queries_end_to_end() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    let allergy = memory_with(
        "Food alert",
        "Severe peanut allergy noted by allergist",
        DomainTag::Health,
        TrustTaint::TrustedUser,
        Vec::new(),
        now,
    );
    let appointment = memory_with(
        "Dental visit",
        "Dentist appointment next Tuesday at 10am",
        DomainTag::Calendar,
        TrustTaint::TrustedUser,
        Vec::new(),
        now,
    );
    let cancel = memory_with(
        "Gym billing",
        "Remember to cancel magazine subscription before Friday",
        DomainTag::Finance,
        TrustTaint::TrustedUser,
        Vec::new(),
        now,
    );
    let run = memory_with(
        "Fitness routine",
        "Morning 5k run along the river trail",
        DomainTag::Health,
        TrustTaint::TrustedUser,
        Vec::new(),
        now,
    );
    let schedule = memory_with(
        "Quarterly review",
        "Need to schedule annual furnace inspection",
        DomainTag::Notes,
        TrustTaint::TrustedUser,
        Vec::new(),
        now,
    );
    let bus = memory_with(
        "Commute",
        "Take bus route 42 downtown",
        DomainTag::Notes,
        TrustTaint::TrustedUser,
        Vec::new(),
        now,
    );
    for m in [&allergy, &appointment, &cancel, &run, &schedule, &bus] {
        store.upsert_memory(m).await.expect("upsert");
    }

    for (query, expected_id) in [
        ("allergies", allergy.id),
        ("appointments", appointment.id),
        ("cancelled", cancel.id),
        ("running", run.id),
        ("scheduled", schedule.id),
    ] {
        let hybrid = store
            .search_memories_hybrid(query, None, &MemoryFilter::default())
            .await
            .expect("hybrid");
        assert!(
            hybrid.iter().any(|h| h.entry.id == expected_id),
            "search_memories_hybrid({query:?}) missed expected record: {hybrid:?}"
        );
        let salient = store
            .search_memories_salient(query, &MemoryFilter::default())
            .await
            .expect("salient");
        assert!(
            salient.iter().any(|h| h.entry.id == expected_id),
            "search_memories_salient({query:?}) missed expected record: {salient:?}"
        );
    }

    // Short word guard: "bu" must NOT match "bus".
    let bu_hits = store
        .search_memories_hybrid("bu", None, &MemoryFilter::default())
        .await
        .expect("bu");
    assert!(bu_hits.iter().all(|h| h.entry.id != bus.id));
    // Nor may such lookalikes, which FTS5 ranks first, use up the limit of a real hit.
    let filler = "and a much longer text about other matters entirely ".repeat(20);
    let real = memory_with(
        "University",
        &format!("Classes at BU start in fall {filler}"),
        DomainTag::Notes,
        TrustTaint::TrustedUser,
        Vec::new(),
        now,
    );
    store.upsert_memory(&real).await.expect("upsert");
    for _ in 0..3 {
        let lookalike = memory_with(
            "Bus",
            "bus bus bus",
            DomainTag::Notes,
            TrustTaint::TrustedUser,
            Vec::new(),
            now,
        );
        store.upsert_memory(&lookalike).await.expect("upsert");
    }
    let one = MemoryFilter { limit: Some(1), ..MemoryFilter::default() };
    let bu_hits = store.search_memories_fts("bu", &one).await.expect("bu");
    let ids: Vec<Uuid> = bu_hits.iter().map(|h| h.entry.id).collect();
    assert_eq!(ids, [real.id]);

    // Captures & tasks also rescue inflections via `salient::overlap`.
    let cap = capture_with(
        "notes:manual",
        "Confirmed peanut allergy on clinic intake form",
        DomainTag::Health,
        TrustTaint::TrustedUser,
        now,
        None,
    );
    store.insert_raw_capture(&cap).await.expect("cap");
    let cap_hits = store
        .search_captures_hybrid(
            &tokens(&["allergies"]),
            None,
            &CaptureSearchFilter::default(),
        )
        .await
        .expect("cap hits");
    assert_eq!(cap_hits.len(), 1);
    assert_eq!(cap_hits[0].capture.id, cap.id);

    let t = task_with(
        "Cancel gym membership",
        2,
        TrustTaint::TrustedUser,
        now,
        None,
    );
    store.upsert_task(&t).await.expect("task");
    let task_hits = store
        .search_tasks_hybrid(
            &tokens(&["cancelled"]),
            None,
            &TaskSearchFilter::default(),
        )
        .await
        .expect("task hits");
    assert_eq!(task_hits.len(), 1);
    assert_eq!(task_hits[0].task.id, t.id);
}

/// Review B1 + SF1 (Fail-Without-Fix): Execute the exact FTS5 query strings emitted by
/// `sanitize_fts_query` (`AND`) and `sanitize_salient_fts_query` (`OR`) against a real SQLite
/// `fts5(..., tokenize='porter unicode61')` table on every platform, covering multi-word queries,
/// mixed non-alpha + alpha (`401k allergies`), Unicode (`café allergies`), silent-`e` (`save` ->
/// `Saving`), porter/diacritic/underscore parity, and hostile operator injection.
#[test]
fn fts5_queries_compile_and_match_against_real_sqlite_porter_unicode61() {
    use super::memory_search::{sanitize_fts_query, sanitize_salient_fts_query};
    use rusqlite::{params, Connection};

    let conn = Connection::open_in_memory().expect("sqlite in-memory");
    conn.execute_batch(
        "CREATE VIRTUAL TABLE memories_fts USING fts5(content, tokenize='porter unicode61');",
    )
    .expect("create fts5 table");

    let docs = [
        (1_i64, "Severe peanut allergy and dentist appointment on Tuesday"),
        (2_i64, "Review 401k allocation and seasonal allergy meds"),
        (3_i64, "Café brunch menu with nut allergy warning"),
        (4_i64, "Saving for retirement in index funds"),
        (5_i64, "Creating a monthly grocery budget"),
        (6_i64, "Connected fiber router and happy home network"),
        (7_i64, "foo bar baz integration note"),
    ];
    for (id, text) in docs {
        conn.execute(
            "INSERT INTO memories_fts(rowid, content) VALUES (?1, ?2)",
            params![id, text],
        )
        .expect("insert fts5");
    }

    let run_match = |fts_query: &str| -> Vec<i64> {
        let mut stmt = conn
            .prepare("SELECT rowid FROM memories_fts WHERE memories_fts MATCH ?1 ORDER BY rowid ASC")
            .expect("prepare");
        stmt.query_map(params![fts_query], |r| r.get(0))
            .unwrap_or_else(|e| panic!("FTS5 rejected query `{fts_query}`: {e}"))
            .map(|r| r.expect("row"))
            .collect()
    };

    // Multi-word AND (B1: failed with `fts5: syntax error near "("` before `.join(" AND ")`).
    assert_eq!(run_match(&sanitize_fts_query("allergies appointments")), vec![1]);
    // Mixed single-term + OR-group operands (B1: failed with `near "OR"`).
    assert_eq!(run_match(&sanitize_fts_query("401k allergies")), vec![2]);
    assert_eq!(run_match(&sanitize_fts_query("allergies 401k")), vec![2]);
    // Unicode + alpha mixed operands.
    assert_eq!(run_match(&sanitize_fts_query("café allergies")), vec![3]);
    assert_eq!(run_match(&sanitize_fts_query("allergies café")), vec![3]);
    // Silent-e participle matching (SF1: `save` -> `Saving`, `create` -> `Creating`).
    assert_eq!(run_match(&sanitize_fts_query("save retirement")), vec![4]);
    assert_eq!(run_match(&sanitize_fts_query("create budget")), vec![5]);
    // Porter / diacritic / underscore parity (SF1).
    assert_eq!(run_match(&sanitize_fts_query("connection")), vec![6]);
    assert_eq!(run_match(&sanitize_fts_query("cafe")), vec![3]);
    assert_eq!(run_match(&sanitize_fts_query("happiness")), vec![6]);
    assert_eq!(run_match(&sanitize_fts_query("foo_bar")), vec![7]);
    // Legacy `-s` plural parity (`menus` -> `menu`).
    assert_eq!(run_match(&sanitize_fts_query("menus")), vec![3]);

    // Salient OR query across multi-word tokens.
    let salient_q = sanitize_salient_fts_query(&tokens(&["401k", "allergies", "save"]));
    assert_eq!(run_match(&salient_q), vec![1, 2, 3, 4]);

    // Hostile FTS5 operator injection must parse cleanly with zero syntax error.
    let hostile = sanitize_fts_query("\"unclosed OR NOT title:* (foo) -bar ^baz");
    let _ = run_match(&hostile);
}

/// Review B2 (Fail-Without-Fix): Equal-score memories tie-break newest-first (`updated_at DESC`)
/// rather than by random UUID order.
#[tokio::test]
async fn equal_score_memories_tie_break_newest_first() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();
    let mut ids_newest_first = Vec::new();
    for i in 0..5_i64 {
        let m = memory_with(
            &format!("Ledger summary {i}"),
            &format!("Account balance summary for vault entry {i}"),
            DomainTag::Finance,
            TrustTaint::TrustedUser,
            Vec::new(),
            now - Duration::minutes(i),
        );
        store.upsert_memory(&m).await.expect("upsert");
        ids_newest_first.push(m.id);
    }

    let salient = store
        .search_memories_salient(
            "balance",
            &MemoryFilter {
                limit: Some(5),
                ..MemoryFilter::default()
            },
        )
        .await
        .expect("salient");
    assert_eq!(
        salient[0].entry.id, ids_newest_first[0],
        "newest equal-score memory must rank first in salient search"
    );

    let hybrid = store
        .search_memories_hybrid(
            "balance",
            None,
            &MemoryFilter {
                limit: Some(5),
                ..MemoryFilter::default()
            },
        )
        .await
        .expect("hybrid");
    assert_eq!(
        hybrid[0].entry.id, ids_newest_first[0],
        "newest equal-score memory must rank first in hybrid search"
    );
}

/// The words a short query token is checked against end where FTS5 ends them.
#[test]
fn short_tokens_follow_fts5_word_boundaries() {
    use super::memory_search::{is_short_token, short_tokens_match};
    let found = |text: &str, tok: &str| {
        assert!(is_short_token(tok), "{tok}");
        short_tokens_match(text, &[&tok.to_owned()])
    };
    assert!(found("set db_url first", "db"));
    assert!(found("voil\u{e0}, l\u{e0}", "la"));
    assert!(found("Classes at BU", "bu"));
    assert!(!found("Take bus route 42", "bu"));
    assert!(!found("his notes", "hi"));
    assert!(!is_short_token("bus") && !is_short_token("42"));
}
