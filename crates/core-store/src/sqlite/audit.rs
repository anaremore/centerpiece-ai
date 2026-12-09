use async_trait::async_trait;
use core_types::AuditEvent;
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, Row};
use zeroize::Zeroizing;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::traits::{
    AuditCursor, AuditFilter, AuditPage, AuditStore, MAX_AUDIT_QUERY_CHARS, MAX_AUDIT_QUERY_TERMS,
    MAX_AUDIT_SEARCH_SCAN,
};

use super::{
    deserialize_domains, fmt_ts, limit_to_i64, parse_ts, parse_trust, parse_uuid,
    serialize_domains, SqliteStore,
};

/// Number of `audit_events` rows fetched per SQLite batch during an in-RAM decrypted search.
const AUDIT_SEARCH_BATCH_SIZE: usize = 256;

#[derive(Clone)]
enum BatchCursor {
    BeforeTsOnly(String),
    Keyset(String, String),
}

fn fold_lower(text: &str) -> String {
    text.chars().flat_map(char::to_lowercase).collect()
}

fn parse_query_terms(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let bounded: String = trimmed.chars().take(MAX_AUDIT_QUERY_CHARS).collect();
    bounded
        .split_whitespace()
        .take(MAX_AUDIT_QUERY_TERMS)
        .map(fold_lower)
        .collect()
}

fn append_base_filters(
    filter: &AuditFilter,
    clauses: &mut Vec<&'static str>,
    p: &mut Vec<Value>,
) {
    if let Some(ref event_type) = filter.event_type {
        clauses.push("event_type = ?");
        p.push(Value::Text(event_type.clone()));
    }
    if let Some(domain) = filter.domain {
        clauses.push(
            "EXISTS (SELECT 1 FROM json_each(audit_events.domains_json) WHERE value = ?)",
        );
        p.push(Value::Text(domain.as_str().to_owned()));
    }
    if let Some(trust) = filter.trust {
        clauses.push("trust = ?");
        p.push(Value::Text(trust.as_str().to_owned()));
    }
    if let Some(since) = filter.since {
        clauses.push("created_at >= ?");
        p.push(Value::Text(fmt_ts(since)));
    }
    if let Some(until) = filter.until {
        clauses.push("created_at <= ?");
        p.push(Value::Text(fmt_ts(until)));
    }
}

fn append_cursor_filter(
    cursor: Option<&BatchCursor>,
    clauses: &mut Vec<&'static str>,
    p: &mut Vec<Value>,
) {
    match cursor {
        Some(BatchCursor::Keyset(ts, id)) => {
            clauses.push("(created_at < ? OR (created_at = ? AND id < ?))");
            p.push(Value::Text(ts.clone()));
            p.push(Value::Text(ts.clone()));
            p.push(Value::Text(id.clone()));
        }
        Some(BatchCursor::BeforeTsOnly(ts)) => {
            clauses.push("created_at < ?");
            p.push(Value::Text(ts.clone()));
        }
        None => {}
    }
}

fn build_audit_select(
    filter: &AuditFilter,
    cursor: Option<&BatchCursor>,
    limit: Option<usize>,
) -> (String, Vec<Value>) {
    let mut sql = String::from(
        "SELECT id, event_type, actor, domains_json, trust, outcome, detail_enc, created_at
         FROM audit_events",
    );
    let mut clauses: Vec<&'static str> = Vec::new();
    let mut p: Vec<Value> = Vec::new();

    append_base_filters(filter, &mut clauses, &mut p);
    append_cursor_filter(cursor, &mut clauses, &mut p);

    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY created_at DESC, id DESC");
    if let Some(lim) = limit {
        sql.push_str(" LIMIT ?");
        p.push(Value::Integer(limit_to_i64(lim)));
    }
    (sql, p)
}

fn read_audit_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<(AuditEvent, Zeroizing<String>)> {
    let id_str: String = row.get(0)?;
    let event_type: String = row.get(1)?;
    let actor: String = row.get(2)?;
    let domains_json: String = row.get(3)?;
    let trust_str: String = row.get(4)?;
    let outcome: String = row.get(5)?;
    let detail_enc: Vec<u8> = row.get(6)?;
    let created_at_str: String = row.get(7)?;

    let detail_json = Zeroizing::new(cipher.decrypt_str(
        &format!("audit_events:detail:{id_str}:{event_type}:{trust_str}"),
        &detail_enc,
    )?);
    let event = AuditEvent {
        id: parse_uuid(&id_str)?,
        event_type,
        actor,
        domains: deserialize_domains(&domains_json)?,
        trust: parse_trust(&trust_str)?,
        outcome,
        detail_json: String::new(),
        created_at: parse_ts(&created_at_str)?,
    };
    Ok((event, detail_json))
}

fn event_matches_terms(event: &AuditEvent, detail_json: &str, terms: &[String]) -> bool {
    let event_type = fold_lower(&event.event_type);
    let actor = fold_lower(&event.actor);
    let outcome = fold_lower(&event.outcome);
    let detail = Zeroizing::new(fold_lower(detail_json));

    terms.iter().all(|term| {
        let needle = term.as_str();
        event_type.contains(needle)
            || actor.contains(needle)
            || outcome.contains(needle)
            || event.domains.iter().any(|d| d.as_str().contains(needle))
            || detail.contains(needle)
    })
}

fn initial_cursor(filter: &AuditFilter) -> StoreResult<Option<BatchCursor>> {
    match (filter.before_created_at, filter.before_id) {
        (Some(ts), Some(id)) => Ok(Some(BatchCursor::Keyset(fmt_ts(ts), id.to_string()))),
        (Some(ts), None) => Ok(Some(BatchCursor::BeforeTsOnly(fmt_ts(ts)))),
        (None, Some(_)) => Err(StoreError::InvalidData(
            "AuditFilter.before_id requires before_created_at".to_owned(),
        )),
        (None, None) => Ok(None),
    }
}

fn query_audit_page_inner(
    conn: &Connection,
    cipher: &VaultCipher,
    filter: &AuditFilter,
    batch_size: usize,
    max_scan: usize,
) -> StoreResult<AuditPage> {
    let start_cursor = initial_cursor(filter)?;
    if filter.limit == Some(0) {
        return Ok(AuditPage {
            events: Vec::new(),
            next_cursor: None,
            has_more: false,
        });
    }

    let terms = parse_query_terms(filter.query.as_deref());
    if terms.is_empty() {
        let fetch_limit = filter.limit.map(|lim| lim.saturating_add(1));
        let (sql, p) = build_audit_select(filter, start_cursor.as_ref(), fetch_limit);
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(params_from_iter(p.iter()))?;
        let mut events = Vec::new();
        let mut has_more = false;
        while let Some(row) = rows.next()? {
            if let Some(lim) = filter.limit {
                if events.len() == lim {
                    has_more = true;
                    break;
                }
            }
            let (mut event, mut detail_json) = read_audit_row(row, cipher)?;
            event.detail_json = std::mem::take(&mut *detail_json);
            events.push(event);
        }
        let next_cursor = if has_more {
            events.last().map(|last| AuditCursor {
                created_at: last.created_at,
                id: last.id,
            })
        } else {
            None
        };
        return Ok(AuditPage {
            events,
            next_cursor,
            has_more,
        });
    }

    let batch_size = batch_size.max(1);
    let mut events = Vec::new();
    let mut scanned: usize = 0;
    let mut batch_cursor = start_cursor;
    let mut last_scanned: Option<AuditCursor> = None;

    while scanned < max_scan {
        let remaining_scan = max_scan - scanned;
        let batch_budget = batch_size.min(remaining_scan);
        // Fetch one extra row beyond `batch_budget` to know whether older rows exist in SQLite.
        let fetch_limit = batch_budget.saturating_add(1);
        let (sql, p) = build_audit_select(filter, batch_cursor.as_ref(), Some(fetch_limit));

        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(params_from_iter(p.iter()))?;
        let mut processed_in_batch: usize = 0;
        let mut more_rows_in_db = false;

        while let Some(row) = rows.next()? {
            if processed_in_batch == batch_budget {
                more_rows_in_db = true;
                break;
            }
            processed_in_batch += 1;
            scanned += 1;

            let (mut event, mut detail_json) = read_audit_row(row, cipher)?;
            let matched = event_matches_terms(&event, &detail_json, &terms);
            if matched {
                if let Some(lim) = filter.limit {
                    if events.len() == lim {
                        // Found the (limit + 1)-th match: stop without advancing `last_scanned`,
                        // so the next page resumes immediately before this row with no skips or
                        // repeats.
                        return Ok(AuditPage {
                            events,
                            next_cursor: last_scanned,
                            has_more: true,
                        });
                    }
                }
                event.detail_json = std::mem::take(&mut *detail_json);
                last_scanned = Some(AuditCursor {
                    created_at: event.created_at,
                    id: event.id,
                });
                events.push(event);
            } else {
                last_scanned = Some(AuditCursor {
                    created_at: event.created_at,
                    id: event.id,
                });
            }
        }

        if !more_rows_in_db {
            // Exhausted all matching SQL rows in the table.
            return Ok(AuditPage {
                events,
                next_cursor: None,
                has_more: false,
            });
        }

        if scanned >= max_scan {
            // Reached the per-request scan cap while older rows remain in SQLite.
            // Return `last_scanned` so clicking "Load more" continues scanning older entries
            // cleanly without skipping or repeating rows.
            return Ok(AuditPage {
                events,
                next_cursor: last_scanned,
                has_more: true,
            });
        }

        let Some(ref cursor) = last_scanned else {
            return Ok(AuditPage {
                events,
                next_cursor: None,
                has_more: false,
            });
        };
        batch_cursor = Some(BatchCursor::Keyset(
            fmt_ts(cursor.created_at),
            cursor.id.to_string(),
        ));
    }

    Ok(AuditPage {
        events,
        next_cursor: None,
        has_more: false,
    })
}

#[async_trait]
impl AuditStore for SqliteStore {
    async fn append_audit_event(&self, event: &AuditEvent) -> StoreResult<()> {
        let event = event.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = event.id.to_string();
            let detail_enc = cipher.encrypt_str(
                &format!(
                    "audit_events:detail:{id_str}:{}:{}",
                    event.event_type,
                    event.trust.as_str()
                ),
                &event.detail_json,
            )?;
            let domains_json = serialize_domains(&event.domains)?;
            conn.execute(
                "INSERT INTO audit_events
                    (id, event_type, actor, domains_json, trust, outcome, detail_enc, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id_str,
                    event.event_type,
                    event.actor,
                    domains_json,
                    event.trust.as_str(),
                    event.outcome,
                    detail_enc,
                    fmt_ts(event.created_at),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn query_audit_events(&self, filter: &AuditFilter) -> StoreResult<Vec<AuditEvent>> {
        self.query_audit_page(filter)
            .await
            .map(|page| page.events)
    }

    async fn query_audit_page(&self, filter: &AuditFilter) -> StoreResult<AuditPage> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            query_audit_page_inner(
                conn,
                cipher,
                &filter,
                AUDIT_SEARCH_BATCH_SIZE,
                MAX_AUDIT_SEARCH_SCAN,
            )
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashSet};

    use chrono::{DateTime, Duration, Utc};
    use core_types::{AuditEvent, DomainTag, TrustTaint};
    use uuid::Uuid;

    use super::*;
    use crate::crypto::StoreKey;

    fn make_event(
        id: Uuid,
        created_at: DateTime<Utc>,
        event_type: &str,
        actor: &str,
        outcome: &str,
        domains: &[DomainTag],
        detail_json: &str,
    ) -> AuditEvent {
        AuditEvent {
            id,
            event_type: event_type.to_owned(),
            actor: actor.to_owned(),
            domains: domains.iter().copied().collect::<BTreeSet<_>>(),
            trust: TrustTaint::TrustedUser,
            outcome: outcome.to_owned(),
            detail_json: detail_json.to_owned(),
            created_at,
        }
    }

    #[test]
    fn audit_cursor_round_trip_and_rejects_malformed() {
        let cursor = AuditCursor {
            created_at: DateTime::parse_from_rfc3339("2026-12-09T15:30:45.123456789Z")
                .expect("ts")
                .with_timezone(&Utc),
            id: Uuid::new_v4(),
        };
        let encoded = cursor.encode();
        assert_eq!(AuditCursor::decode(&encoded), Some(cursor));

        for bad in [
            "",
            "~",
            "not-a-cursor",
            "2026-12-09T15:30:45Z",
            "not-a-timestamp~00000000-0000-0000-0000-000000000000",
            "2026-12-09T15:30:45Z~not-a-uuid",
            "2026-12-09T15:30:45Z~00000000-0000-0000-0000-000000000000~extra",
            "2026-12-09T15:30:45Z' OR 1=1--~00000000-0000-0000-0000-000000000000",
            &format!("{}~00000000-0000-0000-0000-000000000000", "2".repeat(65)),
        ] {
            assert_eq!(AuditCursor::decode(bad), None, "expected None for {bad:?}");
        }
    }

    #[test]
    fn audit_filter_debug_redacts_query() {
        let filter = AuditFilter {
            query: Some("super-secret-search-needle".to_owned()),
            ..AuditFilter::default()
        };
        let rendered = format!("{filter:?}");
        assert!(!rendered.contains("super-secret-search-needle"), "{rendered}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
    }

    #[tokio::test]
    async fn audit_keyset_pagination_handles_identical_timestamps_without_skips_or_duplicates() {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([0x17; 32])).expect("store");
        let base = DateTime::parse_from_rfc3339("2026-12-09T12:00:00.000000000Z")
            .expect("ts")
            .with_timezone(&Utc);

        // Insert 9 rows: 4 with identical timestamps, 3 at base - 1s, 2 at base - 2s.
        let ids: Vec<Uuid> = (1_u128..=9).map(Uuid::from_u128).collect();
        let timestamps = [
            base,
            base,
            base,
            base,
            base - Duration::seconds(1),
            base - Duration::seconds(1),
            base - Duration::seconds(1),
            base - Duration::seconds(2),
            base - Duration::seconds(2),
        ];
        for (idx, (&id, &ts)) in ids.iter().zip(timestamps.iter()).enumerate() {
            let ev = make_event(
                id,
                ts,
                "router_decision",
                "local",
                "routed_local",
                &[DomainTag::Notes],
                &format!(r#"{{"seq":{idx}}}"#),
            );
            store.append_audit_event(&ev).await.expect("append");
        }

        // Page through with limit = 3 (exact divisor of 9) and limit = 2 (non-divisor).
        for page_size in [2_usize, 3_usize, 4_usize] {
            let mut collected = Vec::new();
            let mut cursor: Option<AuditCursor> = None;
            let mut pages = 0;

            loop {
                pages += 1;
                let page = store
                    .query_audit_page(&AuditFilter {
                        limit: Some(page_size),
                        before_created_at: cursor.as_ref().map(|c| c.created_at),
                        before_id: cursor.as_ref().map(|c| c.id),
                        ..AuditFilter::default()
                    })
                    .await
                    .expect("page");
                assert_eq!(page.has_more, page.next_cursor.is_some());
                collected.extend(page.events);
                if !page.has_more {
                    break;
                }
                let encoded = page.next_cursor.expect("next_cursor").encode();
                cursor = Some(AuditCursor::decode(&encoded).expect("decode"));
                assert!(pages < 20, "infinite pagination loop");
            }

            assert_eq!(collected.len(), 9, "page_size={page_size}");
            let unique: HashSet<Uuid> = collected.iter().map(|e| e.id).collect();
            assert_eq!(unique.len(), 9, "duplicates detected for page_size={page_size}");

            // Verify strict deterministic ordering: created_at DESC, id DESC.
            for pair in collected.windows(2) {
                let (a, b) = (&pair[0], &pair[1]);
                assert!(
                    a.created_at > b.created_at
                        || (a.created_at == b.created_at && a.id.to_string() > b.id.to_string()),
                    "out-of-order pair for page_size={page_size}: {a:?} before {b:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn audit_in_ram_search_matches_decrypted_detail_and_metadata_fields() {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([0x18; 32])).expect("store");
        let base = Utc::now();

        let ev_secret_detail = make_event(
            Uuid::from_u128(101),
            base - Duration::seconds(1),
            "mcp_tool_call",
            "device:pixel-9",
            "approved",
            &[DomainTag::SmartHome],
            r#"{"server":"hue","room":"Sunroom","scene":"AmberGlow"}"#,
        );
        let ev_policy = make_event(
            Uuid::from_u128(102),
            base - Duration::seconds(2),
            "privacy_policy",
            "local",
            "tightened",
            &[DomainTag::Health, DomainTag::Finance],
            r#"{"preset":"strict_local"}"#,
        );
        let ev_router = make_event(
            Uuid::from_u128(103),
            base - Duration::seconds(3),
            "router_decision",
            "router",
            "routed_cloud",
            &[DomainTag::Public],
            r#"{"model":"claude-sonnet","est_cost_usd":0.002}"#,
        );

        for ev in [&ev_secret_detail, &ev_policy, &ev_router] {
            store.append_audit_event(ev).await.expect("append");
        }

        // Verify detail_enc on disk does not contain plaintext ("AmberGlow").
        let target_id = ev_secret_detail.id.to_string();
        let raw_has_plaintext: bool = store
            .with_reader(move |conn, _| {
                let blob: Vec<u8> = conn.query_row(
                    "SELECT detail_enc FROM audit_events WHERE id = ?1",
                    params![target_id],
                    |row| row.get(0),
                )?;
                Ok(blob.windows(b"AmberGlow".len()).any(|w| w == b"AmberGlow"))
            })
            .await
            .expect("inspect raw blob");
        assert!(!raw_has_plaintext, "detail_enc must stay encrypted on disk");

        // 1. Case-insensitive match inside decrypted detail_json.
        let page = store
            .query_audit_page(&AuditFilter {
                query: Some("amberglow".to_owned()),
                limit: Some(10),
                ..AuditFilter::default()
            })
            .await
            .expect("detail search");
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].id, ev_secret_detail.id);
        assert!(!page.has_more);
        assert!(page.next_cursor.is_none());

        // 2. Multi-term AND across different fields: domain (`smart_home`) + actor (`PIXEL-9`) + detail (`sunroom`).
        let page = store
            .query_audit_page(&AuditFilter {
                query: Some("  SMART_HOME   PIXEL-9  sunroom ".to_owned()),
                limit: Some(10),
                ..AuditFilter::default()
            })
            .await
            .expect("multi-term search");
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].id, ev_secret_detail.id);

        // 3. Multi-term fails when one term does not match.
        let page = store
            .query_audit_page(&AuditFilter {
                query: Some("amberglow strict_local".to_owned()),
                limit: Some(10),
                ..AuditFilter::default()
            })
            .await
            .expect("non-matching multi-term");
        assert!(page.events.is_empty());

        // 4. Match by event_type / outcome / domain (`health`).
        let page = store
            .query_audit_page(&AuditFilter {
                query: Some("PRIVACY_POLICY tightened health".to_owned()),
                limit: Some(10),
                ..AuditFilter::default()
            })
            .await
            .expect("metadata search");
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].id, ev_policy.id);

        // 5. Combine `event_type` SQL filter with `query` in-RAM filter.
        let page = store
            .query_audit_page(&AuditFilter {
                event_type: Some("router_decision".to_owned()),
                query: Some("amberglow".to_owned()),
                limit: Some(10),
                ..AuditFilter::default()
            })
            .await
            .expect("combined filter");
        assert!(page.events.is_empty());

        let page = store
            .query_audit_page(&AuditFilter {
                event_type: Some("router_decision".to_owned()),
                query: Some("claude-sonnet routed_cloud".to_owned()),
                limit: Some(10),
                ..AuditFilter::default()
            })
            .await
            .expect("combined matching filter");
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].id, ev_router.id);
    }

    #[tokio::test]
    async fn audit_search_scan_cap_sets_continuation_cursor_without_skips_or_repeats() {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([0x19; 32])).expect("store");
        let base = DateTime::parse_from_rfc3339("2026-12-09T18:00:00.000000000Z")
            .expect("ts")
            .with_timezone(&Utc);

        // 12 rows ordered newest -> oldest (index 0 is newest, index 11 is oldest).
        // Matches only at indices 1, 7, 10, 11 (two with identical timestamps at 10 & 11).
        let match_indices: HashSet<usize> = [1, 7, 10, 11].into_iter().collect();
        for idx in 0..12_usize {
            let ts = if idx == 11 {
                base - Duration::seconds(10) // identical timestamp to idx 10
            } else {
                base - Duration::seconds(idx as i64)
            };
            let id = Uuid::from_u128(1000 + (12 - idx) as u128);
            let detail = if match_indices.contains(&idx) {
                format!(r#"{{"tag":"NeedleMatch","idx":{idx}}}"#)
            } else {
                format!(r#"{{"tag":"noise","idx":{idx}}}"#)
            };
            let ev = make_event(id, ts, "router_decision", "local", "routed_local", &[], &detail);
            store.append_audit_event(&ev).await.expect("append");
        }

        // Run with tiny batch_size = 2, max_scan = 4, limit = 2:
        // - Page 1 scans rows 0..4 (hits max_scan = 4): finds 1 match (idx 1), older rows remain ->
        //   has_more = true, next_cursor = row 3 (last scanned!).
        // - Page 2 scans rows 4..8 (hits max_scan = 4): finds 1 match (idx 7), older rows remain ->
        //   has_more = true, next_cursor = row 7.
        // - Page 3 scans rows 8..12 (reaches end of table): finds 2 matches (idx 10, 11) ->
        //   has_more = false, next_cursor = None!
        let mut collected = Vec::new();
        let mut cursor: Option<AuditCursor> = None;
        let mut page_counts = Vec::new();

        loop {
            let filter = AuditFilter {
                query: Some("needlematch".to_owned()),
                limit: Some(2),
                before_created_at: cursor.as_ref().map(|c| c.created_at),
                before_id: cursor.as_ref().map(|c| c.id),
                ..AuditFilter::default()
            };
            let page = store
                .with_reader(move |conn, cipher| query_audit_page_inner(conn, cipher, &filter, 2, 4))
                .await
                .expect("page");
            page_counts.push((page.events.len(), page.has_more));
            collected.extend(page.events);
            if !page.has_more {
                assert!(page.next_cursor.is_none());
                break;
            }
            cursor = Some(page.next_cursor.expect("continuation cursor"));
            assert!(page_counts.len() < 10, "loop did not terminate");
        }

        assert_eq!(page_counts, vec![(1, true), (1, true), (2, false)]);
        let found_indices: Vec<u64> = collected
            .iter()
            .map(|e| serde_json::from_str::<serde_json::Value>(&e.detail_json).unwrap()["idx"].as_u64().unwrap())
            .collect();
        assert_eq!(found_indices, vec![1, 7, 10, 11]);
    }

    #[tokio::test]
    async fn audit_search_scan_cap_with_zero_matches_in_first_window_continues_cleanly() {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([0x1a; 32])).expect("store");
        let base = DateTime::parse_from_rfc3339("2026-12-09T19:00:00.000000000Z")
            .expect("ts")
            .with_timezone(&Utc);

        // 6 rows: only the oldest (idx 5) matches.
        for idx in 0..6_usize {
            let detail = if idx == 5 {
                r#"{"needle":"deep-entry"}"#
            } else {
                r#"{"needle":"other"}"#
            };
            let ev = make_event(
                Uuid::from_u128(2000 + (6 - idx) as u128),
                base - Duration::seconds(idx as i64),
                "router_decision",
                "local",
                "routed_local",
                &[],
                detail,
            );
            store.append_audit_event(&ev).await.expect("append");
        }

        // First call scans 3 rows -> 0 matches, but has_more = true with cursor at row 2.
        let filter1 = AuditFilter {
            query: Some("deep-entry".to_owned()),
            limit: Some(5),
            ..AuditFilter::default()
        };
        let page1 = store
            .with_reader(move |conn, cipher| query_audit_page_inner(conn, cipher, &filter1, 2, 3))
            .await
            .expect("page1");
        assert!(page1.events.is_empty());
        assert!(page1.has_more);
        let cur1 = page1.next_cursor.expect("cursor after scan cap");

        // Second call continues from cur1 -> finds idx 5 and finishes cleanly.
        let filter2 = AuditFilter {
            query: Some("deep-entry".to_owned()),
            limit: Some(5),
            before_created_at: Some(cur1.created_at),
            before_id: Some(cur1.id),
            ..AuditFilter::default()
        };
        let page2 = store
            .with_reader(move |conn, cipher| query_audit_page_inner(conn, cipher, &filter2, 2, 3))
            .await
            .expect("page2");
        assert_eq!(page2.events.len(), 1);
        assert!(page2.events[0].detail_json.contains("deep-entry"));
        assert!(!page2.has_more);
        assert!(page2.next_cursor.is_none());
    }

    #[tokio::test]
    async fn audit_before_id_without_before_created_at_returns_error() {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([0x1b; 32])).expect("store");
        let err = store
            .query_audit_page(&AuditFilter {
                before_id: Some(Uuid::new_v4()),
                ..AuditFilter::default()
            })
            .await
            .expect_err("must reject orphan before_id");
        assert!(matches!(err, StoreError::InvalidData(_)));
    }
}
