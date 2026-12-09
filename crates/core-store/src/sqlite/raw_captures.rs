use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_types::RawCapture;
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Row, TransactionBehavior};
use uuid::Uuid;

use crate::crypto::VaultCipher;
use crate::error::StoreResult;
use crate::traits::{RawCaptureFilter, RawCaptureStore};

use super::{fmt_ts, limit_to_i64, parse_domain, parse_ts, parse_trust, parse_uuid, SqliteStore};

#[async_trait]
impl RawCaptureStore for SqliteStore {
    async fn insert_raw_capture(&self, capture: &RawCapture) -> StoreResult<()> {
        let capture = capture.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = capture.id.to_string();
            let domain_s = capture.domain.as_str();
            let trust_s = capture.trust.as_str();
            let content_enc = cipher.encrypt_str(
                &format!("raw_captures:content:{id_str}:{domain_s}:{trust_s}"),
                &capture.content,
            )?;
            let metadata_enc = match &capture.metadata_json {
                Some(meta) => Some(cipher.encrypt_str(
                    &format!("raw_captures:metadata:{id_str}:{domain_s}:{trust_s}"),
                    meta,
                )?),
                None => None,
            };

            conn.execute(
                "INSERT INTO raw_captures
                    (id, source, content_enc, domain, trust, metadata_enc, captured_at, expires_at, consolidated, ingested_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    id_str,
                    capture.source,
                    content_enc,
                    domain_s,
                    trust_s,
                    metadata_enc,
                    fmt_ts(capture.captured_at),
                    fmt_ts(capture.expires_at),
                    i64::from(capture.consolidated),
                    fmt_ts(Utc::now()),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn list_raw_captures(&self, filter: &RawCaptureFilter) -> StoreResult<Vec<RawCapture>> {
        let filter = filter.clone();
        let now = Utc::now();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, source, content_enc, domain, trust, metadata_enc, captured_at, expires_at, consolidated
                 FROM raw_captures WHERE expires_at > ?",
            );
            let mut p: Vec<Value> = vec![Value::Text(fmt_ts(now))];

            if let Some(source) = filter.source {
                sql.push_str(" AND source = ?");
                p.push(Value::Text(source));
            }
            if let Some(domain) = filter.domain {
                sql.push_str(" AND domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                sql.push_str(" AND trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if filter.unconsolidated_only {
                sql.push_str(" AND consolidated = 0");
            }
            if let Some(since) = filter.since {
                sql.push_str(" AND captured_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                sql.push_str(" AND captured_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
            }
            sql.push_str(if filter.newest_first {
                " ORDER BY captured_at DESC, rowid DESC"
            } else {
                " ORDER BY captured_at ASC"
            });
            if let Some(limit) = filter.limit {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_capture_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn mark_consolidated(&self, ids: &[Uuid]) -> StoreResult<u64> {
        let ids = ids.to_vec();
        if ids.is_empty() {
            return Ok(0);
        }
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut total = 0_u64;
            {
                let mut stmt =
                    tx.prepare("UPDATE raw_captures SET consolidated = 1 WHERE id = ?1")?;
                for id in ids {
                    total += stmt.execute(params![id.to_string()])? as u64;
                }
            }
            tx.commit()?;
            Ok(total)
        })
        .await
    }

    async fn purge_expired_raw_captures(&self, now: DateTime<Utc>) -> StoreResult<u64> {
        self.with_writer(move |conn, _| {
            let deleted = conn.execute(
                "DELETE FROM raw_captures WHERE expires_at <= ?1",
                params![fmt_ts(now)],
            )?;
            Ok(deleted as u64)
        })
        .await
    }

    async fn purge_since(&self, since: DateTime<Utc>) -> StoreResult<u64> {
        self.with_writer(move |conn, _| {
            let deleted = conn.execute(
                "DELETE FROM raw_captures WHERE captured_at >= ?1",
                params![fmt_ts(since)],
            )?;
            Ok(deleted as u64)
        })
        .await
    }

    async fn delete_raw_captures_by_source(&self, source: &str) -> StoreResult<u64> {
        let source = source.to_owned();
        self.with_writer(move |conn, _| {
            let deleted =
                conn.execute("DELETE FROM raw_captures WHERE source = ?1", params![source])?;
            Ok(deleted as u64)
        })
        .await
    }
}


/// The columns [`read_capture_row`] reads, in its order.
pub(super) const CAPTURE_COLUMNS: &str =
    "id, source, content_enc, domain, trust, metadata_enc, captured_at, expires_at, consolidated";

/// One `raw_captures` row of [`CAPTURE_COLUMNS`], decrypted under its row-bound AADs.
pub(super) fn read_capture_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<RawCapture> {
    let id_str: String = row.get(0)?;
    let source: String = row.get(1)?;
    let content_enc: Vec<u8> = row.get(2)?;
    let domain_str: String = row.get(3)?;
    let trust_str: String = row.get(4)?;
    let metadata_enc: Option<Vec<u8>> = row.get(5)?;
    let captured_at_str: String = row.get(6)?;
    let expires_at_str: String = row.get(7)?;
    let consolidated_int: i64 = row.get(8)?;

    let content = cipher.decrypt_str(
        &format!("raw_captures:content:{id_str}:{domain_str}:{trust_str}"),
        &content_enc,
    )?;
    let metadata_json = match metadata_enc {
        Some(blob) => Some(cipher.decrypt_str(
            &format!("raw_captures:metadata:{id_str}:{domain_str}:{trust_str}"),
            &blob,
        )?),
        None => None,
    };
    Ok(RawCapture {
        id: parse_uuid(&id_str)?,
        source,
        content,
        domain: parse_domain(&domain_str)?,
        trust: parse_trust(&trust_str)?,
        metadata_json,
        captured_at: parse_ts(&captured_at_str)?,
        expires_at: parse_ts(&expires_at_str)?,
        consolidated: consolidated_int != 0,
    })
}
