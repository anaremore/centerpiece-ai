use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use core_types::{InsightResolutionReason, InsightSeverity, ProactiveInsight, TaskStatus};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, OptionalExtension, TransactionBehavior};
use uuid::Uuid;

use crate::error::{StoreError, StoreResult};
use crate::traits::{InsightCompletion, InsightFilter, InsightStore};

use super::{fmt_ts, limit_to_i64, parse_domain, parse_ts, parse_trust, parse_uuid, SqliteStore};

/// Escapes SQLite `LIKE` wildcards (`\`, `%`, `_`) and appends a trailing `%` for prefix matching.
fn escape_like_prefix(prefix: &str) -> String {
    let mut escaped = String::with_capacity(prefix.len() + 1);
    for ch in prefix.chars() {
        match ch {
            '\\' | '%' | '_' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            other => escaped.push(other),
        }
    }
    escaped.push('%');
    escaped
}

#[async_trait]
impl InsightStore for SqliteStore {
    async fn insert_insight(&self, insight: &ProactiveInsight) -> StoreResult<()> {
        let insight = insight.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = insight.id.to_string();
            let title_enc = cipher.encrypt_str(
                &format!(
                    "proactive_insights:title:{id_str}:{}:{}",
                    insight.domain.as_str(),
                    insight.trust.as_str()
                ),
                &insight.title,
            )?;
            let body_enc = cipher.encrypt_str(
                &format!(
                    "proactive_insights:body:{id_str}:{}:{}",
                    insight.domain.as_str(),
                    insight.trust.as_str()
                ),
                &insight.body,
            )?;
            conn.execute(
                "INSERT INTO proactive_insights
                    (id, fingerprint, title_enc, body_enc, redacted_summary, domain, trust, severity, acknowledged, created_at, snoozed_until, task_id, expires_at, resolution_reason)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    id_str,
                    insight.fingerprint,
                    title_enc,
                    body_enc,
                    insight.redacted_summary,
                    insight.domain.as_str(),
                    insight.trust.as_str(),
                    insight.severity.as_str(),
                    i64::from(insight.acknowledged),
                    fmt_ts(insight.created_at),
                    insight.snoozed_until.map(fmt_ts),
                    insight.task_id.map(|task| task.to_string()),
                    insight.expires_at.map(fmt_ts),
                    insight.resolution_reason.map(|reason| reason.as_str()),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn list_insights(&self, filter: &InsightFilter) -> StoreResult<Vec<ProactiveInsight>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, fingerprint, title_enc, body_enc, redacted_summary, domain, trust, severity, acknowledged, created_at, snoozed_until, task_id, expires_at, resolution_reason
                 FROM proactive_insights",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(domain) = filter.domain {
                clauses.push("domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if filter.unacknowledged_only {
                clauses.push("acknowledged = 0");
            }
            if let Some(since) = filter.since {
                clauses.push("created_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(active_at) = filter.active_at {
                // `fmt_ts` is fixed-width UTC, so the text comparison is a time comparison.
                let now_str = fmt_ts(active_at);
                clauses.push("(snoozed_until IS NULL OR snoozed_until <= ?)");
                p.push(Value::Text(now_str.clone()));
                clauses.push("(expires_at IS NULL OR expires_at > ?)");
                p.push(Value::Text(now_str));
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY created_at DESC");
            if let Some(limit) = filter.limit {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let id_str: String = row.get(0)?;
                let fingerprint: String = row.get(1)?;
                let title_enc: Vec<u8> = row.get(2)?;
                let body_enc: Vec<u8> = row.get(3)?;
                let redacted_summary: String = row.get(4)?;
                let domain_str: String = row.get(5)?;
                let trust_str: String = row.get(6)?;
                let severity_str: String = row.get(7)?;
                let ack_int: i64 = row.get(8)?;
                let created_at_str: String = row.get(9)?;
                let snoozed_until: Option<String> = row.get(10)?;
                let task_id: Option<String> = row.get(11)?;
                let expires_at: Option<String> = row.get(12)?;
                let resolution_reason: Option<String> = row.get(13)?;

                let title = cipher.decrypt_str(
                    &format!("proactive_insights:title:{id_str}:{domain_str}:{trust_str}"),
                    &title_enc,
                )?;
                let body = cipher.decrypt_str(
                    &format!("proactive_insights:body:{id_str}:{domain_str}:{trust_str}"),
                    &body_enc,
                )?;
                out.push(ProactiveInsight {
                    id: parse_uuid(&id_str)?,
                    fingerprint,
                    title,
                    body,
                    redacted_summary,
                    domain: parse_domain(&domain_str)?,
                    trust: parse_trust(&trust_str)?,
                    severity: InsightSeverity::from_str(&severity_str)
                        .map_err(|err| StoreError::InvalidData(err.to_string()))?,
                    acknowledged: ack_int != 0,
                    created_at: parse_ts(&created_at_str)?,
                    snoozed_until: snoozed_until.as_deref().map(parse_ts).transpose()?,
                    task_id: task_id.as_deref().map(parse_uuid).transpose()?,
                    expires_at: expires_at.as_deref().map(parse_ts).transpose()?,
                    resolution_reason: resolution_reason
                        .as_deref()
                        .map(InsightResolutionReason::from_str)
                        .transpose()
                        .map_err(|err| StoreError::InvalidData(err.to_string()))?,
                });
            }
            Ok(out)
        })
        .await
    }

    async fn acknowledge_insight(&self, id: Uuid) -> StoreResult<bool> {
        self.resolve_insight(id, InsightResolutionReason::Dismissed).await
    }

    async fn acknowledge_insight_idempotent(&self, id: Uuid) -> StoreResult<Option<bool>> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE proactive_insights
                 SET acknowledged = 1, resolution_reason = ?1
                 WHERE id = ?2 AND acknowledged = 0",
                params![InsightResolutionReason::Dismissed.as_str(), id.to_string()],
            )?;
            if changed > 0 {
                return Ok(Some(true));
            }
            let exists = conn
                .query_row(
                    "SELECT 1 FROM proactive_insights WHERE id = ?1",
                    params![id.to_string()],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            Ok(if exists { Some(false) } else { None })
        })
        .await
    }

    async fn resolve_insight(
        &self,
        id: Uuid,
        reason: InsightResolutionReason,
    ) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE proactive_insights
                 SET acknowledged = 1, resolution_reason = ?1
                 WHERE id = ?2 AND acknowledged = 0",
                params![reason.as_str(), id.to_string()],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn expire_stale_insights(&self, now: DateTime<Utc>) -> StoreResult<usize> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE proactive_insights
                 SET acknowledged = 1, resolution_reason = ?1
                 WHERE acknowledged = 0 AND expires_at IS NOT NULL AND expires_at <= ?2",
                params![InsightResolutionReason::Expired.as_str(), fmt_ts(now)],
            )?;
            Ok(changed)
        })
        .await
    }

    async fn resolve_insights_by_task(
        &self,
        task_id: Uuid,
        reason: InsightResolutionReason,
    ) -> StoreResult<usize> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE proactive_insights
                 SET acknowledged = 1, resolution_reason = ?1
                 WHERE acknowledged = 0 AND task_id = ?2",
                params![reason.as_str(), task_id.to_string()],
            )?;
            Ok(changed)
        })
        .await
    }

    async fn resolve_insights_by_fingerprint(
        &self,
        fingerprint: &str,
        reason: InsightResolutionReason,
    ) -> StoreResult<usize> {
        if fingerprint.is_empty() {
            return Ok(0);
        }
        let fingerprint = fingerprint.to_owned();
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE proactive_insights
                 SET acknowledged = 1, resolution_reason = ?1
                 WHERE acknowledged = 0 AND fingerprint = ?2",
                params![reason.as_str(), &fingerprint],
            )?;
            Ok(changed)
        })
        .await
    }

    async fn resolve_insights_by_dedup_prefix(
        &self,
        prefix: &str,
        reason: InsightResolutionReason,
    ) -> StoreResult<usize> {
        if prefix.is_empty() {
            return Ok(0);
        }
        let prefix = prefix.to_owned();
        let like_pattern = escape_like_prefix(&prefix);
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE proactive_insights
                 SET acknowledged = 1, resolution_reason = ?1
                 WHERE acknowledged = 0
                   AND fingerprint LIKE ?2 ESCAPE '\\'
                   AND substr(fingerprint, 1, length(?3)) = ?3",
                params![reason.as_str(), &like_pattern, &prefix],
            )?;
            Ok(changed)
        })
        .await
    }

    async fn insight_fingerprint(&self, id: Uuid) -> StoreResult<Option<String>> {
        self.with_reader(move |conn, _| {
            Ok(conn
                .query_row(
                    "SELECT fingerprint FROM proactive_insights WHERE id = ?1",
                    params![id.to_string()],
                    |row| row.get::<_, String>(0),
                )
                .optional()?)
        })
        .await
    }

    async fn snooze_insight(&self, id: Uuid, until: DateTime<Utc>) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE proactive_insights SET snoozed_until = ?1 WHERE id = ?2",
                params![fmt_ts(until), id.to_string()],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn complete_insight(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<InsightCompletion>> {
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some((acknowledged, task_id)) = tx
                .query_row(
                    "SELECT acknowledged, task_id FROM proactive_insights WHERE id = ?1",
                    params![id.to_string()],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?)),
                )
                .optional()?
            else {
                return Ok(None);
            };
            let task_id = task_id.as_deref().map(parse_uuid).transpose()?;
            if acknowledged == 0 {
                tx.execute(
                    "UPDATE proactive_insights SET acknowledged = 1, resolution_reason = ?1 WHERE id = ?2",
                    params![InsightResolutionReason::Done.as_str(), id.to_string()],
                )?;
            }
            // Only the status changes: it is not part of any sealed column's AAD.
            let task_completed = match task_id {
                Some(task) => {
                    let completed = tx.execute(
                        "UPDATE tasks SET status = ?1, updated_at = ?2
                         WHERE id = ?3 AND status IN (?4, ?5)",
                        params![
                            TaskStatus::Done.as_str(),
                            fmt_ts(now),
                            task.to_string(),
                            TaskStatus::Open.as_str(),
                            TaskStatus::InProgress.as_str(),
                        ],
                    )? > 0;
                    // Issue #104 (`ADR-066`): also resolve any sibling active insights pointing at
                    // the same completed task in this transaction.
                    tx.execute(
                        "UPDATE proactive_insights
                         SET acknowledged = 1, resolution_reason = ?1
                         WHERE acknowledged = 0 AND task_id = ?2",
                        params![InsightResolutionReason::Done.as_str(), task.to_string()],
                    )?;
                    completed
                }
                None => false,
            };
            tx.commit()?;
            Ok(Some(InsightCompletion {
                newly_acknowledged: acknowledged == 0,
                task_id,
                task_completed,
            }))
        })
        .await
    }

    async fn check_and_record_fingerprint(
        &self,
        fingerprint: &str,
        now: DateTime<Utc>,
        cooldown: Duration,
    ) -> StoreResult<bool> {
        let next_cooldown = now
            .checked_add_signed(cooldown)
            .ok_or_else(|| StoreError::InvalidData("cooldown duration overflow".to_owned()))?;
        let fingerprint = fingerprint.to_owned();
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing_cooldown: Option<String> = tx
                .query_row(
                    "SELECT cooldown_until FROM insight_fingerprints WHERE fingerprint = ?1",
                    params![&fingerprint],
                    |row| row.get(0),
                )
                .optional()?;

            if let Some(cooldown_str) = existing_cooldown {
                let cooldown_until = parse_ts(&cooldown_str)?;
                if now < cooldown_until {
                    tx.execute(
                        "UPDATE insight_fingerprints SET last_seen_at = ?1, hit_count = hit_count + 1 WHERE fingerprint = ?2",
                        params![fmt_ts(now), &fingerprint],
                    )?;
                    tx.commit()?;
                    return Ok(false);
                }
            }

            tx.execute(
                "INSERT INTO insight_fingerprints (fingerprint, first_seen_at, last_seen_at, cooldown_until, hit_count)
                 VALUES (?1, ?2, ?2, ?3, 1)
                 ON CONFLICT(fingerprint) DO UPDATE SET
                    last_seen_at = excluded.last_seen_at,
                    cooldown_until = excluded.cooldown_until,
                    hit_count = hit_count + 1",
                params![&fingerprint, fmt_ts(now), fmt_ts(next_cooldown)],
            )?;
            tx.commit()?;
            Ok(true)
        })
        .await
    }

    async fn is_fingerprint_in_cooldown(
        &self,
        fingerprint: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let fingerprint = fingerprint.to_owned();
        self.with_reader(move |conn, _| {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT cooldown_until FROM insight_fingerprints WHERE fingerprint = ?1",
                    params![&fingerprint],
                    |row| row.get(0),
                )
                .optional()?;
            match existing {
                Some(ts_str) => Ok(now < parse_ts(&ts_str)?),
                None => Ok(false),
            }
        })
        .await
    }
}

