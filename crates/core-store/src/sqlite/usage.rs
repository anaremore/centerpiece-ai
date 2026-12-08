use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension, Row};

use crate::error::{StoreError, StoreResult};
use crate::traits::UsageStore;
use crate::usage::{
    sanitize_model_label, sanitize_profile_label, LaneTotals, ProfileTotals, UsageBucket,
    UsageEvent, UsageFailover, UsageLane, UsageSummary, UsageTotals, MAX_RECENT_FAILOVERS,
    MAX_USAGE_BUCKETS,
};

use super::{fmt_ts, limit_to_i64, parse_ts, SqliteStore};

/// A `u64` count as an SQLite integer (saturating: no real count comes near `i64::MAX`).
fn count_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// A non-negative SQLite sum as a `u64` (`NULL` and anything negative are `0`).
fn sum_to_u64(value: Option<i64>) -> u64 {
    value.map_or(0, |v| u64::try_from(v).unwrap_or(0))
}

/// The aggregate columns every usage total selects, in [`totals_from_row`]'s order.
const USAGE_TOTALS_SQL: &str = "count(*), sum(prompt_tokens), sum(cached_tokens), \
     sum(completion_tokens), sum(tokens_estimated), sum(cost_micro_usd), sum(omitted_turns), \
     sum(redaction_count), sum(failover_hops), sum(duration_ms)";

fn totals_from_row(row: &Row<'_>, at: usize) -> rusqlite::Result<UsageTotals> {
    Ok(UsageTotals {
        turns: sum_to_u64(row.get(at)?),
        prompt_tokens: sum_to_u64(row.get(at + 1)?),
        cached_tokens: sum_to_u64(row.get(at + 2)?),
        completion_tokens: sum_to_u64(row.get(at + 3)?),
        estimated_turns: sum_to_u64(row.get(at + 4)?),
        cost_micro_usd: sum_to_u64(row.get(at + 5)?),
        omitted_turns: sum_to_u64(row.get(at + 6)?),
        redaction_count: sum_to_u64(row.get(at + 7)?),
        failover_hops: sum_to_u64(row.get(at + 8)?),
        duration_ms: sum_to_u64(row.get(at + 9)?),
    })
}

fn parse_lane(value: &str) -> StoreResult<UsageLane> {
    UsageLane::parse(value)
        .ok_or_else(|| StoreError::InvalidData(format!("unknown usage lane '{value}'")))
}

#[async_trait]
impl UsageStore for SqliteStore {
    async fn record_usage_event(&self, event: &UsageEvent) -> StoreResult<()> {
        let event = event.clone();
        self.with_writer(move |conn, _| {
            conn.execute(
                "INSERT INTO usage_events
                    (id, created_at, lane, provider_kind, profile_label, model, surface,
                     privacy_class, prompt_tokens, cached_tokens, completion_tokens,
                     tokens_estimated, cost_micro_usd, omitted_turns, redaction_count,
                     failover_hops, duration_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                params![
                    event.id.to_string(),
                    fmt_ts(event.created_at),
                    event.lane.as_str(),
                    sanitize_model_label(&event.provider_kind),
                    sanitize_profile_label(&event.profile_label),
                    sanitize_model_label(&event.model),
                    event.surface.as_str(),
                    event.privacy_class.as_str(),
                    count_to_i64(event.prompt_tokens),
                    count_to_i64(event.cached_tokens.min(event.prompt_tokens)),
                    count_to_i64(event.completion_tokens),
                    i64::from(event.tokens_estimated),
                    count_to_i64(event.cost_micro_usd),
                    i64::from(event.omitted_turns),
                    i64::from(event.redaction_count),
                    i64::from(event.failover_hops),
                    count_to_i64(event.duration_ms),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn sum_cost_micro_usd_since(&self, since: DateTime<Utc>) -> StoreResult<u64> {
        self.with_reader(move |conn, _| {
            let sum: Option<i64> = conn.query_row(
                "SELECT sum(cost_micro_usd) FROM usage_events WHERE created_at >= ?1",
                params![fmt_ts(since)],
                |row| row.get(0),
            )?;
            Ok(sum_to_u64(sum))
        })
        .await
    }

    async fn usage_ledger_started_at(&self) -> StoreResult<Option<DateTime<Utc>>> {
        self.with_reader(|conn, _| {
            let applied: Option<String> = conn
                .query_row(
                    "SELECT applied_at FROM schema_migrations WHERE version = 12",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(applied.and_then(|at| parse_ts(&at).ok()))
        })
        .await
    }

    async fn query_usage_summary(
        &self,
        since: DateTime<Utc>,
        bucket_secs: i64,
    ) -> StoreResult<UsageSummary> {
        if bucket_secs <= 0 {
            return Err(StoreError::InvalidData(
                "usage buckets must be at least one second long".to_owned(),
            ));
        }
        self.with_reader(move |conn, _| {
            let since_text = fmt_ts(since);
            let mut summary = UsageSummary {
                since: Some(since),
                bucket_secs,
                ..UsageSummary::default()
            };

            let mut stmt = conn.prepare(&format!(
                "SELECT lane, {USAGE_TOTALS_SQL} FROM usage_events
                 WHERE created_at >= ?1 GROUP BY lane ORDER BY lane"
            ))?;
            let mut rows = stmt.query(params![&since_text])?;
            while let Some(row) = rows.next()? {
                let lane: String = row.get(0)?;
                summary.by_lane.push(LaneTotals {
                    lane: parse_lane(&lane)?,
                    totals: totals_from_row(row, 1)?,
                });
            }
            summary.by_lane.sort_by_key(|totals| totals.lane);
            for lane in &summary.by_lane {
                let t = &lane.totals;
                let all = &mut summary.totals;
                all.turns += t.turns;
                all.prompt_tokens += t.prompt_tokens;
                all.cached_tokens += t.cached_tokens;
                all.completion_tokens += t.completion_tokens;
                all.estimated_turns += t.estimated_turns;
                all.cost_micro_usd += t.cost_micro_usd;
                all.omitted_turns += t.omitted_turns;
                all.redaction_count += t.redaction_count;
                all.failover_hops += t.failover_hops;
                all.duration_ms += t.duration_ms;
            }

            let mut stmt = conn.prepare(&format!(
                "SELECT lane, provider_kind, profile_label, {USAGE_TOTALS_SQL} FROM usage_events
                 WHERE created_at >= ?1 GROUP BY lane, provider_kind, profile_label
                 ORDER BY lane, profile_label, provider_kind LIMIT 64"
            ))?;
            let mut rows = stmt.query(params![&since_text])?;
            while let Some(row) = rows.next()? {
                let lane: String = row.get(0)?;
                summary.by_profile.push(ProfileTotals {
                    lane: parse_lane(&lane)?,
                    provider_kind: row.get(1)?,
                    profile_label: row.get(2)?,
                    totals: totals_from_row(row, 3)?,
                });
            }
            summary.by_profile.sort_by(|a, b| {
                (a.lane, &a.profile_label, &a.provider_kind).cmp(&(
                    b.lane,
                    &b.profile_label,
                    &b.provider_kind,
                ))
            });

            let mut stmt = conn.prepare(
                "SELECT CAST(round((julianday(created_at) - julianday(?1)) * 86400000.0) AS INTEGER)
                            / (?2 * 1000) AS bucket,
                        lane, count(*), sum(prompt_tokens), sum(cached_tokens),
                        sum(completion_tokens), sum(cost_micro_usd)
                 FROM usage_events WHERE created_at >= ?1
                 GROUP BY bucket, lane HAVING bucket >= 0 AND bucket < ?3
                 ORDER BY bucket, lane",
            )?;
            let mut rows = stmt.query(params![&since_text, bucket_secs, MAX_USAGE_BUCKETS])?;
            while let Some(row) = rows.next()? {
                let bucket: i64 = row.get(0)?;
                let lane: String = row.get(1)?;
                summary.buckets.push(UsageBucket {
                    start: since + Duration::seconds(bucket.saturating_mul(bucket_secs)),
                    lane: parse_lane(&lane)?,
                    turns: sum_to_u64(row.get(2)?),
                    prompt_tokens: sum_to_u64(row.get(3)?),
                    cached_tokens: sum_to_u64(row.get(4)?),
                    completion_tokens: sum_to_u64(row.get(5)?),
                    cost_micro_usd: sum_to_u64(row.get(6)?),
                });
            }

            summary.buckets.sort_by_key(|bucket| (bucket.start, bucket.lane));

            let avg: Option<f64> = conn.query_row(
                "SELECT avg(duration_ms) FROM usage_events WHERE created_at >= ?1 AND lane = 'reflex'",
                params![&since_text],
                |row| row.get(0),
            )?;
            summary.avg_reflex_ms = avg
                .filter(|ms| ms.is_finite() && *ms >= 0.0)
                .map(|ms| ms.round() as u64);

            let mut stmt = conn.prepare(
                "SELECT created_at, lane, provider_kind, profile_label, model, failover_hops
                 FROM usage_events WHERE created_at >= ?1 AND failover_hops > 0
                 ORDER BY created_at DESC LIMIT ?2",
            )?;
            let mut rows = stmt.query(params![&since_text, limit_to_i64(MAX_RECENT_FAILOVERS)])?;
            while let Some(row) = rows.next()? {
                let created_at: String = row.get(0)?;
                let lane: String = row.get(1)?;
                let hops: i64 = row.get(5)?;
                summary.recent_failovers.push(UsageFailover {
                    created_at: parse_ts(&created_at)?,
                    lane: parse_lane(&lane)?,
                    provider_kind: row.get(2)?,
                    profile_label: row.get(3)?,
                    model: row.get(4)?,
                    failover_hops: u32::try_from(hops).unwrap_or(u32::MAX),
                });
            }
            Ok(summary)
        })
        .await
    }
}

