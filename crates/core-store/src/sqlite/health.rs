use async_trait::async_trait;
use chrono::Utc;
use core_types::HealthMetric;
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, TransactionBehavior};

use crate::error::StoreResult;
use crate::traits::{HealthMetricFilter, TimeSeriesStore};

use super::{fmt_ts, limit_to_i64, parse_domain, parse_ts, parse_trust, parse_uuid, SqliteStore};

#[async_trait]
impl TimeSeriesStore for SqliteStore {
    async fn insert_health_metric(&self, metric: &HealthMetric) -> StoreResult<()> {
        let metric = metric.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = metric.id.to_string();
            let domain_s = metric.domain.as_str();
            let trust_s = metric.trust.as_str();
            let unit_enc = cipher.encrypt_str(
                &format!(
                    "health_metrics:unit:{id_str}:{}:{domain_s}:{trust_s}",
                    metric.metric_type
                ),
                &metric.unit,
            )?;
            let source_enc = cipher.encrypt_str(
                &format!(
                    "health_metrics:source:{id_str}:{}:{domain_s}:{trust_s}",
                    metric.metric_type
                ),
                &metric.source,
            )?;
            let source_hash = cipher.blind_index("health_metrics:source", &metric.source);

            conn.execute(
                "INSERT INTO health_metrics
                    (id, metric_type, value, unit_enc, source_hash, source_enc, recorded_at, domain, trust, ingested_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    id_str,
                    metric.metric_type,
                    metric.value,
                    unit_enc,
                    source_hash,
                    source_enc,
                    fmt_ts(metric.recorded_at),
                    domain_s,
                    trust_s,
                    fmt_ts(Utc::now()),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn insert_health_metrics_batch(&self, metrics: &[HealthMetric]) -> StoreResult<usize> {
        let metrics = metrics.to_vec();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let count = metrics.len();
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO health_metrics
                        (id, metric_type, value, unit_enc, source_hash, source_enc, recorded_at, domain, trust, ingested_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )?;
                for m in metrics {
                    let id_str = m.id.to_string();
                    let domain_s = m.domain.as_str();
                    let trust_s = m.trust.as_str();
                    let unit_enc = cipher.encrypt_str(
                        &format!(
                            "health_metrics:unit:{id_str}:{}:{domain_s}:{trust_s}",
                            m.metric_type
                        ),
                        &m.unit,
                    )?;
                    let source_enc = cipher.encrypt_str(
                        &format!(
                            "health_metrics:source:{id_str}:{}:{domain_s}:{trust_s}",
                            m.metric_type
                        ),
                        &m.source,
                    )?;
                    let source_hash = cipher.blind_index("health_metrics:source", &m.source);

                    stmt.execute(params![
                        id_str,
                        m.metric_type,
                        m.value,
                        unit_enc,
                        source_hash,
                        source_enc,
                        fmt_ts(m.recorded_at),
                        domain_s,
                        trust_s,
                        fmt_ts(Utc::now()),
                    ])?;
                }
            }
            tx.commit()?;
            Ok(count)
        })
        .await
    }

    async fn query_health_metrics(
        &self,
        filter: &HealthMetricFilter,
    ) -> StoreResult<Vec<HealthMetric>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, metric_type, value, unit_enc, source_enc, recorded_at, domain, trust
                 FROM health_metrics",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(metric_type) = filter.metric_type {
                clauses.push("metric_type = ?");
                p.push(Value::Text(metric_type));
            }
            if let Some(source) = filter.source {
                clauses.push("source_hash = ?");
                p.push(Value::Text(
                    cipher.blind_index("health_metrics:source", &source),
                ));
            }
            if let Some(domain) = filter.domain {
                clauses.push("domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                clauses.push("trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if let Some(since) = filter.since {
                clauses.push("recorded_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                clauses.push("recorded_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY recorded_at DESC");
            if let Some(limit) = filter.limit {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let id_str: String = row.get(0)?;
                let metric_type: String = row.get(1)?;
                let value: f64 = row.get(2)?;
                let unit_enc: Vec<u8> = row.get(3)?;
                let source_enc: Vec<u8> = row.get(4)?;
                let recorded_at_str: String = row.get(5)?;
                let domain_str: String = row.get(6)?;
                let trust_str: String = row.get(7)?;

                let unit = cipher.decrypt_str(
                    &format!(
                        "health_metrics:unit:{id_str}:{metric_type}:{domain_str}:{trust_str}"
                    ),
                    &unit_enc,
                )?;
                let source = cipher.decrypt_str(
                    &format!(
                        "health_metrics:source:{id_str}:{metric_type}:{domain_str}:{trust_str}"
                    ),
                    &source_enc,
                )?;
                out.push(HealthMetric {
                    id: parse_uuid(&id_str)?,
                    metric_type,
                    value,
                    unit,
                    source,
                    recorded_at: parse_ts(&recorded_at_str)?,
                    domain: parse_domain(&domain_str)?,
                    trust: parse_trust(&trust_str)?,
                });
            }
            Ok(out)
        })
        .await
    }

    async fn list_health_metric_types(&self) -> StoreResult<Vec<String>> {
        self.with_reader(|conn, _| {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT metric_type FROM health_metrics ORDER BY metric_type LIMIT 256",
            )?;
            let types = stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(types)
        })
        .await
    }
}

