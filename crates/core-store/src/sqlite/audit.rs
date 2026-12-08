use async_trait::async_trait;
use core_types::AuditEvent;
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter};

use crate::error::StoreResult;
use crate::traits::{AuditFilter, AuditStore};

use super::{
    deserialize_domains, fmt_ts, limit_to_i64, parse_ts, parse_trust, parse_uuid,
    serialize_domains, SqliteStore,
};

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
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, event_type, actor, domains_json, trust, outcome, detail_enc, created_at
                 FROM audit_events",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(event_type) = filter.event_type {
                clauses.push("event_type = ?");
                p.push(Value::Text(event_type));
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
                let event_type: String = row.get(1)?;
                let actor: String = row.get(2)?;
                let domains_json: String = row.get(3)?;
                let trust_str: String = row.get(4)?;
                let outcome: String = row.get(5)?;
                let detail_enc: Vec<u8> = row.get(6)?;
                let created_at_str: String = row.get(7)?;

                let detail_json = cipher.decrypt_str(
                    &format!("audit_events:detail:{id_str}:{event_type}:{trust_str}"),
                    &detail_enc,
                )?;
                out.push(AuditEvent {
                    id: parse_uuid(&id_str)?,
                    event_type,
                    actor,
                    domains: deserialize_domains(&domains_json)?,
                    trust: parse_trust(&trust_str)?,
                    outcome,
                    detail_json,
                    created_at: parse_ts(&created_at_str)?,
                });
            }
            Ok(out)
        })
        .await
    }
}

