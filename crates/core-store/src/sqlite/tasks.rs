use std::str::FromStr;

use async_trait::async_trait;
use core_types::{TaskItem, TaskStatus};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, OptionalExtension, Row, Transaction, TransactionBehavior};
use uuid::Uuid;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::traits::{TaskFilter, TaskInsertOutcome, TaskStore};

use super::{fmt_ts, limit_to_i64, parse_domain, parse_ts, parse_trust, parse_uuid, SqliteStore};

#[async_trait]
impl TaskStore for SqliteStore {
    async fn upsert_task(&self, task: &TaskItem) -> StoreResult<()> {
        let task = task.clone();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            upsert_task_tx(&tx, cipher, &task)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn get_task(&self, id: Uuid) -> StoreResult<Option<TaskItem>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, title_enc, notes_enc, status, priority, due_at, domain, trust, source_ref, created_at, updated_at
                 FROM tasks WHERE id = ?1",
            )?;
            let mut rows = stmt.query(params![id.to_string()])?;
            match rows.next()? {
                None => Ok(None),
                Some(row) => Ok(Some(read_task_row(row, cipher)?)),
            }
        })
        .await
    }

    async fn list_tasks(&self, filter: &TaskFilter) -> StoreResult<Vec<TaskItem>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, title_enc, notes_enc, status, priority, due_at, domain, trust, source_ref, created_at, updated_at
                 FROM tasks",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(status) = filter.status {
                clauses.push("status = ?");
                p.push(Value::Text(status.as_str().to_owned()));
            }
            if let Some(domain) = filter.domain {
                clauses.push("domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                clauses.push("trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if let Some(due_before) = filter.due_before {
                clauses.push("due_at IS NOT NULL AND due_at <= ?");
                p.push(Value::Text(fmt_ts(due_before)));
            }
            if let Some(since) = filter.created_since {
                clauses.push("created_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.created_until {
                clauses.push("created_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY priority DESC, created_at ASC");
            if let Some(limit) = filter.limit {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_task_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn delete_task(&self, id: Uuid) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed =
                conn.execute("DELETE FROM tasks WHERE id = ?1", params![id.to_string()])?;
            Ok(changed > 0)
        })
        .await
    }

    async fn insert_task_deduplicated(&self, task: &TaskItem) -> StoreResult<TaskInsertOutcome> {
        let task = task.clone();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let outcome = crate::memory_lifecycle::insert_task_deduplicated_tx(&tx, cipher, &task)?;
            tx.commit()?;
            Ok(outcome)
        })
        .await
    }
}

/// The columns [`read_task_row`] reads, in its order.
pub(super) const TASK_COLUMNS: &str =
    "id, title_enc, notes_enc, status, priority, due_at, domain, trust, source_ref, created_at, updated_at";

/// A stored task's domain, trust, sealed title and sealed notes, as `upsert_task_tx` reads them.
type StoredTaskText = (String, String, Vec<u8>, Option<Vec<u8>>);

/// The body of [`TaskStore::upsert_task`], inside the caller's write transaction.
pub(crate) fn upsert_task_tx(
    tx: &Transaction<'_>,
    cipher: &VaultCipher,
    task: &TaskItem,
) -> StoreResult<()> {
    let id_str = task.id.to_string();
    let existing: Option<StoredTaskText> = tx
        .query_row(
            "SELECT domain, trust, title_enc, notes_enc FROM tasks WHERE id = ?1",
            params![&id_str],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;

    // Issue #100 (ADR-061): a sealed embedding survives an update only if it still describes the
    // task and still decrypts: same trust (bound into its AAD), same title and notes. Otherwise it
    // is cleared in this same statement, so a stale vector is never served.
    let mut keep_embedding = false;
    let effective_trust = if let Some((existing_domain_s, existing_trust_s, old_title, old_notes)) = existing {
        let existing_domain = parse_domain(&existing_domain_s)?;
        if existing_domain != task.domain {
            return Err(StoreError::InvalidData(format!(
                "refusing to change immutable task domain from {existing_domain} to {}",
                task.domain
            )));
        }
        let existing_trust = parse_trust(&existing_trust_s)?;
        let effective = existing_trust.combine(task.trust);
        let same_title = cipher
            .decrypt_str(
                &format!("tasks:title:{id_str}:{existing_domain_s}:{existing_trust_s}"),
                &old_title,
            )
            .is_ok_and(|title| title == task.title);
        let same_notes = match (&old_notes, &task.notes) {
            (None, None) => true,
            (Some(blob), Some(notes)) => cipher
                .decrypt_str(
                    &format!("tasks:notes:{id_str}:{existing_domain_s}:{existing_trust_s}"),
                    blob,
                )
                .is_ok_and(|old| old == *notes),
            _ => false,
        };
        keep_embedding = same_title && same_notes && effective == existing_trust;
        effective
    } else {
        task.trust
    };

    let title_enc = cipher.encrypt_str(
        &format!(
            "tasks:title:{id_str}:{}:{}",
            task.domain.as_str(),
            effective_trust.as_str()
        ),
        &task.title,
    )?;
    let notes_enc = match &task.notes {
        Some(notes) => {
            let aad = format!(
                "tasks:notes:{id_str}:{}:{}",
                task.domain.as_str(),
                effective_trust.as_str()
            );
            Some(cipher.encrypt_str(&aad, notes)?)
        }
        None => None,
    };

    tx.execute(
        "INSERT INTO tasks
            (id, title_enc, notes_enc, status, priority, due_at, domain, trust, source_ref, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(id) DO UPDATE SET
            title_enc = excluded.title_enc,
            notes_enc = excluded.notes_enc,
            status = excluded.status,
            priority = excluded.priority,
            due_at = excluded.due_at,
            trust = excluded.trust,
            source_ref = excluded.source_ref,
            embedding_enc = CASE WHEN ?12 THEN tasks.embedding_enc ELSE NULL END,
            embedding_model = CASE WHEN ?12 THEN tasks.embedding_model ELSE NULL END,
            updated_at = excluded.updated_at",
        params![
            id_str,
            title_enc,
            notes_enc,
            task.status.as_str(),
            i64::from(task.priority),
            task.due_at.map(fmt_ts),
            task.domain.as_str(),
            effective_trust.as_str(),
            task.source_ref,
            fmt_ts(task.created_at),
            fmt_ts(task.updated_at),
            keep_embedding,
        ],
    )?;
    Ok(())
}

pub(super) fn read_task_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<TaskItem> {
    let id_str: String = row.get(0)?;
    let title_enc: Vec<u8> = row.get(1)?;
    let notes_enc: Option<Vec<u8>> = row.get(2)?;
    let status_str: String = row.get(3)?;
    let priority: i64 = row.get(4)?;
    let due_at_str: Option<String> = row.get(5)?;
    let domain_str: String = row.get(6)?;
    let trust_str: String = row.get(7)?;
    let source_ref: Option<String> = row.get(8)?;
    let created_at_str: String = row.get(9)?;
    let updated_at_str: String = row.get(10)?;

    let title = cipher.decrypt_str(
        &format!("tasks:title:{id_str}:{domain_str}:{trust_str}"),
        &title_enc,
    )?;
    let notes = match notes_enc {
        Some(blob) => {
            let aad = format!("tasks:notes:{id_str}:{domain_str}:{trust_str}");
            Some(cipher.decrypt_str(&aad, &blob)?)
        }
        None => None,
    };

    Ok(TaskItem {
        id: parse_uuid(&id_str)?,
        title,
        notes,
        status: TaskStatus::from_str(&status_str)
            .map_err(|err| StoreError::InvalidData(err.to_string()))?,
        priority: u8::try_from(priority)
            .map_err(|_| StoreError::InvalidData(format!("invalid task priority: {priority}")))?,
        due_at: due_at_str.as_deref().map(parse_ts).transpose()?,
        domain: parse_domain(&domain_str)?,
        trust: parse_trust(&trust_str)?,
        source_ref,
        created_at: parse_ts(&created_at_str)?,
        updated_at: parse_ts(&updated_at_str)?,
    })
}

