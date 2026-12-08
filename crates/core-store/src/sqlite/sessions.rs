use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension, Row, TransactionBehavior};
use uuid::Uuid;

use crate::error::{StoreError, StoreResult};
use crate::traits::{LocalSession, LocalSessionStore};

use super::{fmt_ts, parse_ts, parse_uuid, SqliteStore};

const LOCAL_SESSION_COLUMNS: &str = "id, label, created_at, expires_at, last_seen_at, revoked_at";

fn local_session_from_row(row: &Row<'_>) -> rusqlite::Result<[Option<String>; 6]> {
    Ok([
        Some(row.get(0)?),
        Some(row.get(1)?),
        Some(row.get(2)?),
        Some(row.get(3)?),
        Some(row.get(4)?),
        row.get(5)?,
    ])
}

fn parse_local_session(columns: [Option<String>; 6]) -> StoreResult<LocalSession> {
    let [id, label, created_at, expires_at, last_seen_at, revoked_at] = columns;
    let required = |value: Option<String>| {
        value.ok_or_else(|| StoreError::InvalidData("local_sessions has a NULL column".to_owned()))
    };
    Ok(LocalSession {
        id: parse_uuid(&required(id)?)?,
        label: required(label)?,
        created_at: parse_ts(&required(created_at)?)?,
        expires_at: parse_ts(&required(expires_at)?)?,
        last_seen_at: parse_ts(&required(last_seen_at)?)?,
        revoked_at: revoked_at.as_deref().map(parse_ts).transpose()?,
    })
}

#[async_trait]
impl LocalSessionStore for SqliteStore {
    async fn create_local_session(
        &self,
        session: &LocalSession,
        token_hash: &[u8; 32],
    ) -> StoreResult<()> {
        let session = session.clone();
        let token_hash = token_hash.to_vec();
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Sessions that ended long ago are of no use, not even for the audit trail.
            let horizon = fmt_ts(session.created_at - Duration::days(30));
            tx.execute(
                "DELETE FROM local_sessions
                 WHERE expires_at < ?1 OR (revoked_at IS NOT NULL AND revoked_at < ?1)",
                params![horizon],
            )?;
            tx.execute(
                "INSERT INTO local_sessions
                    (id, token_hash, label, created_at, expires_at, last_seen_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    session.id.to_string(),
                    token_hash,
                    session.label,
                    fmt_ts(session.created_at),
                    fmt_ts(session.expires_at),
                    fmt_ts(session.last_seen_at),
                    session.revoked_at.map(fmt_ts),
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn lookup_local_session_by_hash(
        &self,
        token_hash: &[u8; 32],
        now: DateTime<Utc>,
    ) -> StoreResult<Option<LocalSession>> {
        let token_hash = token_hash.to_vec();
        let columns = self
            .with_reader(move |conn, _| {
                Ok(conn
                    .query_row(
                        &format!(
                            "SELECT {LOCAL_SESSION_COLUMNS} FROM local_sessions WHERE token_hash = ?1"
                        ),
                        params![token_hash],
                        local_session_from_row,
                    )
                    .optional()?)
            })
            .await?;
        match columns {
            None => Ok(None),
            Some(columns) => {
                let session = parse_local_session(columns)?;
                Ok(session.is_active_at(now).then_some(session))
            }
        }
    }

    async fn touch_local_session(
        &self,
        id: Uuid,
        seen_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE local_sessions SET last_seen_at = ?2, expires_at = ?3
                 WHERE id = ?1 AND revoked_at IS NULL",
                params![id.to_string(), fmt_ts(seen_at), fmt_ts(expires_at)],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn revoke_local_session(&self, id: Uuid, revoked_at: DateTime<Utc>) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE local_sessions SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
                params![id.to_string(), fmt_ts(revoked_at)],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn revoke_all_local_sessions(&self, revoked_at: DateTime<Utc>) -> StoreResult<u64> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE local_sessions SET revoked_at = ?1 WHERE revoked_at IS NULL",
                params![fmt_ts(revoked_at)],
            )?;
            Ok(u64::try_from(changed).unwrap_or(u64::MAX))
        })
        .await
    }

    async fn list_local_sessions(&self, include_revoked: bool) -> StoreResult<Vec<LocalSession>> {
        let rows = self
            .with_reader(move |conn, _| {
                let filter = if include_revoked {
                    ""
                } else {
                    "WHERE revoked_at IS NULL"
                };
                let mut stmt = conn.prepare(&format!(
                    "SELECT {LOCAL_SESSION_COLUMNS} FROM local_sessions {filter}
                     ORDER BY created_at DESC"
                ))?;
                let rows = stmt
                    .query_map([], local_session_from_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        rows.into_iter().map(parse_local_session).collect()
    }
}
