//! Issue #10b: "Forget the last 15 min / 1 h" and the local web app's passkeys.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{StoreError, StoreResult};
use crate::sqlite::{fmt_ts, parse_ts, parse_uuid, SqliteStore};

/// Most passkeys kept at once. Registering another one is refused until one is deleted.
pub const MAX_PASSKEYS: usize = 16;

/// What [`ForgetStore::forget_since`] deleted, per table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ForgetCounts {
    pub raw_captures: u64,
    pub memories: u64,
    pub health_metrics: u64,
    pub ledger_transactions: u64,
    pub chat_threads: u64,
    pub chat_messages: u64,
    pub profile_proposals: u64,
    pub proactive_insights: u64,
    pub tasks: u64,
    /// Tool calls asked for since, whatever their state: their arguments come from what was said.
    pub pending_approvals: u64,
    pub user_goals: u64,
    pub profile_revisions: u64,
    /// Issue #78: conflict candidates raised since. Older candidates naming a forgotten memory
    /// go with it (the `memories_lifecycle_ad` trigger) and are not counted here.
    pub memory_conflicts: u64,
    /// Issue #83: saved dashboards created since, plus any older one left without a readable
    /// revision from before the window.
    pub custom_views: u64,
    /// Issue #83: dashboard revisions created since (of any view, with those of deleted views).
    pub custom_view_revisions: u64,
    /// Issue #101: schedules created since (their reminder text, prompt or tool arguments came
    /// from what was said), with their runs.
    pub scheduled_jobs: u64,
    /// Issue #115a (`ADR-063`): first-class encrypted emails received, ingested, or updated since.
    pub emails: u64,
    /// Issue #115a (`ADR-063`): first-class encrypted calendar events ingested or updated since.
    pub calendar_events: u64,
    /// Issue #114 (`ADR-067`): encrypted imported photo thumbnails ingested since.
    pub vault_photos: u64,
}

impl ForgetCounts {
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.raw_captures
            + self.memories
            + self.health_metrics
            + self.ledger_transactions
            + self.chat_threads
            + self.chat_messages
            + self.profile_proposals
            + self.proactive_insights
            + self.tasks
            + self.pending_approvals
            + self.user_goals
            + self.profile_revisions
            + self.memory_conflicts
            + self.custom_views
            + self.custom_view_revisions
            + self.scheduled_jobs
            + self.emails
            + self.calendar_events
            + self.vault_photos
    }
}

#[async_trait]
pub trait ForgetStore: Send + Sync {
    /// The panic button: deletes, in one transaction, everything captured, stored or said since
    /// `since` — raw captures, memories, health metrics and transactions dated or first stored
    /// since (so an old record that only just arrived goes too), chat threads started since with all
    /// their messages, messages of older threads sent since, profile proposals and insights
    /// created since, and what was derived since: tasks, tool-call approvals (any state), goals and
    /// profile undo snapshots. The FTS5 index follows through the `memories` triggers, and
    /// `secure_delete` overwrites the freed pages. Audit events stay: they hold no content. So do
    /// the rows of the zero-PII usage ledger (`usage_events`, Issue #63a): they hold only lanes,
    /// labels and counts, are append-only, and the paid fallback's monthly budget is read from
    /// them, so forgetting can never lower what this month cost.
    ///
    /// Issue #78 (ADR-048): a forgotten memory takes its conflict candidates with it, and every
    /// older memory it superseded becomes active again (the `memories_lifecycle_ad` trigger), so
    /// forgetting a recent duplicate or correction brings back what it had replaced.
    ///
    /// Limits: an older memory or task updated in place within the window, and style changes to
    /// the profile, keep their new content; there is no earlier version to return to. Archiving,
    /// restoring and conflict decisions the user made within the window between memories that
    /// both predate it are user choices and stay.
    ///
    /// Issue #83 (ADR-051): saved dashboards created since go with their history; revisions made
    /// since are deleted from older dashboards, which go back to their newest earlier revision.
    ///
    /// Issue #101 (ADR-062): schedules created since go with their runs.
    async fn forget_since(&self, since: DateTime<Utc>) -> StoreResult<ForgetCounts>;
}

#[async_trait]
impl ForgetStore for SqliteStore {
    async fn forget_since(&self, since: DateTime<Utc>) -> StoreResult<ForgetCounts> {
        self.with_writer(move |conn, cipher| {
            let since = fmt_ts(since);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let delete = |sql: &str| -> StoreResult<u64> {
                Ok(tx.execute(sql, params![&since])? as u64)
            };
            // Conflict candidates first, so the count includes those the memory deletes would
            // take with them.
            let memory_conflicts = delete("DELETE FROM memory_conflicts WHERE created_at >= ?1")?;
            let mut counts = ForgetCounts {
                memory_conflicts,
                raw_captures: delete(
                    "DELETE FROM raw_captures WHERE captured_at >= ?1 OR ingested_at >= ?1",
                )?,
                memories: delete(
                    "DELETE FROM memories WHERE created_at >= ?1 OR ingested_at >= ?1",
                )?,
                health_metrics: delete(
                    "DELETE FROM health_metrics WHERE recorded_at >= ?1 OR ingested_at >= ?1",
                )?,
                ledger_transactions: delete(
                    "DELETE FROM ledger_transactions WHERE transacted_at >= ?1 OR ingested_at >= ?1",
                )?,
                ..ForgetCounts::default()
            };
            // Messages first, so that the count includes those of new threads.
            counts.chat_messages = delete(
                "DELETE FROM chat_messages WHERE created_at >= ?1
                    OR thread_id IN (SELECT id FROM chat_threads WHERE created_at >= ?1)",
            )?;
            counts.chat_threads = delete("DELETE FROM chat_threads WHERE created_at >= ?1")?;
            counts.profile_proposals = delete("DELETE FROM profile_proposals WHERE created_at >= ?1")?;
            counts.proactive_insights =
                delete("DELETE FROM proactive_insights WHERE created_at >= ?1")?;
            // What was derived from it: tasks, tool calls waiting or approved, goals and the
            // undo snapshots taken since.
            counts.tasks = delete("DELETE FROM tasks WHERE created_at >= ?1")?;
            counts.pending_approvals =
                delete("DELETE FROM pending_approvals WHERE requested_at >= ?1")?;
            counts.user_goals = delete("DELETE FROM user_goals WHERE created_at >= ?1")?;
            counts.profile_revisions =
                delete("DELETE FROM profile_revisions WHERE created_at >= ?1")?;
            // Issue #101 (`ADR-062`): a schedule made since (a reminder, a saved prompt, a tool
            // call on a timer) goes with its runs (`ON DELETE CASCADE`), so nothing said in the
            // window fires later.
            counts.scheduled_jobs = delete("DELETE FROM scheduled_jobs WHERE created_at >= ?1")?;
            // Issue #115a (`ADR-063`): erase matching encrypted emails and calendar events synced
            // or updated inside the window.
            counts.emails = delete(
                "DELETE FROM emails WHERE received_at >= ?1 OR ingested_at >= ?1 OR updated_at >= ?1",
            )?;
            counts.calendar_events = delete(
                "DELETE FROM calendar_events WHERE ingested_at >= ?1 OR updated_at >= ?1",
            )?;
            // Issue #114 (`ADR-067`): erase encrypted imported photo thumbnails ingested since.
            counts.vault_photos = delete("DELETE FROM vault_photos WHERE ingested_at >= ?1")?;
            (counts.custom_views, counts.custom_view_revisions) =
                crate::custom_views::forget_custom_views_tx(&tx, cipher, &since)?;
            tx.commit()?;
            Ok(counts)
        })
        .await
    }
}

/// A WebAuthn credential of the local web app, as stored. The store does not interpret
/// `credential_json` (the relying party library's serialized passkey); it keeps it encrypted.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredPasskey {
    pub id: Uuid,
    /// Shown to the user, such as "Windows Hello". Not secret, but encrypted like all text.
    pub label: String,
    /// The authenticator's credential id, unique per passkey.
    pub credential_id: Vec<u8>,
    pub credential_json: Zeroizing<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for StoredPasskey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredPasskey")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("credential_json", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .finish_non_exhaustive()
    }
}

#[async_trait]
pub trait PasskeyStore: Send + Sync {
    /// Fails with [`StoreError::LimitReached`] beyond [`MAX_PASSKEYS`], and with a unique
    /// constraint error if the credential id is already stored.
    async fn create_passkey(&self, passkey: &StoredPasskey) -> StoreResult<()>;
    /// Oldest first.
    async fn list_passkeys(&self) -> StoreResult<Vec<StoredPasskey>>;
    /// Replaces the stored credential (its signature counter moves on every use) and records the
    /// use. `Ok(false)` if the passkey was deleted meanwhile.
    async fn update_passkey_credential(
        &self,
        id: Uuid,
        credential_json: &str,
        used_at: DateTime<Utc>,
    ) -> StoreResult<bool>;
    async fn delete_passkey(&self, id: Uuid) -> StoreResult<bool>;
}

fn credential_index(cipher: &crate::VaultCipher, credential_id: &[u8]) -> String {
    let hex: String = credential_id.iter().map(|b| format!("{b:02x}")).collect();
    cipher.blind_index("passkeys:credential_id", &hex)
}

fn label_aad(id: &str) -> String {
    format!("passkeys:label:{id}")
}

fn credential_aad(id: &str) -> String {
    format!("passkeys:credential:{id}")
}

#[async_trait]
impl PasskeyStore for SqliteStore {
    async fn create_passkey(&self, passkey: &StoredPasskey) -> StoreResult<()> {
        let passkey = passkey.clone();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let count: i64 = tx.query_row("SELECT count(*) FROM passkeys", [], |r| r.get(0))?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_PASSKEYS {
                return Err(StoreError::LimitReached(format!(
                    "at most {MAX_PASSKEYS} passkeys can be registered; delete one first"
                )));
            }
            let id = passkey.id.to_string();
            // The stored credential is bound to its row id, so it cannot be moved to another.
            let label_enc = cipher.encrypt_str(&label_aad(&id), &passkey.label)?;
            let credential_enc =
                cipher.encrypt_str(&credential_aad(&id), &passkey.credential_json)?;
            tx.execute(
                "INSERT INTO passkeys (id, credential_index, label_enc, credential_enc, created_at, last_used_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    id,
                    credential_index(cipher, &passkey.credential_id),
                    label_enc,
                    credential_enc,
                    fmt_ts(passkey.created_at),
                    passkey.last_used_at.map(fmt_ts),
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn list_passkeys(&self) -> StoreResult<Vec<StoredPasskey>> {
        self.with_reader(|conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, label_enc, credential_enc, created_at, last_used_at
                 FROM passkeys ORDER BY created_at ASC, id ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, label_enc, credential_enc, created_at, last_used_at) = row?;
                let label = cipher.decrypt_str(&label_aad(&id), &label_enc)?;
                let credential_json =
                    Zeroizing::new(cipher.decrypt_str(&credential_aad(&id), &credential_enc)?);
                out.push(StoredPasskey {
                    id: parse_uuid(&id)?,
                    label,
                    // Not needed after registration: the library's credential carries it.
                    credential_id: Vec::new(),
                    credential_json,
                    created_at: parse_ts(&created_at)?,
                    last_used_at: last_used_at.as_deref().map(parse_ts).transpose()?,
                });
            }
            Ok(out)
        })
        .await
    }

    async fn update_passkey_credential(
        &self,
        id: Uuid,
        credential_json: &str,
        used_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let credential_json = Zeroizing::new(credential_json.to_owned());
        self.with_writer(move |conn, cipher| {
            let id = id.to_string();
            let exists = conn
                .query_row("SELECT 1 FROM passkeys WHERE id = ?1", params![&id], |_| {
                    Ok(())
                })
                .optional()?
                .is_some();
            if !exists {
                return Ok(false);
            }
            let credential_enc = cipher.encrypt_str(&credential_aad(&id), &credential_json)?;
            let changed = conn.execute(
                "UPDATE passkeys SET credential_enc = ?1, last_used_at = ?2 WHERE id = ?3",
                params![credential_enc, fmt_ts(used_at), id],
            )?;
            Ok(changed == 1)
        })
        .await
    }

    async fn delete_passkey(&self, id: Uuid) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "DELETE FROM passkeys WHERE id = ?1",
                params![id.to_string()],
            )?;
            Ok(changed == 1)
        })
        .await
    }
}
