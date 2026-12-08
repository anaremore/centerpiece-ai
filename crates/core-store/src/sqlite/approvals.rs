use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_types::{ApprovalStatus, PendingApproval};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row, TransactionBehavior};
use sha2::Digest as _;
use uuid::Uuid;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::traits::{ApprovalFilter, ApprovalStore};

use super::{fmt_ts, limit_to_i64, parse_ts, parse_uuid, SqliteStore};

#[async_trait]
impl ApprovalStore for SqliteStore {
    async fn create_approval(&self, approval: &PendingApproval) -> StoreResult<()> {
        let approval = approval.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = approval.id.to_string();
            let args_enc = cipher.encrypt_str(
                &format!(
                    "pending_approvals:arguments:{id_str}:{}:{}",
                    approval.tool_name, approval.server_name
                ),
                &approval.arguments_json,
            )?;
            let diff_enc = cipher.encrypt_str(
                &format!(
                    "pending_approvals:human_diff:{id_str}:{}:{}",
                    approval.tool_name, approval.server_name
                ),
                &approval.human_diff,
            )?;
            let provenance_enc = approval
                .provenance
                .as_ref()
                .map(|provenance| {
                    cipher.encrypt_str(
                        &format!(
                            "pending_approvals:provenance:{id_str}:{}:{}",
                            approval.tool_name, approval.server_name
                        ),
                        &serde_json::to_string(provenance)?,
                    )
                })
                .transpose()?;
            let row = ApprovalRow {
                id: id_str,
                tool_name: approval.tool_name,
                server_name: approval.server_name,
                arguments_enc: args_enc,
                human_diff_enc: diff_enc,
                status: approval.status.as_str().to_owned(),
                requested_at: fmt_ts(approval.requested_at),
                decided_at: approval.decided_at.map(fmt_ts),
                expires_at: fmt_ts(approval.expires_at),
                provenance_enc,
                integrity_tag: None,
            };
            let tag = row.tag(cipher);
            conn.execute(
                "INSERT INTO pending_approvals
                    (id, tool_name, server_name, arguments_enc, human_diff_enc, status, requested_at, decided_at, expires_at, provenance_enc, integrity_tag)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    row.id,
                    row.tool_name,
                    row.server_name,
                    row.arguments_enc,
                    row.human_diff_enc,
                    row.status,
                    row.requested_at,
                    row.decided_at,
                    row.expires_at,
                    row.provenance_enc,
                    tag.as_slice(),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_approval(&self, id: Uuid) -> StoreResult<Option<PendingApproval>> {
        self.with_reader(move |conn, cipher| {
            let sql = format!("SELECT {APPROVAL_COLUMNS} FROM pending_approvals WHERE id = ?1");
            let row = conn
                .query_row(&sql, params![id.to_string()], ApprovalRow::read)
                .optional()?;
            row.map(|row| row.verify(cipher)?.decode(cipher)).transpose()
        })
        .await
    }

    async fn list_approvals(&self, filter: &ApprovalFilter) -> StoreResult<Vec<PendingApproval>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = format!("SELECT {APPROVAL_COLUMNS} FROM pending_approvals");
            let mut p: Vec<Value> = Vec::new();
            if let Some(status) = filter.status {
                sql.push_str(" WHERE status = ?");
                p.push(Value::Text(status.as_str().to_owned()));
            }
            sql.push_str(" ORDER BY requested_at DESC");
            if let Some(limit) = filter.limit {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params_from_iter(p.iter()), ApprovalRow::read)?;
            let mut out = Vec::new();
            let mut rejected = 0_usize;
            for row in rows {
                // A row whose tag does not match was changed outside the store, or predates tags.
                // It is left out rather than shown with a status nobody can trust.
                match row?.verify(cipher) {
                    Ok(row) => out.push(row.decode(cipher)?),
                    Err(StoreError::Integrity(_)) => rejected += 1,
                    Err(err) => return Err(err),
                }
            }
            if rejected > 0 {
                tracing::warn!(
                    rejected,
                    "approvals failed their integrity check and were left out"
                );
            }
            Ok(out)
        })
        .await
    }

    async fn decide_approval(
        &self,
        id: Uuid,
        status: ApprovalStatus,
        decided_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        if matches!(status, ApprovalStatus::Pending | ApprovalStatus::Executed) {
            return Err(StoreError::InvalidData(format!(
                "cannot decide approval with status {status}"
            )));
        }
        self.with_writer(move |conn, cipher| {
            transition_approval(conn, cipher, id, |row| {
                if row.status != ApprovalStatus::Pending.as_str() {
                    return Ok(None);
                }
                // An approval must be given in time; a refusal may come late.
                if status == ApprovalStatus::Approved && parse_ts(&row.expires_at)? <= decided_at {
                    return Ok(None);
                }
                Ok(Some((status, Some(fmt_ts(decided_at)))))
            })
        })
        .await
    }

    async fn claim_approval_for_execution(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        self.with_writer(move |conn, cipher| {
            transition_approval(conn, cipher, id, |row| {
                if row.status != ApprovalStatus::Approved.as_str()
                    || parse_ts(&row.expires_at)? <= now
                {
                    return Ok(None);
                }
                Ok(Some((ApprovalStatus::Executed, row.decided_at.clone())))
            })
        })
        .await
    }
}

const APPROVAL_COLUMNS: &str = "id, tool_name, server_name, arguments_enc, human_diff_enc, status, \
     requested_at, decided_at, expires_at, provenance_enc, integrity_tag";

/// Context of the `pending_approvals` row tag. A new layout needs a new version.
const APPROVAL_TAG_CONTEXT: &str = "pending_approvals:integrity:v1";

/// A `pending_approvals` row as stored (Issue #10b).
///
/// `integrity_tag` is an `HMAC-SHA256` under the master key's row-integrity subkey over every
/// plaintext column (id, tool, server, status, times) and the SHA-256 of every encrypted one, so
/// whoever can write the database file but lacks the key can neither flip `status` (say,
/// `pending` or `denied` to `approved`), nor stretch `expires_at`, nor swap in the arguments,
/// card text or provenance of another row or an older version of this one, nor drop the
/// provenance. The encrypted columns are bound to the row by their AEAD associated data as well.
struct ApprovalRow {
    id: String,
    tool_name: String,
    server_name: String,
    arguments_enc: Vec<u8>,
    human_diff_enc: Vec<u8>,
    status: String,
    requested_at: String,
    decided_at: Option<String>,
    expires_at: String,
    provenance_enc: Option<Vec<u8>>,
    integrity_tag: Option<Vec<u8>>,
}

impl ApprovalRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            tool_name: row.get(1)?,
            server_name: row.get(2)?,
            arguments_enc: row.get(3)?,
            human_diff_enc: row.get(4)?,
            status: row.get(5)?,
            requested_at: row.get(6)?,
            decided_at: row.get(7)?,
            expires_at: row.get(8)?,
            provenance_enc: row.get(9)?,
            integrity_tag: row.get(10)?,
        })
    }

    fn tag_parts(&self) -> [Vec<u8>; 10] {
        let digest = |bytes: &[u8]| -> Vec<u8> { sha2::Sha256::digest(bytes).to_vec() };
        // Presence is a part of its own, so a missing value never equals an empty one.
        let optional = |value: Option<&[u8]>, f: &dyn Fn(&[u8]) -> Vec<u8>| -> Vec<u8> {
            match value {
                None => vec![0],
                Some(value) => {
                    let mut out = vec![1];
                    out.extend_from_slice(&f(value));
                    out
                }
            }
        };
        [
            self.id.as_bytes().to_vec(),
            self.tool_name.as_bytes().to_vec(),
            self.server_name.as_bytes().to_vec(),
            self.status.as_bytes().to_vec(),
            self.requested_at.as_bytes().to_vec(),
            optional(self.decided_at.as_deref().map(str::as_bytes), &<[u8]>::to_vec),
            self.expires_at.as_bytes().to_vec(),
            digest(&self.arguments_enc),
            digest(&self.human_diff_enc),
            optional(self.provenance_enc.as_deref(), &digest),
        ]
    }

    fn tag(&self, cipher: &VaultCipher) -> [u8; 32] {
        let parts = self.tag_parts();
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        cipher.row_tag(APPROVAL_TAG_CONTEXT, &parts)
    }

    /// Fails closed: a missing or wrong tag is [`StoreError::Integrity`].
    fn verify(self, cipher: &VaultCipher) -> StoreResult<Self> {
        let parts = self.tag_parts();
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let valid = self.integrity_tag.as_deref().is_some_and(|tag| {
            cipher.verify_row_tag(APPROVAL_TAG_CONTEXT, &parts, tag)
        });
        if valid {
            Ok(self)
        } else {
            Err(StoreError::Integrity(format!(
                "approval {} was changed outside the store",
                self.id
            )))
        }
    }

    fn decode(self, cipher: &VaultCipher) -> StoreResult<PendingApproval> {
        let Self {
            id,
            tool_name,
            server_name,
            arguments_enc,
            human_diff_enc,
            status,
            requested_at,
            decided_at,
            expires_at,
            provenance_enc,
            integrity_tag: _,
        } = self;
        let arguments_json = cipher.decrypt_str(
            &format!("pending_approvals:arguments:{id}:{tool_name}:{server_name}"),
            &arguments_enc,
        )?;
        let human_diff = cipher.decrypt_str(
            &format!("pending_approvals:human_diff:{id}:{tool_name}:{server_name}"),
            &human_diff_enc,
        )?;
        let provenance = provenance_enc
            .map(|enc| -> StoreResult<_> {
                let json = cipher.decrypt_str(
                    &format!("pending_approvals:provenance:{id}:{tool_name}:{server_name}"),
                    &enc,
                )?;
                Ok(serde_json::from_str(&json)?)
            })
            .transpose()?;
        Ok(PendingApproval {
            id: parse_uuid(&id)?,
            tool_name,
            server_name,
            arguments_json,
            human_diff,
            status: ApprovalStatus::from_str(&status)
                .map_err(|err| StoreError::InvalidData(err.to_string()))?,
            requested_at: parse_ts(&requested_at)?,
            decided_at: decided_at.as_deref().map(parse_ts).transpose()?,
            expires_at: parse_ts(&expires_at)?,
            provenance,
        })
    }
}

/// Moves one approval to the status `decide` returns (with its `decided_at`), or leaves it as it
/// is when `decide` returns `None`. In one `IMMEDIATE` transaction: the stored tag is checked
/// first (a forged row is an error, never a transition), and the update only applies to the row
/// exactly as it was read, with a fresh tag over the new values.
fn transition_approval(
    conn: &mut Connection,
    cipher: &VaultCipher,
    id: Uuid,
    decide: impl FnOnce(&ApprovalRow) -> StoreResult<Option<(ApprovalStatus, Option<String>)>>,
) -> StoreResult<bool> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let sql = format!("SELECT {APPROVAL_COLUMNS} FROM pending_approvals WHERE id = ?1");
    let Some(row) = tx
        .query_row(&sql, params![id.to_string()], ApprovalRow::read)
        .optional()?
    else {
        return Ok(false);
    };
    let mut row = row.verify(cipher)?;
    let Some((status, decided_at)) = decide(&row)? else {
        return Ok(false);
    };
    let old_tag = row.integrity_tag.take();
    let old_status = std::mem::replace(&mut row.status, status.as_str().to_owned());
    row.decided_at = decided_at;
    let new_tag = row.tag(cipher);
    let changed = tx.execute(
        "UPDATE pending_approvals SET status = ?1, decided_at = ?2, integrity_tag = ?3
         WHERE id = ?4 AND status = ?5 AND integrity_tag = ?6",
        params![
            row.status,
            row.decided_at,
            new_tag.as_slice(),
            row.id,
            old_status,
            old_tag
        ],
    )?;
    tx.commit()?;
    Ok(changed == 1)
}

