//! SQLite implementation of [`ProfileStore`] (Issue #12d, `MIGRATION_V6`).
//!
//! All user-facing text is encrypted with `VaultCipher` under AAD bound to the row's id and its
//! plaintext metadata (domain, kind, origin), so a ciphertext moved to another row or another
//! domain fails to decrypt instead of silently changing meaning. Deduplication uses keyed blind
//! indexes, never plaintext.

use std::collections::BTreeMap;
use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_types::{
    normalize_profile_text, proposal_ttl, validate_goal_text, validate_style_text, DomainTag,
    ProfileChangeKind, ProfileProposal, ProfileRevision, ProposalDecision, ProposalDraft,
    ProposalKind, ProposalOrigin, ProposalStatus, TrustedProposalSource, UserGoal, UserProfile,
    MAX_ACTIVE_GOALS, MAX_PENDING_PROPOSALS, MAX_PROFILE_REVISIONS, MAX_STORED_GOALS,
    MAX_STYLE_DIRECTIVES,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::sqlite::{fmt_ts, parse_domain, parse_ts, parse_uuid, SqliteStore};
use crate::traits::{GoalFilter, ProfileStore, ProposalOutcome, UndoOutcome, UndoScope};

const STYLE_AAD: &str = "user_profile:style:v1";

/// `seq, id, kind, domain, summary_enc, created_at` of `profile_revisions`.
type RevisionRow = (i64, String, String, Option<String>, Vec<u8>, String);
/// `id, domain, text_enc, active, created_at, updated_at` of `user_goals`.
type GoalRow = (String, String, Vec<u8>, i64, String, String);

fn goal_aad(id: Uuid, domain: DomainTag) -> String {
    format!("user_goals:text:{id}:{domain}")
}

fn proposal_aad(id: Uuid, kind: ProposalKind, domain: DomainTag, origin: ProposalOrigin) -> String {
    format!(
        "profile_proposals:text:{id}:{}:{domain}:{}",
        kind.as_str(),
        origin.as_str()
    )
}

fn revision_aad(
    part: &str,
    id: Uuid,
    kind: ProfileChangeKind,
    domain: Option<DomainTag>,
) -> String {
    let domain = domain.map_or("-", DomainTag::as_str);
    format!("profile_revisions:{part}:{id}:{}:{domain}", kind.as_str())
}

fn goal_dedup(cipher: &VaultCipher, domain: DomainTag, text: &str) -> String {
    cipher.blind_index(
        "user_goals:dedup",
        &format!("{domain}\0{}", normalize_profile_text(text)),
    )
}

fn proposal_dedup(
    cipher: &VaultCipher,
    kind: ProposalKind,
    domain: DomainTag,
    text: &str,
) -> String {
    cipher.blind_index(
        "profile_proposals:dedup",
        &format!(
            "{}\0{domain}\0{}",
            kind.as_str(),
            normalize_profile_text(text)
        ),
    )
}

fn invalid(msg: &str) -> StoreError {
    StoreError::InvalidData(msg.to_owned())
}

/// The state before a change, enough to restore it exactly.
#[derive(Serialize, Deserialize)]
struct Snapshot {
    style: Vec<String>,
    /// Every goal that existed, with whether it was active.
    goals: Vec<(Uuid, bool)>,
}

fn read_style(conn: &Connection, cipher: &VaultCipher) -> StoreResult<UserProfile> {
    let row: Option<(Vec<u8>, String)> = conn
        .query_row(
            "SELECT style_enc, updated_at FROM user_profile WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match row {
        None => Ok(UserProfile::default()),
        Some((enc, updated)) => {
            let json = cipher.decrypt_str(STYLE_AAD, &enc)?;
            Ok(UserProfile {
                style: serde_json::from_str(&json)?,
                updated_at: Some(parse_ts(&updated)?),
            })
        }
    }
}

fn write_style(
    conn: &Connection,
    cipher: &VaultCipher,
    style: &[String],
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let enc = cipher.encrypt_str(STYLE_AAD, &serde_json::to_string(style)?)?;
    conn.execute(
        "INSERT INTO user_profile (id, style_enc, updated_at) VALUES (1, ?1, ?2)
         ON CONFLICT(id) DO UPDATE SET style_enc = excluded.style_enc, updated_at = excluded.updated_at",
        params![enc, fmt_ts(now)],
    )?;
    Ok(())
}

fn snapshot(conn: &Connection, cipher: &VaultCipher) -> StoreResult<Snapshot> {
    let style = read_style(conn, cipher)?.style;
    let mut stmt = conn.prepare("SELECT id, active FROM user_goals")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    let mut goals = Vec::new();
    for row in rows {
        let (id, active) = row?;
        goals.push((parse_uuid(&id)?, active != 0));
    }
    Ok(Snapshot { style, goals })
}

fn record_revision(
    conn: &Connection,
    cipher: &VaultCipher,
    kind: ProfileChangeKind,
    domain: Option<DomainTag>,
    summary: String,
    before: &Snapshot,
    now: DateTime<Utc>,
) -> StoreResult<ProfileRevision> {
    let id = Uuid::new_v4();
    let summary_enc = cipher.encrypt_str(&revision_aad("summary", id, kind, domain), &summary)?;
    let snapshot_enc = cipher.encrypt_str(
        &revision_aad("snapshot", id, kind, domain),
        &serde_json::to_string(before)?,
    )?;
    conn.execute(
        "INSERT INTO profile_revisions (id, kind, domain, summary_enc, snapshot_enc, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id.to_string(),
            kind.as_str(),
            domain.map(DomainTag::as_str),
            summary_enc,
            snapshot_enc,
            fmt_ts(now),
        ],
    )?;
    // Bounded ring: only the newest `MAX_PROFILE_REVISIONS` snapshots are kept.
    conn.execute(
        "DELETE FROM profile_revisions WHERE seq NOT IN
            (SELECT seq FROM profile_revisions ORDER BY seq DESC LIMIT ?1)",
        params![i64::try_from(MAX_PROFILE_REVISIONS).unwrap_or(i64::MAX)],
    )?;
    Ok(ProfileRevision {
        id,
        kind,
        domain,
        summary,
        created_at: now,
    })
}

fn decode_goal(
    cipher: &VaultCipher,
    id: &str,
    domain: &str,
    text_enc: &[u8],
    active: i64,
    created: &str,
    updated: &str,
) -> StoreResult<UserGoal> {
    let id = parse_uuid(id)?;
    let domain = parse_domain(domain)?;
    Ok(UserGoal {
        id,
        domain,
        text: cipher.decrypt_str(&goal_aad(id, domain), text_enc)?,
        active: active != 0,
        created_at: parse_ts(created)?,
        updated_at: parse_ts(updated)?,
    })
}

/// Adds a style directive inside an open transaction.
fn add_style_tx(
    conn: &Connection,
    cipher: &VaultCipher,
    text: &str,
    now: DateTime<Utc>,
) -> StoreResult<Option<ProfileRevision>> {
    let text = validate_style_text(text).ok_or_else(|| invalid("style directive is not valid"))?;
    let before = snapshot(conn, cipher)?;
    let key = normalize_profile_text(&text);
    if before
        .style
        .iter()
        .any(|s| normalize_profile_text(s) == key)
    {
        return Ok(None);
    }
    let mut style = before.style.clone();
    style.push(text.clone());
    while style.len() > MAX_STYLE_DIRECTIVES {
        style.remove(0);
    }
    write_style(conn, cipher, &style, now)?;
    let summary = format!("Style: {text}");
    record_revision(
        conn,
        cipher,
        ProfileChangeKind::StyleAdded,
        None,
        summary,
        &before,
        now,
    )
    .map(Some)
}

/// Adds a goal inside an open transaction.
fn add_goal_tx(
    conn: &Connection,
    cipher: &VaultCipher,
    domain: DomainTag,
    text: &str,
    now: DateTime<Utc>,
) -> StoreResult<Option<(UserGoal, ProfileRevision)>> {
    if domain == DomainTag::Public {
        return Err(invalid("goals are never public"));
    }
    let text = validate_goal_text(text).ok_or_else(|| invalid("goal text is not valid"))?;
    let dedup = goal_dedup(cipher, domain, &text);
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM user_goals WHERE dedup_key = ?1 AND active = 1)",
        params![dedup],
        |row| row.get(0),
    )?;
    if exists {
        return Ok(None);
    }
    let active: i64 = conn.query_row(
        "SELECT count(*) FROM user_goals WHERE active = 1",
        [],
        |row| row.get(0),
    )?;
    if usize::try_from(active).unwrap_or(usize::MAX) >= MAX_ACTIVE_GOALS {
        return Err(StoreError::LimitReached(
            "too many active goals; archive one first".to_owned(),
        ));
    }
    let before = snapshot(conn, cipher)?;
    let id = Uuid::new_v4();
    let text_enc = cipher.encrypt_str(&goal_aad(id, domain), &text)?;
    conn.execute(
        "INSERT INTO user_goals (id, domain, text_enc, dedup_key, active, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5)",
        params![
            id.to_string(),
            domain.as_str(),
            text_enc,
            dedup,
            fmt_ts(now)
        ],
    )?;
    // Total storage stays bounded: the oldest archived goals go first.
    conn.execute(
        "DELETE FROM user_goals WHERE active = 0 AND id NOT IN
            (SELECT id FROM user_goals ORDER BY active DESC, created_at DESC LIMIT ?1)",
        params![i64::try_from(MAX_STORED_GOALS).unwrap_or(i64::MAX)],
    )?;
    let summary = format!("Goal: {text}");
    let revision = record_revision(
        conn,
        cipher,
        ProfileChangeKind::GoalAdded,
        Some(domain),
        summary,
        &before,
        now,
    )?;
    let goal = UserGoal {
        id,
        domain,
        text,
        active: true,
        created_at: now,
        updated_at: now,
    };
    Ok(Some((goal, revision)))
}

fn decode_proposal(cipher: &VaultCipher, row: &rusqlite::Row<'_>) -> StoreResult<ProfileProposal> {
    let id = parse_uuid(&row.get::<_, String>(0)?)?;
    let kind = ProposalKind::from_str(&row.get::<_, String>(1)?)
        .map_err(|e| StoreError::InvalidData(e.to_string()))?;
    let domain = parse_domain(&row.get::<_, String>(2)?)?;
    let text_enc: Vec<u8> = row.get(3)?;
    let status = ProposalStatus::from_str(&row.get::<_, String>(4)?)
        .map_err(|e| StoreError::InvalidData(e.to_string()))?;
    let origin = ProposalOrigin::from_str(&row.get::<_, String>(5)?)
        .map_err(|e| StoreError::InvalidData(e.to_string()))?;
    let decided: Option<String> = row.get(8)?;
    Ok(ProfileProposal {
        id,
        kind,
        domain,
        text: cipher.decrypt_str(&proposal_aad(id, kind, domain, origin), &text_enc)?,
        status,
        origin,
        created_at: parse_ts(&row.get::<_, String>(6)?)?,
        expires_at: parse_ts(&row.get::<_, String>(7)?)?,
        decided_at: decided.as_deref().map(parse_ts).transpose()?,
    })
}

const PROPOSAL_COLUMNS: &str =
    "id, kind, domain, text_enc, status, origin, created_at, expires_at, decided_at";

fn decode_revision(
    cipher: &VaultCipher,
    id: &str,
    kind: &str,
    domain: Option<&str>,
    summary_enc: &[u8],
    created: &str,
) -> StoreResult<ProfileRevision> {
    let id = parse_uuid(id)?;
    let kind =
        ProfileChangeKind::from_str(kind).map_err(|e| StoreError::InvalidData(e.to_string()))?;
    let domain = domain.map(parse_domain).transpose()?;
    Ok(ProfileRevision {
        id,
        kind,
        domain,
        summary: cipher.decrypt_str(&revision_aad("summary", id, kind, domain), summary_enc)?,
        created_at: parse_ts(created)?,
    })
}

#[async_trait]
impl ProfileStore for SqliteStore {
    async fn get_user_profile(&self) -> StoreResult<UserProfile> {
        self.with_reader(read_style).await
    }

    async fn list_user_goals(&self, filter: &GoalFilter) -> StoreResult<Vec<UserGoal>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, domain, text_enc, active, created_at, updated_at FROM user_goals
                 WHERE (?1 IS NULL OR domain = ?1) AND (?2 = 0 OR active = 1)
                 ORDER BY created_at DESC, id",
            )?;
            let rows = stmt.query_map(
                params![
                    filter.domain.map(DomainTag::as_str),
                    i64::from(filter.active_only)
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                },
            )?;
            let mut out = Vec::new();
            for row in rows {
                let (id, domain, enc, active, created, updated) = row?;
                out.push(decode_goal(
                    cipher, &id, &domain, &enc, active, &created, &updated,
                )?);
            }
            Ok(out)
        })
        .await
    }

    async fn add_style_directive(
        &self,
        _source: &TrustedProposalSource,
        text: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<ProfileRevision>> {
        let text = text.to_owned();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let out = add_style_tx(&tx, cipher, &text, now)?;
            tx.commit()?;
            Ok(out)
        })
        .await
    }

    async fn create_user_goal(
        &self,
        _source: &TrustedProposalSource,
        domain: DomainTag,
        text: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<(UserGoal, ProfileRevision)>> {
        let text = text.to_owned();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let out = add_goal_tx(&tx, cipher, domain, &text, now)?;
            tx.commit()?;
            Ok(out)
        })
        .await
    }

    async fn archive_user_goal(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<ProfileRevision>> {
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let row: Option<GoalRow> = tx
                .query_row(
                    "SELECT id, domain, text_enc, active, created_at, updated_at
                     FROM user_goals WHERE id = ?1 AND active = 1",
                    params![id.to_string()],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                        ))
                    },
                )
                .optional()?;
            let Some((gid, domain, enc, active, created, updated)) = row else {
                return Ok(None);
            };
            let goal = decode_goal(cipher, &gid, &domain, &enc, active, &created, &updated)?;
            let before = snapshot(&tx, cipher)?;
            tx.execute(
                "UPDATE user_goals SET active = 0, updated_at = ?2 WHERE id = ?1",
                params![id.to_string(), fmt_ts(now)],
            )?;
            let summary = format!("Archived goal: {}", goal.text);
            let revision = record_revision(
                &tx,
                cipher,
                ProfileChangeKind::GoalArchived,
                Some(goal.domain),
                summary,
                &before,
                now,
            )?;
            tx.commit()?;
            Ok(Some(revision))
        })
        .await
    }

    async fn create_profile_proposal(
        &self,
        source: &TrustedProposalSource,
        draft: &ProposalDraft,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<ProfileProposal>> {
        let origin = source.origin();
        let kind = draft.kind;
        let (domain, text) = match kind {
            ProposalKind::Goal => {
                if draft.domain == DomainTag::Public {
                    return Err(invalid("goals are never public"));
                }
                let text = validate_goal_text(&draft.text)
                    .ok_or_else(|| invalid("goal text is not valid"))?;
                (draft.domain, text)
            }
            ProposalKind::Style => (
                DomainTag::Public,
                validate_style_text(&draft.text)
                    .ok_or_else(|| invalid("style directive is not valid"))?,
            ),
        };
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now_s = fmt_ts(now);
            let dedup = proposal_dedup(cipher, kind, domain, &text);
            let seen: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_proposals WHERE dedup_key = ?1
                   AND (status IN ('approved', 'dismissed')
                        OR (status = 'pending' AND expires_at > ?2)))",
                params![dedup, now_s],
                |row| row.get(0),
            )?;
            if seen {
                return Ok(None);
            }
            let in_profile = match kind {
                ProposalKind::Goal => tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM user_goals WHERE dedup_key = ?1 AND active = 1)",
                    params![goal_dedup(cipher, domain, &text)],
                    |row| row.get(0),
                )?,
                ProposalKind::Style => {
                    let key = normalize_profile_text(&text);
                    read_style(&tx, cipher)?
                        .style
                        .iter()
                        .any(|s| normalize_profile_text(s) == key)
                }
            };
            if in_profile {
                return Ok(None);
            }
            let pending: i64 = tx.query_row(
                "SELECT count(*) FROM profile_proposals WHERE status = 'pending' AND expires_at > ?1",
                params![now_s],
                |row| row.get(0),
            )?;
            if usize::try_from(pending).unwrap_or(usize::MAX) >= MAX_PENDING_PROPOSALS {
                return Ok(None);
            }
            let id = Uuid::new_v4();
            let expires_at = now + proposal_ttl();
            let enc = cipher.encrypt_str(&proposal_aad(id, kind, domain, origin), &text)?;
            tx.execute(
                "INSERT INTO profile_proposals
                    (id, kind, domain, text_enc, dedup_key, status, origin, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?8)",
                params![
                    id.to_string(),
                    kind.as_str(),
                    domain.as_str(),
                    enc,
                    dedup,
                    origin.as_str(),
                    now_s,
                    fmt_ts(expires_at),
                ],
            )?;
            tx.commit()?;
            Ok(Some(ProfileProposal {
                id,
                kind,
                domain,
                text,
                status: ProposalStatus::Pending,
                origin,
                created_at: now,
                expires_at,
                decided_at: None,
            }))
        })
        .await
    }

    async fn list_profile_proposals(
        &self,
        now: DateTime<Utc>,
        pending_only: bool,
    ) -> StoreResult<Vec<ProfileProposal>> {
        self.with_reader(move |conn, cipher| {
            let sql = format!(
                "SELECT {PROPOSAL_COLUMNS} FROM profile_proposals
                 WHERE ?1 = 0 OR (status = 'pending' AND expires_at > ?2)
                 ORDER BY created_at, id"
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params![i64::from(pending_only), fmt_ts(now)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(decode_proposal(cipher, row)?);
            }
            Ok(out)
        })
        .await
    }

    async fn decide_profile_proposal(
        &self,
        id: Uuid,
        decision: ProposalDecision,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<ProposalOutcome>> {
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let sql = format!(
                "SELECT {PROPOSAL_COLUMNS} FROM profile_proposals
                 WHERE id = ?1 AND status = 'pending' AND expires_at > ?2"
            );
            let mut proposal = {
                let mut stmt = tx.prepare(&sql)?;
                let mut rows = stmt.query(params![id.to_string(), fmt_ts(now)])?;
                match rows.next()? {
                    Some(row) => decode_proposal(cipher, row)?,
                    None => return Ok(None),
                }
            };
            let (status, revision) = match decision {
                ProposalDecision::Dismiss => (ProposalStatus::Dismissed, None),
                ProposalDecision::Approve => {
                    let revision = match proposal.kind {
                        ProposalKind::Goal => {
                            add_goal_tx(&tx, cipher, proposal.domain, &proposal.text, now)?
                                .map(|(_, rev)| rev)
                        }
                        ProposalKind::Style => add_style_tx(&tx, cipher, &proposal.text, now)?,
                    };
                    (ProposalStatus::Approved, revision)
                }
            };
            tx.execute(
                "UPDATE profile_proposals SET status = ?2, decided_at = ?3 WHERE id = ?1",
                params![id.to_string(), status.as_str(), fmt_ts(now)],
            )?;
            tx.commit()?;
            proposal.status = status;
            proposal.decided_at = Some(now);
            Ok(Some(ProposalOutcome { proposal, revision }))
        })
        .await
    }

    async fn expire_profile_proposals(&self, now: DateTime<Utc>) -> StoreResult<u64> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE profile_proposals SET status = 'expired', decided_at = ?1
                 WHERE status = 'pending' AND expires_at <= ?1",
                params![fmt_ts(now)],
            )?;
            Ok(changed as u64)
        })
        .await
    }

    async fn latest_profile_revision(&self) -> StoreResult<Option<ProfileRevision>> {
        self.with_reader(|conn, cipher| latest_revision(conn, cipher).map(|r| r.map(|(_, r)| r)))
            .await
    }

    async fn remove_style_directive(
        &self,
        directive: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<ProfileRevision>> {
        let key = normalize_profile_text(directive);
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let before = snapshot(&tx, cipher)?;
            let Some(index) = before
                .style
                .iter()
                .position(|s| normalize_profile_text(s) == key)
            else {
                return Ok(None);
            };
            let mut style = before.style.clone();
            let removed = style.remove(index);
            write_style(&tx, cipher, &style, now)?;
            let revision = record_revision(
                &tx,
                cipher,
                ProfileChangeKind::StyleRemoved,
                None,
                format!("Removed style: {removed}"),
                &before,
                now,
            )?;
            tx.commit()?;
            Ok(Some(revision))
        })
        .await
    }

    async fn undo_last_profile_change(
        &self,
        scope: UndoScope,
        now: DateTime<Utc>,
    ) -> StoreResult<UndoOutcome> {
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let latest = latest_revision(&tx, cipher)?;
            // The scope is checked under the same write lock that performs the undo.
            let (seq, revision) = match (scope, latest) {
                (UndoScope::Revision(_), None) => return Ok(UndoOutcome::Stale),
                (_, None) => return Ok(UndoOutcome::Nothing),
                (UndoScope::Revision(id), Some((_, rev))) if rev.id != id => {
                    return Ok(UndoOutcome::Stale)
                }
                (UndoScope::CreatedSince(cutoff), Some((_, rev))) if rev.created_at < cutoff => {
                    return Ok(UndoOutcome::Nothing)
                }
                (_, Some(latest)) => latest,
            };
            let snapshot_enc: Vec<u8> = tx.query_row(
                "SELECT snapshot_enc FROM profile_revisions WHERE seq = ?1",
                params![seq],
                |row| row.get(0),
            )?;
            let before: Snapshot = serde_json::from_str(&cipher.decrypt_str(
                &revision_aad("snapshot", revision.id, revision.kind, revision.domain),
                &snapshot_enc,
            )?)?;

            write_style(&tx, cipher, &before.style, now)?;
            let known: BTreeMap<Uuid, bool> = before.goals.into_iter().collect();
            let current = snapshot(&tx, cipher)?.goals;
            for (goal_id, active) in current {
                match known.get(&goal_id) {
                    // Created after the snapshot: it did not exist before.
                    None => {
                        tx.execute(
                            "DELETE FROM user_goals WHERE id = ?1",
                            params![goal_id.to_string()],
                        )?;
                    }
                    Some(was_active) if *was_active != active => {
                        tx.execute(
                            "UPDATE user_goals SET active = ?2, updated_at = ?3 WHERE id = ?1",
                            params![goal_id.to_string(), i64::from(*was_active), fmt_ts(now)],
                        )?;
                    }
                    Some(_) => {}
                }
            }
            tx.execute("DELETE FROM profile_revisions WHERE seq = ?1", params![seq])?;
            tx.commit()?;
            Ok(UndoOutcome::Undone(revision))
        })
        .await
    }
}

fn latest_revision(
    conn: &Connection,
    cipher: &VaultCipher,
) -> StoreResult<Option<(i64, ProfileRevision)>> {
    let row: Option<RevisionRow> = conn
        .query_row(
            "SELECT seq, id, kind, domain, summary_enc, created_at
             FROM profile_revisions ORDER BY seq DESC LIMIT 1",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?;
    row.map(|(seq, id, kind, domain, enc, created)| {
        decode_revision(cipher, &id, &kind, domain.as_deref(), &enc, &created).map(|r| (seq, r))
    })
    .transpose()
}
