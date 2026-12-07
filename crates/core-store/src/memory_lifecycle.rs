//! Issue #78 (ADR-048): the memory lifecycle in SQLite — deterministic dedup by `fact_key`,
//! supersession (only through a [`SupersessionWitness`]), archive/restore, conflict candidates,
//! and Phase-0 task dedup. Every function runs inside the caller's transaction.

use chrono::{DateTime, Utc};
use core_types::lifecycle::{
    may_supersede, normalize_dedup_text, ClassifiedMemory, ConflictKind, ConflictResolution,
    ConflictStatus, FactKey, FactKeyKind, SupersessionWitness,
};
use core_types::{DomainTag, MemoryEntry, TaskItem, TrustTaint};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use uuid::Uuid;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::sqlite::{fmt_ts, parse_ts, parse_trust, parse_uuid, upsert_memory_tx, upsert_task_tx};
use crate::traits::{
    ConflictResolveOutcome, JudgedConflictOutcome, JudgedMemoryRef, MemoryConflict,
    MemoryLifecycle, RememberOutcome, TaskInsertOutcome,
};

/// Most active memories one `remember_memory` compares against (same `fact_key`).
const MAX_DEDUP_MATCHES: i64 = 32;
/// Most open tasks one dedup check decrypts (same domain and due time).
const MAX_TASK_DEDUP_SCAN: i64 = 500;
/// Most conflicts one listing returns.
pub const MAX_CONFLICTS_LISTED: usize = 200;

/// The stored `fact_key`: a keyed blind index (HMAC-SHA256 under the vault's blind-index subkey)
/// of the key's kind, the memory's domain and the normalized material. Equal facts in the same
/// domain get the same value; nothing else can be learned from it without the vault key.
pub(crate) fn fact_key_index(cipher: &VaultCipher, domain: DomainTag, key: &FactKey) -> String {
    cipher.blind_index(
        &format!("memories:fact_key:v1:{}:{}", key.kind().as_str(), domain.as_str()),
        key.material(),
    )
}

/// The lifecycle columns of one memory, or `None` if it does not exist.
pub(crate) fn read_lifecycle(conn: &Connection, id: Uuid) -> StoreResult<Option<MemoryLifecycle>> {
    let row: Option<(Option<String>, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT superseded_by, superseded_at, archived_at FROM memories WHERE id = ?1",
            params![id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(by, at, archived)| {
        Ok(MemoryLifecycle {
            superseded_by: by.as_deref().map(parse_uuid).transpose()?,
            superseded_at: at.as_deref().map(parse_ts).transpose()?,
            archived_at: archived.as_deref().map(parse_ts).transpose()?,
        })
    })
    .transpose()
}

/// A memory's trust and whether it is active, or `None` if it does not exist.
fn trust_and_active(conn: &Connection, id: Uuid) -> StoreResult<Option<(TrustTaint, bool)>> {
    let row: Option<(String, bool)> = conn
        .query_row(
            "SELECT trust, superseded_by IS NULL AND archived_at IS NULL FROM memories WHERE id = ?1",
            params![id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    row.map(|(trust, active)| Ok((parse_trust(&trust)?, active)))
        .transpose()
}

/// The only place that writes `memories.superseded_by`. Re-checks the witness against the rows
/// as stored now: both exist with the witnessed trusts, the rule holds, and the successor is
/// active. `Ok(false)` (nothing written) if any of that no longer holds.
pub(crate) fn apply_supersession_tx(
    tx: &Transaction<'_>,
    witness: SupersessionWitness,
    at: DateTime<Utc>,
) -> StoreResult<bool> {
    let (Some((successor_trust, successor_active)), Some((predecessor_trust, _))) = (
        trust_and_active(tx, witness.successor())?,
        trust_and_active(tx, witness.predecessor())?,
    ) else {
        return Ok(false);
    };
    if successor_trust != witness.successor_trust()
        || predecessor_trust != witness.predecessor_trust()
        || !successor_active
    {
        return Ok(false);
    }
    // Defense in depth: a witness cannot hold this pair, and the trigger refuses it too.
    if !may_supersede(successor_trust, predecessor_trust) {
        return Err(StoreError::InvalidData(
            "an untrusted memory cannot supersede a trusted one".to_owned(),
        ));
    }
    tx.execute(
        "UPDATE memories SET superseded_by = ?1, superseded_at = ?2 WHERE id = ?3",
        params![
            witness.successor().to_string(),
            fmt_ts(at),
            witness.predecessor().to_string()
        ],
    )?;
    Ok(true)
}

/// The body of `MemoryStore::remember_memory` (see there).
pub(crate) fn remember_memory_tx(
    tx: &Transaction<'_>,
    cipher: &VaultCipher,
    entry: &MemoryEntry,
    key: &FactKey,
    now: DateTime<Utc>,
) -> StoreResult<RememberOutcome> {
    let trust = upsert_memory_tx(tx, cipher, entry)?;
    let id_str = entry.id.to_string();
    let fact_key = fact_key_index(cipher, entry.domain, key);
    tx.execute(
        "UPDATE memories SET fact_key = ?1 WHERE id = ?2",
        params![&fact_key, &id_str],
    )?;

    let mut outcome = RememberOutcome::default();
    if !matches!(trust_and_active(tx, entry.id)?, Some((_, true))) {
        // Written again while archived or superseded: the user's choice stands.
        return Ok(outcome);
    }

    let matches: Vec<(String, String, String, Vec<u8>)> = {
        let mut stmt = tx.prepare(
            "SELECT id, trust, domain, content_enc FROM memories
             WHERE fact_key = ?1 AND id <> ?2 AND superseded_by IS NULL AND archived_at IS NULL
             ORDER BY created_at DESC, id ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![&fact_key, &id_str, MAX_DEDUP_MATCHES], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
        rows.collect::<Result<_, _>>()?
    };
    if matches.is_empty() {
        return Ok(outcome);
    }

    let wanted_content = normalize_dedup_text(&entry.content);
    let mut duplicates: Vec<ClassifiedMemory> = Vec::new();
    let mut conflicting: Vec<Uuid> = Vec::new();
    for (other_id, other_trust, other_domain, content_enc) in matches {
        let other = parse_uuid(&other_id)?;
        let other_trust_parsed = parse_trust(&other_trust)?;
        let same_fact = match key.kind() {
            FactKeyKind::Exact => true,
            FactKeyKind::Subject => {
                let Ok(content) = cipher.decrypt_str(
                    &format!("memories:content:{other_id}:{other_domain}:{other_trust}"),
                    &content_enc,
                ) else {
                    // A row that does not decrypt is neither merged nor flagged.
                    continue;
                };
                normalize_dedup_text(&content) == wanted_content
            }
        };
        if same_fact {
            duplicates.push(ClassifiedMemory::classify(other, other_trust_parsed));
        } else {
            conflicting.push(other);
        }
    }

    let new_ref = ClassifiedMemory::classify(entry.id, trust);

    // An untrusted duplicate of a trusted fact never hides it: the trusted one wins instead.
    if trust.is_untrusted() {
        if let Some(trusted) = duplicates
            .iter()
            .find(|d| matches!(d, ClassifiedMemory::Trusted(_)))
        {
            if let Ok(witness) = SupersessionWitness::for_pair(trusted, &new_ref) {
                if apply_supersession_tx(tx, witness, now)? {
                    outcome.duplicate_of = Some(trusted.id());
                    return Ok(outcome);
                }
            }
        }
    }

    for duplicate in &duplicates {
        // Untrusted over trusted has no witness; the branch above already handled that case.
        let Ok(witness) = SupersessionWitness::for_pair(&new_ref, duplicate) else {
            continue;
        };
        if apply_supersession_tx(tx, witness, now)? {
            outcome.superseded.push(duplicate.id());
        }
    }

    for old in conflicting {
        let old_str = old.to_string();
        let already: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM memory_conflicts
                WHERE (old_memory_id = ?1 AND new_memory_id = ?2)
                   OR (old_memory_id = ?2 AND new_memory_id = ?1))",
            params![&old_str, &id_str],
            |r| r.get(0),
        )?;
        if already {
            continue;
        }
        let conflict_id = Uuid::new_v4();
        tx.execute(
            "INSERT INTO memory_conflicts (id, old_memory_id, new_memory_id, kind, status, created_at)
             VALUES (?1, ?2, ?3, ?4, 'open', ?5)",
            params![
                conflict_id.to_string(),
                &old_str,
                &id_str,
                ConflictKind::SameSubject.as_str(),
                fmt_ts(now)
            ],
        )?;
        outcome.conflicts.push(conflict_id);
    }
    Ok(outcome)
}

/// Whether `a` and `b` have a conflict row, in either order, whatever its status.
pub(crate) fn conflict_exists(conn: &Connection, a: Uuid, b: Uuid) -> StoreResult<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM memory_conflicts
            WHERE (old_memory_id = ?1 AND new_memory_id = ?2)
               OR (old_memory_id = ?2 AND new_memory_id = ?1))",
        params![a.to_string(), b.to_string()],
        |r| r.get(0),
    )?)
}

/// The body of `MemoryStore::open_judged_conflict` (see there).
pub(crate) fn open_judged_conflict_tx(
    tx: &Transaction<'_>,
    a: JudgedMemoryRef,
    b: JudgedMemoryRef,
    kind: ConflictKind,
    at: DateTime<Utc>,
) -> StoreResult<JudgedConflictOutcome> {
    if !matches!(kind, ConflictKind::JudgedSame | ConflictKind::JudgedContradicts) {
        return Err(StoreError::InvalidData(
            "only a judged conflict kind can be opened by the judge".to_owned(),
        ));
    }
    if a.id == b.id {
        return Ok(JudgedConflictOutcome::Stale);
    }
    // (domain, active, created_at, updated_at) as stored now.
    let read = |id: Uuid| -> StoreResult<Option<(String, bool, String, String)>> {
        Ok(tx
            .query_row(
                "SELECT domain, superseded_by IS NULL AND archived_at IS NULL, created_at, updated_at
                 FROM memories WHERE id = ?1",
                params![id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?)
    };
    let (Some(row_a), Some(row_b)) = (read(a.id)?, read(b.id)?) else {
        return Ok(JudgedConflictOutcome::Stale);
    };
    let unchanged = |row: &(String, bool, String, String), seen: &JudgedMemoryRef| {
        row.1 && parse_ts(&row.3).is_ok_and(|stored| stored == seen.updated_at)
    };
    if row_a.0 != row_b.0 || !unchanged(&row_a, &a) || !unchanged(&row_b, &b) {
        return Ok(JudgedConflictOutcome::Stale);
    }
    if conflict_exists(tx, a.id, b.id)? {
        return Ok(JudgedConflictOutcome::AlreadyRecorded);
    }
    let created = |row: &(String, bool, String, String)| parse_ts(&row.2);
    let (old, new) = if (created(&row_a)?, a.id) <= (created(&row_b)?, b.id) {
        (a.id, b.id)
    } else {
        (b.id, a.id)
    };
    let conflict_id = Uuid::new_v4();
    tx.execute(
        "INSERT INTO memory_conflicts (id, old_memory_id, new_memory_id, kind, status, created_at)
         VALUES (?1, ?2, ?3, ?4, 'open', ?5)",
        params![
            conflict_id.to_string(),
            old.to_string(),
            new.to_string(),
            kind.as_str(),
            fmt_ts(at)
        ],
    )?;
    match get_conflict(tx, conflict_id)? {
        Some(conflict) => Ok(JudgedConflictOutcome::Opened(conflict)),
        None => Err(StoreError::InvalidData("memory_conflicts: row just written is missing".to_owned())),
    }
}

const CONFLICT_COLUMNS: &str =
    "id, old_memory_id, new_memory_id, kind, status, resolution, created_at, resolved_at";

fn read_conflict_row(row: &rusqlite::Row<'_>) -> StoreResult<MemoryConflict> {
    let parse = |s: String| StoreError::InvalidData(format!("memory_conflicts: {s}"));
    let kind: String = row.get(3)?;
    let status: String = row.get(4)?;
    let resolution: Option<String> = row.get(5)?;
    let resolved_at: Option<String> = row.get(7)?;
    Ok(MemoryConflict {
        id: parse_uuid(&row.get::<_, String>(0)?)?,
        old_memory_id: parse_uuid(&row.get::<_, String>(1)?)?,
        new_memory_id: parse_uuid(&row.get::<_, String>(2)?)?,
        kind: kind.parse().map_err(|e: core_types::lifecycle::ParseLifecycleError| parse(e.0))?,
        status: status.parse().map_err(|e: core_types::lifecycle::ParseLifecycleError| parse(e.0))?,
        resolution: resolution
            .map(|r| r.parse::<ConflictResolution>())
            .transpose()
            .map_err(|e| parse(e.0))?,
        created_at: parse_ts(&row.get::<_, String>(6)?)?,
        resolved_at: resolved_at.as_deref().map(parse_ts).transpose()?,
    })
}

pub(crate) fn get_conflict(conn: &Connection, id: Uuid) -> StoreResult<Option<MemoryConflict>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {CONFLICT_COLUMNS} FROM memory_conflicts WHERE id = ?1"
    ))?;
    let mut rows = stmt.query(params![id.to_string()])?;
    rows.next()?.map(read_conflict_row).transpose()
}

pub(crate) fn list_conflicts(
    conn: &Connection,
    status: Option<ConflictStatus>,
    limit: usize,
) -> StoreResult<Vec<MemoryConflict>> {
    let limit = i64::try_from(limit.min(MAX_CONFLICTS_LISTED)).unwrap_or(0);
    let mut stmt = conn.prepare(&format!(
        "SELECT {CONFLICT_COLUMNS} FROM memory_conflicts
         WHERE ?1 IS NULL OR status = ?1
         ORDER BY created_at DESC, id ASC LIMIT ?2"
    ))?;
    let mut rows = stmt.query(params![status.map(ConflictStatus::as_str), limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(read_conflict_row(row)?);
    }
    Ok(out)
}

/// The body of `MemoryStore::resolve_memory_conflict` (see there).
pub(crate) fn resolve_conflict_tx(
    tx: &Transaction<'_>,
    id: Uuid,
    resolution: ConflictResolution,
    at: DateTime<Utc>,
) -> StoreResult<Option<ConflictResolveOutcome>> {
    let Some(conflict) = get_conflict(tx, id)? else {
        return Ok(None);
    };
    if conflict.status != ConflictStatus::Open {
        return Ok(Some(ConflictResolveOutcome::NotOpen(conflict)));
    }
    let keep = match resolution {
        ConflictResolution::KeepBoth => None,
        ConflictResolution::KeepOld => Some((conflict.old_memory_id, conflict.new_memory_id)),
        ConflictResolution::KeepNew => Some((conflict.new_memory_id, conflict.old_memory_id)),
    };
    if let Some((successor, predecessor)) = keep {
        // Both rows exist while the conflict row does (the delete trigger drops it with them).
        let (Some((successor_trust, successor_active)), Some((predecessor_trust, _))) = (
            trust_and_active(tx, successor)?,
            trust_and_active(tx, predecessor)?,
        ) else {
            return Ok(Some(ConflictResolveOutcome::Stale));
        };
        let witness = match SupersessionWitness::for_pair(
            &ClassifiedMemory::classify(successor, successor_trust),
            &ClassifiedMemory::classify(predecessor, predecessor_trust),
        ) {
            Ok(witness) => witness,
            Err(err) => return Ok(Some(ConflictResolveOutcome::Refused(err))),
        };
        if !successor_active || !apply_supersession_tx(tx, witness, at)? {
            return Ok(Some(ConflictResolveOutcome::Stale));
        }
    }
    tx.execute(
        "UPDATE memory_conflicts SET status = ?2, resolution = ?3, resolved_at = ?4
         WHERE id = ?1 AND status = 'open'",
        params![
            id.to_string(),
            resolution.status().as_str(),
            resolution.as_str(),
            fmt_ts(at)
        ],
    )?;
    Ok(get_conflict(tx, id)?.map(ConflictResolveOutcome::Resolved))
}

/// The body of `TaskStore::insert_task_deduplicated` (see there).
pub(crate) fn insert_task_deduplicated_tx(
    tx: &Transaction<'_>,
    cipher: &VaultCipher,
    task: &TaskItem,
) -> StoreResult<TaskInsertOutcome> {
    let id_str = task.id.to_string();
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM tasks WHERE id = ?1)",
        params![&id_str],
        |r| r.get(0),
    )?;
    let wanted = normalize_dedup_text(&task.title);
    if !exists && !wanted.is_empty() {
        let candidates: Vec<(String, String, Vec<u8>)> = {
            let mut stmt = tx.prepare(
                "SELECT id, trust, title_enc FROM tasks
                 WHERE domain = ?1 AND status IN ('open', 'in_progress') AND due_at IS ?2
                 ORDER BY created_at ASC, id ASC LIMIT ?3",
            )?;
            let rows = stmt.query_map(
                params![
                    task.domain.as_str(),
                    task.due_at.map(fmt_ts),
                    MAX_TASK_DEDUP_SCAN
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            rows.collect::<Result<_, _>>()?
        };
        for (other_id, other_trust, title_enc) in candidates {
            let existing_trust = parse_trust(&other_trust)?;
            // A trusted task is never folded into an untrusted one (the existing task must be
            // allowed to stand in for the new one: the same rule as supersession).
            if !may_supersede(existing_trust, task.trust) {
                continue;
            }
            let Ok(title) = cipher.decrypt_str(
                &format!(
                    "tasks:title:{other_id}:{}:{other_trust}",
                    task.domain.as_str()
                ),
                &title_enc,
            ) else {
                continue;
            };
            if normalize_dedup_text(&title) == wanted {
                return Ok(TaskInsertOutcome::Duplicate(parse_uuid(&other_id)?));
            }
        }
    }
    upsert_task_tx(tx, cipher, task)?;
    Ok(TaskInsertOutcome::Stored)
}
