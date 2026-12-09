use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Utc};
use core_types::{
    DeliveryOutcome, DomainTag, JobAction, JobRun, JobRunOutcome, JobStatus, MisfirePolicy,
    ScheduledJob, TriggerSpec, TrustTaint, MAX_SCHEDULER_YEAR, MIN_SCHEDULER_YEAR,
};
use rusqlite::{params, Row};
use uuid::Uuid;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::traits::ScheduledJobStore;

use super::{fmt_ts, limit_to_i64, parse_domain, parse_ts, parse_uuid, SqliteStore};

/// The columns `read_scheduled_job_row` reads, in its order.
const JOB_COLUMNS: &str = "id, name_enc, trigger_json, misfire_policy_json, action_enc,
        enabled, next_run_at, last_run_at, last_outcome_enc,
        allow_cloud, mutating_actions_require_approval, created_at, updated_at,
        action_kind, created_trust, origin_domains, origin_local_only,
        consecutive_failures";

fn parse_trust(raw: &str) -> StoreResult<TrustTaint> {
    match raw {
        "trusted_user" => Ok(TrustTaint::TrustedUser),
        "untrusted_external" => Ok(TrustTaint::UntrustedExternal),
        other => Err(StoreError::InvalidData(format!(
            "scheduled_jobs.created_trust has an unknown value {other:?}"
        ))),
    }
}

/// `scheduled_jobs.origin_domains`: the domains' names in their canonical order, comma-separated
/// (empty for none). Also what [`payload_aad`] binds.
fn origin_domains_column(job: &ScheduledJob) -> String {
    job.origin_domains
        .iter()
        .map(|domain| domain.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_origin_domains(raw: &str) -> StoreResult<std::collections::BTreeSet<DomainTag>> {
    raw.split(',')
        .filter(|name| !name.is_empty())
        .map(parse_domain)
        .collect()
}

/// Issue #101 (`ADR-062`): the AAD of `action_enc` for every row written since schema v18. It
/// binds the sealed payload (prompt, message, tool arguments) to its row id, its action kind, the
/// trust it was created with, the privacy taint of the turn that created it (review B1) and the
/// two unattended safety flags, so swapping a payload between rows, relabelling its kind, raising
/// its trust or dropping its taint in the plaintext columns fails the AEAD open.
fn payload_aad(
    id: &str,
    kind: &str,
    trust: TrustTaint,
    origin_domains: &str,
    origin_local_only: bool,
    allow_cloud: bool,
    mutating_actions_require_approval: bool,
) -> String {
    format!(
        "scheduled_jobs:payload:{id}:{kind}:{}:{origin_domains}:{origin_local_only}:{allow_cloud}:{mutating_actions_require_approval}",
        trust.as_str()
    )
}

fn read_scheduled_job_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<ScheduledJob> {
    let id_str: String = row.get(0)?;
    let name_enc: Vec<u8> = row.get(1)?;
    let trigger_json: String = row.get(2)?;
    let misfire_policy_json: String = row.get(3)?;
    let action_enc: Vec<u8> = row.get(4)?;
    let enabled_int: i64 = row.get(5)?;
    let next_run_at_str: Option<String> = row.get(6)?;
    let last_run_at_str: Option<String> = row.get(7)?;
    let last_outcome_enc: Option<Vec<u8>> = row.get(8)?;
    let allow_cloud_int: i64 = row.get(9)?;
    let require_approval_int: i64 = row.get(10)?;
    let created_at_str: String = row.get(11)?;
    let updated_at_str: String = row.get(12)?;
    let action_kind: Option<String> = row.get(13)?;
    let created_trust = parse_trust(&row.get::<_, String>(14)?)?;
    let origin_domains_raw: String = row.get(15)?;
    let origin_local_only = row.get::<_, i64>(16)? != 0;
    let consecutive_failures_int: i64 = row.get(17)?;
    let consecutive_failures = u32::try_from(consecutive_failures_int).map_err(|_| {
        StoreError::InvalidData(format!(
            "scheduled_jobs.consecutive_failures out of u32 range: {consecutive_failures_int}"
        ))
    })?;
    let origin_domains = parse_origin_domains(&origin_domains_raw)?;

    let allow_cloud = allow_cloud_int != 0;
    let mutating_actions_require_approval = require_approval_int != 0;

    let name = cipher.decrypt_str(&format!("scheduled_jobs:name:{id_str}"), &name_enc)?;
    let action: JobAction = match action_kind.as_deref() {
        Some(kind) => {
            let aad = payload_aad(
                &id_str,
                kind,
                created_trust,
                &origin_domains_raw,
                origin_local_only,
                allow_cloud,
                mutating_actions_require_approval,
            );
            let action: JobAction = serde_json::from_str(&cipher.decrypt_str(&aad, &action_enc)?)?;
            if action.kind() != kind {
                return Err(StoreError::Integrity(format!(
                    "scheduled job {id_str} holds a different action than its kind"
                )));
            }
            action
        }
        // A row from before schema v18 (no origin taint can have been written for it), under its old AAD. It cannot hold an Issue #101 action:
        // those are only ever written under `payload_aad`.
        None => {
            let action_json = cipher.decrypt_str(
                &format!(
                    "scheduled_jobs:action:{id_str}:{allow_cloud}:{mutating_actions_require_approval}"
                ),
                &action_enc,
            )?;
            let action: JobAction = serde_json::from_str(&action_json)?;
            if action.is_user_action() || !origin_domains.is_empty() || origin_local_only {
                return Err(StoreError::Integrity(format!(
                    "scheduled job {id_str} has no kind but a scheduler action or origin"
                )));
            }
            action
        }
    };
    let trigger: TriggerSpec = serde_json::from_str(&trigger_json)?;
    let misfire_policy: MisfirePolicy = serde_json::from_str(&misfire_policy_json)?;
    let last_outcome = match last_outcome_enc {
        Some(blob) => {
            Some(cipher.decrypt_str(&format!("scheduled_jobs:last_outcome:{id_str}"), &blob)?)
        }
        None => None,
    };

    Ok(ScheduledJob {
        id: parse_uuid(&id_str)?,
        name,
        trigger,
        misfire_policy,
        action,
        status: JobStatus {
            enabled: enabled_int != 0,
            next_run_at: next_run_at_str.as_deref().map(parse_ts).transpose()?,
            last_run_at: last_run_at_str.as_deref().map(parse_ts).transpose()?,
            last_outcome,
            consecutive_failures,
        },
        allow_cloud,
        mutating_actions_require_approval,
        created_trust,
        origin_domains,
        origin_local_only,
        created_at: parse_ts(&created_at_str)?,
        updated_at: parse_ts(&updated_at_str)?,
    })
}

fn read_job_run_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<JobRun> {
    let id_str: String = row.get(0)?;
    let job_id_str: String = row.get(1)?;
    let scheduled_for_str: String = row.get(2)?;
    let started_at_str: String = row.get(3)?;
    let finished_at_str: String = row.get(4)?;
    let outcome_str: String = row.get(5)?;
    let summary_enc: Option<Vec<u8>> = row.get(6)?;
    let error_enc: Option<Vec<u8>> = row.get(7)?;
    let approval_ids_json: String = row.get(8)?;
    let delivery_outcome_str: Option<String> = row.get(9)?;

    let summary = match summary_enc {
        Some(blob) => Some(cipher.decrypt_str(
            &format!("job_runs:summary:{id_str}:{job_id_str}:{outcome_str}"),
            &blob,
        )?),
        None => None,
    };
    let error = match error_enc {
        Some(blob) => Some(cipher.decrypt_str(
            &format!("job_runs:error:{id_str}:{job_id_str}:{outcome_str}"),
            &blob,
        )?),
        None => None,
    };
    let approval_ids: Vec<Uuid> = serde_json::from_str(&approval_ids_json)?;
    let delivery_outcome = delivery_outcome_str
        .as_deref()
        .map(DeliveryOutcome::from_str)
        .transpose()
        .map_err(|err| StoreError::InvalidData(err.to_string()))?;

    Ok(JobRun {
        id: parse_uuid(&id_str)?,
        job_id: parse_uuid(&job_id_str)?,
        scheduled_for: parse_ts(&scheduled_for_str)?,
        started_at: parse_ts(&started_at_str)?,
        finished_at: parse_ts(&finished_at_str)?,
        outcome: JobRunOutcome::from_str(&outcome_str)
            .map_err(|err| StoreError::InvalidData(err.to_string()))?,
        summary,
        error,
        approval_ids,
        delivery_outcome,
    })
}

fn validate_scheduler_ts(ts: DateTime<Utc>, field: &str) -> StoreResult<()> {
    let year = ts.year();
    if !(MIN_SCHEDULER_YEAR..=MAX_SCHEDULER_YEAR).contains(&year) {
        return Err(StoreError::InvalidData(format!(
            "{field} year {year} is outside supported 4-digit RFC-3339 range {MIN_SCHEDULER_YEAR}..={MAX_SCHEDULER_YEAR}"
        )));
    }
    Ok(())
}

#[async_trait]
impl ScheduledJobStore for SqliteStore {
    async fn upsert_scheduled_job(&self, job: &ScheduledJob) -> StoreResult<()> {
        if let Some(next_run_at) = job.status.next_run_at {
            validate_scheduler_ts(next_run_at, "scheduled_jobs.next_run_at")?;
        }
        if let TriggerSpec::Once { run_at } = job.trigger {
            validate_scheduler_ts(run_at, "scheduled_jobs.trigger.run_at")?;
        }
        let job = job.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = job.id.to_string();
            let name_enc = cipher.encrypt_str(&format!("scheduled_jobs:name:{id_str}"), &job.name)?;
            let trigger_json = serde_json::to_string(&job.trigger)?;
            let misfire_policy_json = serde_json::to_string(&job.misfire_policy)?;
            let action_json = serde_json::to_string(&job.action)?;
            let action_kind = job.action.kind();
            let origin_domains = origin_domains_column(&job);
            let action_enc = cipher.encrypt_str(
                &payload_aad(
                    &id_str,
                    action_kind,
                    job.created_trust,
                    &origin_domains,
                    job.origin_local_only,
                    job.allow_cloud,
                    job.mutating_actions_require_approval,
                ),
                &action_json,
            )?;
            let last_outcome_enc = match job.status.last_outcome.as_deref() {
                Some(outcome) => Some(cipher.encrypt_str(
                    &format!("scheduled_jobs:last_outcome:{id_str}"),
                    outcome,
                )?),
                None => None,
            };

            conn.execute(
                "INSERT INTO scheduled_jobs (
                    id, name_enc, trigger_json, misfire_policy_json, action_enc,
                    enabled, next_run_at, last_run_at, last_outcome_enc,
                    allow_cloud, mutating_actions_require_approval, created_at, updated_at,
                    action_kind, created_trust, origin_domains, origin_local_only,
                    consecutive_failures
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
                 ON CONFLICT(id) DO UPDATE SET
                    name_enc = excluded.name_enc,
                    trigger_json = excluded.trigger_json,
                    misfire_policy_json = excluded.misfire_policy_json,
                    action_enc = excluded.action_enc,
                    enabled = excluded.enabled,
                    next_run_at = excluded.next_run_at,
                    last_run_at = excluded.last_run_at,
                    last_outcome_enc = excluded.last_outcome_enc,
                    allow_cloud = excluded.allow_cloud,
                    mutating_actions_require_approval = excluded.mutating_actions_require_approval,
                    updated_at = excluded.updated_at,
                    action_kind = excluded.action_kind,
                    created_trust = excluded.created_trust,
                    origin_domains = excluded.origin_domains,
                    origin_local_only = excluded.origin_local_only,
                    consecutive_failures = excluded.consecutive_failures",
                params![
                    id_str,
                    name_enc,
                    trigger_json,
                    misfire_policy_json,
                    action_enc,
                    i64::from(job.status.enabled),
                    job.status.next_run_at.map(fmt_ts),
                    job.status.last_run_at.map(fmt_ts),
                    last_outcome_enc,
                    i64::from(job.allow_cloud),
                    i64::from(job.mutating_actions_require_approval),
                    fmt_ts(job.created_at),
                    fmt_ts(job.updated_at),
                    action_kind,
                    job.created_trust.as_str(),
                    origin_domains,
                    i64::from(job.origin_local_only),
                    i64::from(job.status.consecutive_failures),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_scheduled_job(&self, id: Uuid) -> StoreResult<Option<ScheduledJob>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {JOB_COLUMNS} FROM scheduled_jobs WHERE id = ?1"
            ))?;
            let mut rows = stmt.query(params![id.to_string()])?;
            if let Some(row) = rows.next()? {
                Ok(Some(read_scheduled_job_row(row, cipher)?))
            } else {
                Ok(None)
            }
        })
        .await
    }

    async fn list_scheduled_jobs(&self, enabled_only: bool) -> StoreResult<Vec<ScheduledJob>> {
        self.with_reader(move |conn, cipher| {
            let filter = if enabled_only {
                "WHERE enabled = 1 ORDER BY next_run_at ASC, created_at ASC"
            } else {
                "ORDER BY created_at ASC"
            };
            let mut stmt =
                conn.prepare(&format!("SELECT {JOB_COLUMNS} FROM scheduled_jobs {filter}"))?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_scheduled_job_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn delete_scheduled_job(&self, id: Uuid) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed =
                conn.execute("DELETE FROM scheduled_jobs WHERE id = ?1", params![id.to_string()])?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_due_jobs(&self, now: DateTime<Utc>) -> StoreResult<Vec<ScheduledJob>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {JOB_COLUMNS} FROM scheduled_jobs
                 WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?1
                 ORDER BY next_run_at ASC, created_at ASC"
            ))?;
            let mut rows = stmt.query(params![fmt_ts(now)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_scheduled_job_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn list_due_job_ids(&self, now: DateTime<Utc>) -> StoreResult<Vec<Uuid>> {
        self.with_reader(move |conn, _| {
            let mut stmt = conn.prepare(
                "SELECT id
                 FROM scheduled_jobs
                 WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?1
                 ORDER BY next_run_at ASC, created_at ASC",
            )?;
            let mut rows = stmt.query(params![fmt_ts(now)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let id_str: String = row.get(0)?;
                out.push(parse_uuid(&id_str)?);
            }
            Ok(out)
        })
        .await
    }

    async fn claim_scheduled_job_slot(
        &self,
        id: Uuid,
        expected_next_run_at: DateTime<Utc>,
        new_next_run_at: Option<DateTime<Utc>>,
        disable_after_claim: bool,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        if let Some(next_ts) = new_next_run_at {
            validate_scheduler_ts(next_ts, "scheduled_jobs.next_run_at")?;
        }
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE scheduled_jobs
                 SET next_run_at = ?1,
                     enabled = CASE WHEN ?2 THEN 0 ELSE enabled END,
                     updated_at = ?3
                 WHERE id = ?4 AND enabled = 1 AND next_run_at = ?5",
                params![
                    new_next_run_at.map(fmt_ts),
                    i64::from(disable_after_claim),
                    fmt_ts(updated_at),
                    id.to_string(),
                    fmt_ts(expected_next_run_at),
                ],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn record_scheduled_job_outcome(
        &self,
        id: Uuid,
        last_run_at: DateTime<Utc>,
        last_outcome: &str,
        consecutive_failures: Option<u32>,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let last_outcome = last_outcome.to_owned();
        self.with_writer(move |conn, cipher| {
            let id_str = id.to_string();
            let last_outcome_enc = cipher.encrypt_str(
                &format!("scheduled_jobs:last_outcome:{id_str}"),
                &last_outcome,
            )?;
            let changed = conn.execute(
                "UPDATE scheduled_jobs
                 SET last_run_at = ?1,
                     last_outcome_enc = ?2,
                     consecutive_failures = COALESCE(?3, consecutive_failures),
                     updated_at = ?4
                 WHERE id = ?5",
                params![
                    fmt_ts(last_run_at),
                    last_outcome_enc,
                    consecutive_failures.map(i64::from),
                    fmt_ts(updated_at),
                    id_str,
                ],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn record_job_run(&self, run: &JobRun) -> StoreResult<()> {
        let run = run.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = run.id.to_string();
            let job_id_str = run.job_id.to_string();
            let exists: i64 = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM scheduled_jobs WHERE id = ?1)",
                params![&job_id_str],
                |row| row.get(0),
            )?;
            if exists == 0 {
                return Err(StoreError::NotFound(format!(
                    "scheduled job {job_id_str} does not exist"
                )));
            }
            let outcome_str = run.outcome.as_str();
            let summary_enc = match run.summary.as_deref() {
                Some(s) => Some(cipher.encrypt_str(
                    &format!("job_runs:summary:{id_str}:{job_id_str}:{outcome_str}"),
                    s,
                )?),
                None => None,
            };
            let error_enc = match run.error.as_deref() {
                Some(e) => Some(cipher.encrypt_str(
                    &format!("job_runs:error:{id_str}:{job_id_str}:{outcome_str}"),
                    e,
                )?),
                None => None,
            };
            let approval_ids_json = serde_json::to_string(&run.approval_ids)?;

            conn.execute(
                "INSERT INTO job_runs (
                    id, job_id, scheduled_for, started_at, finished_at,
                    outcome, summary_enc, error_enc, approval_ids_json, delivery_outcome
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    id_str,
                    job_id_str,
                    fmt_ts(run.scheduled_for),
                    fmt_ts(run.started_at),
                    fmt_ts(run.finished_at),
                    outcome_str,
                    summary_enc,
                    error_enc,
                    approval_ids_json,
                    run.delivery_outcome.map(DeliveryOutcome::as_str),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn next_scheduled_run_at(&self) -> StoreResult<Option<DateTime<Utc>>> {
        self.with_reader(move |conn, _| {
            let next: Option<String> = conn.query_row(
                "SELECT MIN(next_run_at) FROM scheduled_jobs
                 WHERE enabled = 1 AND next_run_at IS NOT NULL",
                [],
                |row| row.get(0),
            )?;
            next.as_deref().map(parse_ts).transpose()
        })
        .await
    }

    async fn list_job_runs(&self, job_id: Uuid, limit: usize) -> StoreResult<Vec<JobRun>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, job_id, scheduled_for, started_at, finished_at,
                        outcome, summary_enc, error_enc, approval_ids_json, delivery_outcome
                 FROM job_runs
                 WHERE job_id = ?1
                 ORDER BY started_at DESC, scheduled_for DESC
                 LIMIT ?2",
            )?;
            let mut rows = stmt.query(params![job_id.to_string(), limit_to_i64(limit)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_job_run_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }
}


#[cfg(test)]
mod tests {
    use chrono::Duration;
    use core_types::DomainTag;

    use super::*;
    use crate::hardening::ForgetStore;
    use crate::StoreKey;

    const SECRET_PROMPT: &str = "Summarize the oncologist emails";
    const SECRET_ARGS: &str = r#"{"room":"Bedroom","brightness":20}"#;

    fn store() -> SqliteStore {
        SqliteStore::open_in_memory(StoreKey::from_bytes([5; 32])).expect("store")
    }

    fn job(action: JobAction, trust: TrustTaint) -> ScheduledJob {
        let mut job = ScheduledJob::new(
            "Evening lights",
            TriggerSpec::Interval { every_secs: 3600 },
            action,
            Utc::now(),
        );
        job.created_trust = trust;
        job.status.next_run_at = Some(Utc::now() + Duration::hours(1));
        job
    }

    fn invoke_tool() -> JobAction {
        JobAction::InvokeTool {
            server_id: "hue".to_owned(),
            tool_name: "set_room_light".to_owned(),
            arguments_json: SECRET_ARGS.to_owned(),
        }
    }

    fn run_prompt() -> JobAction {
        JobAction::RunPrompt {
            prompt: SECRET_PROMPT.to_owned(),
            domains: vec![DomainTag::Health],
        }
    }

    async fn exec(store: &SqliteStore, sql: &'static str, a: String, b: String) {
        store
            .with_writer(move |conn, _| Ok(conn.execute(sql, params![a, b])?))
            .await
            .expect("tamper");
    }

    /// Issue #101: the three primitives round-trip with their kind and trust, and none of what
    /// the user wrote is stored in plaintext.
    #[tokio::test]
    async fn scheduler_actions_round_trip_sealed_with_kind_and_trust() {
        let store = store();
        let notify = job(
            JobAction::Notify {
                message: "Call the dentist".to_owned(),
                task_id: Some(Uuid::new_v4()),
            },
            TrustTaint::TrustedUser,
        );
        for job in [
            notify,
            job(run_prompt(), TrustTaint::TrustedUser),
            job(invoke_tool(), TrustTaint::UntrustedExternal),
        ] {
            store.upsert_scheduled_job(&job).await.expect("upsert");
            let back = store
                .get_scheduled_job(job.id)
                .await
                .expect("get")
                .expect("row");
            assert_eq!(back, job);
        }
        let plaintext: Vec<(String, String)> = store
            .with_reader(|conn, _| {
                let mut stmt = conn.prepare(
                    "SELECT action_kind, created_trust FROM scheduled_jobs ORDER BY action_kind",
                )?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            })
            .await
            .expect("columns");
        assert_eq!(
            plaintext,
            [
                ("invoke_tool".to_owned(), "untrusted_external".to_owned()),
                ("notify".to_owned(), "trusted_user".to_owned()),
                ("run_prompt".to_owned(), "trusted_user".to_owned()),
            ]
        );
        let blobs: Vec<Vec<u8>> = store
            .with_reader(|conn, _| {
                let mut stmt = conn.prepare("SELECT action_enc FROM scheduled_jobs")?;
                let rows = stmt.query_map([], |r| r.get(0))?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            })
            .await
            .expect("blobs");
        for blob in blobs {
            let text = String::from_utf8_lossy(&blob);
            for secret in ["dentist", "oncologist", "Bedroom"] {
                assert!(!text.contains(secret), "{secret} stored in plaintext");
            }
        }
    }

    /// Issue #101 AAD tamper test: a sealed payload swapped between two rows, a payload relabelled
    /// to another kind, a trust raised in the plaintext column, or a kind cleared to pass as a
    /// pre-v18 row, each fails the AEAD open (or the kind check) instead of running.
    #[tokio::test]
    async fn swapped_or_relabelled_schedule_payloads_fail_to_open() {
        let store = store();
        let lights = job(invoke_tool(), TrustTaint::TrustedUser);
        let report = job(run_prompt(), TrustTaint::TrustedUser);
        for job in [&lights, &report] {
            store.upsert_scheduled_job(job).await.expect("upsert");
        }

        // 1. Swap the sealed payloads of the two rows.
        exec(
            &store,
            "UPDATE scheduled_jobs SET action_enc = (SELECT action_enc FROM scheduled_jobs WHERE id = ?2)
             WHERE id = ?1",
            lights.id.to_string(),
            report.id.to_string(),
        )
        .await;
        assert!(store.get_scheduled_job(lights.id).await.is_err());
        assert!(store.list_scheduled_jobs(false).await.is_err());
        store.upsert_scheduled_job(&lights).await.expect("restore");
        assert!(store.get_scheduled_job(lights.id).await.is_ok());

        // 1b. The same swap between two rows of the same kind and trust: only the row id in the
        // AAD tells the porch tool call from the bedroom one.
        let porch = job(
            JobAction::InvokeTool {
                server_id: "hue".to_owned(),
                tool_name: "set_room_light".to_owned(),
                arguments_json: r#"{"room":"Porch","on":true}"#.to_owned(),
            },
            TrustTaint::TrustedUser,
        );
        store.upsert_scheduled_job(&porch).await.expect("upsert");
        exec(
            &store,
            "UPDATE scheduled_jobs SET action_enc = (SELECT action_enc FROM scheduled_jobs WHERE id = ?2)
             WHERE id = ?1",
            lights.id.to_string(),
            porch.id.to_string(),
        )
        .await;
        assert!(store.get_scheduled_job(lights.id).await.is_err());
        store.upsert_scheduled_job(&lights).await.expect("restore");
        assert!(store.get_scheduled_job(lights.id).await.is_ok());

        // 2. Raise an untrusted schedule's trust in the plaintext column.
        let untrusted = job(invoke_tool(), TrustTaint::UntrustedExternal);
        store.upsert_scheduled_job(&untrusted).await.expect("upsert");
        exec(
            &store,
            "UPDATE scheduled_jobs SET created_trust = ?2 WHERE id = ?1",
            untrusted.id.to_string(),
            "trusted_user".to_owned(),
        )
        .await;
        assert!(store.get_scheduled_job(untrusted.id).await.is_err());

        // 2b. Drop the creating turn's taint (review B1): clear its domains, or its local lock.
        let mut tainted = job(invoke_tool(), TrustTaint::TrustedUser);
        tainted.origin_domains = [DomainTag::Health, DomainTag::Tasks].into();
        tainted.origin_local_only = true;
        store.upsert_scheduled_job(&tainted).await.expect("upsert");
        assert_eq!(
            store.get_scheduled_job(tainted.id).await.expect("get"),
            Some(tainted.clone()),
            "the taint round-trips"
        );
        for sql in [
            "UPDATE scheduled_jobs SET origin_domains = ?2 WHERE id = ?1",
            "UPDATE scheduled_jobs SET origin_local_only = CAST(?2 AS INTEGER) WHERE id = ?1",
        ] {
            store.upsert_scheduled_job(&tainted).await.expect("restore");
            let value = if sql.contains("origin_domains") { "tasks" } else { "0" };
            exec(&store, sql, tainted.id.to_string(), value.to_owned()).await;
            assert!(store.get_scheduled_job(tainted.id).await.is_err(), "{sql}");
        }

        // 3. Relabel the kind, or clear it so the row would be read under the pre-v18 AAD.
        for kind in [Some("run_prompt"), None] {
            store.upsert_scheduled_job(&lights).await.expect("restore");
            store
                .with_writer({
                    let id = lights.id.to_string();
                    move |conn, _| {
                        Ok(conn.execute(
                            "UPDATE scheduled_jobs SET action_kind = ?2 WHERE id = ?1",
                            params![id, kind],
                        )?)
                    }
                })
                .await
                .expect("relabel");
            assert!(store.get_scheduled_job(lights.id).await.is_err(), "{kind:?}");
        }
    }

    /// Issue #101: a pre-v18 row (no kind, old AAD) is still read, and a scheduler action sealed
    /// under the old AAD is refused.
    #[tokio::test]
    async fn pre_v18_rows_are_read_but_cannot_carry_a_scheduler_action() {
        let store = store();
        for (action, readable) in [
            (JobAction::MorningBriefing, true),
            (invoke_tool(), false),
        ] {
            let legacy = job(action.clone(), TrustTaint::TrustedUser);
            store.upsert_scheduled_job(&legacy).await.expect("upsert");
            store
                .with_writer({
                    let id = legacy.id.to_string();
                    move |conn, cipher| {
                        let blob = cipher.encrypt_str(
                            &format!("scheduled_jobs:action:{id}:false:true"),
                            &serde_json::to_string(&action)?,
                        )?;
                        Ok(conn.execute(
                            "UPDATE scheduled_jobs SET action_kind = NULL, action_enc = ?2 WHERE id = ?1",
                            params![id, blob],
                        )?)
                    }
                })
                .await
                .expect("legacy row");
            let read = store.get_scheduled_job(legacy.id).await;
            assert_eq!(read.is_ok(), readable, "{read:?}");
            store.delete_scheduled_job(legacy.id).await.expect("delete");
        }
    }

    /// Issue #101: "forget the last 15 minutes" takes the schedules made in the window, with
    /// their runs, and leaves older ones.
    #[tokio::test]
    async fn forget_since_removes_recent_schedules_with_their_runs() {
        let store = store();
        let mut old = job(run_prompt(), TrustTaint::TrustedUser);
        old.created_at = Utc::now() - Duration::days(2);
        let recent = job(invoke_tool(), TrustTaint::TrustedUser);
        for job in [&old, &recent] {
            store.upsert_scheduled_job(job).await.expect("upsert");
        }
        let now = Utc::now();
        store
            .record_job_run(&JobRun {
                id: Uuid::new_v4(),
                job_id: recent.id,
                scheduled_for: now,
                started_at: now,
                finished_at: now,
                outcome: JobRunOutcome::Succeeded,
                summary: None,
                error: None,
                approval_ids: Vec::new(),
                delivery_outcome: Some(DeliveryOutcome::Delivered),
            })
            .await
            .expect("run");

        let counts = store
            .forget_since(Utc::now() - Duration::minutes(15))
            .await
            .expect("forget");
        assert_eq!(counts.scheduled_jobs, 1);
        assert!(store.get_scheduled_job(recent.id).await.expect("get").is_none());
        assert!(store.get_scheduled_job(old.id).await.expect("get").is_some());
        assert!(store.list_job_runs(recent.id, 10).await.expect("runs").is_empty());
    }

    /// Issue #101: the daemon's loop sleeps until the earliest enabled `next_run_at`.
    #[tokio::test]
    async fn next_scheduled_run_at_is_the_earliest_enabled_slot() {
        let store = store();
        assert_eq!(store.next_scheduled_run_at().await.expect("none"), None);
        let soon = job(run_prompt(), TrustTaint::TrustedUser);
        let mut sooner_but_paused = job(invoke_tool(), TrustTaint::TrustedUser);
        sooner_but_paused.status.enabled = false;
        sooner_but_paused.status.next_run_at = Some(Utc::now() + Duration::minutes(1));
        for job in [&soon, &sooner_but_paused] {
            store.upsert_scheduled_job(job).await.expect("upsert");
        }
        let next = store.next_scheduled_run_at().await.expect("next");
        assert_eq!(
            next.map(|at| at.timestamp()),
            soon.status.next_run_at.map(|at| at.timestamp())
        );
    }
}
