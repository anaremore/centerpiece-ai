use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Utc};
use core_types::{
    JobAction, JobRun, JobRunOutcome, JobStatus, MisfirePolicy, ScheduledJob, TriggerSpec,
    MAX_SCHEDULER_YEAR, MIN_SCHEDULER_YEAR,
};
use rusqlite::{params, Row};
use uuid::Uuid;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::traits::ScheduledJobStore;

use super::{fmt_ts, limit_to_i64, parse_ts, parse_uuid, SqliteStore};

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

    let allow_cloud = allow_cloud_int != 0;
    let mutating_actions_require_approval = require_approval_int != 0;

    let name = cipher.decrypt_str(&format!("scheduled_jobs:name:{id_str}"), &name_enc)?;
    let action_json = cipher.decrypt_str(
        &format!(
            "scheduled_jobs:action:{id_str}:{allow_cloud}:{mutating_actions_require_approval}"
        ),
        &action_enc,
    )?;
    let action: JobAction = serde_json::from_str(&action_json)?;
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
        },
        allow_cloud,
        mutating_actions_require_approval,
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
            let action_enc = cipher.encrypt_str(
                &format!(
                    "scheduled_jobs:action:{id_str}:{}:{}",
                    job.allow_cloud, job.mutating_actions_require_approval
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
                    allow_cloud, mutating_actions_require_approval, created_at, updated_at
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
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
                    updated_at = excluded.updated_at",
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
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_scheduled_job(&self, id: Uuid) -> StoreResult<Option<ScheduledJob>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, name_enc, trigger_json, misfire_policy_json, action_enc,
                        enabled, next_run_at, last_run_at, last_outcome_enc,
                        allow_cloud, mutating_actions_require_approval, created_at, updated_at
                 FROM scheduled_jobs
                 WHERE id = ?1",
            )?;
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
            let sql = if enabled_only {
                "SELECT id, name_enc, trigger_json, misfire_policy_json, action_enc,
                        enabled, next_run_at, last_run_at, last_outcome_enc,
                        allow_cloud, mutating_actions_require_approval, created_at, updated_at
                 FROM scheduled_jobs
                 WHERE enabled = 1
                 ORDER BY next_run_at ASC, created_at ASC"
            } else {
                "SELECT id, name_enc, trigger_json, misfire_policy_json, action_enc,
                        enabled, next_run_at, last_run_at, last_outcome_enc,
                        allow_cloud, mutating_actions_require_approval, created_at, updated_at
                 FROM scheduled_jobs
                 ORDER BY created_at ASC"
            };
            let mut stmt = conn.prepare(sql)?;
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
            let mut stmt = conn.prepare(
                "SELECT id, name_enc, trigger_json, misfire_policy_json, action_enc,
                        enabled, next_run_at, last_run_at, last_outcome_enc,
                        allow_cloud, mutating_actions_require_approval, created_at, updated_at
                 FROM scheduled_jobs
                 WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?1
                 ORDER BY next_run_at ASC, created_at ASC",
            )?;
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
                     updated_at = ?3
                 WHERE id = ?4",
                params![
                    fmt_ts(last_run_at),
                    last_outcome_enc,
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
                    outcome, summary_enc, error_enc, approval_ids_json
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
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
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn list_job_runs(&self, job_id: Uuid, limit: usize) -> StoreResult<Vec<JobRun>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, job_id, scheduled_for, started_at, finished_at,
                        outcome, summary_enc, error_enc, approval_ids_json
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

