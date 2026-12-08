use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_types::{DevicePlatform, DeviceRole, PairedDevice};
use rusqlite::{params, OptionalExtension, Row, TransactionBehavior};
use uuid::Uuid;

use crate::error::{StoreError, StoreResult};
use crate::traits::{DeviceMetadataUpdate, DeviceStore};

use super::{fmt_ts, parse_ts, parse_uuid, SqliteStore};

#[async_trait]
impl DeviceStore for SqliteStore {
    async fn upsert_device(&self, device: &PairedDevice) -> StoreResult<()> {
        let device = device.clone();
        self.with_writer(move |conn, _| {
            let id_str = device.id.to_string();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing_pk: Option<String> = tx
                .query_row(
                    "SELECT device_public_key FROM paired_devices WHERE id = ?1",
                    params![&id_str],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(pk) = existing_pk {
                if pk != device.device_public_key {
                    return Err(StoreError::InvalidData(format!(
                        "refusing to change immutable device_public_key for device {}",
                        device.id
                    )));
                }
            }
            // The role of an existing device is never changed here: only
            // `update_device_metadata`, which the API offers on this machine alone, changes it.
            tx.execute(
                "INSERT INTO paired_devices
                    (id, name, device_public_key, platform, role, paired_at, last_seen_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    platform = excluded.platform,
                    last_seen_at = excluded.last_seen_at,
                    revoked_at = COALESCE(paired_devices.revoked_at, excluded.revoked_at)",
                params![
                    id_str,
                    device.name,
                    device.device_public_key,
                    device.platform,
                    device.role.as_str(),
                    fmt_ts(device.paired_at),
                    device.last_seen_at.map(fmt_ts),
                    device.revoked_at.map(fmt_ts),
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn get_device(&self, id: Uuid) -> StoreResult<Option<PairedDevice>> {
        self.with_reader(move |conn, _| {
            let sql = format!("SELECT {DEVICE_COLUMNS} FROM paired_devices WHERE id = ?1");
            let row = conn
                .query_row(&sql, params![id.to_string()], device_columns)
                .optional()?;
            row.map(parse_device).transpose()
        })
        .await
    }

    async fn get_device_by_public_key(&self, public_key: &str) -> StoreResult<Option<PairedDevice>> {
        let public_key = public_key.to_owned();
        self.with_reader(move |conn, _| {
            let sql =
                format!("SELECT {DEVICE_COLUMNS} FROM paired_devices WHERE device_public_key = ?1");
            let row = conn
                .query_row(&sql, params![public_key], device_columns)
                .optional()?;
            row.map(parse_device).transpose()
        })
        .await
    }

    async fn list_devices(&self, include_revoked: bool) -> StoreResult<Vec<PairedDevice>> {
        self.with_reader(move |conn, _| {
            let filter = if include_revoked {
                ""
            } else {
                "WHERE revoked_at IS NULL"
            };
            let sql = format!(
                "SELECT {DEVICE_COLUMNS} FROM paired_devices {filter} ORDER BY paired_at DESC"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map([], device_columns)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(parse_device(row?)?);
            }
            Ok(out)
        })
        .await
    }

    async fn update_device_metadata(
        &self,
        id: Uuid,
        update: &DeviceMetadataUpdate,
    ) -> StoreResult<Option<PairedDevice>> {
        let update = update.clone();
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = tx.execute(
                "UPDATE paired_devices SET
                    name = COALESCE(?1, name),
                    platform = COALESCE(?2, platform),
                    role = COALESCE(?3, role)
                 WHERE id = ?4 AND revoked_at IS NULL",
                params![
                    update.name,
                    update.platform.map(DevicePlatform::as_str),
                    update.role.map(DeviceRole::as_str),
                    id.to_string(),
                ],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            let sql = format!("SELECT {DEVICE_COLUMNS} FROM paired_devices WHERE id = ?1");
            let row = tx.query_row(&sql, params![id.to_string()], device_columns)?;
            let device = parse_device(row)?;
            tx.commit()?;
            Ok(Some(device))
        })
        .await
    }

    async fn revoke_device(&self, id: Uuid, revoked_at: DateTime<Utc>) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE paired_devices SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                params![fmt_ts(revoked_at), id.to_string()],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn revoke_all_devices(&self, revoked_at: DateTime<Utc>) -> StoreResult<u64> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE paired_devices SET revoked_at = ?1 WHERE revoked_at IS NULL",
                params![fmt_ts(revoked_at)],
            )?;
            Ok(changed as u64)
        })
        .await
    }

    async fn touch_device_seen(&self, id: Uuid, seen_at: DateTime<Utc>) -> StoreResult<()> {
        self.with_writer(move |conn, _| {
            conn.execute(
                "UPDATE paired_devices SET last_seen_at = ?1 WHERE id = ?2",
                params![fmt_ts(seen_at), id.to_string()],
            )?;
            Ok(())
        })
        .await
    }
}

const DEVICE_COLUMNS: &str =
    "id, name, device_public_key, platform, role, paired_at, last_seen_at, revoked_at";

type DeviceColumns = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
);

fn device_columns(row: &Row<'_>) -> rusqlite::Result<DeviceColumns> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
    ))
}

fn parse_device(columns: DeviceColumns) -> StoreResult<PairedDevice> {
    let (id, name, device_public_key, platform, role, paired, last_seen, revoked) = columns;
    Ok(PairedDevice {
        id: parse_uuid(&id)?,
        name,
        device_public_key,
        platform,
        role: DeviceRole::from_str(&role).map_err(|err| StoreError::InvalidData(err.to_string()))?,
        paired_at: parse_ts(&paired)?,
        last_seen_at: last_seen.as_deref().map(parse_ts).transpose()?,
        revoked_at: revoked.as_deref().map(parse_ts).transpose()?,
    })
}

