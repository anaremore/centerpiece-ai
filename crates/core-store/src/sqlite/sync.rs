use async_trait::async_trait;
use rusqlite::{params, OptionalExtension};

use crate::error::{StoreError, StoreResult};
use crate::traits::{SyncCursor, SyncCursorStatus, SyncCursorStore};

use super::{fmt_ts, parse_ts, SqliteStore};

#[async_trait]
impl SyncCursorStore for SqliteStore {
    async fn get_sync_cursor(&self, source_slug: &str) -> StoreResult<Option<SyncCursor>> {
        let source_slug = source_slug.to_owned();
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT source_slug, cursor_enc, last_synced_at, updated_at
                 FROM sync_cursors
                 WHERE source_slug = ?1",
            )?;
            let row = stmt
                .query_row(params![&source_slug], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .optional()?;

            match row {
                None => Ok(None),
                Some((slug, cursor_enc, last_synced_str, updated_str)) => {
                    let aad = format!("sync_cursors:cursor:{slug}");
                    let cursor = cipher.decrypt_str(&aad, &cursor_enc)?;
                    Ok(Some(SyncCursor {
                        source_slug: slug,
                        cursor,
                        last_synced_at: parse_ts(&last_synced_str)?,
                        updated_at: parse_ts(&updated_str)?,
                    }))
                }
            }
        })
        .await
    }

    async fn upsert_sync_cursor(&self, cursor: &SyncCursor) -> StoreResult<()> {
        if cursor.source_slug.trim().is_empty() {
            return Err(StoreError::InvalidData(
                "sync_cursors.source_slug must not be empty".to_owned(),
            ));
        }
        let cursor = cursor.clone();
        self.with_writer(move |conn, cipher| {
            let aad = format!("sync_cursors:cursor:{}", cursor.source_slug);
            let cursor_enc = cipher.encrypt_str(&aad, &cursor.cursor)?;
            conn.execute(
                "INSERT INTO sync_cursors (source_slug, cursor_enc, last_synced_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(source_slug) DO UPDATE SET
                    cursor_enc = excluded.cursor_enc,
                    last_synced_at = excluded.last_synced_at,
                    updated_at = excluded.updated_at",
                params![
                    cursor.source_slug,
                    cursor_enc,
                    fmt_ts(cursor.last_synced_at),
                    fmt_ts(cursor.updated_at),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn delete_sync_cursor(&self, source_slug: &str) -> StoreResult<bool> {
        let source_slug = source_slug.to_owned();
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "DELETE FROM sync_cursors WHERE source_slug = ?1",
                params![source_slug],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_sync_cursor_statuses(&self) -> StoreResult<Vec<SyncCursorStatus>> {
        self.with_reader(move |conn, _| {
            let mut stmt = conn.prepare(
                "SELECT source_slug, last_synced_at, updated_at
                 FROM sync_cursors
                 ORDER BY source_slug ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (source_slug, last_synced_str, updated_str) = row?;
                out.push(SyncCursorStatus {
                    source_slug,
                    last_synced_at: parse_ts(&last_synced_str)?,
                    updated_at: parse_ts(&updated_str)?,
                });
            }
            Ok(out)
        })
        .await
    }
}

