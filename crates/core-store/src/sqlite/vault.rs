use async_trait::async_trait;
use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use zeroize::Zeroizing;

use crate::error::StoreResult;
use crate::traits::SecretVaultStore;

use super::{fmt_ts, SqliteStore};

#[async_trait]
impl SecretVaultStore for SqliteStore {
    async fn put_secret(&self, key: &str, value: &[u8]) -> StoreResult<()> {
        let key = key.to_owned();
        let value = Zeroizing::new(value.to_vec());
        self.with_writer(move |conn, cipher| {
            let value_enc = cipher.encrypt_bytes(&format!("secrets_vault:value:{key}"), &value)?;
            conn.execute(
                "INSERT INTO secrets_vault (key, value_enc, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                    value_enc = excluded.value_enc,
                    updated_at = excluded.updated_at",
                params![key, value_enc, fmt_ts(Utc::now())],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_secret(&self, key: &str) -> StoreResult<Option<Zeroizing<Vec<u8>>>> {
        let key = key.to_owned();
        self.with_reader(move |conn, cipher| {
            let blob: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT value_enc FROM secrets_vault WHERE key = ?1",
                    params![&key],
                    |row| row.get(0),
                )
                .optional()?;
            match blob {
                Some(b) => Ok(Some(
                    cipher.decrypt_bytes(&format!("secrets_vault:value:{key}"), &b)?,
                )),
                None => Ok(None),
            }
        })
        .await
    }

    async fn delete_secret(&self, key: &str) -> StoreResult<bool> {
        let key = key.to_owned();
        self.with_writer(move |conn, _| {
            let changed = conn.execute("DELETE FROM secrets_vault WHERE key = ?1", params![key])?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_secret_keys(&self) -> StoreResult<Vec<String>> {
        self.with_reader(|conn, _| {
            let mut stmt = conn.prepare("SELECT key FROM secrets_vault ORDER BY key ASC")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            let mut keys = Vec::new();
            for r in rows {
                keys.push(r?);
            }
            Ok(keys)
        })
        .await
    }
}

