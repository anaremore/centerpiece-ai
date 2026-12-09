//! Encrypted imported photo thumbnail store (`vault_photos`, Issue #114, `ADR-067`).
//!
//! Metadata (`external_id`, `filename`, `camera`, `original_width`, `original_height`) is sealed
//! inside `meta_enc` and validated raster thumbnail bytes are sealed inside `thumb_enc` via
//! [`VaultCipher`] under distinct row-bound AEAD AADs. Lookup/uniqueness columns store only keyed
//! HMAC-SHA256 `VaultCipher::blind_index` tokens (`external_id_index`).

use async_trait::async_trait;
use core_types::{
    TrustTaint, VaultPhotoBlob, VaultPhotoRecord, MAX_RASTER_BYTES, MAX_RASTER_SIDE,
};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::traits::{VaultPhotoFilter, VaultPhotoStore};

use super::{fmt_ts, limit_to_i64, parse_trust, parse_ts, parse_uuid, SqliteStore};

const ALLOWED_MIME_TYPES: [&str; 3] = ["image/jpeg", "image/png", "image/webp"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VaultPhotoMetaPayload {
    external_id: String,
    filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    camera: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_height: Option<u32>,
}

/// Keyed HMAC-SHA256 blind index for `vault_photos.external_id_index`.
pub(crate) fn vault_photo_external_id_index(cipher: &VaultCipher, external_id: &str) -> String {
    cipher.blind_index("vault_photos:external_id", external_id)
}

/// Row-bound AEAD AAD for `vault_photos.meta_enc`.
/// Binds `id`, `source`, `external_id_index`, `taken_at`, `mime_type`, `byte_len`, `width`,
/// `height`, and `trust` with length prefixes on variable fields.
#[allow(clippy::too_many_arguments)]
pub(crate) fn vault_photo_meta_aad(
    id: &str,
    source: &str,
    external_id_index: &str,
    taken_at: &str,
    mime_type: &str,
    byte_len: i64,
    width: i64,
    height: i64,
    trust: &str,
) -> String {
    format!(
        "vault_photos:meta:v1:{}:{id}:{}:{source}:{}:{external_id_index}:{}:{taken_at}:{}:{mime_type}:{byte_len}:{width}:{height}:{}:{trust}",
        id.len(),
        source.len(),
        external_id_index.len(),
        taken_at.len(),
        mime_type.len(),
        trust.len(),
    )
}

/// Row-bound AEAD AAD for `vault_photos.thumb_enc`.
/// Binds `id`, `source`, `external_id_index`, `mime_type`, `byte_len`, `width`, `height`, and
/// `trust` with length prefixes on variable fields.
#[allow(clippy::too_many_arguments)]
pub(crate) fn vault_photo_thumb_aad(
    id: &str,
    source: &str,
    external_id_index: &str,
    mime_type: &str,
    byte_len: i64,
    width: i64,
    height: i64,
    trust: &str,
) -> String {
    format!(
        "vault_photos:thumb:v1:{}:{id}:{}:{source}:{}:{external_id_index}:{}:{mime_type}:{byte_len}:{width}:{height}:{}:{trust}",
        id.len(),
        source.len(),
        external_id_index.len(),
        mime_type.len(),
        trust.len(),
    )
}

fn validate_photo_inputs(record: &VaultPhotoRecord, thumb_bytes: &[u8]) -> StoreResult<()> {
    if record.source.trim().is_empty() || record.external_id.trim().is_empty() {
        return Err(StoreError::InvalidData(
            "vault photo source and external_id must be non-empty".to_owned(),
        ));
    }
    if !ALLOWED_MIME_TYPES.contains(&record.mime_type.as_str()) {
        return Err(StoreError::InvalidData(
            "vault photo mime_type must be image/jpeg, image/png, or image/webp".to_owned(),
        ));
    }
    if thumb_bytes.is_empty() || thumb_bytes.len() > MAX_RASTER_BYTES {
        return Err(StoreError::InvalidData(format!(
            "vault photo thumbnail must be 1..={MAX_RASTER_BYTES} bytes"
        )));
    }
    if usize::try_from(record.byte_len).ok() != Some(thumb_bytes.len()) {
        return Err(StoreError::InvalidData(
            "vault photo byte_len must match thumbnail byte length".to_owned(),
        ));
    }
    if record.width == 0
        || record.height == 0
        || record.width > MAX_RASTER_SIDE
        || record.height > MAX_RASTER_SIDE
    {
        return Err(StoreError::InvalidData(format!(
            "vault photo dimensions must be 1..={MAX_RASTER_SIDE}"
        )));
    }
    Ok(())
}

fn read_vault_photo_meta_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<VaultPhotoRecord> {
    let id_str: String = row.get(0)?;
    let source: String = row.get(1)?;
    let external_id_index: String = row.get(2)?;
    let taken_at_s: String = row.get(3)?;
    let ingested_at_s: String = row.get(4)?;
    let mime_type: String = row.get(5)?;
    let byte_len_i: i64 = row.get(6)?;
    let width_i: i64 = row.get(7)?;
    let height_i: i64 = row.get(8)?;
    let trust_s: String = row.get(9)?;
    let meta_enc: Vec<u8> = row.get(10)?;

    let aad = vault_photo_meta_aad(
        &id_str,
        &source,
        &external_id_index,
        &taken_at_s,
        &mime_type,
        byte_len_i,
        width_i,
        height_i,
        &trust_s,
    );
    let plain = cipher.decrypt_bytes(&aad, &meta_enc)?;
    let meta: VaultPhotoMetaPayload = serde_json::from_slice(&plain)?;

    let byte_len = u32::try_from(byte_len_i)
        .map_err(|_| StoreError::InvalidData("invalid vault_photos.byte_len".to_owned()))?;
    let width = u32::try_from(width_i)
        .map_err(|_| StoreError::InvalidData("invalid vault_photos.width".to_owned()))?;
    let height = u32::try_from(height_i)
        .map_err(|_| StoreError::InvalidData("invalid vault_photos.height".to_owned()))?;

    Ok(VaultPhotoRecord {
        id: parse_uuid(&id_str)?,
        source,
        external_id: meta.external_id,
        filename: meta.filename,
        taken_at: parse_ts(&taken_at_s)?,
        ingested_at: parse_ts(&ingested_at_s)?,
        mime_type,
        byte_len,
        width,
        height,
        camera: meta.camera,
        original_width: meta.original_width,
        original_height: meta.original_height,
        trust: parse_trust(&trust_s)?,
    })
}

#[async_trait]
impl VaultPhotoStore for SqliteStore {
    async fn upsert_vault_photo(
        &self,
        record: &VaultPhotoRecord,
        thumb_bytes: &[u8],
    ) -> StoreResult<()> {
        validate_photo_inputs(record, thumb_bytes)?;
        let record = record.clone();
        let thumb_bytes = Zeroizing::new(thumb_bytes.to_vec());
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Critical trust invariant: imported photos are always UntrustedExternal.
            let trust = TrustTaint::UntrustedExternal;
            let trust_s = trust.as_str();
            let ext_idx = vault_photo_external_id_index(cipher, &record.external_id);
            let taken_at_s = fmt_ts(record.taken_at);
            let ingested_at_s = fmt_ts(record.ingested_at);
            let byte_len_i = i64::from(record.byte_len);
            let width_i = i64::from(record.width);
            let height_i = i64::from(record.height);

            let meta_payload = VaultPhotoMetaPayload {
                external_id: record.external_id.clone(),
                filename: record.filename.clone(),
                camera: record.camera.clone(),
                original_width: record.original_width,
                original_height: record.original_height,
            };

            type ExistingVaultPhotoRow = (
                String,
                String,
                String,
                String,
                i64,
                i64,
                i64,
                String,
                Vec<u8>,
                Vec<u8>,
            );
            let query_existing = |sql: &str, p1: &str, p2: &str| -> StoreResult<Option<ExistingVaultPhotoRow>> {
                tx.query_row(sql, params![p1, p2], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                    ))
                })
                .optional()
                .map_err(Into::into)
            };

            let existing = query_existing(
                "SELECT id, external_id_index, taken_at, mime_type, byte_len, width, height, trust,
                        meta_enc, thumb_enc
                 FROM vault_photos WHERE source = ?1 AND external_id_index = ?2",
                &record.source,
                &ext_idx,
            )?;
            let existing = match existing {
                Some(row) => Some(row),
                None => query_existing(
                    "SELECT id, external_id_index, taken_at, mime_type, byte_len, width, height, trust,
                            meta_enc, thumb_enc
                     FROM vault_photos WHERE id = ?1 AND source = ?2",
                    &record.id.to_string(),
                    &record.source,
                )?,
            };

            let existing_id = if let Some((
                ex_id,
                ex_ext_idx,
                ex_taken_at,
                ex_mime,
                ex_byte_len,
                ex_width,
                ex_height,
                ex_trust,
                ex_meta_enc,
                ex_thumb_enc,
            )) = existing
            {
                let ex_meta_aad = vault_photo_meta_aad(
                    &ex_id,
                    &record.source,
                    &ex_ext_idx,
                    &ex_taken_at,
                    &ex_mime,
                    ex_byte_len,
                    ex_width,
                    ex_height,
                    &ex_trust,
                );
                let ex_meta_plain = cipher.decrypt_bytes(&ex_meta_aad, &ex_meta_enc)?;
                let ex_meta: VaultPhotoMetaPayload = serde_json::from_slice(&ex_meta_plain)?;

                let ex_thumb_aad = vault_photo_thumb_aad(
                    &ex_id,
                    &record.source,
                    &ex_ext_idx,
                    &ex_mime,
                    ex_byte_len,
                    ex_width,
                    ex_height,
                    &ex_trust,
                );
                let ex_thumb_plain = cipher.decrypt_bytes(&ex_thumb_aad, &ex_thumb_enc)?;

                // If nothing changed on re-import, skip the write so `ingested_at` remains intact
                // (prevents `forget_since` from erasing older thumbnails that were re-picked).
                if ex_meta == meta_payload
                    && ex_thumb_plain.as_slice() == thumb_bytes.as_slice()
                    && ex_ext_idx == ext_idx
                    && ex_taken_at == taken_at_s
                    && ex_mime == record.mime_type
                    && ex_byte_len == byte_len_i
                    && ex_width == width_i
                    && ex_height == height_i
                    && ex_trust == trust_s
                {
                    return Ok(());
                }
                Some(ex_id)
            } else {
                None
            };

            let row_id = existing_id
                .clone()
                .unwrap_or_else(|| record.id.to_string());

            let meta_json = Zeroizing::new(serde_json::to_vec(&meta_payload)?);
            let meta_aad = vault_photo_meta_aad(
                &row_id,
                &record.source,
                &ext_idx,
                &taken_at_s,
                &record.mime_type,
                byte_len_i,
                width_i,
                height_i,
                trust_s,
            );
            let meta_enc = cipher.encrypt_bytes(&meta_aad, &meta_json)?;

            let thumb_aad = vault_photo_thumb_aad(
                &row_id,
                &record.source,
                &ext_idx,
                &record.mime_type,
                byte_len_i,
                width_i,
                height_i,
                trust_s,
            );
            let thumb_enc = cipher.encrypt_bytes(&thumb_aad, &thumb_bytes)?;

            if existing_id.is_some() {
                tx.execute(
                    "UPDATE vault_photos
                     SET external_id_index = ?1,
                         taken_at = ?2,
                         ingested_at = ?3,
                         mime_type = ?4,
                         byte_len = ?5,
                         width = ?6,
                         height = ?7,
                         trust = ?8,
                         meta_enc = ?9,
                         thumb_enc = ?10
                     WHERE id = ?11",
                    params![
                        ext_idx,
                        taken_at_s,
                        ingested_at_s,
                        record.mime_type,
                        byte_len_i,
                        width_i,
                        height_i,
                        trust_s,
                        meta_enc,
                        thumb_enc,
                        row_id,
                    ],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO vault_photos
                        (id, source, external_id_index, taken_at, ingested_at, mime_type,
                         byte_len, width, height, trust, meta_enc, thumb_enc)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                    params![
                        row_id,
                        record.source,
                        ext_idx,
                        taken_at_s,
                        ingested_at_s,
                        record.mime_type,
                        byte_len_i,
                        width_i,
                        height_i,
                        trust_s,
                        meta_enc,
                        thumb_enc,
                    ],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn list_vault_photos(&self, filter: &VaultPhotoFilter) -> StoreResult<Vec<VaultPhotoRecord>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, source, external_id_index, taken_at, ingested_at, mime_type,
                        byte_len, width, height, trust, meta_enc
                 FROM vault_photos WHERE 1 = 1",
            );
            let mut p: Vec<Value> = Vec::new();
            if let Some(source) = &filter.source {
                sql.push_str(" AND source = ?");
                p.push(Value::Text(source.clone()));
            }
            sql.push_str(" ORDER BY taken_at DESC, id DESC");
            if let Some(limit) = filter.limit {
                if limit == 0 {
                    return Ok(Vec::new());
                }
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_vault_photo_meta_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn get_vault_photo_blob(&self, id: Uuid) -> StoreResult<Option<VaultPhotoBlob>> {
        let id_str = id.to_string();
        self.with_reader(move |conn, cipher| {
            let row: Option<(String, String, String, String, i64, i64, i64, String, Vec<u8>)> =
                conn.query_row(
                    "SELECT id, source, external_id_index, mime_type, byte_len, width, height, trust, thumb_enc
                     FROM vault_photos WHERE id = ?1",
                    params![&id_str],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                            r.get(8)?,
                        ))
                    },
                )
                .optional()?;
            let Some((
                row_id,
                source,
                external_id_index,
                mime_type,
                byte_len_i,
                width_i,
                height_i,
                trust_s,
                thumb_enc,
            )) = row
            else {
                return Ok(None);
            };
            let aad = vault_photo_thumb_aad(
                &row_id,
                &source,
                &external_id_index,
                &mime_type,
                byte_len_i,
                width_i,
                height_i,
                &trust_s,
            );
            let bytes = cipher.decrypt_bytes(&aad, &thumb_enc)?;
            if usize::try_from(byte_len_i).ok() != Some(bytes.len()) {
                return Err(StoreError::Crypto(
                    "vault photo decrypted byte length mismatch".to_owned(),
                ));
            }
            let width = u32::try_from(width_i)
                .map_err(|_| StoreError::InvalidData("invalid vault_photos.width".to_owned()))?;
            let height = u32::try_from(height_i)
                .map_err(|_| StoreError::InvalidData("invalid vault_photos.height".to_owned()))?;
            Ok(Some(VaultPhotoBlob {
                mime_type,
                bytes,
                width,
                height,
            }))
        })
        .await
    }

    async fn delete_vault_photos_by_source(&self, source: &str) -> StoreResult<u64> {
        let source = source.to_owned();
        self.with_writer(move |conn, _| {
            let deleted = conn.execute(
                "DELETE FROM vault_photos WHERE source = ?1",
                params![source],
            )?;
            Ok(deleted as u64)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, Utc};

    use super::*;
    use crate::crypto::StoreKey;
    use crate::hardening::ForgetStore;

    fn sample_jpeg_bytes(marker: &[u8]) -> Vec<u8> {
        // Minimal valid JPEG SOI + SOF0 (640x480) + unique payload bytes for disk-scan testing.
        let mut out = vec![
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08, 0x01, 0xE0, 0x02, 0x80, 0x03, 0x01, 0x11,
            0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01,
        ];
        out.extend_from_slice(marker);
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    fn sample_record(
        source: &str,
        ext_id: &str,
        filename: &str,
        taken_at: chrono::DateTime<Utc>,
        ingested_at: chrono::DateTime<Utc>,
        thumb_len: usize,
    ) -> VaultPhotoRecord {
        VaultPhotoRecord {
            id: Uuid::new_v4(),
            source: source.to_owned(),
            external_id: ext_id.to_owned(),
            filename: filename.to_owned(),
            taken_at,
            ingested_at,
            mime_type: "image/jpeg".to_owned(),
            byte_len: u32::try_from(thumb_len).expect("len"),
            width: 640,
            height: 480,
            camera: Some("Google Pixel 9 Pro".to_owned()),
            original_width: Some(4032),
            original_height: Some(3024),
            trust: TrustTaint::UntrustedExternal,
        }
    }

    /// Issue #114 (`ADR-067`): round-trip encryption, WAL-checkpointed on-disk zero-plaintext scan
    /// (filename, external_id, camera, and raw JPEG payload bytes must NEVER appear in `.db`), and
    /// cross-row / metadata-column AAD tamper rejection (`StoreError::Crypto`).
    #[tokio::test]
    async fn vault_photo_round_trip_disk_scan_and_aad_tamper_rejection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("vault_photos.db");
        let store = SqliteStore::open(&db_path, StoreKey::from_bytes([0x42; 32])).expect("open");

        let now = Utc::now();
        let sentinel_name = "SECRET_FAMILY_VACATION_HAWAII_2026.jpg";
        let sentinel_ext = "EXTERNAL_MEDIA_ITEM_SECRET_987654";
        let sentinel_camera = "LEICA_SECRET_SERIAL_555";
        let sentinel_jpeg = b"UNIQUE_RAW_JPEG_PIXEL_BYTES_SHOULD_NEVER_BE_PLAINTEXT";
        let thumb_a = sample_jpeg_bytes(sentinel_jpeg);
        let thumb_b = sample_jpeg_bytes(b"SECOND_PHOTO_PAYLOAD_BYTES_1234567890");

        let mut rec_a = sample_record(
            "google:photos:personal",
            sentinel_ext,
            sentinel_name,
            now - Duration::hours(2),
            now,
            thumb_a.len(),
        );
        rec_a.camera = Some(sentinel_camera.to_owned());
        let rec_b = sample_record(
            "google:photos:personal",
            "media-item-b",
            "IMG_B.jpg",
            now - Duration::hours(1),
            now,
            thumb_b.len(),
        );

        store
            .upsert_vault_photo(&rec_a, &thumb_a)
            .await
            .expect("upsert A");
        store
            .upsert_vault_photo(&rec_b, &thumb_b)
            .await
            .expect("upsert B");

        // Round-trip list (newest taken_at first: B then A).
        let listed = store
            .list_vault_photos(&VaultPhotoFilter::default())
            .await
            .expect("list");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, rec_b.id);
        assert_eq!(listed[1].id, rec_a.id);
        assert_eq!(listed[1].filename, sentinel_name);
        assert_eq!(listed[1].external_id, sentinel_ext);
        assert_eq!(listed[1].camera.as_deref(), Some(sentinel_camera));
        assert_eq!(listed[1].trust, TrustTaint::UntrustedExternal);

        // Round-trip blob fetch.
        let blob_a = store
            .get_vault_photo_blob(rec_a.id)
            .await
            .expect("blob")
            .expect("some");
        assert_eq!(blob_a.mime_type, "image/jpeg");
        assert_eq!(blob_a.bytes.as_slice(), thumb_a.as_slice());
        assert_eq!((blob_a.width, blob_a.height), (640, 480));

        // Checkpoint WAL and scan the raw `.db` file on disk for zero plaintext leakage.
        store
            .with_writer(|conn, _| {
                conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
                Ok(())
            })
            .await
            .expect("checkpoint");
        let raw_db = std::fs::read(&db_path).expect("read raw db");
        for forbidden in [
            sentinel_name.as_bytes(),
            sentinel_ext.as_bytes(),
            sentinel_camera.as_bytes(),
            sentinel_jpeg.as_slice(),
        ] {
            assert!(
                !raw_db.windows(forbidden.len()).any(|w| w == forbidden),
                "plaintext leaked into SQLite file on disk!"
            );
        }

        // Tamper 1: swap `thumb_enc` from row B onto row A -> must fail with `StoreError::Crypto`.
        let id_a = rec_a.id.to_string();
        let id_b = rec_b.id.to_string();
        let id_a_c = id_a.clone();
        let id_b_c = id_b.clone();
        let orig_thumb_a: Vec<u8> = store
            .with_writer(move |conn, _| {
                let orig: Vec<u8> = conn.query_row(
                    "SELECT thumb_enc FROM vault_photos WHERE id = ?1",
                    [&id_a_c],
                    |r| r.get(0),
                )?;
                let thumb_b_enc: Vec<u8> = conn.query_row(
                    "SELECT thumb_enc FROM vault_photos WHERE id = ?1",
                    [&id_b_c],
                    |r| r.get(0),
                )?;
                conn.execute(
                    "UPDATE vault_photos SET thumb_enc = ?1 WHERE id = ?2",
                    params![thumb_b_enc, &id_a_c],
                )?;
                Ok(orig)
            })
            .await
            .expect("swap thumb_enc");
        let err = store
            .get_vault_photo_blob(rec_a.id)
            .await
            .expect_err("swapped thumb_enc must fail AAD");
        assert!(matches!(err, StoreError::Crypto(_)), "unexpected err: {err}");

        // Restore `thumb_enc`, then tamper `mime_type` column -> both meta_enc and thumb_enc must fail.
        let id_a_c = id_a.clone();
        store
            .with_writer(move |conn, _| {
                conn.execute(
                    "UPDATE vault_photos SET thumb_enc = ?1, mime_type = 'image/png' WHERE id = ?2",
                    params![orig_thumb_a, &id_a_c],
                )?;
                Ok(())
            })
            .await
            .expect("tamper mime_type");
        let blob_err = store
            .get_vault_photo_blob(rec_a.id)
            .await
            .expect_err("tampered mime_type must fail thumb AAD");
        assert!(matches!(blob_err, StoreError::Crypto(_)), "{blob_err}");
        let list_err = store
            .list_vault_photos(&VaultPhotoFilter::default())
            .await
            .expect_err("tampered mime_type must fail meta AAD");
        assert!(matches!(list_err, StoreError::Crypto(_)), "{list_err}");

        // Restore `mime_type`, tamper `byte_len` -> both must fail.
        let id_a_c = id_a.clone();
        let tampered_len = i64::from(rec_a.byte_len) + 1;
        store
            .with_writer(move |conn, _| {
                conn.execute(
                    "UPDATE vault_photos SET mime_type = 'image/jpeg', byte_len = ?1 WHERE id = ?2",
                    params![tampered_len, &id_a_c],
                )?;
                Ok(())
            })
            .await
            .expect("tamper byte_len");
        assert!(matches!(
            store.get_vault_photo_blob(rec_a.id).await,
            Err(StoreError::Crypto(_))
        ));
        assert!(matches!(
            store.list_vault_photos(&VaultPhotoFilter::default()).await,
            Err(StoreError::Crypto(_))
        ));

        // Restore `byte_len`, tamper `width` -> both `get_vault_photo_blob` and `list_vault_photos`
        // must fail with `StoreError::Crypto` (`SF-2`: width/height bound into both AADs).
        let id_a_c = id_a.clone();
        let orig_len = i64::from(rec_a.byte_len);
        store
            .with_writer(move |conn, _| {
                conn.execute(
                    "UPDATE vault_photos SET byte_len = ?1, width = 4096 WHERE id = ?2",
                    params![orig_len, &id_a_c],
                )?;
                Ok(())
            })
            .await
            .expect("tamper width");
        assert!(matches!(
            store.get_vault_photo_blob(rec_a.id).await,
            Err(StoreError::Crypto(_))
        ));
        assert!(matches!(
            store.list_vault_photos(&VaultPhotoFilter::default()).await,
            Err(StoreError::Crypto(_))
        ));

        // Restore `width`, swap `meta_enc` from row B onto row A -> `list_vault_photos` must fail.
        let orig_width = i64::from(rec_a.width);
        store
            .with_writer(move |conn, _| {
                let meta_b_enc: Vec<u8> = conn.query_row(
                    "SELECT meta_enc FROM vault_photos WHERE id = ?1",
                    [&id_b],
                    |r| r.get(0),
                )?;
                conn.execute(
                    "UPDATE vault_photos SET width = ?1, meta_enc = ?2 WHERE id = ?3",
                    params![orig_width, meta_b_enc, &id_a],
                )?;
                Ok(())
            })
            .await
            .expect("swap meta_enc");
        assert!(matches!(
            store.list_vault_photos(&VaultPhotoFilter::default()).await,
            Err(StoreError::Crypto(_))
        ));
    }

    /// Issue #114 (`SF-1`): re-upserting an unchanged `vault_photos` row with a newer `ingested_at`
    /// is a no-op that preserves the original `ingested_at`, so `forget_since` never wipes an older
    /// thumbnail that was re-picked.
    #[tokio::test]
    async fn unchanged_vault_photo_reupsert_preserves_ingested_at_across_forget_since() {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([0x66; 32])).expect("open");
        let now = Utc::now();
        let old_ingested = now - Duration::hours(6);
        let thumb = sample_jpeg_bytes(b"UNCHANGED_PAYLOAD");
        let first = sample_record(
            "google:photos:personal",
            "same-ext-id",
            "IMG_OLD.jpg",
            now - Duration::days(20),
            old_ingested,
            thumb.len(),
        );
        store.upsert_vault_photo(&first, &thumb).await.expect("first upsert");

        // Re-upsert identical metadata + bytes with a fresh `ingested_at = now`.
        let mut second = first.clone();
        second.ingested_at = now;
        store.upsert_vault_photo(&second, &thumb).await.expect("second upsert");

        let listed = store
            .list_vault_photos(&VaultPhotoFilter::default())
            .await
            .expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(
            listed[0].ingested_at.timestamp(),
            old_ingested.timestamp(),
            "unchanged re-upsert must preserve original ingested_at"
        );

        // `forget_since` over the last 15 minutes must NOT erase the older thumbnail.
        let counts = store
            .forget_since(now - Duration::minutes(15))
            .await
            .expect("forget");
        assert_eq!(counts.vault_photos, 0);
        assert!(store.get_vault_photo_blob(first.id).await.expect("get").is_some());
    }

    /// Issue #114 (`ADR-067`): `forget_since` erases `vault_photos` ingested in the window without
    /// touching earlier imports, and `delete_vault_photos_by_source` erases only the target source.
    #[tokio::test]
    async fn vault_photos_respect_forget_since_and_delete_by_source() {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([0x55; 32])).expect("open");
        let now = Utc::now();
        let thumb = sample_jpeg_bytes(b"PAYLOAD");

        let old = sample_record(
            "google:photos:personal",
            "old-1",
            "old.jpg",
            now - Duration::days(30),
            now - Duration::hours(3),
            thumb.len(),
        );
        let recent = sample_record(
            "google:photos:personal",
            "recent-1",
            "recent.jpg",
            now - Duration::days(10),
            now - Duration::minutes(5),
            thumb.len(),
        );
        let work = sample_record(
            "google:photos:work",
            "work-1",
            "work.jpg",
            now - Duration::days(2),
            now - Duration::hours(4),
            thumb.len(),
        );

        for rec in [&old, &recent, &work] {
            store.upsert_vault_photo(rec, &thumb).await.expect("upsert");
        }

        // Forget last 15 minutes: erases `recent`, keeps `old` and `work`.
        let counts = store
            .forget_since(now - Duration::minutes(15))
            .await
            .expect("forget");
        assert_eq!(counts.vault_photos, 1);
        assert!(store.get_vault_photo_blob(recent.id).await.expect("get").is_none());
        assert!(store.get_vault_photo_blob(old.id).await.expect("get").is_some());
        assert!(store.get_vault_photo_blob(work.id).await.expect("get").is_some());

        // Delete by source erases only `google:photos:personal` (`old`), keeping `work`.
        let deleted = store
            .delete_vault_photos_by_source("google:photos:personal")
            .await
            .expect("delete source");
        assert_eq!(deleted, 1);
        assert!(store.get_vault_photo_blob(old.id).await.expect("get").is_none());
        assert!(store.get_vault_photo_blob(work.id).await.expect("get").is_some());
    }
}
