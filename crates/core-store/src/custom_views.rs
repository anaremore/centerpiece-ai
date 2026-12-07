//! Issue #83 (ADR-051): user-saved `surface.v1` dashboards ("custom views"), AEAD-encrypted and
//! row-bound, with an append-only revision history.
//!
//! Only ids, revision numbers and timestamps are plaintext (`MIGRATION_V16`). A spec is validated
//! before it is sealed and again after it is opened, so a row that was changed behind the store's
//! back is refused (`StoreError::Crypto` for a wrong key, a tampered blob or a blob moved to
//! another row; `StoreError::InvalidData` for a blob that opens but is not a valid spec).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_types::SurfaceSpec;
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::sqlite::{fmt_ts, parse_ts, parse_uuid, SqliteStore};

/// Most saved views. Creating another is refused until one is deleted.
pub const MAX_CUSTOM_VIEWS: usize = 64;
/// Most revisions kept per view; older ones are pruned on each change.
pub const MAX_CUSTOM_VIEW_REVISIONS: usize = 32;

/// A saved view at its current revision. `Debug` redacts the spec's titles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomView {
    pub id: Uuid,
    pub spec: SurfaceSpec,
    /// The current revision, `>= 1`.
    pub rev: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One kept revision of a view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomViewRevision {
    pub view_id: Uuid,
    pub rev: u32,
    pub spec: SurfaceSpec,
    pub created_at: DateTime<Utc>,
}

#[async_trait]
pub trait CustomViewStore: Send + Sync {
    /// Validates and stores a new view at revision 1. Fails with [`StoreError::InvalidData`] for
    /// an invalid spec and [`StoreError::LimitReached`] beyond [`MAX_CUSTOM_VIEWS`].
    async fn create_custom_view(
        &self,
        spec: &SurfaceSpec,
        at: DateTime<Utc>,
    ) -> StoreResult<CustomView>;
    async fn get_custom_view(&self, id: Uuid) -> StoreResult<Option<CustomView>>;
    /// Most recently changed first.
    async fn list_custom_views(&self) -> StoreResult<Vec<CustomView>>;
    /// Stores `spec` as the next revision. `Ok(None)` if the view does not exist.
    async fn update_custom_view(
        &self,
        id: Uuid,
        spec: &SurfaceSpec,
        at: DateTime<Utc>,
    ) -> StoreResult<Option<CustomView>>;
    /// Deletes the view and its whole history.
    async fn delete_custom_view(&self, id: Uuid) -> StoreResult<bool>;
    /// Kept revisions, newest first.
    async fn list_custom_view_revisions(&self, id: Uuid) -> StoreResult<Vec<CustomViewRevision>>;
    /// Makes revision `rev`'s spec current again, as a new revision (history is append-only).
    /// `Ok(None)` if the view or that revision does not exist.
    async fn restore_custom_view_revision(
        &self,
        id: Uuid,
        rev: u32,
        at: DateTime<Utc>,
    ) -> StoreResult<Option<CustomView>>;
}

/// AAD of a view's current spec: bound to the row and to the revision it claims to be.
pub(crate) fn view_spec_aad(id: &str, rev: u32) -> String {
    format!("custom_views:spec:{id}:{rev}")
}

/// AAD of one revision's spec.
pub(crate) fn revision_spec_aad(id: &str, rev: u32) -> String {
    format!("custom_view_revisions:spec:{id}:{rev}")
}

fn invalid_spec(err: impl std::fmt::Display) -> StoreError {
    StoreError::InvalidData(format!("custom view spec refused: {err}"))
}

fn seal_spec(cipher: &VaultCipher, aad: &str, spec: &SurfaceSpec) -> StoreResult<Vec<u8>> {
    let json = Zeroizing::new(spec.to_json_vec().map_err(invalid_spec)?);
    cipher.encrypt_bytes(aad, &json)
}

fn open_spec(cipher: &VaultCipher, aad: &str, blob: &[u8]) -> StoreResult<SurfaceSpec> {
    let json = cipher.decrypt_bytes(aad, blob)?;
    SurfaceSpec::from_slice(&json).map_err(invalid_spec)
}

fn rev_from_sql(rev: i64) -> StoreResult<u32> {
    u32::try_from(rev)
        .ok()
        .filter(|r| *r >= 1)
        .ok_or_else(|| StoreError::InvalidData(format!("invalid custom view revision {rev}")))
}

fn read_view_tx(
    conn: &rusqlite::Connection,
    cipher: &VaultCipher,
    id: &str,
) -> StoreResult<Option<CustomView>> {
    let row: Option<(Vec<u8>, i64, String, String)> = conn
        .query_row(
            "SELECT spec_enc, current_rev, created_at, updated_at FROM custom_views WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    row.map(|(spec_enc, rev, created_at, updated_at)| {
        let rev = rev_from_sql(rev)?;
        Ok(CustomView {
            id: parse_uuid(id)?,
            spec: open_spec(cipher, &view_spec_aad(id, rev), &spec_enc)?,
            rev,
            created_at: parse_ts(&created_at)?,
            updated_at: parse_ts(&updated_at)?,
        })
    })
    .transpose()
}

/// Appends `spec` as the next revision of existing view `id`, makes it current and prunes the
/// history to [`MAX_CUSTOM_VIEW_REVISIONS`]. Returns the new revision number.
fn append_revision_tx(
    tx: &Transaction<'_>,
    cipher: &VaultCipher,
    id: &str,
    spec: &SurfaceSpec,
    at: DateTime<Utc>,
) -> StoreResult<u32> {
    let latest: i64 = tx.query_row(
        "SELECT max(v.current_rev, coalesce((SELECT max(rev) FROM custom_view_revisions WHERE view_id = v.id), 0))
         FROM custom_views v WHERE v.id = ?1",
        params![id],
        |r| r.get(0),
    )?;
    let rev = rev_from_sql(latest.saturating_add(1))?;
    let at = fmt_ts(at);
    tx.execute(
        "INSERT INTO custom_view_revisions (view_id, rev, spec_enc, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![id, rev, seal_spec(cipher, &revision_spec_aad(id, rev), spec)?, &at],
    )?;
    tx.execute(
        "UPDATE custom_views SET spec_enc = ?1, current_rev = ?2, updated_at = ?3 WHERE id = ?4",
        params![
            seal_spec(cipher, &view_spec_aad(id, rev), spec)?,
            rev,
            &at,
            id
        ],
    )?;
    tx.execute(
        "DELETE FROM custom_view_revisions WHERE view_id = ?1 AND rev NOT IN (
            SELECT rev FROM custom_view_revisions WHERE view_id = ?1 ORDER BY rev DESC LIMIT ?2)",
        params![
            id,
            i64::try_from(MAX_CUSTOM_VIEW_REVISIONS).unwrap_or(i64::MAX)
        ],
    )?;
    Ok(rev)
}

/// `forget_since` for custom views, inside the caller's transaction. Returns
/// `(views deleted, revisions deleted)`.
///
/// Views created since go with their whole history. Revisions created since are deleted from
/// older views, and an older view whose current revision was one of them goes back to its newest
/// remaining revision, so a spec changed inside the window is not left behind in the current
/// copy. An older view with no readable revision left is deleted (fail toward forgetting).
pub(crate) fn forget_custom_views_tx(
    tx: &Transaction<'_>,
    cipher: &VaultCipher,
    since: &str,
) -> StoreResult<(u64, u64)> {
    let mut revisions = tx.execute(
        "DELETE FROM custom_view_revisions
         WHERE view_id IN (SELECT id FROM custom_views WHERE created_at >= ?1)",
        params![since],
    )? as u64;
    let mut views = tx.execute(
        "DELETE FROM custom_views WHERE created_at >= ?1",
        params![since],
    )? as u64;
    revisions += tx.execute(
        "DELETE FROM custom_view_revisions WHERE created_at >= ?1",
        params![since],
    )? as u64;

    let stale: Vec<(String, Option<i64>)> = {
        let mut stmt = tx.prepare(
            "SELECT v.id, (SELECT max(r.rev) FROM custom_view_revisions r WHERE r.view_id = v.id)
             FROM custom_views v
             WHERE NOT EXISTS (
                SELECT 1 FROM custom_view_revisions r WHERE r.view_id = v.id AND r.rev = v.current_rev)",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<Result<_, _>>()?
    };
    for (id, latest) in stale {
        let restored = latest.map(rev_from_sql).transpose().ok().flatten().and_then(|rev| {
            let (blob, created_at): (Vec<u8>, String) = tx
                .query_row(
                    "SELECT spec_enc, created_at FROM custom_view_revisions WHERE view_id = ?1 AND rev = ?2",
                    params![&id, rev],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .ok()?;
            let spec = open_spec(cipher, &revision_spec_aad(&id, rev), &blob).ok()?;
            Some((rev, spec, created_at))
        });
        match restored {
            Some((rev, spec, created_at)) => {
                tx.execute(
                    "UPDATE custom_views SET spec_enc = ?1, current_rev = ?2, updated_at = ?3 WHERE id = ?4",
                    params![seal_spec(cipher, &view_spec_aad(&id, rev), &spec)?, rev, created_at, &id],
                )?;
            }
            None => {
                revisions += tx.execute(
                    "DELETE FROM custom_view_revisions WHERE view_id = ?1",
                    params![&id],
                )? as u64;
                views += tx.execute("DELETE FROM custom_views WHERE id = ?1", params![&id])? as u64;
            }
        }
    }
    Ok((views, revisions))
}

#[async_trait]
impl CustomViewStore for SqliteStore {
    async fn create_custom_view(
        &self,
        spec: &SurfaceSpec,
        at: DateTime<Utc>,
    ) -> StoreResult<CustomView> {
        spec.validate().map_err(invalid_spec)?;
        let spec = spec.clone();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let count: i64 = tx.query_row("SELECT count(*) FROM custom_views", [], |r| r.get(0))?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_CUSTOM_VIEWS {
                return Err(StoreError::LimitReached(format!(
                    "at most {MAX_CUSTOM_VIEWS} custom views can be saved; delete one first"
                )));
            }
            let id = Uuid::new_v4();
            let id_str = id.to_string();
            let ts = fmt_ts(at);
            tx.execute(
                "INSERT INTO custom_views (id, spec_enc, current_rev, created_at, updated_at)
                 VALUES (?1, ?2, 1, ?3, ?3)",
                params![
                    &id_str,
                    seal_spec(cipher, &view_spec_aad(&id_str, 1), &spec)?,
                    &ts
                ],
            )?;
            tx.execute(
                "INSERT INTO custom_view_revisions (view_id, rev, spec_enc, created_at)
                 VALUES (?1, 1, ?2, ?3)",
                params![
                    &id_str,
                    seal_spec(cipher, &revision_spec_aad(&id_str, 1), &spec)?,
                    &ts
                ],
            )?;
            tx.commit()?;
            Ok(CustomView {
                id,
                spec,
                rev: 1,
                created_at: parse_ts(&ts)?,
                updated_at: parse_ts(&ts)?,
            })
        })
        .await
    }

    async fn get_custom_view(&self, id: Uuid) -> StoreResult<Option<CustomView>> {
        self.with_reader(move |conn, cipher| read_view_tx(conn, cipher, &id.to_string()))
            .await
    }

    async fn list_custom_views(&self) -> StoreResult<Vec<CustomView>> {
        self.with_reader(|conn, cipher| {
            let ids: Vec<String> = {
                let mut stmt =
                    conn.prepare("SELECT id FROM custom_views ORDER BY updated_at DESC, id ASC")?;
                let rows = stmt.query_map([], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            };
            let mut out = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(view) = read_view_tx(conn, cipher, &id)? {
                    out.push(view);
                }
            }
            Ok(out)
        })
        .await
    }

    async fn update_custom_view(
        &self,
        id: Uuid,
        spec: &SurfaceSpec,
        at: DateTime<Utc>,
    ) -> StoreResult<Option<CustomView>> {
        spec.validate().map_err(invalid_spec)?;
        let spec = spec.clone();
        self.with_writer(move |conn, cipher| {
            let id = id.to_string();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if read_view_tx(&tx, cipher, &id)?.is_none() {
                return Ok(None);
            }
            append_revision_tx(&tx, cipher, &id, &spec, at)?;
            let view = read_view_tx(&tx, cipher, &id)?;
            tx.commit()?;
            Ok(view)
        })
        .await
    }

    async fn delete_custom_view(&self, id: Uuid) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let id = id.to_string();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM custom_view_revisions WHERE view_id = ?1",
                params![&id],
            )?;
            let changed = tx.execute("DELETE FROM custom_views WHERE id = ?1", params![&id])?;
            tx.commit()?;
            Ok(changed == 1)
        })
        .await
    }

    async fn list_custom_view_revisions(&self, id: Uuid) -> StoreResult<Vec<CustomViewRevision>> {
        self.with_reader(move |conn, cipher| {
            let id_str = id.to_string();
            let mut stmt = conn.prepare(
                "SELECT rev, spec_enc, created_at FROM custom_view_revisions
                 WHERE view_id = ?1 ORDER BY rev DESC",
            )?;
            let rows = stmt.query_map(params![&id_str], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (rev, blob, created_at) = row?;
                let rev = rev_from_sql(rev)?;
                out.push(CustomViewRevision {
                    view_id: id,
                    rev,
                    spec: open_spec(cipher, &revision_spec_aad(&id_str, rev), &blob)?,
                    created_at: parse_ts(&created_at)?,
                });
            }
            Ok(out)
        })
        .await
    }

    async fn restore_custom_view_revision(
        &self,
        id: Uuid,
        rev: u32,
        at: DateTime<Utc>,
    ) -> StoreResult<Option<CustomView>> {
        self.with_writer(move |conn, cipher| {
            let id = id.to_string();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if read_view_tx(&tx, cipher, &id)?.is_none() {
                return Ok(None);
            }
            let blob: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT spec_enc FROM custom_view_revisions WHERE view_id = ?1 AND rev = ?2",
                    params![&id, rev],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(blob) = blob else {
                return Ok(None);
            };
            let spec = open_spec(cipher, &revision_spec_aad(&id, rev), &blob)?;
            append_revision_tx(&tx, cipher, &id, &spec, at)?;
            let view = read_view_tx(&tx, cipher, &id)?;
            tx.commit()?;
            Ok(view)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::StoreKey;

    /// A blob that authenticates (written with the key, e.g. by an older or buggy build) but
    /// holds a spec this build refuses is never handed out: unknown fields, a wrong version and
    /// broken caps all fail closed as `InvalidData`.
    #[test]
    fn authentic_but_invalid_specs_fail_closed() {
        let cipher = VaultCipher::new(StoreKey::generate());
        let aad = view_spec_aad("id", 1);
        let good = r#"{"title":"T","widgets":[{"type":"bar_chart","id":"b","title":"B","query":{"source":"tasks","range":{"last_days":7},"group_by":"day","aggregate":"count"}}]}"#;
        let blob = cipher.encrypt_bytes(&aad, good.as_bytes()).expect("seal");
        assert!(open_spec(&cipher, &aad, &blob).is_ok());
        for bad in [
            good.replace(r#""title":"T","#, r#""title":"T","sql":"x","#),
            good.replace(r#""title":"T","#, r#""schema":"surface.v9","title":"T","#),
            good.replace(r#""aggregate":"count""#, r#""aggregate":"sum""#),
            good.replace(r#""last_days":7"#, r#""last_days":100000"#),
            "not json".to_owned(),
        ] {
            let blob = cipher.encrypt_bytes(&aad, bad.as_bytes()).expect("seal");
            assert!(
                matches!(
                    open_spec(&cipher, &aad, &blob),
                    Err(StoreError::InvalidData(_))
                ),
                "{bad}"
            );
        }
    }
}
