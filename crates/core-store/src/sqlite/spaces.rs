use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::Utc;
use core_types::{
    validate_pinned_source_slug, ChatThread, CreateSpace, DomainTag, Space, UpdateSpace, MAX_SPACES,
};
use rusqlite::{params, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::traits::SpaceStore;

use super::threads::select_thread;
use super::{fmt_ts, parse_domain, parse_ts, parse_uuid, SqliteStore};

/// Maximum number of distinct pinnable source slugs returned by [`SpaceStore::list_pinnable_sources`].
const MAX_PINNABLE_SOURCES: usize = 64;

/// Encrypted JSON body stored in `spaces.payload_enc`.
#[derive(Serialize, Deserialize)]
struct SpacePayload {
    name: String,
    brief: String,
    pinned_sources: Vec<String>,
}

/// Row-bound AEAD associated data for `spaces.payload_enc` (`ADR-072`).
///
/// Binds `id`, `domain`, and `local_only_floor` (`0` or `1`) so tampering with `domain` or
/// flipping `local_only_floor` (`1 -> 0`) directly in SQLite fails closed on decryption.
fn space_payload_aad(id: &str, domain: DomainTag, local_only_floor: bool) -> String {
    format!(
        "spaces:v1:{id}:{}:{}",
        domain.as_str(),
        u8::from(local_only_floor)
    )
}

fn read_space_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<Space> {
    let id_str: String = row.get(0)?;
    let domain_str: String = row.get(1)?;
    let local_only_int: i64 = row.get(2)?;
    let payload_enc: Vec<u8> = row.get(3)?;
    let created_at_str: String = row.get(4)?;
    let updated_at_str: String = row.get(5)?;

    let domain = parse_domain(&domain_str)?;
    let local_only_floor = match local_only_int {
        0 => false,
        1 => true,
        other => {
            return Err(StoreError::InvalidData(format!(
                "invalid spaces.local_only_floor value {other}"
            )));
        }
    };
    let aad = space_payload_aad(&id_str, domain, local_only_floor);
    let payload_json = cipher.decrypt_str(&aad, &payload_enc)?;
    let payload: SpacePayload = serde_json::from_str(&payload_json)?;

    Ok(Space {
        id: parse_uuid(&id_str)?,
        name: payload.name,
        brief: payload.brief,
        domain,
        local_only_floor,
        pinned_sources: payload.pinned_sources,
        created_at: parse_ts(&created_at_str)?,
        updated_at: parse_ts(&updated_at_str)?,
    })
}

/// Extracts a zero-PII source prefix (`drop_folder:<slug>` or `local_repo:<slug>`) from a memory
/// `source_ref` without ever returning file names or paths.
fn extract_pinnable_prefix(source_ref: &str) -> Option<String> {
    for kind in ["drop_folder:", "local_repo:"] {
        if let Some(rest) = source_ref.strip_prefix(kind) {
            let slug = rest.split([':', '/', '#']).next()?;
            if !slug.is_empty() {
                let candidate = format!("{kind}{slug}");
                return validate_pinned_source_slug(&candidate).ok();
            }
        }
    }
    None
}

#[async_trait]
impl SpaceStore for SqliteStore {
    async fn list_spaces(&self) -> StoreResult<Vec<Space>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, domain, local_only_floor, payload_enc, created_at, updated_at
                 FROM spaces
                 ORDER BY updated_at DESC, id DESC",
            )?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_space_row(row, cipher)?);
            }
            out.sort_by(|a, b| {
                a.name
                    .to_lowercase()
                    .cmp(&b.name.to_lowercase())
                    .then_with(|| a.id.cmp(&b.id))
            });
            Ok(out)
        })
        .await
    }

    async fn get_space(&self, id: Uuid) -> StoreResult<Option<Space>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, domain, local_only_floor, payload_enc, created_at, updated_at
                 FROM spaces
                 WHERE id = ?1",
            )?;
            let mut rows = stmt.query(params![id.to_string()])?;
            match rows.next()? {
                Some(row) => Ok(Some(read_space_row(row, cipher)?)),
                None => Ok(None),
            }
        })
        .await
    }

    async fn create_space(&self, input: &CreateSpace) -> StoreResult<Space> {
        let validated = input
            .validate()
            .map_err(|err| StoreError::InvalidData(err.to_string()))?;
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let count: i64 =
                tx.query_row("SELECT COUNT(*) FROM spaces", [], |row| row.get(0))?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_SPACES {
                return Err(StoreError::LimitReached(format!(
                    "at most {MAX_SPACES} spaces are allowed"
                )));
            }
            let id = Uuid::new_v4();
            let id_str = id.to_string();
            let now = Utc::now();
            let now_str = fmt_ts(now);
            let payload = SpacePayload {
                name: validated.name,
                brief: validated.brief,
                pinned_sources: validated.pinned_sources,
            };
            let payload_json = serde_json::to_string(&payload)?;
            let aad = space_payload_aad(&id_str, validated.domain, validated.local_only_floor);
            let payload_enc = cipher.encrypt_str(&aad, &payload_json)?;

            tx.execute(
                "INSERT INTO spaces
                    (id, domain, local_only_floor, payload_enc, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    id_str,
                    validated.domain.as_str(),
                    i64::from(validated.local_only_floor),
                    payload_enc,
                    &now_str,
                    &now_str,
                ],
            )?;
            tx.commit()?;

            Ok(Space {
                id,
                name: payload.name,
                brief: payload.brief,
                domain: validated.domain,
                local_only_floor: validated.local_only_floor,
                pinned_sources: payload.pinned_sources,
                created_at: now,
                updated_at: now,
            })
        })
        .await
    }

    async fn update_space(&self, id: Uuid, update: &UpdateSpace) -> StoreResult<Option<Space>> {
        let validated = update
            .validate()
            .map_err(|err| StoreError::InvalidData(err.to_string()))?;
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id_str = id.to_string();
            let existing = {
                let mut stmt = tx.prepare(
                    "SELECT id, domain, local_only_floor, payload_enc, created_at, updated_at
                     FROM spaces
                     WHERE id = ?1",
                )?;
                let mut rows = stmt.query(params![&id_str])?;
                match rows.next()? {
                    Some(row) => read_space_row(row, cipher)?,
                    None => return Ok(None),
                }
            };

            let next_name = validated.name.unwrap_or(existing.name);
            let next_brief = validated.brief.unwrap_or(existing.brief);
            let next_domain = validated.domain.unwrap_or(existing.domain);
            let next_floor = validated
                .local_only_floor
                .unwrap_or(existing.local_only_floor);
            let next_sources = validated.pinned_sources.unwrap_or(existing.pinned_sources);
            let updated_at = Utc::now();

            let payload = SpacePayload {
                name: next_name,
                brief: next_brief,
                pinned_sources: next_sources,
            };
            let payload_json = serde_json::to_string(&payload)?;
            let aad = space_payload_aad(&id_str, next_domain, next_floor);
            let payload_enc = cipher.encrypt_str(&aad, &payload_json)?;

            tx.execute(
                "UPDATE spaces
                 SET domain = ?1, local_only_floor = ?2, payload_enc = ?3, updated_at = ?4
                 WHERE id = ?5",
                params![
                    next_domain.as_str(),
                    i64::from(next_floor),
                    payload_enc,
                    fmt_ts(updated_at),
                    &id_str,
                ],
            )?;
            tx.commit()?;

            Ok(Some(Space {
                id,
                name: payload.name,
                brief: payload.brief,
                domain: next_domain,
                local_only_floor: next_floor,
                pinned_sources: payload.pinned_sources,
                created_at: existing.created_at,
                updated_at,
            }))
        })
        .await
    }

    async fn delete_space(&self, id: Uuid) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id_str = id.to_string();
            // Explicitly detach threads inside the transaction so non-destructive detach is
            // guaranteed even if a connection runs without FK cascades (`ADR-072`).
            tx.execute(
                "UPDATE chat_threads SET space_id = NULL WHERE space_id = ?1",
                params![&id_str],
            )?;
            let deleted = tx.execute("DELETE FROM spaces WHERE id = ?1", params![&id_str])?;
            tx.commit()?;
            Ok(deleted > 0)
        })
        .await
    }

    async fn set_thread_space(
        &self,
        thread_id: Uuid,
        space_id: Option<Uuid>,
    ) -> StoreResult<Option<ChatThread>> {
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let space_id_str = match space_id {
                Some(sid) => {
                    let s = sid.to_string();
                    let exists: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM spaces WHERE id = ?1)",
                        params![&s],
                        |row| row.get(0),
                    )?;
                    if !exists {
                        return Err(StoreError::NotFound(format!("space {sid}")));
                    }
                    Some(s)
                }
                None => None,
            };
            let thread_id_str = thread_id.to_string();
            let changed = tx.execute(
                "UPDATE chat_threads SET space_id = ?1 WHERE id = ?2",
                params![space_id_str, &thread_id_str],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            let thread = select_thread(&tx, cipher, &thread_id_str)?;
            tx.commit()?;
            Ok(thread)
        })
        .await
    }

    async fn list_pinnable_sources(&self) -> StoreResult<Vec<String>> {
        self.with_reader(move |conn, _| {
            let mut slugs = BTreeSet::new();
            // 1. Active memory source_refs -> only `<kind>:<slug>` (never file paths).
            {
                let mut stmt = conn.prepare(
                    "SELECT DISTINCT j.value
                     FROM memories m, json_each(m.source_refs_json) j
                     WHERE m.superseded_by IS NULL
                       AND m.archived_at IS NULL
                       AND (substr(j.value, 1, 12) = 'drop_folder:' OR substr(j.value, 1, 11) = 'local_repo:')
                     LIMIT 512",
                )?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                for row in rows {
                    if let Some(prefix) = extract_pinnable_prefix(&row?) {
                        slugs.insert(prefix);
                        if slugs.len() >= MAX_PINNABLE_SOURCES {
                            break;
                        }
                    }
                }
            }
            // 2. Sync cursor slugs (configured/synced pull connectors).
            if slugs.len() < MAX_PINNABLE_SOURCES {
                let mut stmt = conn.prepare(
                    "SELECT source_slug FROM sync_cursors ORDER BY source_slug ASC LIMIT 128",
                )?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                for row in rows {
                    if let Ok(valid) = validate_pinned_source_slug(&row?) {
                        slugs.insert(valid);
                        if slugs.len() >= MAX_PINNABLE_SOURCES {
                            break;
                        }
                    }
                }
            }
            Ok(slugs.into_iter().take(MAX_PINNABLE_SOURCES).collect())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::{MemoryStore, SyncCursor, SyncCursorStore, ThreadStore};
    use crate::StoreKey;
    use core_types::{ChatMessage, ChatRole, MemoryEntry, TrustTaint};

    fn test_store() -> SqliteStore {
        SqliteStore::open_in_memory(StoreKey::generate()).expect("open in-memory store")
    }

    #[tokio::test]
    async fn space_crud_and_aad_tampering_fail_closed() {
        let store = test_store();
        let created = store
            .create_space(&CreateSpace {
                name: "Tax 2026".to_owned(),
                brief: "Filing US taxes; keep strictly local.".to_owned(),
                domain: DomainTag::Finance,
                local_only_floor: true,
                pinned_sources: vec!["drop_folder:tax-2026".to_owned()],
            })
            .await
            .expect("create space");

        let loaded = store
            .get_space(created.id)
            .await
            .expect("get space")
            .expect("exists");
        assert_eq!(loaded, created);

        // Update domain & floor -> re-seals with updated AAD.
        let updated = store
            .update_space(
                created.id,
                &UpdateSpace {
                    name: Some("Tax 2026 Final".to_owned()),
                    brief: Some("Updated brief".to_owned()),
                    domain: Some(DomainTag::Notes),
                    local_only_floor: Some(true),
                    pinned_sources: Some(vec!["drop_folder:tax-2026".to_owned()]),
                },
            )
            .await
            .expect("update")
            .expect("exists");
        assert_eq!(updated.name, "Tax 2026 Final");
        assert_eq!(updated.domain, DomainTag::Notes);
        assert!(updated.local_only_floor);

        // Tier A adversarial test 1: flipping `local_only_floor` (`1 -> 0`) directly in SQLite
        // MUST fail AEAD decryption (`StoreError::Crypto`).
        let id_str = created.id.to_string();
        store
            .with_writer({
                let id_str = id_str.clone();
                move |conn, _| {
                    conn.execute(
                        "UPDATE spaces SET local_only_floor = 0 WHERE id = ?1",
                        params![id_str],
                    )?;
                    Ok(())
                }
            })
            .await
            .expect("raw tamper");

        let err = store
            .get_space(created.id)
            .await
            .expect_err("flipping local_only_floor must fail AEAD auth");
        assert!(
            matches!(err, StoreError::Crypto(_)),
            "expected Crypto error, got {err:?}"
        );

        // Restore floor = 1, then tamper with `domain` (`notes -> public`): MUST also fail AEAD auth.
        store
            .with_writer({
                let id_str = id_str.clone();
                move |conn, _| {
                    conn.execute(
                        "UPDATE spaces SET local_only_floor = 1, domain = 'public' WHERE id = ?1",
                        params![id_str],
                    )?;
                    Ok(())
                }
            })
            .await
            .expect("raw domain tamper");

        let err = store
            .get_space(created.id)
            .await
            .expect_err("rewriting domain must fail AEAD auth");
        assert!(
            matches!(err, StoreError::Crypto(_)),
            "expected Crypto error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn deleting_space_is_non_destructive_and_preserves_pinned_messages() {
        let store = test_store();
        let space = store
            .create_space(&CreateSpace {
                name: "Health Vault".to_owned(),
                brief: "Lab results".to_owned(),
                domain: DomainTag::Health,
                local_only_floor: true,
                pinned_sources: Vec::new(),
            })
            .await
            .expect("create space");

        let now = Utc::now();
        let thread = ChatThread {
            id: Uuid::new_v4(),
            title: "Bloodwork discussion".to_owned(),
            taint_domains: BTreeSet::from([DomainTag::Health]),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: Some(space.id),
        };
        store.create_thread(&thread).await.expect("create thread");

        let msg = ChatMessage {
            id: Uuid::new_v4(),
            thread_id: thread.id,
            role: ChatRole::User,
            content: "What were my LDL numbers?".to_owned(),
            domains: BTreeSet::from([DomainTag::Health]),
            trust: TrustTaint::TrustedUser,
            model_used: None,
            created_at: now,
            cards: Vec::new(),
            pinned_local: true,
        };
        store.append_message(&msg).await.expect("append message");

        // Delete the Space.
        assert!(store.delete_space(space.id).await.expect("delete space"));
        assert!(store.get_space(space.id).await.expect("get").is_none());

        // Thread MUST still exist with `space_id == None`.
        let surviving = store
            .get_thread(thread.id)
            .await
            .expect("get thread")
            .expect("thread must survive space deletion");
        assert_eq!(surviving.space_id, None);
        assert_eq!(surviving.title, "Bloodwork discussion");

        // Messages MUST still exist with `pinned_local == true` and `domains` intact.
        let msgs = store
            .list_messages(thread.id, None)
            .await
            .expect("list messages");
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].pinned_local);
        assert!(msgs[0].domains.contains(&DomainTag::Health));
    }

    #[tokio::test]
    async fn set_thread_space_validates_target_space_and_preserves_updated_at() {
        let store = test_store();
        let space = store
            .create_space(&CreateSpace {
                name: "Work".to_owned(),
                brief: String::new(),
                domain: DomainTag::Notes,
                local_only_floor: false,
                pinned_sources: Vec::new(),
            })
            .await
            .expect("create space");

        let created_at = Utc::now();
        let thread = ChatThread {
            id: Uuid::new_v4(),
            title: "Sprint notes".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at,
            updated_at: created_at,
            archived_at: None,
            space_id: None,
        };
        store.create_thread(&thread).await.expect("create thread");

        // Assigning to a nonexistent Space fails with NotFound.
        let missing = store.set_thread_space(thread.id, Some(Uuid::new_v4())).await;
        assert!(matches!(missing, Err(StoreError::NotFound(_))));

        // Assigning to an existing Space updates space_id without moving updated_at.
        let assigned = store
            .set_thread_space(thread.id, Some(space.id))
            .await
            .expect("assign")
            .expect("thread exists");
        assert_eq!(assigned.space_id, Some(space.id));
        assert_eq!(assigned.updated_at, created_at);

        // Clearing back to None works.
        let cleared = store
            .set_thread_space(thread.id, None)
            .await
            .expect("clear")
            .expect("thread exists");
        assert_eq!(cleared.space_id, None);
    }

    #[tokio::test]
    async fn list_pinnable_sources_strips_file_paths() {
        let store = test_store();
        let now = Utc::now();
        store
            .upsert_memory(&MemoryEntry {
                id: Uuid::new_v4(),
                title: "W2".to_owned(),
                content: "Sensitive tax content".to_owned(),
                domain: DomainTag::Finance,
                trust: TrustTaint::TrustedUser,
                source_refs: vec!["drop_folder:taxes-2026:secret-ssn-w2.pdf#page=1".to_owned()],
                embedding: None,
                created_at: now,
                updated_at: now,
            })
            .await
            .expect("upsert drop_folder memory");
        store
            .upsert_memory(&MemoryEntry {
                id: Uuid::new_v4(),
                title: "Repo".to_owned(),
                content: "Code notes".to_owned(),
                domain: DomainTag::Notes,
                trust: TrustTaint::TrustedUser,
                source_refs: vec!["local_repo:my-app:src/main.rs".to_owned()],
                embedding: None,
                created_at: now,
                updated_at: now,
            })
            .await
            .expect("upsert local_repo memory");
        store
            .upsert_sync_cursor(&SyncCursor {
                source_slug: "imap:work".to_owned(),
                cursor: "secret-cursor-token".to_owned(),
                last_synced_at: now,
                updated_at: now,
            })
            .await
            .expect("upsert cursor");

        let sources = store
            .list_pinnable_sources()
            .await
            .expect("list pinnable sources");
        assert_eq!(
            sources,
            vec![
                "drop_folder:taxes-2026".to_owned(),
                "imap:work".to_owned(),
                "local_repo:my-app".to_owned(),
            ]
        );
        // Zero filenames or cursor tokens leaked.
        assert!(!sources.iter().any(|s| s.contains("secret-ssn")));
        assert!(!sources.iter().any(|s| s.contains("main.rs")));
    }

    #[tokio::test]
    async fn source_ref_prefixes_sql_boundary_prevents_sibling_starvation_at_limit_one() {
        use crate::traits::{MemoryFilter, MemoryStore};

        let store = test_store();
        let older = Utc::now() - chrono::Duration::hours(2);
        let newer = Utc::now();

        let target_id = Uuid::new_v4();
        store
            .upsert_memory(&MemoryEntry {
                id: target_id,
                title: "Tax W2 summary".to_owned(),
                content: "Quarterly tax filing details".to_owned(),
                domain: DomainTag::Finance,
                trust: TrustTaint::TrustedUser,
                source_refs: vec!["drop_folder:tax:w2.pdf".to_owned()],
                embedding: None,
                created_at: older,
                updated_at: older,
            })
            .await
            .expect("upsert target");

        for i in 0..5 {
            store
                .upsert_memory(&MemoryEntry {
                    id: Uuid::new_v4(),
                    title: format!("Tax W2 archive {i}"),
                    content: "Quarterly tax filing details from archive".to_owned(),
                    domain: DomainTag::Finance,
                    trust: TrustTaint::TrustedUser,
                    source_refs: vec![format!("drop_folder:tax-archive:old-{i}.pdf")],
                    embedding: None,
                    created_at: newer,
                    updated_at: newer,
                })
                .await
                .expect("upsert sibling");
        }

        let filter = MemoryFilter {
            source_ref_prefixes: vec!["drop_folder:tax".to_owned()],
            limit: Some(1),
            ..Default::default()
        };
        let listed = store.list_memories(&filter).await.expect("list_memories");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, target_id);

        let salient = store
            .search_memories_salient("quarterly tax filing", &filter)
            .await
            .expect("search_memories_salient");
        assert_eq!(salient.len(), 1);
        assert_eq!(salient[0].entry.id, target_id);
    }
}
