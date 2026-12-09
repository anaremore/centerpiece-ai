use rusqlite::Connection;

use crate::error::StoreResult;

const MIGRATION_V1: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS paired_devices (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    device_public_key TEXT NOT NULL UNIQUE,
    platform TEXT NOT NULL,
    paired_at TEXT NOT NULL,
    last_seen_at TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS chat_threads (
    id TEXT PRIMARY KEY,
    title_enc BLOB NOT NULL,
    taint_domains_json TEXT NOT NULL,
    trust TEXT NOT NULL,
    locked_local INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_messages (
    id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES chat_threads(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    content_enc BLOB NOT NULL,
    domains_json TEXT NOT NULL,
    trust TEXT NOT NULL,
    model_used TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_messages_thread_created
    ON chat_messages(thread_id, created_at);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    title_enc BLOB NOT NULL,
    notes_enc BLOB,
    status TEXT NOT NULL,
    priority INTEGER NOT NULL,
    due_at TEXT,
    domain TEXT NOT NULL,
    trust TEXT NOT NULL,
    source_ref TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_status_due ON tasks(status, due_at);
CREATE INDEX IF NOT EXISTS idx_tasks_domain_trust ON tasks(domain, trust);

CREATE TABLE IF NOT EXISTS pending_approvals (
    id TEXT PRIMARY KEY,
    tool_name TEXT NOT NULL,
    server_name TEXT NOT NULL,
    arguments_enc BLOB NOT NULL,
    human_diff_enc BLOB NOT NULL,
    status TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    decided_at TEXT,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_approvals_status_exp
    ON pending_approvals(status, expires_at);

CREATE TABLE IF NOT EXISTS raw_captures (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    content_enc BLOB NOT NULL,
    domain TEXT NOT NULL,
    trust TEXT NOT NULL,
    metadata_enc BLOB,
    captured_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consolidated INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_raw_captures_captured_at ON raw_captures(captured_at);
CREATE INDEX IF NOT EXISTS idx_raw_captures_expires_at ON raw_captures(expires_at);
CREATE INDEX IF NOT EXISTS idx_raw_captures_domain_trust ON raw_captures(domain, trust);

CREATE TABLE IF NOT EXISTS memories (
    id TEXT PRIMARY KEY,
    title_enc BLOB NOT NULL,
    fts_title TEXT NOT NULL,
    fts_body TEXT NOT NULL,
    content_enc BLOB NOT NULL,
    domain TEXT NOT NULL,
    trust TEXT NOT NULL,
    source_refs_json TEXT NOT NULL,
    embedding BLOB,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memories_domain_trust_created
    ON memories(domain, trust, created_at);

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
    fts_title,
    fts_body,
    content='memories',
    content_rowid='rowid',
    tokenize='porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS memories_ai AFTER INSERT ON memories BEGIN
    INSERT INTO memories_fts(rowid, fts_title, fts_body)
    VALUES (new.rowid, new.fts_title, new.fts_body);
END;

CREATE TRIGGER IF NOT EXISTS memories_ad AFTER DELETE ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, fts_title, fts_body)
    VALUES ('delete', old.rowid, old.fts_title, old.fts_body);
END;

CREATE TRIGGER IF NOT EXISTS memories_au AFTER UPDATE ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, fts_title, fts_body)
    VALUES ('delete', old.rowid, old.fts_title, old.fts_body);
    INSERT INTO memories_fts(rowid, fts_title, fts_body)
    VALUES (new.rowid, new.fts_title, new.fts_body);
END;

CREATE TABLE IF NOT EXISTS health_metrics (
    id TEXT PRIMARY KEY,
    metric_type TEXT NOT NULL,
    value REAL NOT NULL,
    unit_enc BLOB NOT NULL,
    source_hash TEXT NOT NULL,
    source_enc BLOB NOT NULL,
    recorded_at TEXT NOT NULL,
    domain TEXT NOT NULL,
    trust TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_health_metrics_type_recorded
    ON health_metrics(metric_type, recorded_at);
CREATE INDEX IF NOT EXISTS idx_health_metrics_source_recorded
    ON health_metrics(source_hash, recorded_at);
CREATE INDEX IF NOT EXISTS idx_health_metrics_domain_trust_recorded
    ON health_metrics(domain, trust, recorded_at);

CREATE TABLE IF NOT EXISTS ledger_transactions (
    id TEXT PRIMARY KEY,
    account_hash TEXT NOT NULL,
    account_enc BLOB NOT NULL,
    merchant_plain TEXT NOT NULL,
    merchant_enc BLOB NOT NULL,
    amount_cents INTEGER NOT NULL,
    currency TEXT NOT NULL,
    category TEXT,
    memo_enc BLOB,
    transacted_at TEXT NOT NULL,
    domain TEXT NOT NULL,
    trust TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_account_transacted
    ON ledger_transactions(account_hash, transacted_at);
CREATE INDEX IF NOT EXISTS idx_ledger_domain_trust_transacted
    ON ledger_transactions(domain, trust, transacted_at);

CREATE TABLE IF NOT EXISTS proactive_insights (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    title_enc BLOB NOT NULL,
    body_enc BLOB NOT NULL,
    redacted_summary TEXT NOT NULL,
    domain TEXT NOT NULL,
    trust TEXT NOT NULL,
    severity TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_proactive_insights_domain_created
    ON proactive_insights(domain, created_at);

CREATE TABLE IF NOT EXISTS insight_fingerprints (
    fingerprint TEXT PRIMARY KEY,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    cooldown_until TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    domains_json TEXT NOT NULL,
    trust TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail_enc BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_events_type_created
    ON audit_events(event_type, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_events_trust_created
    ON audit_events(trust, created_at);

CREATE TABLE IF NOT EXISTS secrets_vault (
    key TEXT PRIMARY KEY,
    value_enc BLOB NOT NULL,
    updated_at TEXT NOT NULL
);
"#;

const MIGRATION_V2: &str = r#"
CREATE TABLE IF NOT EXISTS scheduled_jobs (
    id TEXT PRIMARY KEY,
    name_enc BLOB NOT NULL,
    trigger_json TEXT NOT NULL,
    misfire_policy_json TEXT NOT NULL,
    action_enc BLOB NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at TEXT,
    last_run_at TEXT,
    last_outcome_enc BLOB,
    allow_cloud INTEGER NOT NULL DEFAULT 0,
    mutating_actions_require_approval INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_due
    ON scheduled_jobs(enabled, next_run_at);

CREATE TABLE IF NOT EXISTS job_runs (
    id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES scheduled_jobs(id) ON DELETE CASCADE,
    scheduled_for TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    outcome TEXT NOT NULL,
    summary_enc BLOB,
    error_enc BLOB,
    approval_ids_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_job_runs_job_started
    ON job_runs(job_id, started_at DESC);
"#;

/// `ADD COLUMN` is not idempotent, so this one runs only if it is not recorded yet.
const MIGRATION_V3: &str = "ALTER TABLE pending_approvals ADD COLUMN provenance_enc BLOB;";

const MIGRATION_V4: &str = r#"
CREATE TABLE IF NOT EXISTS sync_cursors (
    source_slug TEXT PRIMARY KEY,
    cursor_enc BLOB NOT NULL,
    last_synced_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"#;

/// Browser sessions of the local web app (ADR-014). Only the SHA-256 of the cookie value is kept, so
/// a copy of the database cannot be replayed as a session.
const MIGRATION_V5: &str = r#"
CREATE TABLE IF NOT EXISTS local_sessions (
    id TEXT PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    label TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    revoked_at TEXT
);
"#;

/// Living System Prompts (Issue #12d). Every user-facing text column is `VaultCipher`-encrypted
/// with row-bound AAD; `dedup_key` is a keyed blind index, never plaintext.
const MIGRATION_V6: &str = r#"
CREATE TABLE IF NOT EXISTS user_profile (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    style_enc BLOB NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_goals (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    text_enc BLOB NOT NULL,
    dedup_key TEXT NOT NULL,
    active INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_goals_domain_active ON user_goals(domain, active);
CREATE TABLE IF NOT EXISTS profile_proposals (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    domain TEXT NOT NULL,
    text_enc BLOB NOT NULL,
    dedup_key TEXT NOT NULL,
    status TEXT NOT NULL,
    origin TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_profile_proposals_status_exp ON profile_proposals(status, expires_at);
CREATE TABLE IF NOT EXISTS profile_revisions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    domain TEXT,
    summary_enc BLOB NOT NULL,
    snapshot_enc BLOB NOT NULL,
    created_at TEXT NOT NULL
);
"#;

/// Issue #10b. `ADD COLUMN` is not idempotent, so this runs only if version 7 is not recorded.
///
/// - `paired_devices.role`: `companion` (default) or `voice_satellite`. `platform` already exists.
/// - `pending_approvals.integrity_tag`: `HMAC-SHA256` under the master key's row-integrity subkey
///   over the row's plaintext columns and the digests of its encrypted ones. Rows written before
///   this migration have none and fail closed: they can be neither decided nor executed. Open ones
///   are marked `expired` here, so nobody waits on them.
/// - `raw_captures`, `memories`, `health_metrics`, `ledger_transactions` `.ingested_at`: when the
///   row was first stored,
///   for "Forget the last 15 min / 1 h". `NULL` for rows from before.
/// - `passkeys`: WebAuthn credentials of the local web app, `VaultCipher`-encrypted.
const MIGRATION_V7: &str = r#"
ALTER TABLE paired_devices ADD COLUMN role TEXT NOT NULL DEFAULT 'companion'
    CHECK (role IN ('companion', 'voice_satellite'));
ALTER TABLE pending_approvals ADD COLUMN integrity_tag BLOB;
UPDATE pending_approvals SET status = 'expired' WHERE status IN ('pending', 'approved');
ALTER TABLE raw_captures ADD COLUMN ingested_at TEXT;
ALTER TABLE memories ADD COLUMN ingested_at TEXT;
ALTER TABLE health_metrics ADD COLUMN ingested_at TEXT;
ALTER TABLE ledger_transactions ADD COLUMN ingested_at TEXT;
CREATE INDEX IF NOT EXISTS idx_raw_captures_ingested ON raw_captures(ingested_at);
CREATE INDEX IF NOT EXISTS idx_health_metrics_ingested ON health_metrics(ingested_at);
CREATE INDEX IF NOT EXISTS idx_ledger_transactions_ingested ON ledger_transactions(ingested_at);
CREATE INDEX IF NOT EXISTS idx_memories_created ON memories(created_at);
CREATE INDEX IF NOT EXISTS idx_memories_ingested ON memories(ingested_at);
CREATE INDEX IF NOT EXISTS idx_chat_messages_created ON chat_messages(created_at);
CREATE INDEX IF NOT EXISTS idx_chat_threads_created ON chat_threads(created_at);
CREATE INDEX IF NOT EXISTS idx_profile_proposals_created ON profile_proposals(created_at);
CREATE INDEX IF NOT EXISTS idx_proactive_insights_created ON proactive_insights(created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_created ON tasks(created_at);
CREATE INDEX IF NOT EXISTS idx_pending_approvals_requested ON pending_approvals(requested_at);
CREATE INDEX IF NOT EXISTS idx_user_goals_created ON user_goals(created_at);
CREATE INDEX IF NOT EXISTS idx_profile_revisions_created ON profile_revisions(created_at);
CREATE TABLE IF NOT EXISTS passkeys (
    id TEXT PRIMARY KEY,
    credential_index TEXT NOT NULL UNIQUE,
    label_enc BLOB NOT NULL,
    credential_enc BLOB NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);
"#;

/// Version 8 (Issue #17a): structured domain cards (`card.v1`) shown with an assistant reply.
///
/// `chat_messages.cards_enc` is the JSON array of `HydratedCard`s, `VaultCipher`-encrypted with the
/// row-bound AAD `chat_messages:cards:{id}:{thread_id}:{trust}`. `NULL` when the reply has no
/// cards (and for every row from before). Lives on the message row, so deleting the message
/// (`forget_since`, thread deletion) deletes its cards.
const MIGRATION_V8: &str = "ALTER TABLE chat_messages ADD COLUMN cards_enc BLOB;";

/// Version 9 (Issue #21): archived chat threads.
///
/// `chat_threads.archived_at` is the Unix time in milliseconds at which the user archived the
/// thread, `NULL` while it is active (every thread from before). Archiving only hides a thread from
/// the active list. Deleting one is a plain `DELETE`, which `ON DELETE CASCADE` carries to its
/// `chat_messages` (and so to their `cards_enc`).
const MIGRATION_V9: &str = r#"
ALTER TABLE chat_threads ADD COLUMN archived_at INTEGER;
CREATE INDEX IF NOT EXISTS idx_chat_threads_archived ON chat_threads(archived_at, updated_at DESC);
"#;

/// Version 10 (Issue #38): per-turn hybrid routing.
///
/// `chat_messages.pinned_local` marks a message that never leaves the device, whatever the policy
/// says later. `chat_messages.aad_version` says which associated data the row's ciphertexts are
/// bound to: `0` is the original `(id, thread_id, trust)`, `1` adds `pinned_local` and the exact
/// `domains_json`, so a raw `UPDATE` of either (or of `aad_version` itself) no longer decrypts.
///
/// Every message of a thread that the old thread-wide latch had locked (`locked_local = 1`) is
/// pinned, keeping `aad_version = 0` so it still decrypts; the latch itself is then released, so new
/// turns of that thread can use the cloud while its old messages stay out of every cloud prompt.
const MIGRATION_V10: &str = r#"
ALTER TABLE chat_messages ADD COLUMN pinned_local INTEGER NOT NULL DEFAULT 0;
ALTER TABLE chat_messages ADD COLUMN aad_version INTEGER NOT NULL DEFAULT 0;
UPDATE chat_messages SET pinned_local = 1
    WHERE thread_id IN (SELECT id FROM chat_threads WHERE locked_local = 1);
UPDATE chat_threads SET locked_local = 0 WHERE locked_local = 1;
"#;

/// Version 11 (Issue #41, ADR-027): encrypted loopback semantic recall.
///
/// `memories.embedding_enc` holds a memory's embedding sealed with the vault AEAD, bound to
/// `memories:embedding:{id}:{domain}:{trust}:{model}`; `memories.embedding_model` names the local
/// model that produced it, so only vectors of the query's own model are ever compared. The legacy
/// `memories.embedding` column held plaintext `f32` bytes, which can be inverted back towards the
/// text: every such value is wiped here, and the column is never written again.
const MIGRATION_V11: &str = r#"
ALTER TABLE memories ADD COLUMN embedding_enc BLOB;
ALTER TABLE memories ADD COLUMN embedding_model TEXT;
UPDATE memories SET embedding = NULL WHERE embedding IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_memories_embedding_model ON memories(embedding_model);
"#;

/// Version 12 (Issue #63a, ADR-040): the zero-PII usage ledger.
///
/// One row per model call or reflex turn: lane, provider kind, configured profile label, model,
/// surface, privacy class, token counts, cost and duration. Deliberately no `thread_id`,
/// `message_id` or `domains_json`, so the ledger says how much was used and never what about.
///
/// Append-only: triggers refuse every `UPDATE` and `DELETE`, so neither `forget_since` nor
/// anything else can lower what this month has cost (`monthly_cloud_budget_usd`). The version's
/// `applied_at` is when the ledger started: the budget reads the audit trail only before it.
const MIGRATION_V12: &str = r#"
CREATE TABLE IF NOT EXISTS usage_events (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    lane TEXT NOT NULL CHECK (lane IN ('reflex', 'local', 'cloud_cli', 'cloud_api')),
    provider_kind TEXT NOT NULL,
    profile_label TEXT NOT NULL,
    model TEXT NOT NULL,
    surface TEXT NOT NULL CHECK (surface IN ('full', 'quick', 'background')),
    privacy_class TEXT NOT NULL
        CHECK (privacy_class IN ('reflex_local', 'pinned_local', 'clean_local', 'cloud_cleared')),
    prompt_tokens INTEGER NOT NULL CHECK (prompt_tokens >= 0),
    cached_tokens INTEGER NOT NULL CHECK (cached_tokens >= 0),
    completion_tokens INTEGER NOT NULL CHECK (completion_tokens >= 0),
    tokens_estimated INTEGER NOT NULL CHECK (tokens_estimated IN (0, 1)),
    cost_micro_usd INTEGER NOT NULL CHECK (cost_micro_usd >= 0),
    omitted_turns INTEGER NOT NULL CHECK (omitted_turns >= 0),
    redaction_count INTEGER NOT NULL CHECK (redaction_count >= 0),
    failover_hops INTEGER NOT NULL CHECK (failover_hops >= 0),
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0)
);
CREATE INDEX IF NOT EXISTS idx_usage_events_created ON usage_events(created_at);
CREATE TRIGGER IF NOT EXISTS usage_events_no_update BEFORE UPDATE ON usage_events
BEGIN
    SELECT RAISE(ABORT, 'usage_events is append-only');
END;
CREATE TRIGGER IF NOT EXISTS usage_events_no_delete BEFORE DELETE ON usage_events
BEGIN
    SELECT RAISE(ABORT, 'usage_events is append-only');
END;
"#;

/// Version 13 (Issue #69): actionable Pulse insights.
///
/// `proactive_insights.snoozed_until` hides an insight from Pulse until that time (RFC 3339, the
/// store's fixed-width UTC format, so it compares as text); it comes back on its own afterwards.
/// `proactive_insights.task_id` names the one task an insight is about (a single overdue task),
/// which "Mark done" completes with it. Both are `NULL` for every existing row.
const MIGRATION_V13: &str = r#"
ALTER TABLE proactive_insights ADD COLUMN snoozed_until TEXT;
ALTER TABLE proactive_insights ADD COLUMN task_id TEXT;
CREATE INDEX IF NOT EXISTS idx_proactive_insights_ack_snoozed
    ON proactive_insights(acknowledged, snoozed_until);
"#;

/// Version 14 (Issue #78, ADR-048): the memory lifecycle.
///
/// - `memories.superseded_by` names the memory that replaces this one (deterministic dedup, or
///   the user resolving a conflict); `superseded_at` is when. Recall reads only *active* rows
///   (`superseded_by IS NULL AND archived_at IS NULL`).
/// - `memories.archived_at` hides a memory from recall until it is restored.
/// - `memories.fact_key` is a keyed blind index (HMAC-SHA256 under a vault subkey) of a memory's
///   normalized fact, so equal facts can be found without any plaintext in the column.
/// - `memory_conflicts` holds candidate pairs (ids, a closed `kind`, a status) and never text.
///
/// Triggers keep the lifecycle consistent whoever writes:
/// - `memories_supersession_guard_*`: a memory may only be superseded by an existing memory that
///   is not itself superseded (so chains stay acyclic), never by itself, and an untrusted memory
///   may never supersede a trusted one (the `SupersessionWitness` rule, enforced again here).
/// - `memories_lifecycle_trust_ad`: when a successor's trust is joined down to untrusted, every
///   trusted memory it superseded comes back.
/// - `memories_lifecycle_ad`: deleting a memory (`DELETE /memory/:id`, `forget_since`, thread
///   digests) brings back what it superseded and drops its conflict rows.
const MIGRATION_V14: &str = r#"
ALTER TABLE memories ADD COLUMN superseded_by TEXT;
ALTER TABLE memories ADD COLUMN superseded_at TEXT;
ALTER TABLE memories ADD COLUMN archived_at TEXT;
ALTER TABLE memories ADD COLUMN fact_key TEXT;
CREATE INDEX IF NOT EXISTS idx_memories_superseded_by ON memories(superseded_by)
    WHERE superseded_by IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_memories_fact_key ON memories(fact_key)
    WHERE fact_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_memories_active_created
    ON memories(created_at) WHERE superseded_by IS NULL AND archived_at IS NULL;

CREATE TABLE IF NOT EXISTS memory_conflicts (
    id TEXT PRIMARY KEY,
    old_memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    new_memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('same_subject')),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved', 'dismissed')),
    resolution TEXT CHECK (resolution IS NULL OR resolution IN ('keep_old', 'keep_new', 'keep_both')),
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    CHECK (old_memory_id <> new_memory_id),
    CHECK ((status = 'open') = (resolution IS NULL)),
    UNIQUE (old_memory_id, new_memory_id)
);
CREATE INDEX IF NOT EXISTS idx_memory_conflicts_status_created
    ON memory_conflicts(status, created_at);
CREATE INDEX IF NOT EXISTS idx_memory_conflicts_new ON memory_conflicts(new_memory_id);

CREATE TRIGGER IF NOT EXISTS memories_supersession_guard_update
BEFORE UPDATE OF superseded_by ON memories
WHEN NEW.superseded_by IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'memory supersession refused')
    WHERE NEW.superseded_by = NEW.id
       OR NOT EXISTS (
            SELECT 1 FROM memories s
            WHERE s.id = NEW.superseded_by AND s.superseded_by IS NULL
       )
       OR (NEW.trust = 'trusted_user'
           AND (SELECT s.trust FROM memories s WHERE s.id = NEW.superseded_by) <> 'trusted_user');
END;

CREATE TRIGGER IF NOT EXISTS memories_supersession_guard_insert
BEFORE INSERT ON memories
WHEN NEW.superseded_by IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'memory supersession refused')
    WHERE NEW.superseded_by = NEW.id
       OR NOT EXISTS (
            SELECT 1 FROM memories s
            WHERE s.id = NEW.superseded_by AND s.superseded_by IS NULL
       )
       OR (NEW.trust = 'trusted_user'
           AND (SELECT s.trust FROM memories s WHERE s.id = NEW.superseded_by) <> 'trusted_user');
END;

CREATE TRIGGER IF NOT EXISTS memories_lifecycle_trust_ad
AFTER UPDATE OF trust ON memories
WHEN NEW.trust <> 'trusted_user'
BEGIN
    UPDATE memories SET superseded_by = NULL, superseded_at = NULL
    WHERE superseded_by = NEW.id AND trust = 'trusted_user';
END;

CREATE TRIGGER IF NOT EXISTS memories_lifecycle_ad AFTER DELETE ON memories BEGIN
    UPDATE memories SET superseded_by = NULL, superseded_at = NULL
    WHERE superseded_by = old.id;
    DELETE FROM memory_conflicts
    WHERE old_memory_id = old.id OR new_memory_id = old.id;
END;
"#;

/// Version 15 (Issue #80, ADR-050): the idle-time contradiction judge's conflict kinds.
///
/// SQLite cannot change a `CHECK` in place, so `memory_conflicts` is rebuilt with the same
/// columns, constraints and indexes and a `kind` set widened by `judged_same` and
/// `judged_contradicts`. Every existing row is copied unchanged. The delete trigger on `memories`
/// that names this table is dropped first and created again unchanged afterwards, so the rename
/// never sees a trigger pointing at a missing table.
const MIGRATION_V15: &str = r#"
DROP TRIGGER IF EXISTS memories_lifecycle_ad;

CREATE TABLE memory_conflicts_v15 (
    id TEXT PRIMARY KEY,
    old_memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    new_memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('same_subject', 'judged_same', 'judged_contradicts')),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved', 'dismissed')),
    resolution TEXT CHECK (resolution IS NULL OR resolution IN ('keep_old', 'keep_new', 'keep_both')),
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    CHECK (old_memory_id <> new_memory_id),
    CHECK ((status = 'open') = (resolution IS NULL)),
    UNIQUE (old_memory_id, new_memory_id)
);
INSERT INTO memory_conflicts_v15
    (id, old_memory_id, new_memory_id, kind, status, resolution, created_at, resolved_at)
SELECT id, old_memory_id, new_memory_id, kind, status, resolution, created_at, resolved_at
FROM memory_conflicts;
DROP TABLE memory_conflicts;
ALTER TABLE memory_conflicts_v15 RENAME TO memory_conflicts;
CREATE INDEX IF NOT EXISTS idx_memory_conflicts_status_created
    ON memory_conflicts(status, created_at);
CREATE INDEX IF NOT EXISTS idx_memory_conflicts_new ON memory_conflicts(new_memory_id);

CREATE TRIGGER IF NOT EXISTS memories_lifecycle_ad AFTER DELETE ON memories BEGIN
    UPDATE memories SET superseded_by = NULL, superseded_at = NULL
    WHERE superseded_by = old.id;
    DELETE FROM memory_conflicts
    WHERE old_memory_id = old.id OR new_memory_id = old.id;
END;
"#;

/// Version 16 (Issue #83, ADR-051): user-saved `surface.v1` dashboards and their history.
///
/// Only ids, revision numbers and timestamps are plaintext. The spec (titles, filters, widgets) is
/// a `VaultCipher` blob bound to its row: `custom_views:spec:{id}:{current_rev}` for the current
/// copy and `custom_view_revisions:spec:{view_id}:{rev}` for each revision, so a blob cannot be
/// moved to another view, another revision, or between the two tables. Every revision, the
/// current one included, is kept in `custom_view_revisions`; deleting a view takes its history
/// with it (`ON DELETE CASCADE`).
const MIGRATION_V16: &str = r#"
CREATE TABLE IF NOT EXISTS custom_views (
    id TEXT PRIMARY KEY,
    spec_enc BLOB NOT NULL,
    current_rev INTEGER NOT NULL CHECK (current_rev >= 1),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_custom_views_created ON custom_views(created_at);

CREATE TABLE IF NOT EXISTS custom_view_revisions (
    view_id TEXT NOT NULL REFERENCES custom_views(id) ON DELETE CASCADE,
    rev INTEGER NOT NULL CHECK (rev >= 1),
    spec_enc BLOB NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (view_id, rev)
);
CREATE INDEX IF NOT EXISTS idx_custom_view_revisions_created
    ON custom_view_revisions(created_at);
"#;

/// Version 17 (Issue #100, ADR-061): encrypted semantic recall for vault captures and tasks.
///
/// `raw_captures.embedding_enc` / `tasks.embedding_enc` hold an embedding sealed with the vault
/// AEAD, bound to `captures:embedding:{id}:{domain}:{trust}:{model}` and
/// `tasks:embedding:{id}:{domain}:{trust}:{model}`; `embedding_model` names the local model that
/// made it, so only vectors of the query's own model are compared. No plaintext vector column
/// exists. Deleting a row (pruning, `forget_since`, `DELETE /tasks/:id`) takes its embedding.
const MIGRATION_V17: &str = r#"
ALTER TABLE raw_captures ADD COLUMN embedding_enc BLOB;
ALTER TABLE raw_captures ADD COLUMN embedding_model TEXT;
ALTER TABLE tasks ADD COLUMN embedding_enc BLOB;
ALTER TABLE tasks ADD COLUMN embedding_model TEXT;
CREATE INDEX IF NOT EXISTS idx_raw_captures_embedding_model ON raw_captures(embedding_model);
CREATE INDEX IF NOT EXISTS idx_tasks_embedding_model ON tasks(embedding_model);
"#;

/// Version 18 (Issue #101, ADR-062): the general-purpose wall-clock scheduler.
///
/// `action_kind` (plaintext metadata, e.g. `notify`, `run_prompt`, `invoke_tool`),
/// `created_trust` (`trusted_user` / `untrusted_external`) and the creating turn's privacy taint
/// (`origin_domains`, comma-separated domain names; `origin_local_only`) are all bound into the
/// AAD of `action_enc` for every row written from now on:
/// `scheduled_jobs:payload:{id}:{kind}:{trust}:{origin_domains}:{origin_local_only}:{allow_cloud}:{require_approval}`. A row from
/// before this version keeps `action_kind = NULL` and its old AAD until it is next saved; such a
/// row may only hold one of the pre-#101 actions. Existing rows were created by the owner (loopback
/// REST or the daemon's own maintenance jobs), hence the `trusted_user` default.
const MIGRATION_V18: &str = r#"
ALTER TABLE scheduled_jobs ADD COLUMN action_kind TEXT;
ALTER TABLE scheduled_jobs ADD COLUMN created_trust TEXT NOT NULL DEFAULT 'trusted_user';
ALTER TABLE scheduled_jobs ADD COLUMN origin_domains TEXT NOT NULL DEFAULT '';
ALTER TABLE scheduled_jobs ADD COLUMN origin_local_only INTEGER NOT NULL DEFAULT 0 CHECK (origin_local_only IN (0, 1));
CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_created ON scheduled_jobs(created_at);
"#;

/// Version 19 (Issue #101b): scheduler exponential error backoff (`consecutive_failures`),
/// concise zero-PII `delivery_outcome` on `job_runs`, and `chat_threads.scheduled_job_id` so the
/// scheduled-thread auto-reaper can prune old untouched briefing threads per job without touching
/// regular user chats or any thread with a user follow-up.
const MIGRATION_V19: &str = r#"
ALTER TABLE scheduled_jobs ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0);
ALTER TABLE job_runs ADD COLUMN delivery_outcome TEXT;
ALTER TABLE chat_threads ADD COLUMN scheduled_job_id TEXT;
CREATE INDEX IF NOT EXISTS idx_chat_threads_scheduled_job
    ON chat_threads(scheduled_job_id, created_at DESC, id DESC)
    WHERE scheduled_job_id IS NOT NULL;
"#;

/// Version 20 (Issue #115a, ADR-063): first-class encrypted `emails` and `calendar_events` tables.
///
/// Non-PII metadata columns stay indexed in SQLite for fast date-range, source, unread, and status
/// queries; every PII field (`from`, `to`, `cc`, `subject`, `snippet`, `body_preview`, `labels`,
/// `title`, `location`, `description_preview`, `attendees`, `organizer`, `html_link`, etc.) is
/// Issue #115a (`ADR-063`): first-class encrypted `emails` and `calendar_events` tables, plus a
/// `vault_meta` table for one-shot migration markers.
///
/// Every PII field — including `external_id`, `thread_key`, and `calendar_id` (which may carry
/// IMAP folder names, RFC 5322 Message-IDs, CalDAV UIDs, or Google calendar email addresses) — is
/// sealed in `payload_enc` via `VaultCipher` under a row-bound AEAD AAD that binds all query-
/// critical metadata columns. SQLite lookup/uniqueness columns store only keyed HMAC-SHA256
/// `VaultCipher::blind_index` tokens (`*_index`). Optional embeddings are sealed in
/// `embedding_enc`. No plaintext PII or FTS copy exists on disk.
const MIGRATION_V20: &str = r#"
CREATE TABLE IF NOT EXISTS vault_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS emails (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    external_id_index TEXT NOT NULL,
    thread_key_index TEXT,
    received_at TEXT NOT NULL,
    is_unread INTEGER NOT NULL DEFAULT 0 CHECK (is_unread IN (0, 1)),
    trust TEXT NOT NULL DEFAULT 'untrusted_external' CHECK (trust = 'untrusted_external'),
    payload_enc BLOB NOT NULL,
    embedding_enc BLOB,
    embedding_model TEXT,
    updated_at TEXT NOT NULL,
    deleted_at TEXT,
    ingested_at TEXT,
    UNIQUE(source, external_id_index)
);
CREATE INDEX IF NOT EXISTS idx_emails_received_at ON emails(received_at DESC);
CREATE INDEX IF NOT EXISTS idx_emails_source_received ON emails(source, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_emails_ingested ON emails(ingested_at);
CREATE INDEX IF NOT EXISTS idx_emails_embedding_model ON emails(embedding_model);

CREATE TABLE IF NOT EXISTS calendar_events (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    external_id_index TEXT NOT NULL,
    calendar_id_index TEXT NOT NULL,
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    all_day INTEGER NOT NULL DEFAULT 0 CHECK (all_day IN (0, 1)),
    status TEXT NOT NULL DEFAULT 'confirmed' CHECK (status IN ('confirmed', 'tentative', 'cancelled')),
    trust TEXT NOT NULL DEFAULT 'untrusted_external' CHECK (trust = 'untrusted_external'),
    payload_enc BLOB NOT NULL,
    embedding_enc BLOB,
    embedding_model TEXT,
    updated_at TEXT NOT NULL,
    ingested_at TEXT,
    UNIQUE(source, calendar_id_index, external_id_index)
);
CREATE INDEX IF NOT EXISTS idx_calendar_events_starts_ends ON calendar_events(starts_at, ends_at);
CREATE INDEX IF NOT EXISTS idx_calendar_events_source_starts ON calendar_events(source, starts_at);
CREATE INDEX IF NOT EXISTS idx_calendar_events_ingested ON calendar_events(ingested_at);
CREATE INDEX IF NOT EXISTS idx_calendar_events_embedding_model ON calendar_events(embedding_model);
"#;

/// Issue #104 (`ADR-066`): Pulse matter lifecycles (`expires_at` + `resolution_reason`).
///
/// `expires_at` (fixed-width UTC RFC 3339, `NULL` for event-driven/manual insights) lets
/// time-bound cards leave Pulse automatically when their window closes.
/// `resolution_reason` records *why* a row became `acknowledged = 1`, with a closed SQLite
/// `CHECK` constraint; only `'dismissed'` feeds the Issue #72 notification fatigue guard.
const MIGRATION_V21: &str = r#"
ALTER TABLE proactive_insights ADD COLUMN expires_at TEXT;
ALTER TABLE proactive_insights ADD COLUMN resolution_reason TEXT
    CHECK (resolution_reason IS NULL OR resolution_reason IN (
        'dismissed', 'done', 'expired', 'resolved_in_chat', 'oauth_healed', 'approval_executed'
    ));
CREATE INDEX IF NOT EXISTS idx_proactive_insights_ack_expires
    ON proactive_insights(acknowledged, expires_at);
CREATE INDEX IF NOT EXISTS idx_proactive_insights_ack_task
    ON proactive_insights(acknowledged, task_id);
CREATE INDEX IF NOT EXISTS idx_proactive_insights_ack_fingerprint
    ON proactive_insights(acknowledged, fingerprint);
"#;

/// Issue #114 (`ADR-067`): encrypted imported photo thumbnails (`vault_photos`).
///
/// Metadata (`external_id`, `filename`, `camera`, `original_width`, `original_height`) is sealed
/// in `meta_enc` and raster thumbnail bytes (`<= 1 MiB`, `1..=4096` per side, `JPEG`/`PNG`/`WebP`)
/// are sealed in `thumb_enc` via `VaultCipher` under row-bound AEAD AADs. Lookup/uniqueness uses
/// only the keyed HMAC-SHA256 `VaultCipher::blind_index` (`external_id_index`).
const MIGRATION_V22: &str = r#"
CREATE TABLE IF NOT EXISTS vault_photos (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    external_id_index TEXT NOT NULL,
    taken_at TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    mime_type TEXT NOT NULL CHECK (mime_type IN ('image/jpeg', 'image/png', 'image/webp')),
    byte_len INTEGER NOT NULL CHECK (byte_len > 0 AND byte_len <= 1048576),
    width INTEGER NOT NULL CHECK (width > 0 AND width <= 4096),
    height INTEGER NOT NULL CHECK (height > 0 AND height <= 4096),
    trust TEXT NOT NULL DEFAULT 'untrusted_external' CHECK (trust = 'untrusted_external'),
    meta_enc BLOB NOT NULL,
    thumb_enc BLOB NOT NULL,
    UNIQUE(source, external_id_index)
);
CREATE INDEX IF NOT EXISTS idx_vault_photos_taken_at ON vault_photos(taken_at DESC);
CREATE INDEX IF NOT EXISTS idx_vault_photos_source_taken_at ON vault_photos(source, taken_at DESC);
CREATE INDEX IF NOT EXISTS idx_vault_photos_ingested_at ON vault_photos(ingested_at);
"#;

/// Issue #107 (`ADR-072`): taint-scoped "Spaces".
///
/// `spaces.payload_enc` holds `VaultCipher`-sealed JSON `{ name, brief, pinned_sources }` under
/// row-bound AAD `spaces:v1:{id}:{domain}:{local_only_floor}`, so flipping `local_only_floor`
/// (`1 -> 0`) or rewriting `domain` directly in SQLite fails closed on decryption.
/// `chat_threads.space_id` references `spaces(id) ON DELETE SET NULL`, so deleting a Space never
/// deletes threads, messages, memories, or drop-folder sources.
const MIGRATION_V23: &str = r#"
CREATE TABLE IF NOT EXISTS spaces (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    local_only_floor INTEGER NOT NULL DEFAULT 1 CHECK (local_only_floor IN (0, 1)),
    payload_enc BLOB NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_spaces_updated_at ON spaces(updated_at DESC);

ALTER TABLE chat_threads ADD COLUMN space_id TEXT REFERENCES spaces(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_chat_threads_space_id ON chat_threads(space_id, updated_at DESC);
"#;

/// Applies all SQLite schema migrations that this database still needs.
pub fn apply_migrations(conn: &mut Connection) -> StoreResult<()> {
    let tx = conn.transaction()?;
    let now = chrono::Utc::now().to_rfc3339();
    tx.execute_batch(MIGRATION_V1)?;
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
        rusqlite::params![1_i64, &now],
    )?;
    tx.execute_batch(MIGRATION_V2)?;
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
        rusqlite::params![2_i64, &now],
    )?;
    let has_v3: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 3)",
        [],
        |row| row.get(0),
    )?;
    if !has_v3 {
        tx.execute_batch(MIGRATION_V3)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![3_i64, &now],
        )?;
    }
    let has_v4: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 4)",
        [],
        |row| row.get(0),
    )?;
    if !has_v4 {
        tx.execute_batch(MIGRATION_V4)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![4_i64, &now],
        )?;
    }
    let has_v5: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 5)",
        [],
        |row| row.get(0),
    )?;
    if !has_v5 {
        tx.execute_batch(MIGRATION_V5)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![5_i64, &now],
        )?;
    }
    let has_v6: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 6)",
        [],
        |row| row.get(0),
    )?;
    if !has_v6 {
        tx.execute_batch(MIGRATION_V6)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![6_i64, &now],
        )?;
    }
    let has_v7: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 7)",
        [],
        |row| row.get(0),
    )?;
    if !has_v7 {
        tx.execute_batch(MIGRATION_V7)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![7_i64, &now],
        )?;
    }
    let has_v8: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 8)",
        [],
        |row| row.get(0),
    )?;
    if !has_v8 {
        tx.execute_batch(MIGRATION_V8)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![8_i64, &now],
        )?;
    }
    let has_v9: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 9)",
        [],
        |row| row.get(0),
    )?;
    if !has_v9 {
        tx.execute_batch(MIGRATION_V9)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![9_i64, &now],
        )?;
    }
    let has_v10: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 10)",
        [],
        |row| row.get(0),
    )?;
    if !has_v10 {
        tx.execute_batch(MIGRATION_V10)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![10_i64, &now],
        )?;
    }
    let has_v11: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 11)",
        [],
        |row| row.get(0),
    )?;
    if !has_v11 {
        tx.execute_batch(MIGRATION_V11)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![11_i64, &now],
        )?;
    }
    let has_v12: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 12)",
        [],
        |row| row.get(0),
    )?;
    if !has_v12 {
        tx.execute_batch(MIGRATION_V12)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![12_i64, &now],
        )?;
    }
    let has_v13: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 13)",
        [],
        |row| row.get(0),
    )?;
    if !has_v13 {
        tx.execute_batch(MIGRATION_V13)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![13_i64, &now],
        )?;
    }
    let has_v14: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 14)",
        [],
        |row| row.get(0),
    )?;
    if !has_v14 {
        tx.execute_batch(MIGRATION_V14)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![14_i64, &now],
        )?;
    }
    let has_v15: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 15)",
        [],
        |row| row.get(0),
    )?;
    if !has_v15 {
        tx.execute_batch(MIGRATION_V15)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![15_i64, &now],
        )?;
    }
    let has_v16: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 16)",
        [],
        |row| row.get(0),
    )?;
    if !has_v16 {
        tx.execute_batch(MIGRATION_V16)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![16_i64, &now],
        )?;
    }
    let has_v17: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 17)",
        [],
        |row| row.get(0),
    )?;
    if !has_v17 {
        tx.execute_batch(MIGRATION_V17)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![17_i64, &now],
        )?;
    }
    let has_v18: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 18)",
        [],
        |row| row.get(0),
    )?;
    if !has_v18 {
        tx.execute_batch(MIGRATION_V18)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![18_i64, &now],
        )?;
    }
    let has_v19: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 19)",
        [],
        |row| row.get(0),
    )?;
    if !has_v19 {
        tx.execute_batch(MIGRATION_V19)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![19_i64, &now],
        )?;
    }
    let has_v20: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 20)",
        [],
        |row| row.get(0),
    )?;
    if !has_v20 {
        tx.execute_batch(MIGRATION_V20)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![20_i64, &now],
        )?;
    }
    let has_v21: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 21)",
        [],
        |row| row.get(0),
    )?;
    if !has_v21 {
        tx.execute_batch(MIGRATION_V21)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![21_i64, &now],
        )?;
    }
    let has_v22: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 22)",
        [],
        |row| row.get(0),
    )?;
    if !has_v22 {
        tx.execute_batch(MIGRATION_V22)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![22_i64, &now],
        )?;
    }
    let has_v23: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 23)",
        [],
        |row| row.get(0),
    )?;
    if !has_v23 {
        tx.execute_batch(MIGRATION_V23)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![23_i64, &now],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_2_database_is_upgraded_once_and_keeps_its_approvals() {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.execute_batch(MIGRATION_V1).expect("v1");
        conn.execute_batch(MIGRATION_V2).expect("v2");
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (1, ''), (2, '');
             INSERT INTO pending_approvals
                (id, tool_name, server_name, arguments_enc, human_diff_enc, status, requested_at, expires_at)
             VALUES ('old', 't', 's', x'00', x'00', 'pending', '', '');",
        )
        .expect("v2 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen");

        let provenance: Option<Vec<u8>> = conn
            .query_row(
                "SELECT provenance_enc FROM pending_approvals WHERE id = 'old'",
                [],
                |row| row.get(0),
            )
            .expect("old row");
        assert_eq!(provenance, None);

        let v4_applied: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 4)",
                [],
                |row| row.get(0),
            )
            .expect("v4 recorded");
        assert!(v4_applied);

        let sync_cursors_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sync_cursors')",
                [],
                |row| row.get(0),
            )
            .expect("sync_cursors table exists");
        assert!(sync_cursors_exists);

        let v5_recorded: i64 = conn
            .query_row(
                "SELECT count(*) FROM schema_migrations WHERE version = 5",
                [],
                |row| row.get(0),
            )
            .expect("v5 recorded");
        assert_eq!(v5_recorded, 1);
        let local_sessions_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'local_sessions')",
                [],
                |row| row.get(0),
            )
            .expect("local_sessions table exists");
        assert!(local_sessions_exists);

        for table in ["user_profile", "user_goals", "profile_proposals", "profile_revisions"] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                    [table],
                    |row| row.get(0),
                )
                .expect("v6 table");
            assert!(exists, "{table}");
        }
        let v6_recorded: i64 = conn
            .query_row(
                "SELECT count(*) FROM schema_migrations WHERE version = 6",
                [],
                |row| row.get(0),
            )
            .expect("v6 recorded");
        assert_eq!(v6_recorded, 1);
    }

    /// Issue #10b: a version-6 database gains device roles, approval tags, `ingested_at` and the
    /// passkey table once; existing devices become companions, and open approvals from before
    /// (which cannot carry a tag) are closed instead of left waiting.
    #[test]
    fn version_6_database_is_upgraded_to_7_once() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [MIGRATION_V1, MIGRATION_V2, MIGRATION_V3, MIGRATION_V4, MIGRATION_V5, MIGRATION_V6] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, '');
             INSERT INTO paired_devices (id, name, device_public_key, platform, paired_at)
                VALUES ('d1', 'Phone', 'pk1', 'unknown', '2026-01-01T00:00:00Z');
             INSERT INTO pending_approvals
                (id, tool_name, server_name, arguments_enc, human_diff_enc, status, requested_at, expires_at)
             VALUES ('a1', 't', 's', x'00', x'00', 'approved', '', ''),
                    ('a2', 't', 's', x'00', x'00', 'denied', '', '');",
        )
        .expect("v6 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let role: String = conn
            .query_row("SELECT role FROM paired_devices WHERE id = 'd1'", [], |r| r.get(0))
            .expect("role");
        assert_eq!(role, "companion");
        let bad_role = conn.execute("UPDATE paired_devices SET role = 'admin' WHERE id = 'd1'", []);
        assert!(bad_role.is_err(), "the CHECK constraint refuses unknown roles");
        let statuses: Vec<(String, Option<Vec<u8>>)> = conn
            .prepare("SELECT status, integrity_tag FROM pending_approvals ORDER BY id")
            .expect("prepare")
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        assert_eq!(
            statuses,
            [("expired".to_owned(), None), ("denied".to_owned(), None)]
        );
        for (table, column) in [
            ("raw_captures", "ingested_at"),
            ("memories", "ingested_at"),
            ("health_metrics", "ingested_at"),
            ("ledger_transactions", "ingested_at"),
            ("passkeys", "credential_enc"),
        ] {
            let found: bool = conn
                .query_row(
                    &format!("SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1)"),
                    [column],
                    |r| r.get(0),
                )
                .expect("column");
            assert!(found, "{table}.{column}");
        }
        let v7: i64 = conn
            .query_row("SELECT count(*) FROM schema_migrations WHERE version = 7", [], |r| r.get(0))
            .expect("v7");
        assert_eq!(v7, 1);
    }

    /// Issue #17a: a version-7 database gains `chat_messages.cards_enc` once; old messages keep
    /// `NULL` (no cards).
    #[test]
    fn version_7_database_is_upgraded_to_8_once() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, '');
             INSERT INTO chat_threads (id, title_enc, taint_domains_json, trust, created_at, updated_at)
                VALUES ('t1', x'00', '[]', 'trusted_user', '', '');
             INSERT INTO chat_messages (id, thread_id, role, content_enc, domains_json, trust, created_at)
                VALUES ('m1', 't1', 'user', x'00', '[]', 'trusted_user', '');",
        )
        .expect("v7 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let cards: Option<Vec<u8>> = conn
            .query_row("SELECT cards_enc FROM chat_messages WHERE id = 'm1'", [], |r| r.get(0))
            .expect("old row");
        assert_eq!(cards, None);
        let v8: i64 = conn
            .query_row("SELECT count(*) FROM schema_migrations WHERE version = 8", [], |r| r.get(0))
            .expect("v8");
        assert_eq!(v8, 1);
    }

    /// Issue #21: a version-8 database gains `chat_threads.archived_at` and its index once;
    /// every existing thread stays active (`NULL`).
    #[test]
    fn version_8_database_is_upgraded_to_9_once_and_keeps_threads_active() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, '');
             INSERT INTO chat_threads (id, title_enc, taint_domains_json, trust, created_at, updated_at)
                VALUES ('t1', x'00', '[]', 'trusted_user', '', ''),
                       ('t2', x'00', '[]', 'trusted_user', '', '');",
        )
        .expect("v8 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let archived: Vec<Option<i64>> = conn
            .prepare("SELECT archived_at FROM chat_threads ORDER BY id")
            .expect("prepare")
            .query_map([], |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        assert_eq!(archived, [None, None]);
        let index: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_chat_threads_archived')",
                [],
                |r| r.get(0),
            )
            .expect("index");
        assert!(index);
        let v9: i64 = conn
            .query_row("SELECT count(*) FROM schema_migrations WHERE version = 9", [], |r| r.get(0))
            .expect("v9");
        assert_eq!(v9, 1);
    }

    /// Issue #38: a version-9 database gains `chat_messages.pinned_local` and `aad_version` once.
    /// Every message of a latched thread is pinned and keeps `aad_version = 0`; the latch itself is
    /// released. Messages of other threads are untouched.
    #[test]
    fn version_9_database_is_upgraded_to_10_and_latched_threads_become_pinned_messages() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, '');
             INSERT INTO chat_threads (id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at)
                VALUES ('locked', x'00', '[\"health\"]', 'trusted_user', 1, '', ''),
                       ('open', x'00', '[]', 'trusted_user', 0, '', '');
             INSERT INTO chat_messages (id, thread_id, role, content_enc, domains_json, trust, created_at)
                VALUES ('m1', 'locked', 'user', x'00', '[\"health\"]', 'trusted_user', '1'),
                       ('m2', 'locked', 'assistant', x'00', '[\"public\"]', 'trusted_user', '2'),
                       ('m3', 'open', 'user', x'00', '[\"public\"]', 'trusted_user', '3');",
        )
        .expect("v9 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let rows: Vec<(String, i64, i64)> = conn
            .prepare("SELECT id, pinned_local, aad_version FROM chat_messages ORDER BY id")
            .expect("prepare")
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        assert_eq!(
            rows,
            [
                ("m1".to_owned(), 1, 0),
                ("m2".to_owned(), 1, 0),
                ("m3".to_owned(), 0, 0),
            ]
        );
        let latched: i64 = conn
            .query_row("SELECT count(*) FROM chat_threads WHERE locked_local = 1", [], |r| r.get(0))
            .expect("latched");
        assert_eq!(latched, 0);
        let v10: i64 = conn
            .query_row("SELECT count(*) FROM schema_migrations WHERE version = 10", [], |r| r.get(0))
            .expect("v10");
        assert_eq!(v10, 1);
    }

    /// Issue #41: a version-10 database gains `memories.embedding_enc` and `embedding_model`
    /// once, and every legacy plaintext `memories.embedding` is wiped.
    #[test]
    fn version_10_database_is_upgraded_to_11_and_plaintext_embeddings_are_wiped() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, '');
             INSERT INTO memories (id, title_enc, fts_title, fts_body, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at)
                VALUES ('m1', x'00', '', '', x'00', 'health', 'trusted_user', '[]', x'0000803f0000003f', '1', '1'),
                       ('m2', x'00', '', '', x'00', 'notes', 'trusted_user', '[]', NULL, '2', '2');",
        )
        .expect("v10 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let plaintext: i64 = conn
            .query_row("SELECT count(*) FROM memories WHERE embedding IS NOT NULL", [], |r| r.get(0))
            .expect("count");
        assert_eq!(plaintext, 0);
        let rows: i64 = conn
            .query_row(
                "SELECT count(*) FROM memories WHERE embedding_enc IS NULL AND embedding_model IS NULL",
                [],
                |r| r.get(0),
            )
            .expect("new columns");
        assert_eq!(rows, 2, "the memories themselves stay");
        let v11: i64 = conn
            .query_row("SELECT count(*) FROM schema_migrations WHERE version = 11", [], |r| r.get(0))
            .expect("v11");
        assert_eq!(v11, 1);
    }

    /// Issue #63a: a version-11 database gains the append-only `usage_events` ledger once, with
    /// its start time recorded; the ledger refuses `UPDATE` and `DELETE`.
    #[test]
    fn version_11_database_gains_an_append_only_usage_ledger() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''), (11, '');",
        )
        .expect("v11");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let started: String = conn
            .query_row("SELECT applied_at FROM schema_migrations WHERE version = 12", [], |r| r.get(0))
            .expect("v12");
        assert!(!started.is_empty());
        let columns: Vec<String> = conn
            .prepare("SELECT name FROM pragma_table_info('usage_events') ORDER BY cid")
            .expect("columns")
            .query_map([], |r| r.get(0))
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("names");
        assert!(!columns.iter().any(|c| c.contains("thread") || c.contains("message") || c.contains("domain")), "{columns:?}");
        assert_eq!(columns.len(), 17);

        conn.execute_batch(
            "INSERT INTO usage_events VALUES ('u1', '2026-12-01T00:00:00Z', 'cloud_api', 'anthropic', 'paid-api', 'm', 'full', 'cloud_cleared', 1, 0, 1, 0, 5000000, 0, 0, 1, 10);",
        )
        .expect("insert");
        assert!(conn.execute("UPDATE usage_events SET cost_micro_usd = 0", []).is_err());
        assert!(conn.execute("DELETE FROM usage_events", []).is_err());
        assert!(conn
            .execute_batch("INSERT INTO usage_events VALUES ('u2', 'x', 'cloud', 'a', 'b', 'm', 'full', 'cloud_cleared', 1, 0, 1, 0, 0, 0, 0, 0, 0);")
            .is_err(), "unknown lane");
        let cost: i64 = conn
            .query_row("SELECT sum(cost_micro_usd) FROM usage_events", [], |r| r.get(0))
            .expect("sum");
        assert_eq!(cost, 5_000_000);
    }

    /// Issue #69: a version-12 database gains `proactive_insights.snoozed_until` and `task_id`
    /// once; existing insights keep everything and are neither snoozed nor linked.
    #[test]
    fn version_12_database_gains_insight_snooze_and_task_link() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
            MIGRATION_V12,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''), (11, ''), (12, '');
             INSERT INTO proactive_insights (id, fingerprint, title_enc, body_enc, redacted_summary, domain, trust, severity, acknowledged, created_at)
                VALUES ('i1', 'fp', x'00', x'00', 'safe', 'tasks', 'trusted_user', 'info', 0, '1');",
        )
        .expect("v12 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let row: (String, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT redacted_summary, snoozed_until, task_id FROM proactive_insights WHERE id = 'i1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("old insight");
        assert_eq!(row, ("safe".to_owned(), None, None));
        let v13: i64 = conn
            .query_row("SELECT count(*) FROM schema_migrations WHERE version = 13", [], |r| r.get(0))
            .expect("v13");
        assert_eq!(v13, 1);
    }
    /// Issue #78: a version-13 database gains the memory lifecycle once. Existing memories stay,
    /// active (no `superseded_by`, `archived_at` or `fact_key`), and the conflicts table is empty.
    #[test]
    fn version_13_database_gains_the_memory_lifecycle_and_keeps_memories_active() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
            MIGRATION_V12,
            MIGRATION_V13,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''), (11, ''), (12, ''), (13, '');
             INSERT INTO memories (id, title_enc, fts_title, fts_body, content_enc, domain, trust, source_refs_json, created_at, updated_at)
                VALUES ('m1', x'00', '', '', x'00', 'notes', 'trusted_user', '[]', '1', '1'),
                       ('m2', x'00', '', '', x'00', 'notes', 'untrusted_external', '[]', '2', '2');",
        )
        .expect("v13 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let active: i64 = conn
            .query_row(
                "SELECT count(*) FROM memories
                 WHERE superseded_by IS NULL AND superseded_at IS NULL AND archived_at IS NULL AND fact_key IS NULL",
                [],
                |r| r.get(0),
            )
            .expect("active");
        assert_eq!(active, 2);
        let conflicts: i64 = conn
            .query_row("SELECT count(*) FROM memory_conflicts", [], |r| r.get(0))
            .expect("conflicts table");
        assert_eq!(conflicts, 0);
        let v14: i64 = conn
            .query_row("SELECT count(*) FROM schema_migrations WHERE version = 14", [], |r| r.get(0))
            .expect("v14");
        assert_eq!(v14, 1);
        // The guard is live on upgraded data: the untrusted row cannot hide the trusted one.
        assert!(conn
            .execute("UPDATE memories SET superseded_by = 'm2' WHERE id = 'm1'", [])
            .is_err());
        conn.execute("UPDATE memories SET superseded_by = 'm1' WHERE id = 'm2'", [])
            .expect("trusted over untrusted");
        // Status and resolution must agree, and the kind is a closed set.
        assert!(conn
            .execute(
                "INSERT INTO memory_conflicts (id, old_memory_id, new_memory_id, kind, status, created_at)
                 VALUES ('c1', 'm1', 'm2', 'same_subject', 'resolved', '3')",
                [],
            )
            .is_err());
        assert!(conn
            .execute(
                "INSERT INTO memory_conflicts (id, old_memory_id, new_memory_id, kind, status, created_at)
                 VALUES ('c1', 'm1', 'm2', 'free text', 'open', '3')",
                [],
            )
            .is_err());
        conn.execute(
            "INSERT INTO memory_conflicts (id, old_memory_id, new_memory_id, kind, status, created_at)
             VALUES ('c1', 'm1', 'm2', 'same_subject', 'open', '3')",
            [],
        )
        .expect("valid conflict");
        conn.execute("DELETE FROM memories WHERE id = 'm1'", []).expect("delete");
        let (superseded, conflicts): (Option<String>, i64) = conn
            .query_row(
                "SELECT (SELECT superseded_by FROM memories WHERE id = 'm2'), (SELECT count(*) FROM memory_conflicts)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("after delete");
        assert_eq!((superseded, conflicts), (None, 0));
    }

    /// Issue #80 (ADR-050): a version-14 database keeps every conflict row (ids, kind, status,
    /// resolution, times) through the V15 rebuild; the widened `kind` accepts the judge's labels
    /// and still refuses free text; the unique pair, the status/resolution check and the delete
    /// trigger still hold. Fails without V15 (the judge's kinds are refused) or if the rebuild
    /// loses the trigger (the conflict row survives its memory's deletion).
    #[test]
    fn version_14_database_keeps_its_conflicts_and_gains_the_judge_kinds() {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.execute_batch("PRAGMA foreign_keys = ON;").expect("fk");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
            MIGRATION_V12,
            MIGRATION_V13,
            MIGRATION_V14,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''), (11, ''), (12, ''), (13, ''), (14, '');
             INSERT INTO memories (id, title_enc, fts_title, fts_body, content_enc, domain, trust, source_refs_json, created_at, updated_at)
                VALUES ('m1', x'00', '', '', x'00', 'notes', 'trusted_user', '[]', '1', '1'),
                       ('m2', x'00', '', '', x'00', 'notes', 'trusted_user', '[]', '2', '2'),
                       ('m3', x'00', '', '', x'00', 'notes', 'trusted_user', '[]', '3', '3');
             INSERT INTO memory_conflicts (id, old_memory_id, new_memory_id, kind, status, resolution, created_at, resolved_at)
                VALUES ('c1', 'm1', 'm2', 'same_subject', 'open', NULL, '4', NULL),
                       ('c2', 'm2', 'm3', 'same_subject', 'dismissed', 'keep_both', '5', '6');",
        )
        .expect("v14 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let rows: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT id || old_memory_id || new_memory_id || kind || status
                        || coalesce(resolution, '-') || created_at || coalesce(resolved_at, '-')
                     FROM memory_conflicts ORDER BY id",
                )
                .expect("prepare");
            stmt.query_map([], |r| r.get(0))
                .expect("rows")
                .collect::<Result<_, _>>()
                .expect("collect")
        };
        assert_eq!(
            rows,
            ["c1m1m2same_subjectopen-4-", "c2m2m3same_subjectdismissedkeep_both56"]
        );
        let v15: i64 = conn
            .query_row("SELECT count(*) FROM schema_migrations WHERE version = 15", [], |r| r.get(0))
            .expect("v15");
        assert_eq!(v15, 1);
        for kind in ["judged_same", "judged_contradicts"] {
            conn.execute(
                "INSERT INTO memory_conflicts (id, old_memory_id, new_memory_id, kind, status, created_at)
                 VALUES (?1, 'm1', 'm3', ?2, 'open', '7')",
                rusqlite::params![format!("j-{kind}"), kind],
            )
            .expect("judge kind accepted");
            conn.execute("DELETE FROM memory_conflicts WHERE id = ?1", [format!("j-{kind}")])
                .expect("cleanup");
        }
        for (kind, status) in [("free text", "open"), ("judged_same", "resolved")] {
            assert!(conn
                .execute(
                    "INSERT INTO memory_conflicts (id, old_memory_id, new_memory_id, kind, status, created_at)
                     VALUES ('bad', 'm1', 'm3', ?1, ?2, '7')",
                    rusqlite::params![kind, status],
                )
                .is_err(), "{kind} {status}");
        }
        // The pair stays unique and a memory's deletion still drops its conflict rows.
        assert!(conn
            .execute(
                "INSERT INTO memory_conflicts (id, old_memory_id, new_memory_id, kind, status, created_at)
                 VALUES ('dup', 'm1', 'm2', 'judged_same', 'open', '7')",
                [],
            )
            .is_err());
        // The re-created delete trigger brings back what the deleted memory superseded (the
        // foreign key's cascade alone would drop the conflict rows, but never this).
        conn.execute("UPDATE memories SET superseded_by = 'm2' WHERE id = 'm1'", [])
            .expect("supersede");
        conn.execute("DELETE FROM memories WHERE id = 'm2'", []).expect("delete");
        let (left, superseded): (i64, Option<String>) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM memory_conflicts),
                        (SELECT superseded_by FROM memories WHERE id = 'm1')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("left");
        assert_eq!((left, superseded), (0, None));
        let indexes: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'index'
                 AND name IN ('idx_memory_conflicts_status_created', 'idx_memory_conflicts_new')",
                [],
                |r| r.get(0),
            )
            .expect("indexes");
        assert_eq!(indexes, 2);
    }

    /// Issue #83 (ADR-051): a version-15 database gains the custom-view tables once, keeps its
    /// data, and the new tables enforce their shape: revision numbers start at 1, a revision
    /// needs an existing view, the pair is unique, and deleting a view takes its history.
    /// Fails without V16 (no such table).
    #[test]
    fn version_15_database_gains_custom_views_once() {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.execute_batch("PRAGMA foreign_keys = ON;").expect("fk");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
            MIGRATION_V12,
            MIGRATION_V13,
            MIGRATION_V14,
            MIGRATION_V15,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''), (11, ''), (12, ''), (13, ''), (14, ''), (15, '');
             INSERT INTO memories (id, title_enc, fts_title, fts_body, content_enc, domain, trust, source_refs_json, created_at, updated_at)
                VALUES ('m1', x'00', '', '', x'00', 'notes', 'trusted_user', '[]', '1', '1');",
        )
        .expect("v15 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let (v16, memories): (i64, i64) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM schema_migrations WHERE version = 16),
                        (SELECT count(*) FROM memories)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("counts");
        assert_eq!((v16, memories), (1, 1));

        conn.execute_batch(
            "INSERT INTO custom_views (id, spec_enc, current_rev, created_at, updated_at)
                VALUES ('v1', x'00', 1, '1', '1');
             INSERT INTO custom_view_revisions (view_id, rev, spec_enc, created_at)
                VALUES ('v1', 1, x'00', '1'), ('v1', 2, x'00', '2');",
        )
        .expect("view rows");
        for sql in [
            "INSERT INTO custom_views (id, spec_enc, current_rev, created_at, updated_at) VALUES ('v2', x'00', 0, '1', '1')",
            "INSERT INTO custom_view_revisions (view_id, rev, spec_enc, created_at) VALUES ('v1', 0, x'00', '1')",
            "INSERT INTO custom_view_revisions (view_id, rev, spec_enc, created_at) VALUES ('v1', 2, x'00', '3')",
            "INSERT INTO custom_view_revisions (view_id, rev, spec_enc, created_at) VALUES ('ghost', 1, x'00', '1')",
        ] {
            assert!(conn.execute(sql, []).is_err(), "{sql}");
        }
        conn.execute("DELETE FROM custom_views WHERE id = 'v1'", []).expect("delete");
        let left: i64 = conn
            .query_row("SELECT count(*) FROM custom_view_revisions", [], |r| r.get(0))
            .expect("left");
        assert_eq!(left, 0);
    }

    /// Issue #100 (ADR-061): a version-16 database gains the sealed-embedding columns on
    /// `raw_captures` and `tasks` once, keeps its rows (with no embedding), and gains no plaintext
    /// vector column. Fails without V17 (no such column).
    #[test]
    fn version_16_database_gains_sealed_capture_and_task_embeddings_once() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
            MIGRATION_V12,
            MIGRATION_V13,
            MIGRATION_V14,
            MIGRATION_V15,
            MIGRATION_V16,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''), (11, ''), (12, ''), (13, ''), (14, ''), (15, ''), (16, '');
             INSERT INTO raw_captures (id, source, content_enc, domain, trust, captured_at, expires_at)
                VALUES ('c1', 'imap:x', x'00', 'email', 'untrusted_external', '1', '2');
             INSERT INTO tasks (id, title_enc, status, priority, domain, trust, created_at, updated_at)
                VALUES ('t1', x'00', 'open', 1, 'tasks', 'trusted_user', '1', '1');",
        )
        .expect("v16 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let (v17, unembedded): (i64, i64) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM schema_migrations WHERE version = 17),
                        (SELECT count(*) FROM raw_captures WHERE embedding_enc IS NULL AND embedding_model IS NULL)
                      + (SELECT count(*) FROM tasks WHERE embedding_enc IS NULL AND embedding_model IS NULL)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("counts");
        assert_eq!((v17, unembedded), (1, 2));
        for table in ["raw_captures", "tasks"] {
            let plaintext: i64 = conn
                .query_row(
                    &format!("SELECT count(*) FROM pragma_table_info('{table}') WHERE name = 'embedding'"),
                    [],
                    |r| r.get(0),
                )
                .expect("columns");
            assert_eq!(plaintext, 0, "{table} must have no plaintext embedding column");
        }
    }

    /// Issue #101 (ADR-062): a version-17 database gains `action_kind` (NULL: the row keeps its
    /// old AAD) and `created_trust` (the owner's existing schedules: `trusted_user`) once, and
    /// keeps its schedules. Fails without V18 (no such column).
    #[test]
    fn version_17_database_gains_schedule_kind_and_trust_once() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
            MIGRATION_V12,
            MIGRATION_V13,
            MIGRATION_V14,
            MIGRATION_V15,
            MIGRATION_V16,
            MIGRATION_V17,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''), (11, ''), (12, ''), (13, ''), (14, ''), (15, ''), (16, ''), (17, '');
             INSERT INTO scheduled_jobs (id, name_enc, trigger_json, misfire_policy_json, action_enc, created_at, updated_at)
                VALUES ('j1', x'00', '{}', '{}', x'00', '1', '1');",
        )
        .expect("v17 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let (v18, kind, trust, origin, local_only): (i64, Option<String>, String, String, i64) =
            conn.query_row(
                "SELECT (SELECT count(*) FROM schema_migrations WHERE version = 18),
                        action_kind, created_trust, origin_domains, origin_local_only
                 FROM scheduled_jobs WHERE id = 'j1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .expect("row");
        assert_eq!(
            (v18, kind, trust.as_str(), origin.as_str(), local_only),
            (1, None, "trusted_user", "", 0)
        );
    }

    /// Issue #101b: a version-18 database gains `scheduled_jobs.consecutive_failures` (default 0),
    /// `job_runs.delivery_outcome` (NULL), and `chat_threads.scheduled_job_id` (NULL) once,
    /// preserving all existing rows. Fails without V19 (no such column).
    #[test]
    fn version_18_database_gains_backoff_delivery_outcome_and_scheduled_thread_owner_once() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
            MIGRATION_V12,
            MIGRATION_V13,
            MIGRATION_V14,
            MIGRATION_V15,
            MIGRATION_V16,
            MIGRATION_V17,
            MIGRATION_V18,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''), (11, ''), (12, ''), (13, ''), (14, ''), (15, ''), (16, ''), (17, ''), (18, '');
             INSERT INTO scheduled_jobs (id, name_enc, trigger_json, misfire_policy_json, action_enc, created_at, updated_at)
                VALUES ('j1', x'00', '{}', '{}', x'00', '1', '1');
             INSERT INTO job_runs (id, job_id, scheduled_for, started_at, finished_at, outcome)
                VALUES ('r1', 'j1', '1', '1', '1', 'succeeded');
             INSERT INTO chat_threads (id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at)
                VALUES ('t1', x'00', '[]', 'trusted_user', 0, '1', '1');",
        )
        .expect("v18 data");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let (v19, failures, delivery, owner): (i64, i64, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM schema_migrations WHERE version = 19),
                        (SELECT consecutive_failures FROM scheduled_jobs WHERE id = 'j1'),
                        (SELECT delivery_outcome FROM job_runs WHERE id = 'r1'),
                        (SELECT scheduled_job_id FROM chat_threads WHERE id = 't1')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .expect("row");
        assert_eq!((v19, failures, delivery, owner), (1, 0, None, None));
    }

    /// Issue #115a (`ADR-063`): a version-19 database gains the encrypted `emails` and
    /// `calendar_events` tables and their indexes once, enforcing closed status/boolean checks
    /// and unique `(source, external_id)` / `(source, calendar_id, external_id)` constraints.
    /// Fails without V20 (`no such table: emails`).
    #[test]
    fn version_19_database_gains_encrypted_email_and_calendar_tables_once() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
            MIGRATION_V12,
            MIGRATION_V13,
            MIGRATION_V14,
            MIGRATION_V15,
            MIGRATION_V16,
            MIGRATION_V17,
            MIGRATION_V18,
            MIGRATION_V19,
        ] {
            conn.execute_batch(batch).expect("old schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''),
                       (11, ''), (12, ''), (13, ''), (14, ''), (15, ''), (16, ''), (17, ''), (18, ''), (19, '');",
        )
        .expect("v19");

        apply_migrations(&mut conn).expect("upgrade");
        apply_migrations(&mut conn).expect("reopen is a no-op");

        let v20: i64 = conn
            .query_row(
                "SELECT count(*) FROM schema_migrations WHERE version = 20",
                [],
                |r| r.get(0),
            )
            .expect("v20");
        assert_eq!(v20, 1);

        for table in ["emails", "calendar_events", "vault_meta"] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                    [table],
                    |r| r.get(0),
                )
                .expect("table");
            assert!(exists, "{table}");
            if table == "vault_meta" {
                continue;
            }
            // Verify zero plaintext PII columns exist on disk (including raw external_id,
            // calendar_id, and thread_key which must be blind-indexed).
            let cols: Vec<String> = conn
                .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
                .expect("cols")
                .query_map([], |r| r.get(0))
                .expect("rows")
                .collect::<Result<_, _>>()
                .expect("names");
            for forbidden in [
                "subject",
                "from",
                "snippet",
                "body",
                "title",
                "location",
                "attendees",
                "external_id",
                "calendar_id",
                "thread_key",
            ] {
                assert!(
                    !cols.iter().any(|c| c == forbidden),
                    "{table} must not store plaintext column {forbidden}: {cols:?}"
                );
            }
        }

        // Closed CHECK constraints reject invalid calendar status, non-boolean flags, and non-untrusted trust.
        assert!(conn
            .execute(
                "INSERT INTO calendar_events (id, source, external_id_index, calendar_id_index, starts_at, ends_at, status, payload_enc, updated_at)
                 VALUES ('c1', 's', 'e1', 'cal1', '2026-12-09T00:00:00Z', '2026-12-09T01:00:00Z', 'bogus', x'00', '2026-12-09T00:00:00Z')",
                [],
            )
            .is_err());
        assert!(conn
            .execute(
                "INSERT INTO calendar_events (id, source, external_id_index, calendar_id_index, starts_at, ends_at, trust, payload_enc, updated_at)
                 VALUES ('c2', 's', 'e2', 'cal1', '2026-12-09T00:00:00Z', '2026-12-09T01:00:00Z', 'trusted_user', x'00', '2026-12-09T00:00:00Z')",
                [],
            )
            .is_err());
        assert!(conn
            .execute(
                "INSERT INTO emails (id, source, external_id_index, received_at, is_unread, payload_enc, updated_at)
                 VALUES ('e1', 's', 'm1', '2026-12-09T00:00:00Z', 2, x'00', '2026-12-09T00:00:00Z')",
                [],
            )
            .is_err());
        assert!(conn
            .execute(
                "INSERT INTO emails (id, source, external_id_index, received_at, trust, payload_enc, updated_at)
                 VALUES ('e2', 's', 'm2', '2026-12-09T00:00:00Z', 'trusted_user', x'00', '2026-12-09T00:00:00Z')",
                [],
            )
            .is_err());
    }

    /// Issue #104 (`ADR-066`): a version-20 database upgrades idempotently to version 21,
    /// preserving pre-V21 insights with `expires_at = NULL` and `resolution_reason = NULL`, and
    /// enforces the closed `CHECK` constraint on `resolution_reason`.
    #[test]
    fn version_20_database_gains_insight_lifecycles_and_enforces_reason_check() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
            MIGRATION_V12,
            MIGRATION_V13,
            MIGRATION_V14,
            MIGRATION_V15,
            MIGRATION_V16,
            MIGRATION_V17,
            MIGRATION_V18,
            MIGRATION_V19,
            MIGRATION_V20,
        ] {
            conn.execute_batch(batch).expect("v20 schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''),
                       (11, ''), (12, ''), (13, ''), (14, ''), (15, ''), (16, ''), (17, ''), (18, ''), (19, ''), (20, '');
             INSERT INTO proactive_insights
                (id, fingerprint, title_enc, body_enc, redacted_summary, domain, trust, severity, acknowledged, created_at)
             VALUES ('pre-v21', 'fp:old', x'00', x'00', 'safe', 'tasks', 'trusted_user', 'info', 0, '2026-12-09T00:00:00Z');",
        )
        .expect("v20 seed");

        apply_migrations(&mut conn).expect("upgrade to v21");
        apply_migrations(&mut conn).expect("reopen is idempotent");

        let v21: i64 = conn
            .query_row(
                "SELECT count(*) FROM schema_migrations WHERE version = 21",
                [],
                |r| r.get(0),
            )
            .expect("v21");
        assert_eq!(v21, 1);

        let (expires_at, reason): (Option<String>, Option<String>) = conn
            .query_row(
                "SELECT expires_at, resolution_reason FROM proactive_insights WHERE id = 'pre-v21'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("preserved row");
        assert_eq!(expires_at, None);
        assert_eq!(reason, None);

        // Closed CHECK constraint rejects any unknown resolution_reason.
        assert!(conn
            .execute(
                "UPDATE proactive_insights SET resolution_reason = 'invalid_reason' WHERE id = 'pre-v21'",
                [],
            )
            .is_err());

        // Every valid reason (and NULL) is accepted.
        for valid in [
            Some("dismissed"),
            Some("done"),
            Some("expired"),
            Some("resolved_in_chat"),
            Some("oauth_healed"),
            Some("approval_executed"),
            None,
        ] {
            conn.execute(
                "UPDATE proactive_insights SET resolution_reason = ?1 WHERE id = 'pre-v21'",
                rusqlite::params![valid],
            )
            .unwrap_or_else(|err| panic!("reason {valid:?} should be accepted: {err}"));
        }
    }

    /// Issue #114 (`ADR-067`): a version-21 database upgrades idempotently to version 22, gaining
    /// `vault_photos` and its indexes while enforcing SQLite `CHECK` constraints on `mime_type`,
    /// `byte_len`, `width`, `height`, and `trust`.
    #[test]
    fn version_21_database_gains_vault_photos_with_check_constraints() {
        let mut conn = Connection::open_in_memory().expect("open");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
            MIGRATION_V12,
            MIGRATION_V13,
            MIGRATION_V14,
            MIGRATION_V15,
            MIGRATION_V16,
            MIGRATION_V17,
            MIGRATION_V18,
            MIGRATION_V19,
            MIGRATION_V20,
            MIGRATION_V21,
        ] {
            conn.execute_batch(batch).expect("v21 schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''),
                       (11, ''), (12, ''), (13, ''), (14, ''), (15, ''), (16, ''), (17, ''), (18, ''), (19, ''), (20, ''), (21, '');",
        )
        .expect("v21 seed");

        apply_migrations(&mut conn).expect("upgrade to v22");
        apply_migrations(&mut conn).expect("reopen is idempotent");

        let v22: i64 = conn
            .query_row(
                "SELECT count(*) FROM schema_migrations WHERE version = 22",
                [],
                |r| r.get(0),
            )
            .expect("v22");
        assert_eq!(v22, 1);

        for index in [
            "idx_vault_photos_taken_at",
            "idx_vault_photos_source_taken_at",
            "idx_vault_photos_ingested_at",
        ] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1)",
                    [index],
                    |r| r.get(0),
                )
                .expect("index");
            assert!(exists, "{index}");
        }

        // Valid insert succeeds.
        conn.execute(
            "INSERT INTO vault_photos
                (id, source, external_id_index, taken_at, ingested_at, mime_type, byte_len, width, height, trust, meta_enc, thumb_enc)
             VALUES ('p1', 'google:photos:me', 'idx1', '2026-07-04T00:00:00Z', '2026-12-09T00:00:00Z', 'image/jpeg', 128, 640, 480, 'untrusted_external', x'00', x'00')",
            [],
        )
        .expect("valid vault photo");

        // Invalid MIME, oversized byte_len, invalid dimensions, or trusted_user must be refused.
        for bad_sql in [
            "INSERT INTO vault_photos (id, source, external_id_index, taken_at, ingested_at, mime_type, byte_len, width, height, trust, meta_enc, thumb_enc)
             VALUES ('p2', 's', 'i2', '2026-07-04T00:00:00Z', '2026-12-09T00:00:00Z', 'image/svg+xml', 128, 640, 480, 'untrusted_external', x'00', x'00')",
            "INSERT INTO vault_photos (id, source, external_id_index, taken_at, ingested_at, mime_type, byte_len, width, height, trust, meta_enc, thumb_enc)
             VALUES ('p3', 's', 'i3', '2026-07-04T00:00:00Z', '2026-12-09T00:00:00Z', 'image/png', 1048577, 640, 480, 'untrusted_external', x'00', x'00')",
            "INSERT INTO vault_photos (id, source, external_id_index, taken_at, ingested_at, mime_type, byte_len, width, height, trust, meta_enc, thumb_enc)
             VALUES ('p4', 's', 'i4', '2026-07-04T00:00:00Z', '2026-12-09T00:00:00Z', 'image/webp', 128, 4097, 480, 'untrusted_external', x'00', x'00')",
            "INSERT INTO vault_photos (id, source, external_id_index, taken_at, ingested_at, mime_type, byte_len, width, height, trust, meta_enc, thumb_enc)
             VALUES ('p5', 's', 'i5', '2026-07-04T00:00:00Z', '2026-12-09T00:00:00Z', 'image/jpeg', 128, 640, 480, 'trusted_user', x'00', x'00')",
            "INSERT INTO vault_photos (id, source, external_id_index, taken_at, ingested_at, mime_type, byte_len, width, height, trust, meta_enc, thumb_enc)
             VALUES ('p6', 's', 'i6', '2026-07-04T00:00:00Z', '2026-12-09T00:00:00Z', 'image/jpeg', 0, 640, 480, 'untrusted_external', x'00', x'00')",
        ] {
            assert!(conn.execute(bad_sql, []).is_err(), "expected CHECK failure: {bad_sql}");
        }
    }

    /// Issue #107 (`ADR-072`, review N3 / N-8): a version-22 database with `PRAGMA foreign_keys = ON`
    /// and pre-existing `chat_threads` upgrades idempotently to version 23, gaining `spaces`,
    /// `chat_threads.space_id` (`ON DELETE SET NULL`), indexes, and `CHECK (local_only_floor IN (0, 1))`.
    #[test]
    fn version_22_database_gains_spaces_and_thread_space_id() {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable foreign_keys");
        for batch in [
            MIGRATION_V1,
            MIGRATION_V2,
            MIGRATION_V3,
            MIGRATION_V4,
            MIGRATION_V5,
            MIGRATION_V6,
            MIGRATION_V7,
            MIGRATION_V8,
            MIGRATION_V9,
            MIGRATION_V10,
            MIGRATION_V11,
            MIGRATION_V12,
            MIGRATION_V13,
            MIGRATION_V14,
            MIGRATION_V15,
            MIGRATION_V16,
            MIGRATION_V17,
            MIGRATION_V18,
            MIGRATION_V19,
            MIGRATION_V20,
            MIGRATION_V21,
            MIGRATION_V22,
        ] {
            conn.execute_batch(batch).expect("v22 schema");
        }
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, ''), (6, ''), (7, ''), (8, ''), (9, ''), (10, ''),
                       (11, ''), (12, ''), (13, ''), (14, ''), (15, ''), (16, ''), (17, ''), (18, ''), (19, ''), (20, ''), (21, ''), (22, '');
             INSERT INTO chat_threads (id, title_enc, taint_domains_json, trust, created_at, updated_at)
                VALUES ('t-pre-v23', x'00', '[]', 'trusted_user', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');",
        )
        .expect("v22 seed");

        apply_migrations(&mut conn).expect("upgrade to v23");
        apply_migrations(&mut conn).expect("reopen is idempotent");

        let v23: i64 = conn
            .query_row(
                "SELECT count(*) FROM schema_migrations WHERE version = 23",
                [],
                |r| r.get(0),
            )
            .expect("v23");
        assert_eq!(v23, 1);

        // Pre-existing thread survives with `space_id IS NULL`.
        let pre_space_id: Option<String> = conn
            .query_row(
                "SELECT space_id FROM chat_threads WHERE id = 't-pre-v23'",
                [],
                |r| r.get(0),
            )
            .expect("pre-v23 thread");
        assert_eq!(pre_space_id, None);

        for index in ["idx_spaces_updated_at", "idx_chat_threads_space_id"] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1)",
                    [index],
                    |r| r.get(0),
                )
                .expect("index");
            assert!(exists, "{index}");
        }

        // Valid `local_only_floor` values (0 and 1) succeed.
        conn.execute(
            "INSERT INTO spaces (id, domain, local_only_floor, payload_enc, created_at, updated_at)
             VALUES ('s1', 'finance', 1, x'00', '2026-12-09T00:00:00Z', '2026-12-09T00:00:00Z')",
            [],
        )
        .expect("insert local_only_floor=1");
        conn.execute(
            "INSERT INTO spaces (id, domain, local_only_floor, payload_enc, created_at, updated_at)
             VALUES ('s0', 'public', 0, x'00', '2026-12-09T00:00:00Z', '2026-12-09T00:00:00Z')",
            [],
        )
        .expect("insert local_only_floor=0");

        // `CHECK (local_only_floor IN (0, 1))` rejects invalid integers.
        for bad_floor in [-1_i64, 2, 99] {
            assert!(
                conn.execute(
                    "INSERT INTO spaces (id, domain, local_only_floor, payload_enc, created_at, updated_at)
                     VALUES (?1, 'finance', ?2, x'00', '2026-12-09T00:00:00Z', '2026-12-09T00:00:00Z')",
                    rusqlite::params![format!("s-bad-{bad_floor}"), bad_floor],
                )
                .is_err(),
                "expected CHECK failure for local_only_floor={bad_floor}"
            );
        }

        // Foreign key ON DELETE SET NULL keeps the thread intact when its Space is deleted.
        conn.execute(
            "UPDATE chat_threads SET space_id = 's1' WHERE id = 't-pre-v23'",
            [],
        )
        .expect("attach thread to space");
        conn.execute("DELETE FROM spaces WHERE id = 's1'", [])
            .expect("delete space");
        let after_delete: Option<String> = conn
            .query_row(
                "SELECT space_id FROM chat_threads WHERE id = 't-pre-v23'",
                [],
                |r| r.get(0),
            )
            .expect("thread survived space delete");
        assert_eq!(after_delete, None);
    }
}
