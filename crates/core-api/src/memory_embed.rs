//! Encrypted loopback semantic recall (Issue #41, ADR-027): memory embeddings made by the local
//! Ollama server, stored AEAD-sealed, and the query side used by chat recall. Issue #100
//! (ADR-061): the same backfill also embeds vault captures (mail, calendar, notes, ...) and open
//! tasks, under the same single-flight lock with independent per-kind failure budgets.
//!
//! Everything here is best effort. Without a loopback Ollama that has a local embedding model,
//! nothing is embedded, recall stays lexical, and no write or turn fails because of it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use core_router::{EmbedFailure, LocalEmbedder, ModelRouter, MEMORY_EMBED_TIMEOUT, QUERY_EMBED_TIMEOUT};
use core_store::{MemoryStore, QueryEmbedding, SqliteStore, VaultRecallStore};
use core_types::{MemoryEntry, RawCapture, TaskItem};
use zeroize::Zeroizing;

/// Memories embedded per backfill pass, and likewise tasks and captures (Issue #100).
pub const EMBED_BACKFILL_BATCH: usize = 32;
/// Issue #100: longest text of a memory (title, then content), a task (title, then notes) or a
/// capture (its start: a mail's subject, sender and preview) sent to `/api/embed`, in characters.
/// Never a whole blob, so a long note cannot time out on a CPU embedder pass after pass.
pub const MAX_VAULT_EMBED_CHARS: usize = 2_000;
/// Stop embedding one kind (memories, tasks or captures) in a pass after this many consecutive
/// failed records; each kind has its own budget (Issue #100 review), so failing memories never
/// starve tasks or captures. An unreachable server ends the whole pass at once.
const MAX_CONSECUTIVE_EMBED_FAILURES: usize = 3;
/// Cosine similarity a memory must reach to be recalled by meaning alone. Keeps a turn about
/// nothing in particular from pulling in (and being pinned local by) unrelated memories.
pub const SEMANTIC_MIN_SIMILARITY: f64 = 0.55;

/// See the module documentation.
pub struct MemoryEmbeddings {
    store: Arc<SqliteStore>,
    router: Arc<ModelRouter>,
    /// `None` only if the HTTP client could not be built: embeddings are then off.
    embedder: Option<LocalEmbedder>,
    backfill_lock: tokio::sync::Mutex<()>,
    running: AtomicBool,
    again: AtomicBool,
}

impl std::fmt::Debug for MemoryEmbeddings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryEmbeddings")
            .field("enabled", &self.embedder.is_some())
            .finish_non_exhaustive()
    }
}

impl MemoryEmbeddings {
    /// `configured`: the embedding model the owner named, if any (`daemon.local_embedding_model`).
    pub fn new(store: Arc<SqliteStore>, router: Arc<ModelRouter>, configured: Option<String>) -> Self {
        let embedder = match LocalEmbedder::new(configured) {
            Ok(embedder) => Some(embedder),
            Err(_) => {
                tracing::warn!("local embeddings are unavailable: no HTTP client");
                None
            }
        };
        Self {
            store,
            router,
            embedder,
            backfill_lock: tokio::sync::Mutex::new(()),
            running: AtomicBool::new(false),
            again: AtomicBool::new(false),
        }
    }

    /// The chat prompt as a query vector, within [`QUERY_EMBED_TIMEOUT`], or `None`.
    pub async fn embed_query(&self, text: &str) -> Option<QueryEmbedding> {
        let embedder = self.embedder.as_ref()?;
        let local = self.router.local_config();
        let query = embedder.embed(&local, text, QUERY_EMBED_TIMEOUT).await?;
        Some(query.with_min_similarity(SEMANTIC_MIN_SIMILARITY))
    }

    /// Embeds up to [`EMBED_BACKFILL_BATCH`] memories, tasks and captures each that have no
    /// embedding by the current local model, newest first. Returns how many were sealed and stored.
    pub async fn backfill_once(&self) -> usize {
        let Ok(_guard) = self.backfill_lock.try_lock() else {
            return 0;
        };
        self.backfill_batch().await.0
    }

    /// One pass: up to [`EMBED_BACKFILL_BATCH`] each of memories, tasks and captures, in that
    /// order, each kind with its own budget of [`MAX_CONSECUTIVE_EMBED_FAILURES`]. Blank text is
    /// skipped without counting. An unreachable server (or a model gone) ends the whole pass.
    /// Returns how many were stored and whether any kind had a full batch pending.
    async fn backfill_batch(&self) -> (usize, bool) {
        let Some(embedder) = self.embedder.as_ref() else {
            return (0, false);
        };
        let local = self.router.local_config();
        let Some(model) = embedder.model(&local).await else {
            return (0, false);
        };
        let memories = self
            .store
            .list_unembedded_memories(&model, EMBED_BACKFILL_BATCH)
            .await
            .unwrap_or_else(|_| {
                tracing::warn!("memories to embed could not be listed");
                Vec::new()
            });
        let tasks = self
            .store
            .list_unembedded_tasks(&model, EMBED_BACKFILL_BATCH)
            .await
            .unwrap_or_else(|_| {
                tracing::warn!("tasks to embed could not be listed");
                Vec::new()
            });
        let captures = self
            .store
            .list_unembedded_captures(&model, EMBED_BACKFILL_BATCH)
            .await
            .unwrap_or_else(|_| {
                tracing::warn!("captures to embed could not be listed");
                Vec::new()
            });
        let more = [memories.len(), tasks.len(), captures.len()]
            .iter()
            .any(|&n| n >= EMBED_BACKFILL_BATCH);
        let kinds: [Vec<Pending>; 3] = [
            memories.into_iter().map(Pending::Memory).collect(),
            tasks.into_iter().map(Pending::Task).collect(),
            captures.into_iter().map(Pending::Capture).collect(),
        ];

        let mut stored = 0;
        'pass: for pending in kinds {
            let mut consecutive_failures = 0;
            for item in pending {
                let text = item.embed_text();
                if text.trim().is_empty() {
                    continue;
                }
                let vector = match embedder.try_embed(&local, &text, MEMORY_EMBED_TIMEOUT).await {
                    Ok(vector) => vector,
                    Err(EmbedFailure::Failed) => {
                        consecutive_failures += 1;
                        if consecutive_failures >= MAX_CONSECUTIVE_EMBED_FAILURES {
                            // This kind only: the next one gets its own budget.
                            break;
                        }
                        continue;
                    }
                    // The server is gone or has no embedding model: nothing else can work now.
                    Err(EmbedFailure::Unreachable | EmbedFailure::Unavailable) => break 'pass,
                };
                consecutive_failures = 0;
                // The model changed under us: the next pass lists again for the new one.
                if vector.model() != model {
                    break 'pass;
                }
                match item.store(&self.store, &vector).await {
                    Ok(true) => stored += 1,
                    Ok(false) => {}
                    Err(_) => {
                        tracing::warn!(kind = item.kind(), "an embedding could not be stored");
                        break 'pass;
                    }
                }
            }
        }
        if stored > 0 {
            tracing::debug!(count = stored, "vault records embedded locally");
        }
        (stored, more)
    }

    /// Embeds what is pending, a batch at a time, up to `max_batches`.
    pub async fn backfill(&self, max_batches: usize) -> usize {
        let Ok(_guard) = self.backfill_lock.try_lock() else {
            return 0;
        };
        let mut total = 0;
        for _ in 0..max_batches {
            let (stored, more) = self.backfill_batch().await;
            total += stored;
            if !more || stored == 0 {
                break;
            }
        }
        total
    }

    /// After a memory or task write: embeds what is pending in the background. Never blocks and never
    /// fails; a pass already running runs once more instead of starting a second one.
    pub fn nudge(self: &Arc<Self>) {
        if self.embedder.is_none() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        self.again.store(true, Ordering::SeqCst);
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = Arc::clone(self);
        runtime.spawn(async move {
            loop {
                while this.again.swap(false, Ordering::SeqCst) {
                    this.backfill(4).await;
                }
                this.running.store(false, Ordering::SeqCst);
                // A nudge that came in after the last check, and found us still running.
                if !this.again.load(Ordering::SeqCst) || this.running.swap(true, Ordering::SeqCst) {
                    break;
                }
            }
        });
    }
}

/// A record waiting for its embedding.
enum Pending {
    Memory(MemoryEntry),
    Task(TaskItem),
    Capture(RawCapture),
}

impl Pending {
    const fn kind(&self) -> &'static str {
        match self {
            Self::Memory(_) => "memory",
            Self::Task(_) => "task",
            Self::Capture(_) => "capture",
        }
    }

    /// What is embedded: at most [`MAX_VAULT_EMBED_CHARS`] characters (whole `char`s, so UTF-8
    /// safe). Zeroized when dropped.
    fn embed_text(&self) -> Zeroizing<String> {
        let bounded = |text: &str| -> Zeroizing<String> {
            Zeroizing::new(text.chars().take(MAX_VAULT_EMBED_CHARS).collect())
        };
        match self {
            Self::Memory(entry) => {
                let joined = Zeroizing::new(format!("{}\n{}", entry.title, entry.content));
                bounded(&joined)
            }
            Self::Task(task) => {
                let joined = Zeroizing::new(match &task.notes {
                    Some(notes) => format!("{}\n{notes}", task.title),
                    None => task.title.clone(),
                });
                bounded(&joined)
            }
            Self::Capture(capture) => bounded(&capture.content),
        }
    }

    /// Seals `vector` for the record: memories and tasks only if unchanged since listed (CAS on
    /// `updated_at`), captures (never edited in place) if still there with the same labels.
    async fn store(&self, store: &SqliteStore, vector: &QueryEmbedding) -> core_store::StoreResult<bool> {
        match self {
            Self::Memory(entry) => {
                store
                    .set_memory_embedding_if_unchanged(entry.id, vector.model(), vector.vector(), entry.updated_at)
                    .await
            }
            Self::Task(task) => {
                store
                    .set_task_embedding_if_unchanged(task.id, vector.model(), vector.vector(), task.updated_at)
                    .await
            }
            Self::Capture(capture) => {
                store
                    .set_capture_embedding(capture.id, vector.model(), vector.vector())
                    .await
            }
        }
    }
}
