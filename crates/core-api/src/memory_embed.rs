//! Encrypted loopback semantic recall (Issue #41, ADR-027): memory embeddings made by the local
//! Ollama server, stored AEAD-sealed, and the query side used by chat recall.
//!
//! Everything here is best effort. Without a loopback Ollama that has a local embedding model,
//! nothing is embedded, recall stays lexical, and no write or turn fails because of it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use core_router::{LocalEmbedder, ModelRouter, MEMORY_EMBED_TIMEOUT, QUERY_EMBED_TIMEOUT};
use core_store::{MemoryStore, QueryEmbedding, SqliteStore};
use zeroize::Zeroizing;

/// Memories embedded per backfill pass.
pub const EMBED_BACKFILL_BATCH: usize = 32;
/// Stop a backfill pass after this many consecutive embed failures (e.g. Ollama offline),
/// so one bad/slow memory does not starve older memories in the batch.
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

    /// Embeds up to [`EMBED_BACKFILL_BATCH`] memories that have no embedding by the current local
    /// model, newest first. Returns how many were sealed and stored.
    pub async fn backfill_once(&self) -> usize {
        let Ok(_guard) = self.backfill_lock.try_lock() else {
            return 0;
        };
        self.backfill_batch().await.0
    }

    async fn backfill_batch(&self) -> (usize, usize) {
        let Some(embedder) = self.embedder.as_ref() else {
            return (0, 0);
        };
        let local = self.router.local_config();
        let Some(model) = embedder.model(&local).await else {
            return (0, 0);
        };
        let Ok(pending) = self
            .store
            .list_unembedded_memories(&model, EMBED_BACKFILL_BATCH)
            .await
        else {
            tracing::warn!("memories to embed could not be listed");
            return (0, 0);
        };
        let pending_len = pending.len();
        let mut stored = 0;
        let mut consecutive_failures = 0;
        for entry in pending {
            let text = Zeroizing::new(format!("{}\n{}", entry.title, entry.content));
            let Some(vector) = embedder.embed(&local, &text, MEMORY_EMBED_TIMEOUT).await else {
                consecutive_failures += 1;
                if consecutive_failures >= MAX_CONSECUTIVE_EMBED_FAILURES {
                    break;
                }
                continue;
            };
            consecutive_failures = 0;
            // The model changed under us: the next pass lists again for the new one.
            if vector.model() != model {
                break;
            }
            match self
                .store
                .set_memory_embedding_if_unchanged(
                    entry.id,
                    vector.model(),
                    vector.vector(),
                    entry.updated_at,
                )
                .await
            {
                Ok(true) => stored += 1,
                Ok(false) => {}
                Err(_) => {
                    tracing::warn!("a memory embedding could not be stored");
                    break;
                }
            }
        }
        if stored > 0 {
            tracing::debug!(count = stored, "memories embedded locally");
        }
        (stored, pending_len)
    }

    /// Embeds what is pending, a batch at a time, up to `max_batches`.
    pub async fn backfill(&self, max_batches: usize) -> usize {
        let Ok(_guard) = self.backfill_lock.try_lock() else {
            return 0;
        };
        let mut total = 0;
        for _ in 0..max_batches {
            let (stored, pending_len) = self.backfill_batch().await;
            total += stored;
            if pending_len < EMBED_BACKFILL_BATCH || stored == 0 {
                break;
            }
        }
        total
    }

    /// After a memory write: embeds pending memories in the background. Never blocks and never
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
