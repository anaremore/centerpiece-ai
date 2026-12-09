//! Layer B: the stored records that match a turn's words, each with its own domain and trust,
//! and the records a turn recalled, as named on its `event: start` (Issue #65).

use std::collections::BTreeSet;

use chrono::Utc;
use core_router::RetrievedContext;
use core_store::{
    CaptureSearchFilter, HealthMetricFilter, LedgerFilter, LedgerStore, MemoryFilter,
    MemorySearchHit, MemoryStore, QueryEmbedding, TaskSearchFilter, TimeSeriesStore,
    VaultRecallStore,
};
use core_types::{DomainTag, HealthMetric, LedgerTransaction, MemoryEntry, TrustTaint};
use serde::Serialize;

use crate::{error::ApiError, AppState};

use super::truncate_chars;

/// Memories added to a turn that asks for them.
const MAX_RETRIEVED_MEMORIES: usize = 4;
/// Ledger rows added to a turn whose words name a merchant or category.
const MAX_RETRIEVED_TRANSACTIONS: usize = 3;
/// Health metric types looked up for a turn, and readings shown per type.
const MAX_RETRIEVED_METRIC_TYPES: usize = 2;
const MAX_READINGS_PER_METRIC: usize = 3;
/// Broad fallback (Issue #13a): when a `finance` turn names no merchant or category, the most
/// recent ledger rows, with a summary line.
const MAX_RECENT_TRANSACTIONS: usize = 15;
/// Broad fallback: when a `health` turn names no stored metric, the latest readings of this many
/// metric types (each capped to [`MAX_READINGS_PER_METRIC`]), from this many recent readings.
const MAX_RECENT_METRIC_TYPES: usize = 4;
const RECENT_READINGS_SCAN: usize = 64;
/// Account balances (SimpleFIN balance memories) added to every `finance` turn, and how many
/// balance memories are read for them (selected by `source_ref` in SQL).
const MAX_ACCOUNT_BALANCES: usize = 8;
const BALANCE_SCAN_LIMIT: usize = 200;
/// Open tasks added to a turn whose words overlap their title.
const MAX_RETRIEVED_TASKS: usize = 3;
/// Unconsolidated captures added to a turn, and how far back they are looked for.
const MAX_RETRIEVED_CAPTURES: usize = 2;
const CAPTURE_LOOKBACK_HOURS: i64 = 72;
/// Longest piece of a capture put in front of the model.
const MAX_CAPTURE_CHARS: usize = 600;
/// Longest piece of a memory's text put in front of the model. Drop-folder notes can be whole
/// documents; this keeps the prompt and a pending consent question bounded.
pub(super) const MAX_MEMORY_CHARS: usize = 1_500;
/// Issue #65: the stored records a turn recalled, named on its `event: start`, at most this many,
/// each label at most this many characters.
pub(super) const MAX_RECALLED_ITEMS: usize = 8;
pub(super) const MAX_RECALLED_LABEL_CHARS: usize = 80;
/// How each kind of retrieved record starts as model context; [`recalled_item`] reads it back.
pub(super) const TASK_CONTEXT_PREFIX: &str = "Open task: ";
const TRANSACTION_CONTEXT_PREFIX: &str = "Transaction: ";
const LEDGER_SUMMARY_PREFIX: &str = "Recent transactions summary: ";
const READING_CONTEXT_PREFIX: &str = "Health reading: ";
pub(super) const CAPTURE_CONTEXT_PREFIX: &str = "Recent capture (";

/// Issue #99 (`ADR-060`): how much of the vault a turn's Layer B may read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecallMode {
    /// Every record that matches the turn's words, each keeping its own domain and trust.
    ///
    /// Read as two legs (Issue #99 review): the [`Self::Filtered`] leg, then the
    /// `UntrustedExternal` memories, tasks and captures in a leg of their own. Untrusted records
    /// can therefore never crowd a record of the user's own out of the bounded top-K: every record
    /// [`Self::Filtered`] returns, `Full` returns too, plus every ledger row that matches.
    ///
    /// Issue #100 (`ADR-061`): tasks and captures are also recalled by meaning (hybrid RRF over
    /// their sealed embeddings): the user's own in every domain, as in [`Self::Filtered`], and
    /// `UntrustedExternal` ones only within the turn's own personal domains (`email`, `calendar`
    /// for "when is my Colorado trip?"), never by meaning when the turn names none.
    Full,
    /// Only records stored as `public`: an explicit `public` choice and nothing else. Issue #100:
    /// tasks and captures are never recalled by meaning here, only by their words.
    PublicOnly,
    /// Nothing personal was found in the Stage 1 floor or Stage 2, and Stage 3 said `world` /
    /// `chat` or did not answer: the user's own (`TrustedUser`) memories, tasks and captures, every
    /// health reading that matches, and ledger rows that match through a distinctive merchant
    /// word. Left out: `UntrustedExternal` memories, tasks and captures (newsletters, captured mail
    /// and pages), filtered in the query before the top-K, and ledger rows matched only through an
    /// everyday word or brand (`APPLE`, `SHELL`, `TARGET`). The user's own records still pin the
    /// turn.
    ///
    /// Issue #100: the semantic leg over tasks and captures reads `TrustedUser` rows only (in SQL,
    /// before the top-K), in every domain, so no newsletter can reach a `world` / `chat` turn by
    /// fuzzy similarity.
    Filtered,
}

/// Layer B: records across the stores that match the salient words of `message`, each carrying
/// its own stored domain and trust into the router. Bounded per store, so a turn stays fast.
///
/// `public_only` keeps only records stored as `public`: stores that hold only personal data
/// (`ledger_transactions`, `health_metrics`) are not read at all, and the others are filtered in
/// SQL, with a final check on top.
///
/// Broad questions (Issue #13a): when the typed text's `domains` include `finance` and no ledger
/// row matches its words ("how much did I spend this week?"), the most recent rows come instead,
/// with a summary line; likewise the latest readings for a `health` turn that names no stored
/// metric. A `finance` turn also gets up to 8 SimpleFIN account balances. None of this ever runs
/// for `public_only` or for a turn whose `domains` lack the domain, so a public turn never pulls
/// in personal records it did not name.
#[cfg(test)]
pub async fn retrieve_turn_context(
    state: &AppState,
    message: &str,
    carried: &[String],
    domains: &BTreeSet<DomainTag>,
    public_only: bool,
) -> Result<Vec<RetrievedContext>, ApiError> {
    let mode = if public_only {
        RecallMode::PublicOnly
    } else {
        RecallMode::Full
    };
    retrieve_turn_context_with(state, message, carried, domains, mode).await
}

/// [`retrieve_turn_context`] in `mode` ([`RecallMode`]).
///
/// Issue #100: the turn's text is embedded at most once (one loopback `/api/embed` call), and
/// that one query vector serves every semantic leg: memories, tasks and captures, each trust leg.
#[cfg(test)]
pub async fn retrieve_turn_context_with(
    state: &AppState,
    message: &str,
    carried: &[String],
    domains: &BTreeSet<DomainTag>,
    mode: RecallMode,
) -> Result<Vec<RetrievedContext>, ApiError> {
    retrieve_turn_context_with_pinned(state, message, carried, domains, mode, &[]).await
}

/// Issue #107 (`ADR-072`): [`retrieve_turn_context_with`] with optional Space `pinned_sources`.
///
/// Memories whose `source_refs` match a pinned source slug are prioritized ahead of unpinned
/// noise independently within each trust leg, strictly preserving `Filtered ⊆ Full` monotonicity
/// and each memory's stored domain and trust.
pub async fn retrieve_turn_context_with_pinned(
    state: &AppState,
    message: &str,
    carried: &[String],
    domains: &BTreeSet<DomainTag>,
    mode: RecallMode,
    pinned_sources: &[String],
) -> Result<Vec<RetrievedContext>, ApiError> {
    retrieve(
        state,
        message,
        carried,
        domains,
        mode,
        pinned_sources,
        TurnQuery::Embed,
    )
    .await
}

/// [`retrieve_turn_context_with`] with a given query vector instead of the local embedder (tests).
#[cfg(test)]
pub(crate) async fn retrieve_turn_context_embedded(
    state: &AppState,
    message: &str,
    domains: &BTreeSet<DomainTag>,
    mode: RecallMode,
    query: Option<QueryEmbedding>,
) -> Result<Vec<RetrievedContext>, ApiError> {
    retrieve(state, message, &[], domains, mode, &[], TurnQuery::Given(query)).await
}

/// [`retrieve_turn_context_with_pinned`] with a given query vector (tests).
#[cfg(test)]
pub(crate) async fn retrieve_turn_context_pinned_embedded(
    state: &AppState,
    message: &str,
    domains: &BTreeSet<DomainTag>,
    mode: RecallMode,
    pinned_sources: &[String],
    query: Option<QueryEmbedding>,
) -> Result<Vec<RetrievedContext>, ApiError> {
    retrieve(
        state,
        message,
        &[],
        domains,
        mode,
        pinned_sources,
        TurnQuery::Given(query),
    )
    .await
}

/// Exact-boundary matcher for Space `pinned_sources` against a memory's `source_refs`.
///
/// Matches when a ref equals `slug` or starts with `{slug}:`, `{slug}/`, or `{slug}#`,
/// preventing `drop_folder:tax` from falsely matching `drop_folder:taxes:doc.md`.
pub(crate) fn matches_pinned_source(source_refs: &[String], pinned_sources: &[String]) -> bool {
    pinned_sources.iter().any(|slug| {
        source_refs.iter().any(|r| {
            r == slug
                || r.strip_prefix(slug.as_str())
                    .is_some_and(|rest| rest.starts_with([':', '/', '#']))
        })
    })
}

/// Where a turn's query vector comes from.
enum TurnQuery {
    /// The local loopback embedder, asked once per turn.
    Embed,
    #[cfg(test)]
    Given(Option<QueryEmbedding>),
}

async fn retrieve(
    state: &AppState,
    message: &str,
    carried: &[String],
    domains: &BTreeSet<DomainTag>,
    mode: RecallMode,
    pinned_sources: &[String],
    query: TurnQuery,
) -> Result<Vec<RetrievedContext>, ApiError> {
    let public_only = mode == RecallMode::PublicOnly;
    let filtered = mode == RecallMode::Filtered;
    // Issue #37: generic action verbs ("play", "turn", "check", ...) never match records.
    let own = crate::cards::retrieval_tokens(message);
    // Issue #55: the salient words a follow-up carries from the turns before it. They only ever
    // add matches: the gates that grow with the query (`min_overlap`) still count the message's
    // own words, so a record its own words found before is never lost to them.
    let mut tokens = own.clone();
    for word in carried.iter().take(crate::ambient::MAX_CARRIED_TOKENS) {
        if !tokens.iter().any(|t| core_store::salient::same_word(t, word)) {
            tokens.push(word.clone());
        }
    }
    let carried = &tokens[own.len()..];
    let broad_finance = !public_only && domains.contains(&DomainTag::Finance);
    let broad_health = !public_only && domains.contains(&DomainTag::Health);
    if tokens.is_empty() && !broad_finance && !broad_health {
        return Ok(Vec::new());
    }
    // Issue #100: one embedding per turn, reused by every semantic leg below.
    let query = match query {
        TurnQuery::Embed if !tokens.is_empty() => state.memory_embeddings().embed_query(message).await,
        TurnQuery::Embed => None,
        #[cfg(test)]
        TurnQuery::Given(query) => query,
    };
    let store = &state.store;
    let mut out = Vec::new();

    let filter = MemoryFilter {
        domain: public_only.then_some(DomainTag::Public),
        // Issue #99 review: the user's own memories in a leg of their own, filtered in SQL before
        // the top-K, so `UntrustedExternal` newsletters can never crowd them out. `PublicOnly`
        // (an explicit `public` choice) reads one leg of `public` records, whatever their trust.
        trust: (!public_only).then_some(TrustTaint::TrustedUser),
        // Issue #55 (`ADR-033`): thread digests reach a model only as `<recent_continuity>`.
        exclude_source_ref_prefix: Some(core_heartbeat::THREAD_DISTILL_REF_PREFIX.to_owned()),
        limit: Some(MAX_RETRIEVED_MEMORIES),
        ..MemoryFilter::default()
    };
    if !tokens.is_empty() {
        let mut memories = recall_memories(
            state,
            query.as_ref(),
            &own,
            carried,
            &filter,
            pinned_sources,
        )
        .await?;
        if mode == RecallMode::Full {
            let untrusted = MemoryFilter {
                trust: Some(TrustTaint::UntrustedExternal),
                ..filter.clone()
            };
            memories.extend(
                recall_memories(
                    state,
                    query.as_ref(),
                    &own,
                    carried,
                    &untrusted,
                    pinned_sources,
                )
                .await?,
            );
        }
        memories.retain(|entry| !core_heartbeat::is_thread_digest(entry));
        // Each keeps its own stored domain and trust, however it was found (Issue #41).
        out.extend(memories.into_iter().map(memory_context));
    }

    if public_only {
        return finish_public_only(state, &tokens, own.len(), out).await;
    }

    let mut transactions = if tokens.is_empty() {
        Vec::new()
    } else {
        store
            .search_transactions_salient(&tokens, MAX_RETRIEVED_TRANSACTIONS)
            .await?
    };
    if filtered {
        // Issue #99: a one-word everyday merchant (`APPLE.COM/BILL` for "what's new at apple?")
        // or a category word is a coincidence, not a question about the ledger.
        transactions.retain(|tx| distinctive_merchant_match(&tx.merchant, &own));
    }
    let recent_ledger = transactions.is_empty() && broad_finance;
    if recent_ledger {
        let filter = LedgerFilter {
            limit: Some(MAX_RECENT_TRANSACTIONS),
            ..LedgerFilter::default()
        };
        transactions = store.query_transactions(&filter).await?;
        out.extend(ledger_summary(&transactions));
    }
    out.extend(transactions.iter().map(transaction_context));
    if broad_finance {
        let balances = account_balances(state, &out).await?;
        out.extend(balances);
    }

    let metric_types = if tokens.is_empty() {
        Vec::new()
    } else {
        store.list_health_metric_types().await?
    };
    let wanted: Vec<String> = metric_types
        .into_iter()
        .filter(|metric| metric_matches(metric, &tokens))
        .take(MAX_RETRIEVED_METRIC_TYPES)
        .collect();
    let mut readings = Vec::new();
    for metric_type in &wanted {
        let filter = HealthMetricFilter {
            metric_type: Some(metric_type.clone()),
            limit: Some(MAX_READINGS_PER_METRIC),
            ..HealthMetricFilter::default()
        };
        readings.extend(store.query_health_metrics(&filter).await?);
    }
    if readings.is_empty() && broad_health {
        readings = latest_readings(state).await?;
    }
    out.extend(readings.iter().map(reading_context));

    if !tokens.is_empty() {
        // `Filtered`: the user's own tasks and captures only. Ledger rows and health readings
        // keep their stored trust whatever the mode: a connector imports them as
        // `UntrustedExternal`, and they are the user's own data all the same (a ledger row is
        // already held to a distinctive merchant word above).
        let scope = VaultScope {
            domain: None,
            include_untrusted: !filtered,
            query: query.as_ref(),
            untrusted_semantic_domains: untrusted_semantic_domains(domains),
        };
        out.extend(tasks_and_captures(state, &tokens, own.len(), &scope).await?);
    }
    Ok(out)
}

/// Issue #100: the domains a `Full` turn's `UntrustedExternal` semantic task and capture recall is
/// narrowed to: the turn's own personal (non-`public`) domains ("when is my Colorado trip?" →
/// `email`, `calendar`). Empty when the turn names none (a locked thread, attachments, an `action`
/// naming no domain): the untrusted leg then runs by words only. The `TrustedUser` leg is never
/// narrowed, in any mode, so `Filtered ⊆ Full` holds.
fn untrusted_semantic_domains(domains: &BTreeSet<DomainTag>) -> Vec<DomainTag> {
    domains
        .iter()
        .copied()
        .filter(|d| *d != DomainTag::Public)
        .collect()
}

/// Issue #99: whether one of the message's own salient words names `merchant` through a word that
/// is not an everyday word or brand ([`super::entities::COMMON_WORDS`]).
fn distinctive_merchant_match(merchant: &str, own: &[String]) -> bool {
    let common = |word: &str| super::entities::COMMON_WORDS.contains(&word);
    let merchant_words = core_store::salient::tokenize(merchant);
    own.iter().filter(|word| !common(word)).any(|word| {
        merchant_words
            .iter()
            .filter(|m| !common(m))
            .any(|m| core_store::salient::same_word(m, word))
    })
}

/// Memories for a turn (Issue #41): the salient-word matches, fused by Reciprocal Rank Fusion with
/// the memories closest in meaning to the turn's `query` vector (made on this machine only, once
/// per turn, Issue #100); without one, the result is the salient matches alone. `filter` applies
/// to both legs in SQL.
///
/// Issue #55: words `carried` from the turns before add the matches of the message's own words
/// and those words together, after the matches of its own words alone.
///
/// Issue #107 (`ADR-072`): when `pinned_sources` is non-empty, matching memories from those
/// sources are fetched with the exact same `filter` (preserving trust-leg isolation and
/// `Filtered ⊆ Full` monotonicity) and placed ahead of unpinned matches within the turn's limit.
async fn recall_memories(
    state: &AppState,
    query: Option<&QueryEmbedding>,
    own: &[String],
    carried: &[String],
    filter: &MemoryFilter,
    pinned_sources: &[String],
) -> Result<Vec<MemoryEntry>, ApiError> {
    let limit = filter.limit.unwrap_or(MAX_RETRIEVED_MEMORIES);
    let mut pinned_entries = Vec::new();
    if !pinned_sources.is_empty() && limit > 0 {
        let mut pinned_lex: Vec<MemorySearchHit> = Vec::new();
        let mut pinned_sem: Vec<MemorySearchHit> = Vec::new();
        for slug in pinned_sources {
            let scoped = MemoryFilter {
                source_ref_prefix: Some(slug.clone()),
                ..filter.clone()
            };
            let slug_slice = std::slice::from_ref(slug);
            if !own.is_empty() {
                for hit in state
                    .store
                    .search_memories_salient(&own.join(" "), &scoped)
                    .await?
                {
                    if matches_pinned_source(&hit.entry.source_refs, slug_slice)
                        && !pinned_lex.iter().any(|h| h.entry.id == hit.entry.id)
                    {
                        pinned_lex.push(hit);
                    }
                }
            }
            if !carried.is_empty() {
                let all: Vec<&str> = own.iter().chain(carried).map(String::as_str).collect();
                for hit in state
                    .store
                    .search_memories_salient(&all.join(" "), &scoped)
                    .await?
                {
                    if matches_pinned_source(&hit.entry.source_refs, slug_slice)
                        && !pinned_lex.iter().any(|h| h.entry.id == hit.entry.id)
                    {
                        pinned_lex.push(hit);
                    }
                }
            }
            if let Some(q) = query {
                if let Ok(hits) = state
                    .store
                    .search_memories_hybrid("", Some(q), &scoped)
                    .await
                {
                    for hit in hits {
                        if matches_pinned_source(&hit.entry.source_refs, slug_slice)
                            && !pinned_sem.iter().any(|h| h.entry.id == hit.entry.id)
                        {
                            pinned_sem.push(hit);
                        }
                    }
                }
            }
        }
        pinned_lex.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.entry.updated_at.cmp(&a.entry.updated_at))
                .then_with(|| a.entry.id.cmp(&b.entry.id))
        });
        if query.is_some() {
            pinned_entries = fuse_recall(pinned_lex, pinned_sem, limit);
        } else {
            pinned_lex.truncate(limit);
            pinned_entries = pinned_lex.into_iter().map(|h| h.entry).collect();
        }
    }

    let regular = recall_memories_unscoped(state, query, own, carried, filter).await?;
    if pinned_entries.is_empty() {
        return Ok(regular);
    }
    for entry in regular {
        if pinned_entries.len() >= limit {
            break;
        }
        if !pinned_entries.iter().any(|existing| existing.id == entry.id) {
            pinned_entries.push(entry);
        }
    }
    Ok(pinned_entries)
}

async fn recall_memories_unscoped(
    state: &AppState,
    query: Option<&QueryEmbedding>,
    own: &[String],
    carried: &[String],
    filter: &MemoryFilter,
) -> Result<Vec<MemoryEntry>, ApiError> {
    let mut lexical = if own.is_empty() {
        Vec::new()
    } else {
        state
            .store
            .search_memories_salient(&own.join(" "), filter)
            .await?
    };
    if !carried.is_empty() {
        let all: Vec<&str> = own.iter().chain(carried).map(String::as_str).collect();
        for hit in state.store.search_memories_salient(&all.join(" "), filter).await? {
            if !lexical.iter().any(|h| h.entry.id == hit.entry.id) {
                lexical.push(hit);
            }
        }
        lexical.truncate(filter.limit.unwrap_or(MAX_RETRIEVED_MEMORIES));
    }
    let Some(query) = query else {
        return Ok(lexical.into_iter().map(|hit| hit.entry).collect());
    };
    // The semantic leg alone: the salient search above is the lexical one for chat.
    let semantic = match state.store.search_memories_hybrid("", Some(query), filter).await {
        Ok(hits) => hits,
        Err(_) => {
            tracing::warn!("semantic memory recall failed; using lexical recall");
            Vec::new()
        }
    };
    let limit = filter.limit.unwrap_or(MAX_RETRIEVED_MEMORIES);
    Ok(fuse_recall(lexical, semantic, limit))
}

/// Reciprocal Rank Fusion (`1 / (60 + rank)`, [`core_store::rrf_fuse`]) of the lexical and the
/// semantic hits, followed by per-trust-leg post-RRF MMR diversity and strict per-source capping
/// (`ADR-065`: [`core_store::mmr_rerank`], [`core_store::MMR_LAMBDA`],
/// [`core_store::MAX_CHUNKS_PER_SOURCE`]).
///
/// Running MMR independently per trust leg guarantees `UntrustedExternal` items can never
/// penalize or displace `TrustedUser` items even on mixed-trust (`PublicOnly`) calls.
pub(super) fn fuse_recall(
    lexical: Vec<MemorySearchHit>,
    semantic: Vec<MemorySearchHit>,
    limit: usize,
) -> Vec<MemoryEntry> {
    if limit == 0 {
        return Vec::new();
    }
    let mut semantic: Vec<(usize, MemoryEntry)> = semantic
        .into_iter()
        .filter_map(|hit| hit.vector_rank.map(|rank| (rank, hit.entry)))
        .collect();
    semantic.sort_by_key(|(rank, _)| *rank);

    let fuse_leg = |trust: TrustTaint,
                    lex: &[MemorySearchHit],
                    sem: &[(usize, MemoryEntry)],
                    leg_limit: usize|
     -> Vec<MemoryEntry> {
        if leg_limit == 0 {
            return Vec::new();
        }
        let lexical_ids: Vec<uuid::Uuid> = lex
            .iter()
            .filter(|h| h.entry.trust == trust)
            .map(|h| h.entry.id)
            .collect();
        let semantic_ids: Vec<uuid::Uuid> = sem
            .iter()
            .filter(|(_, e)| e.trust == trust)
            .map(|(_, e)| e.id)
            .collect();
        let mut entries: std::collections::HashMap<uuid::Uuid, MemoryEntry> = sem
            .iter()
            .filter(|(_, e)| e.trust == trust)
            .map(|(_, e)| (e.id, e.clone()))
            .collect();
        // The lexical copy of a record found by both legs wins, as before.
        entries.extend(
            lex.iter()
                .filter(|h| h.entry.trust == trust)
                .map(|h| (h.entry.id, h.entry.clone())),
        );
        let fused = core_store::rrf_fuse(lexical_ids, semantic_ids);
        let candidates: Vec<core_store::MmrCandidate<'_, uuid::Uuid>> = fused
            .into_iter()
            .filter_map(|f| {
                let entry = entries.get(&f.key)?;
                let tokens =
                    core_store::stemmed_salient_tokens(&format!("{} {}", entry.title, entry.content));
                let source_key = core_store::memory_source_key(&entry.source_refs);
                Some(core_store::MmrCandidate {
                    key: f.key,
                    score: f.score,
                    lexical_rank: f.lexical_rank,
                    embedding: None,
                    tokens,
                    source_key,
                })
            })
            .collect();
        core_store::mmr_rerank(
            &candidates,
            leg_limit,
            core_store::MMR_LAMBDA,
            core_store::MAX_CHUNKS_PER_SOURCE,
        )
        .into_iter()
        .filter_map(|id| entries.remove(&id))
        .collect()
    };

    let mut out = fuse_leg(TrustTaint::TrustedUser, &lexical, &semantic, limit);
    let remaining = limit.saturating_sub(out.len());
    if remaining > 0 {
        out.extend(fuse_leg(
            TrustTaint::UntrustedExternal,
            &lexical,
            &semantic,
            remaining,
        ));
    }
    out
}

pub(super) fn transaction_context(tx: &LedgerTransaction) -> RetrievedContext {
    let category = tx.category.as_deref().unwrap_or("uncategorized");
    RetrievedContext {
        content: format!(
            "{TRANSACTION_CONTEXT_PREFIX}{} {:.2} {} on {} ({category})",
            tx.merchant,
            tx.amount_cents as f64 / 100.0,
            tx.currency,
            tx.transacted_at.format("%Y-%m-%d"),
        ),
        domain: tx.domain,
        trust: tx.trust,
        source_ref: Some(tx.id.to_string()),
    }
}

fn reading_context(reading: &HealthMetric) -> RetrievedContext {
    RetrievedContext {
        content: format!(
            "{READING_CONTEXT_PREFIX}{} {} {} at {}",
            reading.metric_type,
            reading.value,
            reading.unit,
            reading.recorded_at.format("%Y-%m-%d %H:%M UTC"),
        ),
        domain: reading.domain,
        trust: reading.trust,
        source_ref: Some(reading.id.to_string()),
    }
}

/// One line over the recent ledger rows: their count, dates and net total per currency. It is
/// `finance`, with the least trust of the rows it sums up.
pub(super) fn ledger_summary(transactions: &[LedgerTransaction]) -> Option<RetrievedContext> {
    let first = transactions.first()?;
    let mut net: std::collections::BTreeMap<&str, i64> = std::collections::BTreeMap::new();
    let mut trust = first.trust;
    for tx in transactions {
        let total = net.entry(tx.currency.as_str()).or_default();
        *total = total.saturating_add(tx.amount_cents);
        trust = trust.combine(tx.trust);
    }
    let oldest = transactions.iter().map(|tx| tx.transacted_at).min()?;
    let newest = transactions.iter().map(|tx| tx.transacted_at).max()?;
    let totals: Vec<String> = net
        .iter()
        .map(|(currency, cents)| format!("{:.2} {currency}", *cents as f64 / 100.0))
        .collect();
    Some(RetrievedContext {
        content: format!(
            "{LEDGER_SUMMARY_PREFIX}the {} most recent, {} to {}, net {}",
            transactions.len(),
            oldest.format("%Y-%m-%d"),
            newest.format("%Y-%m-%d"),
            totals.join(", "),
        ),
        domain: DomainTag::Finance,
        trust,
        source_ref: None,
    })
}

/// Up to [`MAX_ACCOUNT_BALANCES`] SimpleFIN account balances (`finance` memories with a balance
/// `source_ref`), except those already in `retrieved`. For `finance` turns only.
async fn account_balances(
    state: &AppState,
    retrieved: &[RetrievedContext],
) -> Result<Vec<RetrievedContext>, ApiError> {
    // Looked up by `source_ref` in SQL, so newer finance memories can never crowd them out.
    let filter = MemoryFilter {
        domain: Some(DomainTag::Finance),
        source_ref_prefix: Some(core_connectors::SIMPLEFIN_BALANCE_REF_PREFIX.to_owned()),
        limit: Some(BALANCE_SCAN_LIMIT),
        ..MemoryFilter::default()
    };
    let have: BTreeSet<String> = retrieved
        .iter()
        .filter_map(|context| context.source_ref.clone())
        .collect();
    let balances: Vec<MemoryEntry> = state
        .store
        .list_memories(&filter)
        .await?
        .into_iter()
        .filter(|entry| {
            entry
                .source_refs
                .iter()
                .any(|r| core_connectors::is_simplefin_balance_ref(r))
        })
        .collect();
    // Balances the salient search already found count towards the cap up front, regardless of
    // where they appear in `balances` after MMR reordering.
    let already_retrieved = balances
        .iter()
        .filter(|entry| have.contains(&entry.id.to_string()))
        .count();
    let mut room = MAX_ACCOUNT_BALANCES.saturating_sub(already_retrieved);
    let mut out = Vec::new();
    for entry in balances {
        if room == 0 {
            break;
        }
        if !have.contains(&entry.id.to_string()) {
            room -= 1;
            out.push(memory_context(entry));
        }
    }
    Ok(out)
}

/// The latest readings of up to [`MAX_RECENT_METRIC_TYPES`] metric types, most recent type first,
/// at most [`MAX_READINGS_PER_METRIC`] each.
async fn latest_readings(state: &AppState) -> Result<Vec<HealthMetric>, ApiError> {
    let filter = HealthMetricFilter {
        limit: Some(RECENT_READINGS_SCAN),
        ..HealthMetricFilter::default()
    };
    let mut kept: Vec<(String, usize)> = Vec::new();
    let mut out = Vec::new();
    for reading in state.store.query_health_metrics(&filter).await? {
        let slot = match kept.iter().position(|(kind, _)| *kind == reading.metric_type) {
            Some(slot) => slot,
            None if kept.len() < MAX_RECENT_METRIC_TYPES => {
                kept.push((reading.metric_type.clone(), 0));
                kept.len() - 1
            }
            None => continue,
        };
        if kept[slot].1 < MAX_READINGS_PER_METRIC {
            kept[slot].1 += 1;
            out.push(reading);
        }
    }
    Ok(out)
}

/// The rest of [`retrieve_turn_context`] for an explicit `public` choice.
async fn finish_public_only(
    state: &AppState,
    tokens: &[String],
    own_count: usize,
    mut out: Vec<RetrievedContext>,
) -> Result<Vec<RetrievedContext>, ApiError> {
    // Issue #100: no semantic leg on an explicit `public` choice, only the words.
    let scope = VaultScope {
        domain: Some(DomainTag::Public),
        include_untrusted: true,
        query: None,
        untrusted_semantic_domains: Vec::new(),
    };
    out.extend(tasks_and_captures(state, tokens, own_count, &scope).await?);
    out.retain(|context| context.domain == DomainTag::Public);
    Ok(out)
}

/// What [`tasks_and_captures`] may read.
struct VaultScope<'a> {
    /// Both legs: only this domain (`public` for an explicit `public` choice).
    domain: Option<DomainTag>,
    /// Whether the `UntrustedExternal` leg runs at all (`Full` and `PublicOnly`).
    include_untrusted: bool,
    /// The turn's query vector (Issue #100). `None`: by words only.
    query: Option<&'a QueryEmbedding>,
    /// The `UntrustedExternal` semantic leg only: narrowed to these domains
    /// ([`untrusted_semantic_domains`]); empty: that leg runs by words only.
    untrusted_semantic_domains: Vec<DomainTag>,
}

impl VaultScope<'_> {
    /// The query vector and the semantic-only domain narrowing of one trust leg (Issue #100
    /// review). `TrustedUser`: the vector, unscoped (the user's own records, as for memories), so
    /// every record `Filtered` recalls, `Full` recalls too. `UntrustedExternal`: the vector only
    /// when the turn names personal domains, and then strictly within them, so a newsletter is
    /// never searched by meaning across the whole vault.
    fn semantic_leg(&self, trust: TrustTaint) -> (Option<&QueryEmbedding>, Vec<DomainTag>) {
        match trust {
            TrustTaint::TrustedUser => (self.query, Vec::new()),
            TrustTaint::UntrustedExternal if self.untrusted_semantic_domains.is_empty() => (None, Vec::new()),
            TrustTaint::UntrustedExternal => (self.query, self.untrusted_semantic_domains.clone()),
        }
    }
}

/// Open tasks and captures that match the turn: by `tokens` (recent unconsolidated captures, open
/// task titles), fused by RRF with those closest in meaning to the turn's query vector (Issue
/// #100: unexpired captures and open tasks with a sealed embedding of the same model, above the
/// similarity floor; [`VaultScope::semantic_leg`] says which leg may search by meaning, and
/// where). A task is embedded from its title and notes but put in front of the model as its title
/// only (`Open task: <title>`), as lexical task recall always did. The first `own_count` tokens
/// are the message's own words (Issue #55): a capture needs as many of the words matched as it
/// would for those alone (`min_overlap`).
///
/// Issue #99 review: the user's own (`TrustedUser`) matches are taken first, each up to its own
/// bound, and `UntrustedExternal` ones only with `include_untrusted`, up to a bound of their own.
/// Each trust is a query of its own, filtered in SQL before its top-K, so untrusted rows never
/// crowd out the user's own, by words or by meaning. Each record keeps its stored domain and trust.
async fn tasks_and_captures(
    state: &AppState,
    tokens: &[String],
    own_count: usize,
    scope: &VaultScope<'_>,
) -> Result<Vec<RetrievedContext>, ApiError> {
    let store = &state.store;
    let mut legs = vec![TrustTaint::TrustedUser];
    if scope.include_untrusted {
        legs.push(TrustTaint::UntrustedExternal);
    }
    let domains: Vec<DomainTag> = scope.domain.into_iter().collect();
    let mut out = Vec::new();

    for &trust in &legs {
        let (query, semantic_domains) = scope.semantic_leg(trust);
        let filter = TaskSearchFilter {
            domains: domains.clone(),
            semantic_domains,
            trust: Some(trust),
            open_only: true,
            min_overlap: 1,
            limit: Some(MAX_RETRIEVED_TASKS),
        };
        let hits = store.search_tasks_hybrid(tokens, query, &filter).await?;
        out.extend(hits.into_iter().map(|hit| RetrievedContext {
            content: format!("{TASK_CONTEXT_PREFIX}{}", hit.task.title),
            domain: hit.task.domain,
            trust: hit.task.trust,
            source_ref: Some(hit.task.id.to_string()),
        }));
    }

    let need = core_store::salient::min_overlap(if own_count == 0 {
        tokens.len()
    } else {
        own_count.min(tokens.len())
    });
    let since = Utc::now() - chrono::Duration::hours(CAPTURE_LOOKBACK_HOURS);
    for &trust in &legs {
        let (query, semantic_domains) = scope.semantic_leg(trust);
        let filter = CaptureSearchFilter {
            domains: domains.clone(),
            semantic_domains,
            trust: Some(trust),
            lexical_since: Some(since),
            lexical_unconsolidated_only: true,
            min_overlap: need,
            limit: Some(MAX_RETRIEVED_CAPTURES),
        };
        let hits = store.search_captures_hybrid(tokens, query, &filter).await?;
        out.extend(hits.into_iter().map(|hit| {
            let cap = hit.capture;
            RetrievedContext {
                content: format!(
                    "{CAPTURE_CONTEXT_PREFIX}{}): {}",
                    cap.source,
                    cap.content.chars().take(MAX_CAPTURE_CHARS).collect::<String>()
                ),
                domain: cap.domain,
                trust: cap.trust,
                source_ref: Some(cap.id.to_string()),
            }
        }));
    }
    Ok(out)
}

/// Words that name a stored metric type, beyond the parts of its own name (`heart_rate`).
const METRIC_SYNONYMS: &[(&str, &str)] = &[
    ("pulse", "heart"),
    ("bpm", "heart"),
    ("slept", "sleep"),
    ("weigh", "weight"),
    ("weighed", "weight"),
    ("walked", "steps"),
    ("glucose", "glucose"),
    ("sugar", "glucose"),
    // Issue #75: `calories_eaten`, `protein_eaten`, ... (day totals from the phone).
    ("ate", "eaten"),
    ("eat", "eaten"),
    ("calorie", "calories"),
    ("kcal", "calories"),
    ("macros", "eaten"),
    ("carb", "carbs"),
    ("snack", "snacks"),
];

/// Whether a salient token names `metric_type` (`heart_rate`, `sleep_minutes`, `weight_kg`).
fn metric_matches(metric_type: &str, tokens: &[String]) -> bool {
    let parts = core_store::salient::tokenize(&metric_type.replace(['_', '-', '.'], " "));
    let parts: Vec<String> = parts.into_iter().filter(|p| p.len() >= 3).collect();
    tokens.iter().any(|tok| {
        let tok = METRIC_SYNONYMS
            .iter()
            .find(|(word, _)| word == tok)
            .map_or(tok.as_str(), |(_, metric)| metric);
        parts
            .iter()
            .any(|part| core_store::salient::same_word(part, tok))
    })
}

/// A memory as context for a model, its text cut to [`MAX_MEMORY_CHARS`] characters.
pub fn memory_context(entry: MemoryEntry) -> RetrievedContext {
    let content = truncate_chars(&entry.content, MAX_MEMORY_CHARS);
    RetrievedContext {
        content: format!("{}\n{content}", entry.title),
        domain: entry.domain,
        trust: entry.trust,
        source_ref: Some(entry.id.to_string()),
    }
}

/// Issue #65: one stored record a turn recalled, as named on its `event: start` so the activity
/// pill can show it (and offer `[Forget]` on a memory). Sent on the session's own stream only:
/// never logged, audited or stored. Its `Debug` leaves the label out.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RecalledItem {
    /// The record's id (a memory's or task's), `None` for a summary line.
    id: Option<String>,
    /// `memory`, `task`, `ledger`, `health` or `capture`.
    kind: &'static str,
    /// At most [`MAX_RECALLED_LABEL_CHARS`] characters of one line: a memory's or task's title,
    /// else the start of the record.
    label: String,
    domain: DomainTag,
}

impl std::fmt::Debug for RecalledItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecalledItem")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("label", &"[REDACTED]")
            .field("domain", &self.domain)
            .finish()
    }
}

/// The first line of `text`, at most [`MAX_RECALLED_LABEL_CHARS`] characters (`…` included).
fn recalled_label(text: &str) -> String {
    let line = text.lines().next().unwrap_or_default().trim();
    if line.chars().count() <= MAX_RECALLED_LABEL_CHARS {
        return line.to_owned();
    }
    let mut label: String = line.chars().take(MAX_RECALLED_LABEL_CHARS - 1).collect();
    label.push('…');
    label
}

/// What a retrieved record is, read back from the context this module made of it.
fn recalled_item(context: &RetrievedContext) -> RecalledItem {
    let text = context.content.as_str();
    let (kind, label) = if let Some(rest) = text.strip_prefix(TASK_CONTEXT_PREFIX) {
        ("task", rest)
    } else if let Some(rest) = text.strip_prefix(TRANSACTION_CONTEXT_PREFIX) {
        ("ledger", rest)
    } else if text.starts_with(LEDGER_SUMMARY_PREFIX) {
        ("ledger", "Recent transactions")
    } else if let Some(rest) = text.strip_prefix(READING_CONTEXT_PREFIX) {
        ("health", rest)
    } else if let Some(rest) = text.strip_prefix(CAPTURE_CONTEXT_PREFIX) {
        ("capture", rest.split_once("): ").map_or(rest, |(_, content)| content))
    } else {
        // `memory_context`: the title, then the text.
        ("memory", text)
    };
    RecalledItem {
        id: context.source_ref.clone(),
        kind,
        label: recalled_label(label),
        domain: context.domain,
    }
}

/// The first [`MAX_RECALLED_ITEMS`] records a turn retrieved, for its `event: start`.
/// Excludes Space project briefs (`SPACE_BRIEF_SOURCE_PREFIX`) so they are never offered as
/// forgettable memories.
pub(crate) fn recalled_items(retrieved: &[RetrievedContext]) -> Vec<RecalledItem> {
    retrieved
        .iter()
        .filter(|context| {
            !context
                .source_ref
                .as_deref()
                .is_some_and(|r| r.starts_with(core_router::SPACE_BRIEF_SOURCE_PREFIX))
        })
        .take(MAX_RECALLED_ITEMS)
        .map(recalled_item)
        .collect()
}
