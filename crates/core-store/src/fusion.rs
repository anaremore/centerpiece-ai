//! Reciprocal Rank Fusion (Issue #41, `ADR-027`; shared with Issue #100, `ADR-061`),
//! Post-RRF Maximal Marginal Relevance diversity, per-source crowding cap, and episodic temporal
//! decay (Issue #103, `ADR-065`).
//!
//! One implementation for every hybrid search: memories, vault captures and tasks in the store,
//! and the lexical + semantic memory legs a chat turn fuses (`core-api` retrieval).

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;

use chrono::{DateTime, Utc};
use zeroize::Zeroizing;

/// The `k` of `1 / (k + rank)`.
pub const RRF_K: f64 = 60.0;

/// Default relevance-vs-diversity trade-off for [`mmr_rerank`] (`ADR-065`): `0.75` weights
/// normalized relevance 3× over redundancy penalty.
pub const MMR_LAMBDA: f64 = 0.75;

/// Strict cap on how many chunks/records sharing one document or thread `source_key` may enter
/// one result set (`ADR-065`). Records with `source_key: None` are never capped against each other.
pub const MAX_CHUNKS_PER_SOURCE: usize = 2;

/// Half-life (in days) of episodic [`raw_captures`](core_types::RawCapture) temporal decay (`ADR-065`).
/// Durable memories and tasks remain strictly evergreen (`1.0`, zero decay).
pub const EPISODIC_HALF_LIFE_DAYS: f64 = 45.0;

/// Seconds in one UTC day (`24 * 60 * 60`).
const SECONDS_PER_DAY: f64 = 86_400.0;

/// Exponential half-life decay factor for episodic `raw_captures` (`ADR-065`).
///
/// - Age 0 days -> `1.0`, 45 days -> `0.5`, 90 days -> `0.25`.
/// - Future timestamps (`captured_at > now`) clamp to `age_days = 0.0` -> `1.0` (never boosting > `1.0`).
/// - Always finite and bounded in `(0.0, 1.0]`.
#[must_use]
pub fn episodic_decay_factor(captured_at: DateTime<Utc>, now: DateTime<Utc>) -> f64 {
    let age_secs = now.signed_duration_since(captured_at).num_seconds().max(0);
    let age_days = age_secs as f64 / SECONDS_PER_DAY;
    let factor = 0.5_f64.powf(age_days / EPISODIC_HALF_LIFE_DAYS);
    if !factor.is_finite() {
        f64::MIN_POSITIVE
    } else {
        factor.clamp(f64::MIN_POSITIVE, 1.0)
    }
}

/// One candidate passed to [`mmr_rerank`].
#[derive(Debug, Clone)]
pub struct MmrCandidate<'a, K> {
    /// Stable record identifier (final deterministic tie-breaker, ascending).
    pub key: K,
    /// Pre-MMR relevance score (e.g. RRF score, or decayed RRF score for episodic captures).
    /// Non-finite values (`NaN`/`Inf`) are sanitized to `0.0`.
    pub score: f64,
    /// Optional 1-based lexical rank from [`rrf_fuse`], used to break exact score ties
    /// deterministically before `key`.
    pub lexical_rank: Option<usize>,
    /// Optional embedding vector for cosine similarity. Invalid vectors (empty, zero-norm, or
    /// containing non-finite floats) fall back to Jaccard similarity over `tokens`.
    pub embedding: Option<&'a [f32]>,
    /// Pre-stemmed salient tokens used for Jaccard similarity whenever either candidate lacks a
    /// valid matching-dimension embedding.
    pub tokens: Vec<String>,
    /// Optional document/thread crowding key. When `Some`, at most `max_per_source` items with the
    /// same key can be selected; `None` is never capped against other `None` items.
    pub source_key: Option<String>,
}

/// Sanitizes an `f64` score: non-finite values become `0.0`.
fn sanitize_f64(v: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

/// L2-normalizes a finite, non-empty, non-zero embedding vector into a drop-zeroized `f64` unit
/// vector (`ADR-065`).
fn normalize_embedding(vec: &[f32]) -> Option<Zeroizing<Vec<f64>>> {
    if vec.is_empty() || !vec.iter().all(|v| v.is_finite()) {
        return None;
    }
    let mut norm_sq = 0.0_f64;
    for &v in vec {
        let vf = f64::from(v);
        norm_sq += vf * vf;
    }
    let norm = norm_sq.sqrt();
    if !norm.is_finite() || norm <= 0.0 {
        return None;
    }
    let mut unit = Zeroizing::new(Vec::with_capacity(vec.len()));
    for &v in vec {
        let u = f64::from(v) / norm;
        if !u.is_finite() {
            return None;
        }
        unit.push(u);
    }
    Some(unit)
}

/// Jaccard similarity over two sorted, deduplicated token slices, bounded in `[0.0, 1.0]`.
fn jaccard_sorted(a: &[&str], b: &[&str]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let (mut i, mut j) = (0_usize, 0_usize);
    let mut intersection = 0_usize;
    while i < a.len() && j < b.len() {
        match a[i].cmp(b[j]) {
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
            Ordering::Equal => {
                intersection += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let union = a.len() + b.len() - intersection;
    if union == 0 {
        0.0
    } else {
        (intersection as f64 / union as f64).clamp(0.0, 1.0)
    }
}

/// Similarity between two pre-processed candidates in `[0.0, 1.0]`: cosine over unit embeddings
/// when both have valid embeddings of the same dimension, otherwise Jaccard over stemmed tokens.
fn pair_similarity(
    emb_a: Option<&[f64]>,
    emb_b: Option<&[f64]>,
    toks_a: &[&str],
    toks_b: &[&str],
) -> f64 {
    if let (Some(a), Some(b)) = (emb_a, emb_b) {
        if a.len() == b.len() {
            let dot: f64 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
            return if dot.is_finite() {
                dot.clamp(0.0, 1.0)
            } else {
                0.0
            };
        }
    }
    jaccard_sorted(toks_a, toks_b)
}

/// Pure, deterministic greedy Maximal Marginal Relevance (MMR) reranker with a strict per-source
/// crowding cap (`ADR-065`).
///
/// At each step, selects the remaining eligible candidate maximizing:
/// `lambda * norm_relevance - (1.0 - lambda) * max_sim_to_selected`
///
/// - `norm_relevance` scales non-negative sanitized scores by `max_score` into `[0.0, 1.0]`.
/// - Non-finite scores, `lambda`, or embeddings never panic (`NaN`/`Inf` scores -> `0.0`,
///   non-finite `lambda` -> [`MMR_LAMBDA`], invalid embeddings fall back to Jaccard).
/// - Strict per-source cap: when `max_per_source > 0` and a candidate's `source_key` is `Some(k)`,
///   at most `max_per_source` candidates with key `k` are selected. Candidates with
///   `source_key: None` are never capped against each other.
/// - Deterministic tie-breaking: `(mmr_score desc, sanitized_score desc, lexical_rank asc, key asc)`.
/// - **Trust isolation:** callers mixing `TrustedUser` and `UntrustedExternal` candidates MUST run
///   `mmr_rerank` independently per trust leg so untrusted items never penalize or displace
///   `TrustedUser` records.
#[must_use]
pub fn mmr_rerank<K>(
    candidates: &[MmrCandidate<'_, K>],
    limit: usize,
    lambda: f64,
    max_per_source: usize,
) -> Vec<K>
where
    K: Copy + Ord,
{
    if limit == 0 || candidates.is_empty() {
        return Vec::new();
    }

    let lambda = if lambda.is_finite() {
        lambda.clamp(0.0, 1.0)
    } else {
        MMR_LAMBDA
    };

    let n = candidates.len();
    let sanitized_scores: Vec<f64> = candidates.iter().map(|c| sanitize_f64(c.score)).collect();
    let max_score = sanitized_scores
        .iter()
        .copied()
        .fold(0.0_f64, |acc, s| if s > acc { s } else { acc });
    let norm_rel: Vec<f64> = sanitized_scores
        .iter()
        .map(|&s| {
            if max_score > 0.0 {
                (s.max(0.0) / max_score).clamp(0.0, 1.0)
            } else {
                0.0
            }
        })
        .collect();

    let unit_embeddings: Vec<Option<Zeroizing<Vec<f64>>>> = candidates
        .iter()
        .map(|c| c.embedding.and_then(normalize_embedding))
        .collect();

    let token_sets: Vec<Vec<&str>> = candidates
        .iter()
        .map(|c| {
            let mut toks: Vec<&str> = c
                .tokens
                .iter()
                .map(String::as_str)
                .filter(|t| !t.is_empty())
                .collect();
            toks.sort_unstable();
            toks.dedup();
            toks
        })
        .collect();

    let mut picked = vec![false; n];
    let mut selected_keys: BTreeSet<K> = BTreeSet::new();
    let mut max_sim = vec![0.0_f64; n];
    let mut source_counts: HashMap<&str, usize> = HashMap::new();
    let mut selected: Vec<K> = Vec::with_capacity(limit.min(n));

    while selected.len() < limit {
        let mut best: Option<(usize, f64)> = None;
        for i in 0..n {
            if picked[i] || selected_keys.contains(&candidates[i].key) {
                continue;
            }
            if max_per_source > 0 {
                if let Some(sk) = candidates[i].source_key.as_deref() {
                    if source_counts.get(sk).copied().unwrap_or(0) >= max_per_source {
                        continue;
                    }
                }
            }
            let mmr = sanitize_f64(lambda * norm_rel[i] - (1.0 - lambda) * max_sim[i]);
            let is_better = match best {
                None => true,
                Some((best_idx, best_mmr)) => mmr
                    .total_cmp(&best_mmr)
                    .then_with(|| sanitized_scores[i].total_cmp(&sanitized_scores[best_idx]))
                    .then_with(|| {
                        candidates[best_idx]
                            .lexical_rank
                            .unwrap_or(usize::MAX)
                            .cmp(&candidates[i].lexical_rank.unwrap_or(usize::MAX))
                    })
                    .then_with(|| candidates[best_idx].key.cmp(&candidates[i].key))
                    == Ordering::Greater,
            };
            if is_better {
                best = Some((i, mmr));
            }
        }

        let Some((best_idx, _)) = best else {
            break;
        };

        picked[best_idx] = true;
        selected_keys.insert(candidates[best_idx].key);
        selected.push(candidates[best_idx].key);
        if let Some(sk) = candidates[best_idx].source_key.as_deref() {
            *source_counts.entry(sk).or_insert(0) += 1;
        }

        if selected.len() == limit {
            break;
        }

        let best_emb = unit_embeddings[best_idx].as_deref().map(Vec::as_slice);
        let best_toks = token_sets[best_idx].as_slice();
        for i in 0..n {
            if picked[i] || selected_keys.contains(&candidates[i].key) {
                continue;
            }
            let sim = pair_similarity(
                unit_embeddings[i].as_deref().map(Vec::as_slice),
                best_emb,
                token_sets[i].as_slice(),
                best_toks,
            );
            if sim > max_sim[i] {
                max_sim[i] = sim;
            }
        }
    }

    selected
}

const DOC_PREFIXES: &[&str] = &[
    "pdf:",
    "drop_folder:",
    "local_repo:",
    "file:",
    "doc:",
    "document:",
];

/// Whether a trailing `#...` fragment names a chunk/page/part marker rather than part of a
/// filename (e.g. `Invoice #1001.pdf` keeps `#1001.pdf`, while `#page=1` / `#chunk-0` / `#part-2`
/// is stripped).
fn is_chunk_fragment(fragment: &str) -> bool {
    let lower = fragment.trim().to_ascii_lowercase();
    for prefix in ["chunk", "page", "part"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let rest = rest.trim_start_matches(['-', '_', '=', ':']);
            if rest.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

/// Extracts a normalized document/chunk crowding key from one `source_ref` string (`ADR-065`).
///
/// - Checks known document/file source prefixes (`pdf:`, `drop_folder:`, `local_repo:`, `file:`,
///   `doc:`, `document:`) first, returning `None` for non-document refs (including those containing
///   `#`) and standalone user notes (`personal:remember_note`).
/// - Strips only trailing `#chunk...` / `#page=...` / `#part...` fragments via `rsplit_once('#')`
///   so filenames containing `#` (`drop_folder:docs:Invoice #1001.pdf#page=1` vs `#1002.pdf#page=1`)
///   preserve distinct keys while chunks/pages of the same document share one key.
#[must_use]
pub fn document_source_key(raw_ref: &str) -> Option<String> {
    let trimmed = raw_ref.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !DOC_PREFIXES.iter().any(|prefix| lower.starts_with(prefix)) {
        return None;
    }
    let base = match trimmed.rsplit_once('#') {
        Some((prefix, fragment)) if is_chunk_fragment(fragment) => prefix.trim(),
        _ => trimmed,
    };
    if base.is_empty() {
        None
    } else {
        Some(base.to_owned())
    }
}

/// Extracts the document/chunk crowding key for a [`MemoryEntry`](core_types::MemoryEntry)'s
/// `source_refs`. Returns `None` for standalone user memories so they are never capped against
/// each other.
#[must_use]
pub fn memory_source_key(source_refs: &[String]) -> Option<String> {
    source_refs.iter().find_map(|r| document_source_key(r))
}

/// Extracts the crowding key for an episodic [`RawCapture`](core_types::RawCapture) from its
/// `source` and optional `metadata_json`.
///
/// When `metadata_json` contains a non-empty `"thread_id"` or `"thread_key"`, scopes the key to
/// `{source_base}#thread:{thread_id}` so a noisy email thread is capped at
/// [`MAX_CHUNKS_PER_SOURCE`] without crowding out unrelated threads from the same mailbox.
/// Otherwise uses `source` with any trailing `#chunk`/`#page`/`#part` fragment stripped.
#[must_use]
pub fn capture_source_key(source: &str, metadata_json: Option<&str>) -> Option<String> {
    let trimmed = source.trim();
    let base = match trimmed.rsplit_once('#') {
        Some((prefix, fragment)) if is_chunk_fragment(fragment) => prefix.trim(),
        _ => trimmed,
    };
    if let Some(meta) = metadata_json {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(meta)
        {
            for field in ["thread_id", "thread_key"] {
                if let Some(tid) = map.get(field).and_then(|v| v.as_str()).map(str::trim) {
                    if !tid.is_empty() {
                        return Some(format!("{base}#thread:{tid}"));
                    }
                }
            }
        }
    }
    if base.is_empty() {
        None
    } else {
        Some(base.to_owned())
    }
}

/// Extracts an optional document/chunk crowding key for a [`TaskItem`](core_types::TaskItem)'s
/// `source_ref`. Standalone tasks (`None` or non-document refs) return `None`.
#[must_use]
pub fn task_source_key(source_ref: Option<&str>) -> Option<String> {
    source_ref.and_then(document_source_key)
}

/// One record's place after [`rrf_fuse`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FusedRank<K> {
    pub key: K,
    /// The sum of `1 / (RRF_K + rank)` over the legs that found it.
    pub score: f64,
    /// 1-based rank in the lexical leg, if it found the record.
    pub lexical_rank: Option<usize>,
    /// 1-based rank in the semantic leg, if it found the record.
    pub vector_rank: Option<usize>,
}

/// Fuses two rankings (best first) by Reciprocal Rank Fusion, best first. A key counts once per
/// leg, at its first (best) rank. Ties (same fused score) go to the better lexical rank, then
/// the key, so the order never depends on hash-map iteration. With an empty `semantic` leg the
/// result is the lexical leg in its own order.
pub fn rrf_fuse<K, L, S>(lexical: L, semantic: S) -> Vec<FusedRank<K>>
where
    K: Copy + Eq + Hash + Ord,
    L: IntoIterator<Item = K>,
    S: IntoIterator<Item = K>,
{
    let mut out: Vec<FusedRank<K>> = Vec::new();
    let mut slots: HashMap<K, usize> = HashMap::new();
    for (idx, key) in lexical.into_iter().enumerate() {
        if slots.contains_key(&key) {
            continue;
        }
        let rank = idx + 1;
        slots.insert(key, out.len());
        out.push(FusedRank {
            key,
            score: 1.0 / (RRF_K + rank as f64),
            lexical_rank: Some(rank),
            vector_rank: None,
        });
    }
    for (idx, key) in semantic.into_iter().enumerate() {
        let rank = idx + 1;
        let score = 1.0 / (RRF_K + rank as f64);
        match slots.get(&key).and_then(|&slot| out.get_mut(slot)) {
            Some(fused) => {
                if fused.vector_rank.is_none() {
                    fused.score += score;
                    fused.vector_rank = Some(rank);
                }
            }
            None => {
                slots.insert(key, out.len());
                out.push(FusedRank {
                    key,
                    score,
                    lexical_rank: None,
                    vector_rank: Some(rank),
                });
            }
        }
    }
    out.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| {
                a.lexical_rank
                    .unwrap_or(usize::MAX)
                    .cmp(&b.lexical_rank.unwrap_or(usize::MAX))
            })
            .then_with(|| a.key.cmp(&b.key))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_alone_keeps_its_order_and_both_legs_rank_first() {
        let lexical_only = rrf_fuse([3_u32, 1, 2], []);
        assert_eq!(lexical_only.iter().map(|f| f.key).collect::<Vec<_>>(), [3, 1, 2]);
        assert!(lexical_only.iter().all(|f| f.vector_rank.is_none()));

        // 2 is found by both legs, so it leads; 9 only by meaning; duplicates count once.
        let fused = rrf_fuse([1_u32, 2, 2], [9, 2, 9]);
        let keys: Vec<u32> = fused.iter().map(|f| f.key).collect();
        assert_eq!(keys, [2, 1, 9]);
        assert_eq!(fused[0].lexical_rank, Some(2));
        assert_eq!(fused[0].vector_rank, Some(2));
        // 1 (lexical rank 1) and 9 (vector rank 1) tie: the lexical rank wins.
        assert_eq!(fused[1].lexical_rank, Some(1));
        assert_eq!(fused[2].vector_rank, Some(1));
    }

    #[test]
    fn episodic_decay_half_life_and_future_clamping() {
        use chrono::Duration;
        let now = Utc::now();
        assert!((episodic_decay_factor(now, now) - 1.0).abs() < 1e-12);
        assert!(
            (episodic_decay_factor(now - Duration::days(45), now) - 0.5).abs() < 1e-12,
            "45-day half-life must yield 0.5"
        );
        assert!(
            (episodic_decay_factor(now - Duration::days(90), now) - 0.25).abs() < 1e-12,
            "90 days must yield 0.25"
        );
        // Future timestamps clamp to 1.0 (never boosting > 1.0).
        let future = episodic_decay_factor(now + Duration::days(10), now);
        assert!((future - 1.0).abs() < 1e-12, "future decay was {future}");
        let far_future = episodic_decay_factor(now + Duration::days(3650), now);
        assert!((far_future - 1.0).abs() < 1e-12);

        // Strictly bounded in (0.0, 1.0] even for extreme ages.
        let ancient = episodic_decay_factor(now - Duration::days(36_500), now);
        assert!(ancient.is_finite() && ancient > 0.0 && ancient <= 1.0);
    }

    #[test]
    fn mmr_prefers_diverse_cosine_and_jaccard_over_near_duplicates() {
        // Cosine path: candidates 1 and 2 have nearly identical embeddings; candidate 3 is
        // orthogonal with slightly lower score. MMR must pick 1, then 3 ahead of 2.
        let e_dup_a = [1.0_f32, 0.0, 0.0];
        let e_dup_b = [0.99_f32, 0.14, 0.0];
        let e_distinct = [0.0_f32, 0.0, 1.0];
        let candidates = vec![
            MmrCandidate {
                key: 1_u32,
                score: 1.0,
                lexical_rank: Some(1),
                embedding: Some(&e_dup_a),
                tokens: vec!["report".into()],
                source_key: None,
            },
            MmrCandidate {
                key: 2_u32,
                score: 0.95,
                lexical_rank: Some(2),
                embedding: Some(&e_dup_b),
                tokens: vec!["report".into()],
                source_key: None,
            },
            MmrCandidate {
                key: 3_u32,
                score: 0.85,
                lexical_rank: Some(3),
                embedding: Some(&e_distinct),
                tokens: vec!["dentist".into()],
                source_key: None,
            },
        ];
        let picked = mmr_rerank(&candidates, 3, MMR_LAMBDA, MAX_CHUNKS_PER_SOURCE);
        assert_eq!(picked, [1, 3, 2], "orthogonal candidate 3 must outrank near-duplicate 2");

        // Jaccard fallback (no embeddings): 1 & 2 share identical tokens; 3 is disjoint.
        let jaccard_candidates = vec![
            MmrCandidate {
                key: 1_u32,
                score: 1.0,
                lexical_rank: Some(1),
                embedding: None,
                tokens: vec!["peanut".into(), "allergy".into(), "clinic".into()],
                source_key: None,
            },
            MmrCandidate {
                key: 2_u32,
                score: 0.95,
                lexical_rank: Some(2),
                embedding: None,
                tokens: vec!["peanut".into(), "allergy".into(), "clinic".into()],
                source_key: None,
            },
            MmrCandidate {
                key: 3_u32,
                score: 0.85,
                lexical_rank: Some(3),
                embedding: None,
                tokens: vec!["epipen".into(), "pharmacy".into(), "refill".into()],
                source_key: None,
            },
        ];
        let picked_j = mmr_rerank(&jaccard_candidates, 3, MMR_LAMBDA, MAX_CHUNKS_PER_SOURCE);
        assert_eq!(picked_j, [1, 3, 2], "disjoint token set 3 must outrank duplicate 2");
    }

    #[test]
    fn mmr_enforces_strict_per_source_cap_without_capping_none() {
        let mut candidates = Vec::new();
        for i in 0..6_u32 {
            candidates.push(MmrCandidate {
                key: i,
                score: 10.0 - i as f64 * 0.1,
                lexical_rank: Some(i as usize + 1),
                embedding: None,
                tokens: vec![format!("chunk{i}"), "report".into()],
                source_key: Some("pdf:report.pdf".to_owned()),
            });
        }
        // Two standalone memories (`source_key: None`) with lower scores.
        candidates.push(MmrCandidate {
            key: 100,
            score: 5.0,
            lexical_rank: Some(7),
            embedding: None,
            tokens: vec!["standalone".into(), "alpha".into()],
            source_key: None,
        });
        candidates.push(MmrCandidate {
            key: 101,
            score: 4.5,
            lexical_rank: Some(8),
            embedding: None,
            tokens: vec!["standalone".into(), "beta".into()],
            source_key: None,
        });

        let picked = mmr_rerank(&candidates, 5, MMR_LAMBDA, MAX_CHUNKS_PER_SOURCE);
        let from_pdf = picked.iter().filter(|&&k| k < 6).count();
        assert_eq!(from_pdf, 2, "strict cap of 2 chunks per source: {picked:?}");
        assert!(picked.contains(&100) && picked.contains(&101), "{picked:?}");
        assert_eq!(picked.len(), 4, "never relaxes strict cap to fill slot 5");

        // Standalone (`None`) memories are never capped against each other.
        let standalone: Vec<MmrCandidate<'_, u32>> = (0..5_u32)
            .map(|i| MmrCandidate {
                key: i,
                score: 5.0 - i as f64 * 0.1,
                lexical_rank: Some(i as usize + 1),
                embedding: None,
                tokens: vec![format!("topic{i}")],
                source_key: None,
            })
            .collect();
        assert_eq!(
            mmr_rerank(&standalone, 5, MMR_LAMBDA, MAX_CHUNKS_PER_SOURCE).len(),
            5
        );
    }

    #[test]
    fn mmr_non_finite_floats_never_panic_and_ties_are_deterministic() {
        let nan_emb = [f32::NAN, 1.0, 0.0];
        let inf_emb = [f32::INFINITY, 0.0, 0.0];
        let zero_emb = [0.0_f32, 0.0, 0.0];
        let ok_emb = [1.0_f32, 0.0, 0.0];

        let candidates = vec![
            MmrCandidate {
                key: 30_u32,
                score: f64::NAN,
                lexical_rank: None,
                embedding: Some(&nan_emb),
                tokens: vec!["alpha".into()],
                source_key: None,
            },
            MmrCandidate {
                key: 10_u32,
                score: f64::INFINITY,
                lexical_rank: None,
                embedding: Some(&inf_emb),
                tokens: vec!["beta".into()],
                source_key: None,
            },
            MmrCandidate {
                key: 20_u32,
                score: f64::NEG_INFINITY,
                lexical_rank: None,
                embedding: Some(&zero_emb),
                tokens: vec!["gamma".into()],
                source_key: None,
            },
            MmrCandidate {
                key: 40_u32,
                score: 0.5,
                lexical_rank: None,
                embedding: Some(&ok_emb),
                tokens: vec!["delta".into()],
                source_key: None,
            },
        ];

        let forward = mmr_rerank(&candidates, 4, f64::NAN, MAX_CHUNKS_PER_SOURCE);
        let mut reversed = candidates.clone();
        reversed.reverse();
        let backward = mmr_rerank(&reversed, 4, f64::INFINITY, MAX_CHUNKS_PER_SOURCE);

        // Candidate 40 has the only finite positive score; remaining 3 sanitize to 0.0 and tie-break by key asc.
        assert_eq!(forward, [40, 10, 20, 30]);
        assert_eq!(backward, forward, "output must be permutation-invariant");
    }

    #[test]
    fn source_key_extractors_normalize_chunks_threads_and_preserve_standalone() {
        assert_eq!(
            memory_source_key(&["pdf:report.pdf#chunk-0".to_owned()]).as_deref(),
            Some("pdf:report.pdf")
        );
        assert_eq!(
            memory_source_key(&["drop_folder:docs:Trusted/lease.pdf#page=4".to_owned()]).as_deref(),
            Some("drop_folder:docs:Trusted/lease.pdf")
        );
        assert_eq!(
            memory_source_key(&["local_repo:my-repo:README.md".to_owned()]).as_deref(),
            Some("local_repo:my-repo:README.md")
        );
        assert_eq!(memory_source_key(&[]), None);
        assert_eq!(
            memory_source_key(&["personal:remember_note".to_owned()]),
            None
        );

        assert_eq!(
            capture_source_key("gmail:acct", Some(r#"{"thread_id":"thr-1"}"#)).as_deref(),
            Some("gmail:acct#thread:thr-1")
        );
        assert_eq!(
            capture_source_key("pdf:report.pdf#chunk-3", None).as_deref(),
            Some("pdf:report.pdf")
        );
        assert_eq!(task_source_key(None), None);
        assert_eq!(
            task_source_key(Some("file:plan.md#chunk-2")).as_deref(),
            Some("file:plan.md")
        );

        // Review SF2: filenames containing `#` keep distinct keys, while trailing `#page=`/`#chunk`
        // fragments strip cleanly and non-document `#` refs return `None`.
        let inv1 = "drop_folder:docs:Invoice #1001.pdf#page=1".to_owned();
        let inv2 = "drop_folder:docs:Invoice #1002.pdf#page=1".to_owned();
        let inv3 = "drop_folder:docs:Invoice #1003.pdf#page=1".to_owned();
        let inv1_p2 = "drop_folder:docs:Invoice #1001.pdf#page=2".to_owned();
        assert_eq!(
            memory_source_key(std::slice::from_ref(&inv1)).as_deref(),
            Some("drop_folder:docs:Invoice #1001.pdf")
        );
        assert_eq!(
            memory_source_key(std::slice::from_ref(&inv2)).as_deref(),
            Some("drop_folder:docs:Invoice #1002.pdf")
        );
        assert_eq!(
            memory_source_key(std::slice::from_ref(&inv3)).as_deref(),
            Some("drop_folder:docs:Invoice #1003.pdf")
        );
        assert_eq!(
            memory_source_key(std::slice::from_ref(&inv1)),
            memory_source_key(&[inv1_p2])
        );
        assert_eq!(
            memory_source_key(&["personal:remember_note#1".to_owned()]),
            None
        );
        assert_eq!(memory_source_key(&["tag#foo".to_owned()]), None);

        // All 3 distinct `Invoice #1001..1003.pdf#page=1` documents survive `mmr_rerank`.
        let inv_candidates = vec![
            MmrCandidate {
                key: 1_u32,
                score: 3.0,
                lexical_rank: Some(1),
                embedding: None,
                tokens: vec!["invoic".into(), "1001".into()],
                source_key: memory_source_key(&[inv1]),
            },
            MmrCandidate {
                key: 2_u32,
                score: 2.9,
                lexical_rank: Some(2),
                embedding: None,
                tokens: vec!["invoic".into(), "1002".into()],
                source_key: memory_source_key(&[inv2]),
            },
            MmrCandidate {
                key: 3_u32,
                score: 2.8,
                lexical_rank: Some(3),
                embedding: None,
                tokens: vec!["invoic".into(), "1003".into()],
                source_key: memory_source_key(&[inv3]),
            },
        ];
        assert_eq!(
            mmr_rerank(&inv_candidates, 5, MMR_LAMBDA, MAX_CHUNKS_PER_SOURCE),
            [1, 2, 3],
            "3 distinct Invoice #1001..1003 files must not collide under the per-source cap"
        );
    }

    /// Review N2: `mmr_rerank` deduplicates repeated candidate keys so external callers never
    /// receive duplicate winners.
    #[test]
    fn mmr_deduplicates_duplicate_candidate_keys() {
        let candidates = vec![
            MmrCandidate {
                key: 7_u32,
                score: 0.4,
                lexical_rank: Some(2),
                embedding: None,
                tokens: vec!["alpha".into()],
                source_key: None,
            },
            MmrCandidate {
                key: 7_u32,
                score: 1.0,
                lexical_rank: Some(1),
                embedding: None,
                tokens: vec!["alpha".into()],
                source_key: None,
            },
            MmrCandidate {
                key: 9_u32,
                score: 0.8,
                lexical_rank: Some(3),
                embedding: None,
                tokens: vec!["beta".into()],
                source_key: None,
            },
        ];
        assert_eq!(
            mmr_rerank(&candidates, 5, MMR_LAMBDA, MAX_CHUNKS_PER_SOURCE),
            [7, 9]
        );
    }
}
