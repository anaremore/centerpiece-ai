//! Reciprocal Rank Fusion (Issue #41, `ADR-027`; shared with Issue #100, `ADR-061`).
//!
//! One implementation for every hybrid search: memories, vault captures and tasks in the store,
//! and the lexical + semantic memory legs a chat turn fuses (`core-api` retrieval).

use std::collections::HashMap;
use std::hash::Hash;

/// The `k` of `1 / (k + rank)`.
pub const RRF_K: f64 = 60.0;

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
}
