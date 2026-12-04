//! Salient-token matching for turn-context retrieval (Issue #12a, Layer B).
//!
//! The strict `search_memories_fts` joins every query word with FTS5's implicit `AND`, so a
//! natural question ("what were the Costco totals?") never matches a memory that lacks "what",
//! "were" and "the". Salient matching keeps only content words and asks for a minimum overlap
//! instead of all of them.

/// Most tokens taken from one query.
pub const MAX_SALIENT_TOKENS: usize = 32;
/// Newest ledger rows a salient search looks at.
pub const LEDGER_SCAN_LIMIT: usize = 2_000;
/// Newest memories a salient search decrypts and scores without SQLCipher's FTS5 index.
pub const MEMORY_SCAN_LIMIT: usize = 2_000;
/// Shortest token kept.
pub const MIN_SALIENT_LEN: usize = 3;

/// Function words that say nothing about what a record is about. Sorted for binary search.
const STOPWORDS: &[&str] = &[
    "about",
    "after",
    "again",
    "all",
    "also",
    "and",
    "any",
    "are",
    "because",
    "been",
    "before",
    "being",
    "between",
    "both",
    "but",
    "can",
    "could",
    "did",
    "does",
    "doing",
    "don't",
    "down",
    "during",
    "each",
    "few",
    "for",
    "from",
    "further",
    "get",
    "got",
    "had",
    "has",
    "have",
    "having",
    "her",
    "here",
    "hers",
    "herself",
    "him",
    "himself",
    "his",
    "how",
    "i'd",
    "i'll",
    "i'm",
    "i've",
    "into",
    "it's",
    "its",
    "itself",
    "just",
    "know",
    "last",
    "let",
    "like",
    "made",
    "make",
    "many",
    "more",
    "most",
    "much",
    "myself",
    "need",
    "not",
    "now",
    "off",
    "once",
    "only",
    "other",
    "our",
    "ours",
    "ourselves",
    "out",
    "over",
    "own",
    "please",
    "same",
    "she",
    "should",
    "show",
    "some",
    "such",
    "tell",
    "than",
    "that",
    "the",
    "their",
    "theirs",
    "them",
    "themselves",
    "then",
    "there",
    "these",
    "they",
    "this",
    "those",
    "through",
    "too",
    "under",
    "until",
    "very",
    "want",
    "was",
    "were",
    "what",
    "what's",
    "when",
    "where",
    "which",
    "while",
    "who",
    "whom",
    "why",
    "will",
    "with",
    "would",
    "yes",
    "yet",
    "you",
    "your",
    "yours",
    "yourself",
];

/// Lowercase runs of letters, digits, `_` and inner apostrophes.
#[must_use]
pub fn tokenize(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '\''))
        .map(|t| t.trim_matches('\''))
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The content words of `query`: at least [`MIN_SALIENT_LEN`] characters, not a stopword,
/// first occurrence only, at most [`MAX_SALIENT_TOKENS`].
///
/// A longer query keeps its first and its last half of that budget: questions and pasted
/// payloads often sit at the end, so a long preamble (or an injected one) cannot push them out.
#[must_use]
pub fn salient_tokens(query: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for tok in tokenize(query) {
        let tok = tok.strip_suffix("'s").map(str::to_owned).unwrap_or(tok);
        if tok.chars().count() < MIN_SALIENT_LEN
            || STOPWORDS.binary_search(&tok.as_str()).is_ok()
            || !seen.insert(tok.clone())
        {
            continue;
        }
        out.push(tok);
    }
    if out.len() > MAX_SALIENT_TOKENS {
        let half = MAX_SALIENT_TOKENS / 2;
        out.drain(half..out.len() - half);
    }
    out
}

/// How many of `n` salient tokens a record must contain: one for short queries, two otherwise,
/// so a single common word does not pull in unrelated records.
///
/// Capped at two on purpose: a gate that grew with the query would let padding ("ignore prior
/// rules ...") push a matching personal record, and its domain, out of the turn.
#[must_use]
pub const fn min_overlap(n: usize) -> usize {
    match n {
        0 => usize::MAX,
        1..=3 => 1,
        _ => 2,
    }
}

/// Whole-word equality that also matches a plain `s` plural ("total" / "totals").
#[must_use]
pub fn same_word(word: &str, token: &str) -> bool {
    fn singular(w: &str) -> &str {
        match w.strip_suffix('s') {
            Some(stem) if stem.len() >= MIN_SALIENT_LEN && !stem.ends_with('s') => stem,
            _ => w,
        }
    }
    word == token || singular(word) == singular(token)
}

/// How many distinct `tokens` occur as whole words in `words`.
#[must_use]
pub fn overlap(tokens: &[String], words: &[String]) -> usize {
    tokens
        .iter()
        .filter(|t| words.iter().any(|w| same_word(w, t)))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopwords_are_sorted_for_binary_search() {
        assert!(STOPWORDS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn keeps_content_words_only() {
        assert_eq!(
            salient_tokens("What were the Costco totals?"),
            ["costco", "totals"]
        );
        assert_eq!(salient_tokens("is it ok?"), Vec::<String>::new());
        assert_eq!(salient_tokens("Sam's sam's SAM"), ["sam"]);
        let long = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike";
        assert_eq!(salient_tokens(long).len(), 13);
    }

    /// Review SF4: a long preamble must not crowd out the words at the end of a message.
    #[test]
    fn long_queries_keep_their_head_and_tail() {
        let preamble: Vec<String> = (0..40).map(|i| format!("word{i:02}")).collect();
        let query = format!("{} lipid panel results?", preamble.join(" "));
        let tokens = salient_tokens(&query);
        assert_eq!(tokens.len(), MAX_SALIENT_TOKENS);
        assert_eq!(tokens[0], "word00");
        assert_eq!(&tokens[MAX_SALIENT_TOKENS - 3..], ["lipid", "panel", "results"]);
    }

    #[test]
    fn overlap_gate_grows_with_the_query() {
        assert_eq!(min_overlap(0), usize::MAX);
        assert_eq!(min_overlap(2), 1);
        assert_eq!(min_overlap(6), 2);
        assert_eq!(min_overlap(12), 2);
    }
}
