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

/// Maximum unique stemmed content tokens extracted from a record for MMR Jaccard fallback.
const MAX_MMR_TOKENS: usize = 128;

fn is_ascii_vowel(b: u8) -> bool {
    matches!(b, b'a' | b'e' | b'i' | b'o' | b'u')
}

/// Whether `bytes` contains at least one ASCII vowel (counting non-initial `y` after a consonant).
fn has_vowel(bytes: &[u8]) -> bool {
    bytes.iter().enumerate().any(|(i, &b)| {
        is_ascii_vowel(b) || (b == b'y' && i > 0 && !is_ascii_vowel(bytes[i - 1]))
    })
}

/// Porter measure `m`: number of vowel-to-consonant transitions in `bytes`.
fn porter_measure(bytes: &[u8]) -> usize {
    let mut m = 0;
    let mut in_vowel = false;
    for (i, &b) in bytes.iter().enumerate() {
        let v = is_ascii_vowel(b) || (b == b'y' && i > 0 && !is_ascii_vowel(bytes[i - 1]));
        if in_vowel && !v {
            m += 1;
        }
        in_vowel = v;
    }
    m
}

/// Whether `bytes` ends in consonant-vowel-consonant (with the last consonant not `w`, `x`, or `y`).
fn ends_cvc(bytes: &[u8]) -> bool {
    let n = bytes.len();
    if n < 3 {
        return false;
    }
    let is_v = |idx: usize| -> bool {
        let b = bytes[idx];
        is_ascii_vowel(b) || (b == b'y' && idx > 0 && !is_ascii_vowel(bytes[idx - 1]))
    };
    !is_v(n - 3)
        && is_v(n - 2)
        && !is_v(n - 1)
        && !matches!(bytes[n - 1], b'w' | b'x' | b'y')
}

/// Normalizes a verb stem after stripping `-ing` or `-ed` (undoes doubled consonants or restores
/// short-stem silent `e` where appropriate).
fn normalize_verbal_stem(stem: &str) -> String {
    let bytes = stem.as_bytes();
    if bytes.len() >= 4 {
        let last = bytes[bytes.len() - 1];
        let prev = bytes[bytes.len() - 2];
        if last == prev && !is_ascii_vowel(last) {
            if last == b'l' {
                // Undo British/Commonwealth doubled `l` on multi-syllable `-el` verbs
                // (`cancelled` -> `cancel`, `travelled` -> `travel`) while keeping `-all`/`-ill`
                // and 1-syllable `-ell` roots (`called` -> `call`, `billed` -> `bill`, `spelled` -> `spell`).
                if stem.ends_with("ell") && porter_measure(&bytes[..bytes.len() - 1]) >= 2 {
                    return stem[..stem.len() - 1].to_owned();
                }
                return stem.to_owned();
            }
            if !matches!(last, b's' | b'z' | b'f') {
                return stem[..stem.len() - 1].to_owned();
            }
            return stem.to_owned();
        }
    }

    let m = porter_measure(bytes);
    if m == 1
        && (stem.ends_with("at")
            || stem.ends_with("bl")
            || stem.ends_with("iz")
            || ends_cvc(bytes))
    {
        let mut out = String::with_capacity(stem.len() + 1);
        out.push_str(stem);
        out.push('e');
        return out;
    }

    stem.to_owned()
}

/// Non-inflection and lexicalized words whose surface suffixes would otherwise collide with
/// unrelated base words (e.g. `"evening"` -> `"even"`, `"interesting"` -> `"interest"`,
/// `"wedding"` -> `"wed"`, `"united"` -> `"unit"`, `"limited"` -> `"limit"`, `"dating"` -> `"date"`,
/// `"working"` -> `"work"`). Sorted for binary search.
const PROTECTED_STEMS: &[&str] = &[
    "dating",
    "evening",
    "interesting",
    "limited",
    "series",
    "species",
    "united",
    "wedding",
    "working",
];

/// Legacy plain-`s` singularizer preserved so [`same_word`] is a strict monotonic superset of
/// pre-`ADR-065` matching (`movies`/`movie`, `calories`/`calorie`, `menus`/`menu`, `taxis`/`taxi`,
/// `cafés`/`café`).
#[must_use]
pub(crate) fn legacy_singular(w: &str) -> &str {
    match w.strip_suffix('s') {
        Some(stem) if stem.len() >= MIN_SALIENT_LEN && !stem.ends_with('s') => stem,
        _ => w,
    }
}

/// Lightweight, deterministic English suffix stemmer (Issue #103, `ADR-065`).
///
/// Pure Rust, zero external dependencies, `O(len)`, ASCII-safe:
/// - Non-ASCII Unicode words pass through unchanged.
/// - Pure-ASCII tokens are lowercased; short words (`len < 4`), non-alphabetic tokens
///   (digits, underscores, contractions), and [`PROTECTED_STEMS`] are never mangled.
/// - Normalizes common English inflections: `-ies` -> `-y`, `-ied` -> `-y`,
///   `-sses`/`-xes`/`-ches`/`-shes` -> strip `es`, `-s` (not `-ss`/`-us`/`-is`), `-ing`/`-ed`
///   with doubled-consonant undo and silent-`e` alignment (`scheduled`/`schedule` -> `schedul`,
///   `saved`/`save` -> `save`, `cancelled`/`cancel` -> `cancel`, `running`/`run` -> `run`).
#[must_use]
pub fn stem_token(word: &str) -> String {
    if !word.is_ascii() {
        return word.to_owned();
    }
    let lower = word.to_ascii_lowercase();
    if lower.len() < 4
        || !lower.bytes().all(|b| b.is_ascii_alphabetic())
        || PROTECTED_STEMS.binary_search(&lower.as_str()).is_ok()
    {
        return lower;
    }

    // Phase 1: plurals / 3rd-person singular `-s`.
    let base: String = if lower.len() >= 5 && lower.ends_with("ies") {
        let mut out = String::with_capacity(lower.len() - 2);
        out.push_str(&lower[..lower.len() - 3]);
        out.push('y');
        return out;
    } else if lower.len() >= 5
        && (lower.ends_with("sses")
            || lower.ends_with("xes")
            || lower.ends_with("ches")
            || lower.ends_with("shes"))
    {
        lower[..lower.len() - 2].to_owned()
    } else if lower.ends_with('s')
        && !lower.ends_with("ss")
        && !lower.ends_with("us")
        && !lower.ends_with("is")
    {
        lower[..lower.len() - 1].to_owned()
    } else {
        lower
    };

    // Guard protected stems after plural `-s` stripping too (`"evenings"` -> `"evening"`,
    // `"weddings"` -> `"wedding"`).
    if PROTECTED_STEMS.binary_search(&base.as_str()).is_ok() {
        return base;
    }

    // Phase 2: participial / past tense (`-ied`, `-ing`, `-ed`).
    if base.len() >= 5 && base.ends_with("ied") {
        let mut out = String::with_capacity(base.len() - 2);
        out.push_str(&base[..base.len() - 3]);
        out.push('y');
        return out;
    }
    if let Some(stem) = base.strip_suffix("ing") {
        if stem.len() >= MIN_SALIENT_LEN && has_vowel(stem.as_bytes()) {
            return normalize_verbal_stem(stem);
        }
    }
    if !base.ends_with("eed") {
        if let Some(stem) = base.strip_suffix("ed") {
            if stem.len() >= MIN_SALIENT_LEN && has_vowel(stem.as_bytes()) {
                return normalize_verbal_stem(stem);
            }
        }
    }

    // Phase 3: strip trailing silent `-e` on multi-syllable stems (`m >= 2`) so
    // `schedule`/`schedules`/`scheduled`/`scheduling` share one stem without colliding
    // 1-syllable CVC pairs (`plan`/`plane`, `hope`/`hop`, `note`/`not`).
    if base.len() >= 5
        && base.ends_with('e')
        && !base.ends_with("ee")
        && !base.ends_with("ie")
    {
        let stem = &base[..base.len() - 1];
        if stem.len() >= 4 && porter_measure(stem.as_bytes()) >= 2 {
            return stem.to_owned();
        }
    }

    base
}

/// Deduplicated stemmed content tokens of `text` (bounded to [`MAX_MMR_TOKENS`]) for MMR
/// Jaccard similarity when embeddings are absent.
#[must_use]
pub fn stemmed_salient_tokens(text: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for tok in tokenize(text) {
        let tok = tok.strip_suffix("'s").map(str::to_owned).unwrap_or(tok);
        if tok.chars().count() < MIN_SALIENT_LEN || STOPWORDS.binary_search(&tok.as_str()).is_ok() {
            continue;
        }
        let stemmed = stem_token(&tok);
        if seen.insert(stemmed.clone()) {
            out.push(stemmed);
            if out.len() >= MAX_MMR_TOKENS {
                break;
            }
        }
    }
    out
}

/// Whole-word equality with lightweight morphological stem rescue (`"allergies"` / `"allergy"`,
/// `"appointments"` / `"appointment"`, `"cancelled"` / `"cancel"`, `"running"` / `"run"`).
///
/// Strictly monotonic superset of the legacy plain-`s` rule (`movies`/`movie`, `calories`/`calorie`,
/// `menus`/`menu`, `taxis`/`taxi`, `cafés`/`café`), so existing privacy-tainting matches can never
/// be lost.
#[must_use]
pub fn same_word(word: &str, token: &str) -> bool {
    word == token
        || legacy_singular(word) == legacy_singular(token)
        || stem_token(word) == stem_token(token)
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

    #[test]
    fn stem_token_rescues_common_english_inflections() {
        assert_eq!(stem_token("allergies"), "allergy");
        assert_eq!(stem_token("allergy"), "allergy");
        assert_eq!(stem_token("studied"), "study");
        assert_eq!(stem_token("studies"), "study");
        assert_eq!(stem_token("appointments"), "appointment");
        assert_eq!(stem_token("medications"), "medication");
        assert_eq!(stem_token("cancelled"), "cancel");
        assert_eq!(stem_token("cancelling"), "cancel");
        assert_eq!(stem_token("canceled"), "cancel");
        assert_eq!(stem_token("cancels"), "cancel");
        assert_eq!(stem_token("running"), "run");
        assert_eq!(stem_token("runs"), "run");
        assert_eq!(stem_token("planning"), "plan");
        assert_eq!(stem_token("planned"), "plan");
        assert_eq!(stem_token("booking"), "book");
        assert_eq!(stem_token("booked"), "book");
        assert_eq!(stem_token("bookings"), "book");
        assert_eq!(stem_token("classes"), "class");
        assert_eq!(stem_token("boxes"), "box");
        assert_eq!(stem_token("watches"), "watch");
        assert_eq!(stem_token("dishes"), "dish");
        assert_eq!(stem_token("saved"), "save");
        assert_eq!(stem_token("saving"), "save");

        // Silent-e alignment: schedule/schedules/scheduled/scheduling share one stem.
        assert_eq!(stem_token("scheduled"), stem_token("schedule"));
        assert_eq!(stem_token("scheduling"), stem_token("schedule"));
        assert_eq!(stem_token("schedules"), stem_token("schedule"));

        // Distinct CVC pairs do not collide.
        assert_ne!(stem_token("plane"), stem_token("plan"));
        assert_ne!(stem_token("hoped"), stem_token("hopped"));
        assert_eq!(stem_token("hoped"), "hope");
        assert_eq!(stem_token("hopped"), "hop");

        // `same_word` & `overlap` rescue all inflections bidirectionally.
        for (inflected, base) in [
            ("allergies", "allergy"),
            ("appointments", "appointment"),
            ("cancelled", "cancel"),
            ("running", "run"),
            ("scheduled", "schedule"),
            ("medications", "medication"),
        ] {
            assert!(same_word(inflected, base), "{inflected} vs {base}");
            assert!(same_word(base, inflected), "{base} vs {inflected}");
        }
    }

    #[test]
    fn stem_token_guards_short_special_and_unicode_words() {
        for untouched in [
            "bus", "his", "red", "bed", "yes", "gas", "status", "crisis", "boss", "focus",
            "speed", "king", "ring", "bring", "thing", "spring", "string", "sled", "shed",
            "shred", "coffee", "word00", "401k", "a1c", "heart_rate", "don't",
        ] {
            assert_eq!(stem_token(untouched), untouched, "mangled {untouched}");
        }
        // Non-ASCII words pass through unchanged.
        for unicode in ["café", "naïve", "allergiës", "日本語"] {
            assert_eq!(stem_token(unicode), unicode);
        }
        assert!(!same_word("bus", "bu"));
        assert!(!same_word("his", "hi"));
        assert!(!same_word("red", "re"));
    }

    #[test]
    fn protected_stems_are_sorted_and_prevent_false_collisions() {
        assert!(PROTECTED_STEMS.windows(2).all(|w| w[0] < w[1]));
        for (word, unrelated) in [
            ("interesting", "interest"),
            ("evening", "even"),
            ("evenings", "even"),
            ("wedding", "wed"),
            ("weddings", "wed"),
            ("united", "unit"),
            ("limited", "limit"),
            ("dating", "date"),
            ("working", "work"),
            ("working", "works"),
        ] {
            assert!(
                !same_word(word, unrelated),
                "{word} must not falsely collide with {unrelated}"
            );
            assert!(
                !same_word(unrelated, word),
                "{unrelated} must not falsely collide with {word}"
            );
        }
        assert_eq!(stem_token("series"), "series");
        assert_eq!(stem_token("species"), "species");
        assert!(same_word("evenings", "evening"));
        assert!(same_word("weddings", "wedding"));
        assert!(same_word("works", "work"));
    }

    /// Review B3: `same_word` must be a strict monotonic superset of the legacy plain-`s` rule
    /// so no previously matching personal record can ever stop matching.
    #[test]
    fn same_word_is_strict_monotonic_superset_of_legacy_singular() {
        for (plural, singular) in [
            ("movies", "movie"),
            ("calories", "calorie"),
            ("cookies", "cookie"),
            ("brownies", "brownie"),
            ("selfies", "selfie"),
            ("smoothies", "smoothie"),
            ("hoodies", "hoodie"),
            ("menus", "menu"),
            ("taxis", "taxi"),
            ("cafés", "café"),
        ] {
            assert!(
                same_word(plural, singular),
                "regression: {plural} must match {singular}"
            );
            assert!(
                same_word(singular, plural),
                "regression: {singular} must match {plural}"
            );
        }
    }
}
