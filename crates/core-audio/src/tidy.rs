/// Known non-speech / blank markers emitted by local ASR engines (case-insensitive).
const NOISE_MARKERS: &[&str] = &[
    "[blank_audio]",
    "[music]",
    "[applause]",
    "[laughter]",
    "[silence]",
    "[noise]",
    "[inaudible]",
    "[crosstalk]",
    "(music)",
    "(applause)",
    "(laughter)",
    "(silence)",
    "(inaudible)",
    "<|nospeech|>",
    "<|blank|>",
];

/// Pure vocal hesitation fillers dropped when standalone or isolated (case-insensitive).
///
/// Intentionally excludes ambiguous real words/abbreviations such as `"er"` (Emergency Room)
/// and `"mm"` (millimeters).
const FILLER_TOKENS: &[&str] = &[
    "uh", "uhh", "uhhh", "um", "umm", "ummm", "erm", "ah", "ahh", "hmm", "hm", "mhm",
];

/// Number words that must never be collapsed as stutter repetitions (e.g. `"five five five"`,
/// `"fifty fifty"`, `"twenty twenty"`).
const NUMBER_WORDS: &[&str] = &[
    "zero",
    "oh",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
    "twenty",
    "thirty",
    "forty",
    "fifty",
    "sixty",
    "seventy",
    "eighty",
    "ninety",
    "hundred",
    "thousand",
    "million",
    "billion",
];

/// Deterministic, zero-LLM rule-based transcript tidying (`ADR-006`).
///
/// Operations:
/// 1. Strips known ASR non-speech markers (`[BLANK_AUDIO]`, `[MUSIC]`, etc.).
/// 2. Collapses whitespace, strips isolated filler hesitations (`uh`, `um`, ...), and collapses
///    immediate repeated stutter tokens (`"the the"` -> `"the"`) while preserving numbers
///    (`"5 5 5"`, `"five five five"`) and repetitions across sentence punctuation.
/// 3. Fixes spacing before punctuation, normalizes sentence capitalization (only at utterance
///    start and after terminal punctuation followed by whitespace, preserving decimals, emails,
///    and abbreviations), and ensures trailing terminal punctuation (`.`, `?`, or `!`).
/// 4. Returns `None` if the resulting utterance is empty or noise-only.
#[must_use]
pub fn tidy_transcript(raw: &str) -> Option<String> {
    // 1. Strip known non-speech markers (case-insensitive).
    let stripped = strip_noise_markers(raw);

    // 2. Tokenize on whitespace, dropping pure fillers and consecutive stutter duplicates.
    let mut cleaned_tokens: Vec<String> = Vec::new();
    let mut prev_norm: Option<String> = None;
    let mut prev_ended_sentence = false;

    for token in stripped.split_whitespace() {
        let core = trim_edge_punctuation(token);
        if core.is_empty() {
            // Keep standalone punctuation only if attached to a previous token.
            if let Some(last) = cleaned_tokens.last_mut() {
                if token
                    .chars()
                    .all(|c| matches!(c, '.' | ',' | '?' | '!' | ';' | ':'))
                {
                    last.push_str(token);
                    if last.ends_with(['.', '?', '!']) {
                        prev_ended_sentence = true;
                    }
                }
            }
            continue;
        }

        let lower_core = core.to_ascii_lowercase();
        if FILLER_TOKENS.contains(&lower_core.as_str()) {
            continue;
        }

        // Collapse immediate consecutive duplicate words ("we we need" -> "we need"),
        // but never collapse digits/number words or words separated by sentence punctuation.
        if !prev_ended_sentence
            && !is_number_token(&lower_core)
            && prev_norm.as_deref() == Some(lower_core.as_str())
        {
            // Preserve trailing punctuation from the repeated token if the first lacked it.
            if let Some(last) = cleaned_tokens.last_mut() {
                if let Some(trailing) = token.strip_prefix(core) {
                    if !trailing.is_empty() && !last.ends_with(trailing) {
                        last.push_str(trailing);
                        if last.ends_with(['.', '?', '!']) {
                            prev_ended_sentence = true;
                        }
                    }
                }
            }
            continue;
        }

        // Strip leading punctuation-only artifacts (e.g. leftover comma after a removed filler).
        let normalized_token = if cleaned_tokens.is_empty() {
            token.trim_start_matches([',', ';', ':', '-'])
        } else {
            token
        };
        if normalized_token.is_empty() {
            continue;
        }

        prev_ended_sentence = normalized_token.ends_with(['.', '?', '!']);
        prev_norm = Some(lower_core);
        cleaned_tokens.push(normalized_token.to_owned());
    }

    if cleaned_tokens.is_empty() {
        return None;
    }

    // 3. Join tokens and normalize punctuation spacing.
    let joined = cleaned_tokens.join(" ");
    let spaced = normalize_punctuation_spacing(&joined);
    let trimmed = spaced.trim();
    if trimmed.is_empty() || !trimmed.chars().any(char::is_alphanumeric) {
        return None;
    }

    // 4. Capitalize sentence starts and ensure trailing terminal punctuation.
    let mut result = capitalize_sentences(trimmed);
    if !result.ends_with(['.', '?', '!']) {
        result.push('.');
    }

    Some(result)
}

fn is_number_token(lower_core: &str) -> bool {
    lower_core.chars().any(|c| c.is_ascii_digit()) || NUMBER_WORDS.contains(&lower_core)
}

fn strip_noise_markers(input: &str) -> String {
    let mut out = input.to_owned();
    let lower = out.to_ascii_lowercase();

    // Fast path: if no bracket/paren/angle delimiter exists, skip marker scan.
    if !lower.contains('[') && !lower.contains('(') && !lower.contains('<') {
        return out;
    }

    for marker in NOISE_MARKERS {
        loop {
            let current_lower = out.to_ascii_lowercase();
            let Some(pos) = current_lower.find(marker) else {
                break;
            };
            out.replace_range(pos..pos + marker.len(), " ");
        }
    }
    out
}

fn trim_edge_punctuation(token: &str) -> &str {
    token.trim_matches(|c: char| !c.is_alphanumeric() && c != '\'' && c != '-')
}

fn normalize_punctuation_spacing(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, ',' | '.' | '?' | '!' | ';' | ':') && out.ends_with(' ') {
            out.pop();
        }
        out.push(ch);
    }
    out
}

/// Capitalizes the first alphabetic character of the utterance and any alphabetic character
/// following terminal punctuation (`.`, `?`, `!`) **and** whitespace.
///
/// This preserves decimals (`3.5 percent`), email addresses (`bob@example.com`), and
/// dotted abbreviations (`5 p.m.`).
fn capitalize_sentences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut capitalize_next = true;
    let mut saw_terminal_punct = false;

    for ch in input.chars() {
        if capitalize_next && ch.is_alphabetic() {
            for upper in ch.to_uppercase() {
                out.push(upper);
            }
            capitalize_next = false;
            saw_terminal_punct = false;
        } else {
            out.push(ch);
            if matches!(ch, '.' | '?' | '!') {
                saw_terminal_punct = true;
            } else if ch.is_whitespace() {
                if saw_terminal_punct {
                    capitalize_next = true;
                    saw_terminal_punct = false;
                }
            } else {
                saw_terminal_punct = false;
                if ch.is_alphanumeric() {
                    // Leading digits like "5 mm wide" start the sentence without forcing
                    // capitalization of the following unit word.
                    capitalize_next = false;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_blank_audio_music_and_filler_only_utterances() {
        assert_eq!(tidy_transcript(""), None);
        assert_eq!(tidy_transcript("   \t\n  "), None);
        assert_eq!(tidy_transcript("[BLANK_AUDIO]"), None);
        assert_eq!(tidy_transcript("  [MUSIC]  [BLANK_AUDIO] "), None);
        assert_eq!(tidy_transcript("uh"), None);
        assert_eq!(tidy_transcript("um, uh..."), None);
        assert_eq!(tidy_transcript("(silence) hmm"), None);
    }

    #[test]
    fn cleans_spacing_stutter_fillers_and_capitalization_deterministically() {
        assert_eq!(
            tidy_transcript("  um,   we we   need to   ship the the build  [BLANK_AUDIO] "),
            Some("We need to ship the build.".to_owned())
        );
        assert_eq!(
            tidy_transcript("hello , world ! how are you ?"),
            Some("Hello, world! How are you?".to_owned())
        );
        assert_eq!(
            tidy_transcript("uh, remind me to pay rent tomorrow"),
            Some("Remind me to pay rent tomorrow.".to_owned())
        );
    }

    #[test]
    fn preserves_numbers_abbreviations_emails_and_sentence_boundary_repeats() {
        // Digits, formatted numbers, teens/tens, and number words must never be collapsed.
        assert_eq!(
            tidy_transcript("dial 5 5 5 now"),
            Some("Dial 5 5 5 now.".to_owned())
        );
        assert_eq!(
            tidy_transcript("code is five five five"),
            Some("Code is five five five.".to_owned())
        );
        assert_eq!(
            tidy_transcript("split it fifty fifty"),
            Some("Split it fifty fifty.".to_owned())
        );
        assert_eq!(
            tidy_transcript("back in twenty twenty"),
            Some("Back in twenty twenty.".to_owned())
        );
        assert_eq!(
            tidy_transcript("counts are 1,000 1,000 today"),
            Some("Counts are 1,000 1,000 today.".to_owned())
        );

        // Sentence-boundary repeated words must never be collapsed.
        assert_eq!(
            tidy_transcript("I love you. You know that"),
            Some("I love you. You know that.".to_owned())
        );

        // "ER" and "mm" must never be stripped as fillers.
        assert_eq!(
            tidy_transcript("take mom to the ER"),
            Some("Take mom to the ER.".to_owned())
        );
        assert_eq!(
            tidy_transcript("5 mm wide"),
            Some("5 mm wide.".to_owned())
        );

        // Decimals, emails, and abbreviations must never capitalize mid-token.
        assert_eq!(
            tidy_transcript("rate is 3.5 percent"),
            Some("Rate is 3.5 percent.".to_owned())
        );
        assert_eq!(
            tidy_transcript("email bob@example.com about dinner"),
            Some("Email bob@example.com about dinner.".to_owned())
        );
        assert_eq!(
            tidy_transcript("meet at 5 p.m."),
            Some("Meet at 5 p.m.".to_owned())
        );
    }
}
