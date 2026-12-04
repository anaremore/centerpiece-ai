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
const FILLER_TOKENS: &[&str] = &[
    "uh", "uhh", "uhhh", "um", "umm", "ummm", "er", "erm", "ah", "ahh", "hmm", "hm", "mm", "mhm",
];

/// Deterministic, zero-LLM rule-based transcript tidying (`ADR-006`).
///
/// Operations:
/// 1. Strips known ASR non-speech markers (`[BLANK_AUDIO]`, `[MUSIC]`, etc.).
/// 2. Collapses whitespace, strips isolated filler hesitations (`uh`, `um`, ...), and collapses
///    immediate repeated stutter tokens (`"the the"` -> `"the"`).
/// 3. Fixes spacing before punctuation, normalizes sentence capitalization, and ensures trailing
///    terminal punctuation (`.`, `?`, or `!`).
/// 4. Returns `None` if the resulting utterance is empty or noise-only.
#[must_use]
pub fn tidy_transcript(raw: &str) -> Option<String> {
    // 1. Strip known non-speech markers (case-insensitive).
    let stripped = strip_noise_markers(raw);

    // 2. Tokenize on whitespace, dropping pure fillers and consecutive stutter duplicates.
    let mut cleaned_tokens: Vec<String> = Vec::new();
    let mut prev_norm: Option<String> = None;

    for token in stripped.split_whitespace() {
        let core = trim_edge_punctuation(token);
        if core.is_empty() {
            // Keep standalone punctuation only if attached to a previous token.
            if let Some(last) = cleaned_tokens.last_mut() {
                if token.chars().all(|c| matches!(c, '.' | ',' | '?' | '!' | ';' | ':')) {
                    last.push_str(token);
                }
            }
            continue;
        }

        let lower_core = core.to_ascii_lowercase();
        if FILLER_TOKENS.contains(&lower_core.as_str()) {
            continue;
        }

        // Collapse immediate consecutive duplicate words ("we we need" -> "we need").
        if prev_norm.as_deref() == Some(lower_core.as_str()) {
            // Preserve trailing punctuation from the repeated token if the first lacked it.
            if let Some(last) = cleaned_tokens.last_mut() {
                if let Some(trailing) = token.strip_prefix(core) {
                    if !trailing.is_empty() && !last.ends_with(trailing) {
                        last.push_str(trailing);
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

fn capitalize_sentences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut capitalize_next = true;

    for ch in input.chars() {
        if capitalize_next && ch.is_alphabetic() {
            for upper in ch.to_uppercase() {
                out.push(upper);
            }
            capitalize_next = false;
        } else {
            out.push(ch);
            if matches!(ch, '.' | '?' | '!') {
                capitalize_next = true;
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
}
