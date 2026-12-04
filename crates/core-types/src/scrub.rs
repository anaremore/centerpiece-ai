//! Deterministic scrubber for hard secrets and PII on cloud-bound text.
//!
//! This is the last line of defense *after* the `TaintedContext` -> `CloudCleared` gate, not a
//! replacement for it: a note may be allowed to reach a cloud model while the API key pasted into
//! it may not. It recognises only formats that can be told apart from ordinary text without
//! guessing, because corrupting a timestamp or order number is a bug too.
//!
//! A single forward scan over the bytes, without a regex engine. Every lookahead is either bounded
//! by a constant, cached for the run it covers, or ends where the next candidate starts, so the
//! cost is linear in the input no matter what it contains.
//!
//! Known limits: secrets without a recognisable format (passwords, AWS *secret* keys, bare JWTs),
//! secrets broken up by the writer (zero-width characters, line wraps, words instead of digits),
//! SSNs without dashes that are not close behind a label, and the second half of a PEM block whose `BEGIN` line is missing.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What was removed. Carries no part of the removed text, so it is safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionKind {
    ApiKey,
    PrivateKey,
    Ssn,
    CardNumber,
}

impl RedactionKind {
    /// Stable identifier for audit metadata.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::PrivateKey => "private_key",
            Self::Ssn => "ssn",
            Self::CardNumber => "card_number",
        }
    }

    /// Text that takes the place of the secret.
    #[must_use]
    pub const fn placeholder(self) -> &'static str {
        match self {
            Self::ApiKey => "[REDACTED:API_KEY]",
            Self::PrivateKey => "[REDACTED:PRIVATE_KEY]",
            Self::Ssn => "[REDACTED:SSN]",
            Self::CardNumber => "[REDACTED:CARD_NUMBER]",
        }
    }
}

impl fmt::Display for RedactionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Output of [`scrub_hard_pii`].
#[derive(Clone, PartialEq, Eq)]
pub struct ScrubResult {
    pub scrubbed: String,
    /// One entry per replacement, in text order.
    pub redactions: Vec<RedactionKind>,
}

impl fmt::Debug for ScrubResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The text around a secret is still personal data.
        f.debug_struct("ScrubResult")
            .field("scrubbed", &"[REDACTED]")
            .field("redactions", &self.redactions)
            .finish()
    }
}

/// A payload whose text can be scrubbed in place. Implementations must cover every field that is
/// sent, and must only remove data.
pub trait HardPiiScrub {
    /// Replaces all hard secrets and PII, returning one entry per replacement.
    fn scrub_hard_pii(&mut self) -> Vec<RedactionKind>;
}

impl HardPiiScrub for String {
    fn scrub_hard_pii(&mut self) -> Vec<RedactionKind> {
        let result = scrub_hard_pii(self);
        if !result.redactions.is_empty() {
            *self = result.scrubbed;
        }
        result.redactions
    }
}

impl HardPiiScrub for Value {
    /// Covers strings, object keys, and numbers (a card number may be an unquoted integer; it
    /// becomes a string).
    fn scrub_hard_pii(&mut self) -> Vec<RedactionKind> {
        match self {
            Self::Null | Self::Bool(_) => Vec::new(),
            Self::Number(number) => {
                let mut text = number.to_string();
                let redactions = text.scrub_hard_pii();
                if !redactions.is_empty() {
                    *self = Self::String(text);
                }
                redactions
            }
            Self::String(text) => text.scrub_hard_pii(),
            Self::Array(items) => items
                .iter_mut()
                .flat_map(HardPiiScrub::scrub_hard_pii)
                .collect(),
            Self::Object(map) => {
                let mut redactions = Vec::new();
                for (mut key, mut value) in std::mem::take(map) {
                    redactions.extend(key.scrub_hard_pii());
                    redactions.extend(value.scrub_hard_pii());
                    map.insert(key, value);
                }
                redactions
            }
        }
    }
}

/// Replaces API keys, private key blocks, US SSNs and payment card numbers with typed placeholders.
///
/// All other text is returned byte for byte.
#[must_use]
pub fn scrub_hard_pii(input: &str) -> ScrubResult {
    let bytes = input.as_bytes();
    let mut scrubbed = String::with_capacity(input.len());
    let mut redactions = Vec::new();
    let mut run = TokenRun::default();
    let mut copied = 0;
    let mut pos = 0;

    while pos < bytes.len() {
        let found = match bytes[pos] {
            b'0'..=b'9' => number_at(bytes, pos),
            b'A' | b'g' | b'r' | b's' | b'x' => {
                api_key_at(bytes, pos, &mut run).map(|end| (pos, end, RedactionKind::ApiKey))
            }
            b'B' | b'b' => {
                bearer_token_at(bytes, pos).map(|(start, end)| (start, end, RedactionKind::ApiKey))
            }
            b'-' => private_key_at(bytes, pos).map(|end| (pos, end, RedactionKind::PrivateKey)),
            _ => None,
        };
        match found {
            // Matches begin and end with an ASCII byte, so these are character boundaries.
            Some((start, end, kind)) => {
                scrubbed.push_str(&input[copied..start]);
                scrubbed.push_str(kind.placeholder());
                redactions.push(kind);
                copied = end;
                pos = end;
            }
            None => pos += 1,
        }
    }
    scrubbed.push_str(&input[copied..]);
    ScrubResult {
        scrubbed,
        redactions,
    }
}

// --- API keys -------------------------------------------------------------------------------

/// Prefixes after `sk-` that belong to a known issuer.
const KNOWN_SK_PREFIXES: [&[u8]; 6] =
    [b"ant-", b"proj-", b"svcacct-", b"admin-", b"or-v1-", b"lf-"];

const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

/// Facts about the rest of a `[A-Za-z0-9_-]` run. Computed once per run, so that a run full of key
/// prefixes is not rescanned for each of them.
#[derive(Default)]
struct TokenRun {
    end: usize,
    last_digit: Option<usize>,
    /// Start of the last stretch that looks random; see [`Segment`].
    last_random_part: Option<usize>,
}

impl TokenRun {
    fn refresh(&mut self, bytes: &[u8], pos: usize) {
        if pos < self.end {
            return;
        }
        *self = Self::default();
        let mut segment = Segment::default();
        let mut i = pos;
        while i < bytes.len() && is_token_byte(bytes[i]) {
            if bytes[i].is_ascii_digit() {
                self.last_digit = Some(i);
            }
            if segment.push(bytes[i]) {
                self.last_random_part = Some(i + 1 - segment.len);
            }
            i += 1;
        }
        self.end = i;
    }
}

/// An unbroken alphanumeric stretch. Long ones are random data, while hyphenated words, dates and
/// UUIDs consist of short ones.
#[derive(Default)]
struct Segment {
    len: usize,
    has_digit: bool,
}

impl Segment {
    /// Adds a byte and returns whether the stretch now looks random.
    fn push(&mut self, byte: u8) -> bool {
        if !byte.is_ascii_alphanumeric() {
            *self = Self::default();
            return false;
        }
        self.len += 1;
        self.has_digit |= byte.is_ascii_digit();
        self.len >= if self.has_digit { 16 } else { 20 }
    }
}

fn starts_with_ignore_case(bytes: &[u8], pos: usize, prefix: &[u8]) -> bool {
    bytes
        .get(pos..pos + prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

/// Whether the byte before `pos` is the letter of a literal `\n`, `\r` or `\t`, as found in JSON
/// or source code quoted inside a message.
fn after_escaped_whitespace(bytes: &[u8], pos: usize) -> bool {
    pos >= 2 && bytes[pos - 2] == b'\\' && matches!(bytes[pos - 1], b'n' | b'r' | b't')
}

/// Whether a key may start at `pos`: not in the middle of a word, but right after `\n`, `%3D` or
/// a JSON escape such as `\u0022` is fine.
fn is_key_start(bytes: &[u8], pos: usize) -> bool {
    let hex = |from: usize| bytes[from..pos].iter().all(u8::is_ascii_hexdigit);
    pos == 0
        || !bytes[pos - 1].is_ascii_alphanumeric()
        || after_escaped_whitespace(bytes, pos)
        || (pos >= 3 && bytes[pos - 3] == b'%' && hex(pos - 2))
        || (pos >= 6 && &bytes[pos - 6..pos - 4] == b"\\u" && hex(pos - 4))
}

/// Returns the end of the API key that starts at `pos`.
fn api_key_at(bytes: &[u8], pos: usize, run: &mut TokenRun) -> Option<usize> {
    let rest = &bytes[pos..];
    let next = *rest.get(1)?;
    let plausible = matches!(
        (rest[0], next),
        (b's' | b'r', b'k')
            | (b'g', b'h' | b'i')
            | (b'x', b'o' | b'a')
            | (b'A', b'K' | b'S' | b'I')
    );
    if !plausible || !is_key_start(bytes, pos) {
        return None;
    }

    if rest.starts_with(b"AKIA") || rest.starts_with(b"ASIA") {
        let id = rest.get(4..20)?;
        let exact = id
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && !rest.get(20).is_some_and(u8::is_ascii_alphanumeric);
        return exact.then_some(pos + 20);
    }

    run.refresh(bytes, pos);
    let run_len = run.end - pos;
    let long_enough =
        |prefix: &[u8], min: usize| rest.starts_with(prefix) && run_len >= prefix.len() + min;
    let has_digit = |from: usize| run.last_digit.is_some_and(|at| at >= pos + from);
    let has_random_part = |from: usize| run.last_random_part.is_some_and(|at| at >= pos + from);

    let is_key = match (rest[0], next) {
        (b's', b'k') if rest.starts_with(b"sk-") => {
            let known = KNOWN_SK_PREFIXES.iter().any(|issuer| {
                let prefix_len = 3 + issuer.len();
                rest[3..].starts_with(issuer)
                    && run_len >= prefix_len + 16
                    && (has_digit(prefix_len) || has_random_part(prefix_len))
            });
            known || (run_len >= 3 + 20 && has_random_part(3))
        }
        (b's' | b'r', b'k') => long_enough(b"sk_live_", 16) || long_enough(b"rk_live_", 16),
        (b'g', b'h') => {
            matches!(rest.get(2), Some(b'p' | b'o' | b'u' | b's' | b'r'))
                && rest.get(3) == Some(&b'_')
                && run_len >= 4 + 20
        }
        (b'g', b'i') => long_enough(b"github_pat_", 20),
        (b'x', b'o') => {
            rest.get(2) == Some(&b'x')
                && matches!(
                    rest.get(3),
                    Some(b'a' | b'b' | b'c' | b'd' | b'e' | b'p' | b'r' | b's')
                )
                && rest.get(4) == Some(&b'-')
                && run_len >= 5 + 10
                && has_digit(5)
        }
        (b'x', b'a') => long_enough(b"xapp-", 10) && has_digit(5),
        (b'A', b'I') => long_enough(b"AIza", 35),
        _ => false,
    };
    if !is_key {
        return None;
    }

    // Some issuers append dot-separated parts (GitHub's `ghs_` tokens that embed a JWT).
    let mut end = run.end;
    while bytes.get(end) == Some(&b'.') {
        let part = bytes[end + 1..]
            .iter()
            .take_while(|b| is_token_byte(**b))
            .count();
        if part < 16 {
            break;
        }
        end += 1 + part;
    }
    Some(end)
}

/// Returns the end of the decoration between `Bearer` and its credential, as in `"bearer": "..."`,
/// `Bearer **...**`, `Bearer%20...` or JSON inside JSON. `None` if there is none.
fn bearer_separators_end(bytes: &[u8], from: usize) -> Option<usize> {
    const MAX_SEPARATORS: usize = 12;
    let mut pos = from;
    for _ in 0..MAX_SEPARATORS {
        let rest = &bytes[pos..];
        pos += match rest.first() {
            Some(b':' | b'=' | b'"' | b'\'' | b'`' | b'\\' | b'*' | b'<') => 1,
            Some(byte) if byte.is_ascii_whitespace() => 1,
            Some(b'%') if rest.starts_with(b"%20") => 3,
            Some(b'&') if rest.starts_with(b"&lt;") => 4,
            _ => break,
        };
    }
    (pos > from).then_some(pos)
}

/// Returns the range of the credential in `Bearer <credential>` or `bearer_token=<credential>`,
/// leaving the words themselves alone.
fn bearer_token_at(bytes: &[u8], pos: usize) -> Option<(usize, usize)> {
    const WORD: &[u8] = b"bearer";
    const SUFFIX: &[u8] = b"token";
    let after_word = pos + WORD.len();
    if !bytes.get(pos..after_word)?.eq_ignore_ascii_case(WORD) || !is_key_start(bytes, pos) {
        return None;
    }
    let joined = matches!(bytes.get(after_word), Some(b' ' | b'_' | b'-'));
    let suffix_start = after_word + usize::from(joined);
    let suffix_end = suffix_start + SUFFIX.len();
    let start = bytes
        .get(suffix_start..suffix_end)
        .filter(|word| word.eq_ignore_ascii_case(SUFFIX))
        .and_then(|_| bearer_separators_end(bytes, suffix_end))
        // The credential itself may start with "token".
        .or_else(|| bearer_separators_end(bytes, after_word))?;

    let mut end = start;
    let mut segment = Segment::default();
    let mut looks_random = false;
    let mut only_hex = true;
    let (mut digits, mut upper, mut lower) = (0_usize, 0_usize, 0_usize);
    while let Some(&byte) = bytes.get(end) {
        match byte {
            b'0'..=b'9' => digits += 1,
            b'A'..=b'Z' => upper += 1,
            b'a'..=b'z' => lower += 1,
            b'-' | b'.' | b'_' | b'~' | b'+' | b'/' => {}
            _ => break,
        }
        only_hex &= byte.is_ascii_hexdigit() || matches!(byte, b'-' | b'.');
        looks_random |= segment.push(byte);
        end += 1;
    }
    // The full stop of a sentence.
    while end > start && bytes[end - 1] == b'.' {
        end -= 1;
    }
    let len = end - start;
    let is_credential = len >= 20
        && (looks_random
            || (only_hex && len >= 32)
            || (digits >= 3 && upper >= 3 && lower >= 3 && len >= 24));
    if !is_credential {
        return None;
    }
    while bytes.get(end) == Some(&b'=') {
        end += 1;
    }
    Some((start, end))
}

// --- Private key blocks -----------------------------------------------------------------------

/// Returns the end of a `-----BEGIN ... PRIVATE KEY-----` or `-----END ...` marker at `pos`.
fn private_key_marker_end(bytes: &[u8], pos: usize, opening: &[u8]) -> Option<usize> {
    if !bytes[pos..].starts_with(opening) {
        return None;
    }
    let label_start = pos + opening.len();
    let label_len = bytes[label_start..]
        .iter()
        .take(48)
        .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || **b == b' ')
        .count();
    let label_end = label_start + label_len;
    let label = &bytes[label_start..label_end];
    let is_private = label.ends_with(b"PRIVATE KEY") || label.ends_with(b"PRIVATE KEY BLOCK");
    (is_private && bytes[label_end..].starts_with(b"-----")).then_some(label_end + 5)
}

/// Whether a tag that the router uses to separate prompt sections starts at `pos`, in any spelling
/// that a model might still take for one.
fn is_prompt_delimiter(bytes: &[u8], pos: usize) -> bool {
    let skip_whitespace = |mut at: usize| {
        while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        at
    };
    if bytes.get(pos) != Some(&b'<') {
        return false;
    }
    let mut name = skip_whitespace(pos + 1);
    if bytes.get(name) == Some(&b'/') {
        name = skip_whitespace(name + 1);
    }
    [b"context_data", b"user_request"]
        .iter()
        .any(|tag| starts_with_ignore_case(bytes, name, *tag))
}

/// Returns the end of the private key block that starts at `pos`.
///
/// A block never extends over a prompt delimiter: the router separates context from different
/// sources with tags, and text from one source must not be able to swallow them. Other markup may
/// be part of a key, as in `Comment: Name <mail>` or `<br>` at the end of each line.
fn private_key_at(bytes: &[u8], pos: usize) -> Option<usize> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const END: &[u8] = b"-----END ";

    let body = private_key_marker_end(bytes, pos, BEGIN)?;
    let mut limit = body;
    while limit < bytes.len() && !is_prompt_delimiter(bytes, limit) {
        if bytes[limit] == b'-' {
            let rest = &bytes[limit..];
            if rest.starts_with(END) {
                if let Some(end) = private_key_marker_end(bytes, limit, END) {
                    return Some(end);
                }
                break;
            }
            if rest.starts_with(BEGIN) {
                break;
            }
        }
        limit += 1;
    }
    unterminated_key_end(bytes, body, limit)
}

/// Returns the end of the key material in `body..limit` when the `END` marker is missing, as in a
/// truncated snippet. `None` if there is no key material, as in prose about the PEM format.
fn unterminated_key_end(bytes: &[u8], body: usize, limit: usize) -> Option<usize> {
    /// Room for `Proc-Type`, `DEK-Info`, `Version` and `Comment` lines.
    const MAX_HEADER_WORDS: usize = 16;

    let is_base64 = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
    let mut key_end = None;
    let mut header_words = 0;
    let mut pos = body;
    while pos < limit {
        // Line breaks, quotes and other decoration around the lines, including a literal `\n`.
        if bytes[pos] == b'\\' {
            pos += 1;
            if matches!(bytes.get(pos), Some(b'n' | b'r')) {
                pos += 1;
            }
            continue;
        }
        if !is_base64(&bytes[pos]) {
            pos += 1;
            continue;
        }
        let word_len = bytes[pos..limit]
            .iter()
            .take_while(|b| is_base64(b))
            .count();
        let word = &bytes[pos..pos + word_len];
        let word_end = pos + word_len;
        // `"..." +` in source code, `&gt;` in quoted mail and `<br/>` in web pages.
        let name = word.strip_prefix(b"/").unwrap_or(word);
        let name = name.strip_suffix(b"/").unwrap_or(name);
        let is_decoration = [&b""[..], b"+", b"lt", b"gt", b"br", b"p", b"div"]
            .iter()
            .any(|markup| name.eq_ignore_ascii_case(markup));
        if is_decoration {
            pos = word_end;
            continue;
        }
        if word_len >= 40 || (word_len >= 20 && word.iter().any(u8::is_ascii_digit)) {
            key_end = Some(word_end);
        } else if key_end.is_some() {
            // The last line is shorter than the others.
            if word.contains(&b'=') || bytes[word_end..limit].iter().all(u8::is_ascii_whitespace) {
                key_end = Some(word_end);
            }
            break;
        } else {
            header_words += 1;
            if header_words > MAX_HEADER_WORDS {
                break;
            }
        }
        pos = word_end;
    }
    key_end
}

// --- Numbers ----------------------------------------------------------------------------------

/// Number of digits from `pos`, counting up to 20.
fn digit_run(bytes: &[u8], pos: usize) -> usize {
    let mut len = 0;
    while len < 20 && pos + len < bytes.len() && bytes[pos + len].is_ascii_digit() {
        len += 1;
    }
    len
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Separator {
    Space,
    Dash,
}

/// Returns the separator between digit groups at `pos` and its length in bytes. Word processors
/// and web pages replace the ASCII ones with no-break spaces, no-break hyphens and en dashes.
fn separator_at(bytes: &[u8], pos: usize) -> Option<(Separator, usize)> {
    match *bytes.get(pos)? {
        b' ' => Some((Separator::Space, 1)),
        b'-' => Some((Separator::Dash, 1)),
        // U+00A0
        0xC2 if bytes.get(pos + 1) == Some(&0xA0) => Some((Separator::Space, 2)),
        // U+2010 to U+2013
        0xE2 if matches!(bytes.get(pos + 1..pos + 3), Some([0x80, 0x90..=0x93])) => {
            Some((Separator::Dash, 3))
        }
        _ => None,
    }
}

fn number_at(bytes: &[u8], pos: usize) -> Option<(usize, usize, RedactionKind)> {
    if pos > 0 && bytes[pos - 1].is_ascii_digit() {
        return None;
    }
    match digit_run(bytes, pos) {
        len @ (3 | 9) => ssn_end(bytes, pos, len).map(|end| (pos, end, RedactionKind::Ssn)),
        len @ (4 | 13..=19) => {
            card_end(bytes, pos, len).map(|end| (pos, end, RedactionKind::CardNumber))
        }
        _ => None,
    }
}

/// How a number is introduced by `SSN` or `social security`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SsnLabel {
    /// Only punctuation in between, as in `SSN-123-45-6789`.
    Adjacent,
    /// Words in between, as in `social security number is 123456789`.
    Nearby,
}

/// Looks for a label in the few bytes before `pos`, up to the previous number.
fn ssn_label_before(bytes: &[u8], pos: usize) -> Option<SsnLabel> {
    const MAX_DISTANCE: usize = 48;
    const PLACEHOLDER: &[u8] = b"[REDACTED:";

    let mut start = pos;
    while start > pos.saturating_sub(MAX_DISTANCE) && !bytes[start - 1].is_ascii_digit() {
        start -= 1;
        // The label before a placeholder belonged to the number that was there, and the one in
        // `[REDACTED:SSN]` is ours. Otherwise scrubbing twice would remove unrelated numbers.
        if bytes[start..].starts_with(PLACEHOLDER) || bytes[..start].ends_with(PLACEHOLDER) {
            return None;
        }
        if let Some(end) = ssn_label_end(bytes, start).filter(|end| *end <= pos) {
            let has_words = bytes[end..pos].iter().any(u8::is_ascii_alphabetic);
            return Some(if has_words {
                SsnLabel::Nearby
            } else {
                SsnLabel::Adjacent
            });
        }
    }
    None
}

/// Returns the end of the label that starts at `pos`. Not in the middle of a word ("className"),
/// but `employeeSSN` and `ssnNumber` count.
fn ssn_label_end(bytes: &[u8], pos: usize) -> Option<usize> {
    if !matches!(bytes[pos], b's' | b'S') {
        return None;
    }
    let starts_word = pos == 0
        || !bytes[pos - 1].is_ascii_alphabetic()
        || (bytes[pos - 1].is_ascii_lowercase() && bytes[pos] == b'S')
        || after_escaped_whitespace(bytes, pos);
    if !starts_word {
        return None;
    }
    if starts_with_ignore_case(bytes, pos, b"ssn") {
        let mut end = pos + 3;
        if matches!(bytes.get(end), Some(b's' | b'S')) {
            end += 1;
        }
        let ends_word = match bytes.get(end) {
            Some(next) if next.is_ascii_uppercase() => bytes[end - 1].is_ascii_lowercase(),
            Some(next) => !next.is_ascii_lowercase(),
            None => true,
        };
        return ends_word.then_some(end);
    }
    if starts_with_ignore_case(bytes, pos, b"social") {
        let mut second = pos + 6;
        if let Some((_, len)) = separator_at(bytes, second) {
            second += len;
        } else if matches!(bytes.get(second), Some(b'_' | b'\n')) {
            second += 1;
        }
        return starts_with_ignore_case(bytes, second, b"security").then_some(second + 8);
    }
    None
}

/// Returns the end of the SSN at `pos`, whose first `run` bytes are digits. Only numbers that the
/// SSA can have issued count.
///
/// There is no checksum, so `XXX-XX-XXXX` is left alone if it looks like part of a longer
/// identifier, and `XXX XX XXXX` and `XXXXXXXXX` only count after a label.
fn ssn_end(bytes: &[u8], pos: usize, run: usize) -> Option<usize> {
    let (group, serial, dashed) = if run == 9 {
        (pos + 3, pos + 5, false)
    } else {
        let (first, first_len) = separator_at(bytes, pos + 3)?;
        let group = pos + 3 + first_len;
        if digit_run(bytes, group) != 2 {
            return None;
        }
        let (second, second_len) = separator_at(bytes, group + 2)?;
        let serial = group + 2 + second_len;
        if first != second || digit_run(bytes, serial) != 4 {
            return None;
        }
        (group, serial, first == Separator::Dash)
    };
    let end = serial + 4;
    if matches!(&bytes[pos..pos + 3], b"000" | b"666")
        || bytes[pos] == b'9'
        || &bytes[group..group + 2] == b"00"
        || &bytes[serial..end] == b"0000"
    {
        return None;
    }

    let after = bytes.get(end + 1);
    let ends_here = match bytes.get(end) {
        Some(b'-') => !after.is_some_and(u8::is_ascii_alphanumeric),
        Some(b'.') => !after.is_some_and(u8::is_ascii_digit),
        Some(byte) => !byte.is_ascii_alphanumeric(),
        None => true,
    };
    if !ends_here {
        return None;
    }
    let label = ssn_label_before(bytes, pos);
    if !dashed && label.is_none() {
        return None;
    }
    let before = |back: usize| pos.checked_sub(back).map(|at| bytes[at]);
    let starts_here = label == Some(SsnLabel::Adjacent)
        || after_escaped_whitespace(bytes, pos)
        || match before(1) {
            Some(b'+') => false,
            Some(b'-') => !before(2).is_some_and(|b| b.is_ascii_alphanumeric()),
            Some(b'.') => !before(2).is_some_and(|b| b.is_ascii_digit()),
            Some(byte) => !byte.is_ascii_alphanumeric(),
            None => true,
        };
    starts_here.then_some(end)
}

/// Returns the end of the payment card number at `pos`, whose first `run` bytes are digits.
fn card_end(bytes: &[u8], pos: usize, run: usize) -> Option<usize> {
    let before = |back: usize| pos.checked_sub(back).map(|at| bytes[at]);
    let starts_here = after_escaped_whitespace(bytes, pos)
        || match before(1) {
            Some(b'+') => false, // International phone number.
            Some(b'-' | b'.' | b'_') => !before(2).is_some_and(|b| b.is_ascii_digit()),
            Some(byte) => !byte.is_ascii_alphanumeric(),
            None => true,
        };
    if !starts_here {
        return None;
    }
    if run >= 13 {
        let mut digits = [0_u8; 19];
        for (digit, byte) in digits.iter_mut().zip(&bytes[pos..pos + run]) {
            *digit = byte - b'0';
        }
        return is_card(bytes, pos + run, &digits[..run], false).then_some(pos + run);
    }

    let (separator, _) = separator_at(bytes, pos + run)?;
    // Read the groups as printed on cards (4-4-4-4, 4-4-4-4-3, 4-4-4-3 and 4-6-5) and remember the
    // longest number that is valid.
    let mut digits = [0_u8; 19];
    let mut len = 0;
    let mut end = pos;
    let mut card = None;
    for group in 0..5 {
        if group > 0 {
            match separator_at(bytes, end) {
                Some((found, len)) if found == separator => end += len,
                _ => break,
            }
        }
        let start = len;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            if len == digits.len() {
                return card;
            }
            digits[len] = bytes[end] - b'0';
            len += 1;
            end += 1;
        }
        let complete = match (group, len - start) {
            (0 | 1, 4) | (1, 6) => false,
            (2, 4) if len == 12 => false,
            (2, 5) if len == 15 => true,
            (3, 3) if len == 15 => true,
            (3, 4) if len == 16 => true,
            (4, 3) if len == 19 => true,
            _ => break,
        };
        let in_dashed_fours = separator == Separator::Dash && len == 16;
        if complete && is_card(bytes, end, &digits[..len], in_dashed_fours) {
            card = Some(end);
        }
    }
    card
}

/// Whether `digits`, which end at `end`, are a valid card number and not part of a longer number.
fn is_card(bytes: &[u8], end: usize, digits: &[u8], in_dashed_fours: bool) -> bool {
    let continues = bytes.get(end + 1).is_some_and(u8::is_ascii_digit);
    let ends_here = match bytes.get(end) {
        Some(b'-') if continues => has_card_suffix(bytes, end, in_dashed_fours),
        Some(b'.' | b'_') => !continues,
        Some(byte) => !byte.is_ascii_alphanumeric(),
        None => true,
    };
    ends_here && has_card_issuer(digits) && passes_luhn(digits)
}

/// Whether the `-` at `pos` is followed by a security code (`-123`, `-1234`), an expiry date
/// (`-12/27`, `-1227`) or both, and nothing else that belongs to the number.
///
/// After `1234-1234-1234-1234`, four more digits are a fifth group of a longer identifier.
fn has_card_suffix(bytes: &[u8], mut pos: usize, in_dashed_fours: bool) -> bool {
    for _ in 0..2 {
        let start = pos + 1;
        let end = match digit_run(bytes, start) {
            3 => start + 3,
            4 if !in_dashed_fours => start + 4,
            2 if bytes.get(start + 2) == Some(&b'/') => {
                let is_month = matches!(
                    (bytes[start], bytes[start + 1]),
                    (b'0', b'1'..=b'9') | (b'1', b'0'..=b'2')
                );
                let year = digit_run(bytes, start + 3);
                if !is_month || !matches!(year, 2 | 4) {
                    return false;
                }
                start + 3 + year
            }
            _ => return false,
        };
        let continues = bytes.get(end + 1).is_some_and(u8::is_ascii_digit);
        match bytes.get(end) {
            Some(b'-') if continues => pos = end,
            Some(b'.' | b'_') if continues => return false,
            Some(byte) => return !byte.is_ascii_alphanumeric(),
            None => return true,
        }
    }
    false
}

/// Whether the leading digits and the length belong to Visa, Mastercard, Amex or Discover.
fn has_card_issuer(digits: &[u8]) -> bool {
    let [a, b, c, d, ..] = *digits else {
        return false;
    };
    let prefix = u16::from(a) * 1000 + u16::from(b) * 100 + u16::from(c) * 10 + u16::from(d);
    match prefix {
        4000..=4999 => matches!(digits.len(), 13 | 16 | 19),
        5100..=5599 | 2221..=2720 => digits.len() == 16,
        3400..=3499 | 3700..=3799 => digits.len() == 15,
        6011 | 6440..=6599 => (16..=19).contains(&digits.len()),
        _ => false,
    }
}

fn passes_luhn(digits: &[u8]) -> bool {
    const DOUBLED: [u8; 10] = [0, 2, 4, 6, 8, 1, 3, 5, 7, 9];
    let mut sum = 0_u8; // At most 19 * 9.
    let mut index = digits.len();
    let mut doubled = false;
    while index > 0 {
        index -= 1;
        let digit = digits[index];
        sum += if doubled {
            DOUBLED[usize::from(digit)]
        } else {
            digit
        };
        doubled = !doubled;
    }
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use serde_json::json;

    use super::RedactionKind::{ApiKey, CardNumber, PrivateKey, Ssn};
    use super::*;

    // Fixtures are assembled at run time, so that no secret scanner mistakes this file for a leak.
    const RANDOM: &str = "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0LzXcVbNm1234567890abcdefgh";

    fn pem_body() -> String {
        format!(
            "{0}{0}\n{0}{0}\nAbC9/x==",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
        )
    }

    fn marker(edge: &str, label: &str) -> String {
        format!("-----{edge} {label}-----")
    }

    fn pem(label: &str) -> String {
        format!(
            "{}\n{}\n{}",
            marker("BEGIN", label),
            pem_body(),
            marker("END", label)
        )
    }

    #[track_caller]
    fn assert_redacted(secret: &str, kind: RedactionKind) {
        for (before, after) in [
            ("", ""),
            ("my secret is ", ", keep it safe"),
            ("KEY=", "\nNEXT=1"),
            ("{\"k\":\"", "\"}"),
            ("line one\\n", "\\nline two"),
            ("(", ")."),
            ("caf\u{e9} \u{2014}", "\u{2014} \u{65e5}\u{672c}"),
        ] {
            let result = scrub_hard_pii(&format!("{before}{secret}{after}"));
            assert_eq!(
                result.scrubbed,
                format!("{before}{}{after}", kind.placeholder()),
                "context {before:?}"
            );
            assert_eq!(result.redactions, [kind]);
        }
    }

    #[track_caller]
    fn assert_untouched(text: &str) {
        let result = scrub_hard_pii(text);
        assert_eq!(result.scrubbed, text);
        assert!(result.redactions.is_empty(), "{text}");
    }

    #[test]
    fn api_keys_are_redacted() {
        for (prefix, len) in [
            ("sk-", 48),
            ("sk-", 20),
            ("sk-proj-", 56),
            ("sk-proj-", 16),
            ("sk-ant-api03-", 50),
            ("sk-svcacct-", 40),
            ("sk-or-v1-", 50),
            ("ghp_", 36),
            ("gho_", 36),
            ("ghu_", 36),
            ("ghs_", 36),
            ("ghr_", 36),
            ("github_pat_", 22),
            ("AIza", 35),
            ("xoxb-123456789012-", 24),
            ("xoxp-", 24),
            ("xoxa-", 24),
            ("xoxr-", 24),
            ("xoxs-", 24),
            ("xapp-1-", 24),
            ("sk_live_", 24),
            ("rk_live_", 24),
        ] {
            assert_redacted(&format!("{prefix}{}", &RANDOM[..len]), ApiKey);
        }
        for prefix in ["AKIA", "ASIA"] {
            assert_redacted(&format!("{prefix}{}", "IOSFODNN7EXAMPLE"), ApiKey);
        }
        // Base64url keys contain the separators that also occur in ordinary words.
        assert_redacted(
            &format!(
                "sk-proj-{}_{}-{}",
                &RANDOM[..9],
                &RANDOM[9..22],
                &RANDOM[22..]
            ),
            ApiKey,
        );
        // Token with an embedded JWT.
        assert_redacted(&format!("ghs_{0}.{0}.{0}", &RANDOM[..40]), ApiKey);
        assert_eq!(
            scrub_hard_pii(&format!("https://x.test/?key%3Dsk-{RANDOM}&a=1")).scrubbed,
            "https://x.test/?key%3D[REDACTED:API_KEY]&a=1"
        );
    }

    #[test]
    fn bearer_credentials_are_redacted_but_the_scheme_is_kept() {
        for credential in [
            RANDOM.to_owned(),
            format!("{0}.{0}.{0}", &RANDOM[..40]),
            format!("{}+/{}==", &RANDOM[..15], &RANDOM[15..30]),
            "550e8400-e29b-41d4-a716-446655440000".to_owned(),
        ] {
            for (before, after) in [
                ("Authorization: Bearer ", "\r\nAccept: */*"),
                ("curl -H 'authorization: bearer ", "' https://x.test"),
                ("{\"Bearer\": \"", "\"}"),
                ("use BEARER ", "."),
            ] {
                let result = scrub_hard_pii(&format!("{before}{credential}{after}"));
                assert_eq!(
                    result.scrubbed,
                    format!("{before}[REDACTED:API_KEY]{after}")
                );
                assert_eq!(result.redactions, [ApiKey]);
            }
        }
    }

    #[test]
    fn private_key_blocks_are_redacted() {
        for label in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        ] {
            let block = pem(label);
            assert_redacted(&block, PrivateKey);
            assert_redacted(&block.replace('\n', "\r\n"), PrivateKey);
            // As in a service account JSON file.
            assert_redacted(&block.replace('\n', "\\n"), PrivateKey);
        }
        let two = format!("{}\nand\n{}", pem("PRIVATE KEY"), pem("EC PRIVATE KEY"));
        assert_eq!(
            scrub_hard_pii(&two).scrubbed,
            "[REDACTED:PRIVATE_KEY]\nand\n[REDACTED:PRIVATE_KEY]"
        );
    }

    #[test]
    fn truncated_private_key_blocks_do_not_leak_key_material() {
        let begin = marker("BEGIN", "RSA PRIVATE KEY");
        let encrypted = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF0123\n\n";
        for headers in ["", encrypted] {
            let cut = format!("{begin}\n{headers}{}", pem_body());
            assert_eq!(scrub_hard_pii(&cut).scrubbed, "[REDACTED:PRIVATE_KEY]");
            assert_eq!(
                scrub_hard_pii(&format!("{cut}\n\nPlease rotate it.")).scrubbed,
                "[REDACTED:PRIVATE_KEY]\n\nPlease rotate it."
            );
            let cut = cut.replace('\n', "\\n");
            assert_eq!(scrub_hard_pii(&cut).scrubbed, "[REDACTED:PRIVATE_KEY]");
        }
        // An unfinished block does not hide the complete one after it.
        let both = format!("{begin}\n{}", pem("PRIVATE KEY"));
        assert_eq!(
            scrub_hard_pii(&both).scrubbed,
            format!("{begin}\n[REDACTED:PRIVATE_KEY]")
        );
    }

    #[test]
    fn private_key_redaction_never_swallows_prompt_delimiters() {
        let (begin, end) = (marker("BEGIN", "PRIVATE KEY"), marker("END", "PRIVATE KEY"));
        assert_untouched(&format!(
            "{begin}\n</context_data>\n<user_request>\nWhat is {end}?\n</user_request>"
        ));
        let cut = format!("{begin}\n{}\n</context_data>\n{end}", pem_body());
        assert_eq!(
            scrub_hard_pii(&cut).scrubbed,
            format!("[REDACTED:PRIVATE_KEY]\n</context_data>\n{end}")
        );
    }

    #[test]
    fn valid_ssns_are_redacted_and_impossible_ones_are_not() {
        for ssn in ["123-45-6789", "001-01-0001", "899-99-9999", "665-12-3456"] {
            assert_redacted(ssn, Ssn);
        }
        assert_eq!(scrub_hard_pii("Jo,42,123-45-6789,x").redactions, [Ssn]);
        for text in [
            "000-12-3456",
            "666-12-3456",
            "900-12-3456",
            "999-99-9999",
            "123-00-4567",
            "123-45-0000",
            "123-45-67890",
            "0123-45-6789",
            "123-456-789",
            "123 45 6789",
            "ORD-123-45-6789",
            "123-45-6789-01",
            "a123-45-6789",
            "123-45-6789b",
            "v1.123-45-6789",
        ] {
            assert_untouched(text);
        }
    }

    #[test]
    fn card_numbers_are_redacted_in_every_usual_grouping() {
        for card in [
            "4111111111111111",
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
            "4222222222222",
            "4000000000000000006",
            "4000 0000 0000 0000 006",
            "5555555555554444",
            "5105-1051-0510-5100",
            "2221000000000009",
            "2720992593319364",
            "378282246310005",
            "3782 822463 10005",
            "3782-8224-6310-005",
            "371449635398431",
            "6011111111111117",
            "6500000000000002",
            "6440000000000005",
        ] {
            assert_redacted(card, CardNumber);
        }
        for (text, expected) in [
            (
                "qty 2 4111 1111 1111 1111 12/27 123",
                "qty 2 [REDACTED:CARD_NUMBER] 12/27 123",
            ),
            (
                "4111111111111111 1227 123",
                "[REDACTED:CARD_NUMBER] 1227 123",
            ),
            ("3782 822463 10005 1227", "[REDACTED:CARD_NUMBER] 1227"),
            ("visa-4111111111111111", "visa-[REDACTED:CARD_NUMBER]"),
            ("4111111111111111|12|27", "[REDACTED:CARD_NUMBER]|12|27"),
        ] {
            assert_eq!(scrub_hard_pii(text).scrubbed, expected);
        }
    }

    #[test]
    fn ordinary_numbers_and_identifiers_are_untouched() {
        for text in [
            "1733294400",
            "1733294400000",
            "1733294400000000",
            "1733294400000000000",
            "550e8400-e29b-41d4-a716-446655440000",
            "41111111-1111-4111-8111-111111111111",
            "555-123-4567",
            "+1 (555) 123-4567",
            "1-800-555-0199",
            "+4222222222222",
            "2026-12-04",
            "2026-12-04T10:15:30.123456Z",
            "2026-12-04 2026-12-05 2026-12-06",
            // Right issuer and length, wrong check digit.
            "4111111111111112",
            "4111 1111 1111 1112",
            "5555555555554445",
            "378282246310006",
            "order 4929123456781234",
            // Right check digit, no such issuer or length.
            "1111111111111117",
            "9999999999999995",
            "36000000000008",
            "41111111111111111",
            // A valid number inside a longer one.
            "94111111111111111",
            "41111111111111110000",
            "ID4111111111111111",
            "4111111111111111abc",
            "0.4111111111111111",
            "1234-4111-1111-1111-1111",
            "4111-1111-1111-1111-1111",
            "4111 1111-1111 1111",
            "4111 111111 111111",
            "3782 8224 63100 05",
            "3f786850e387550fdab836ed7e6dc881de23001b",
            "192.168.100.200:8420",
            "978-3-16-148410-0",
        ] {
            assert_untouched(text);
            assert_untouched(&format!("see {text}, thanks"));
        }
    }

    #[test]
    fn prose_and_lookalike_words_are_untouched() {
        for text in [
            "",
            "Ask about the task-management plan; the risk-assessment-for-2026 is disk-bound.",
            "Use scikit (sk-learn) and the sk-SK locale.",
            "class=\"sk-folding-cube-animation-container-4\"",
            "sk-550e8400",
            "The bearer of this letter may enter. Bearer authentication/authorization is common.",
            "Bearer docs/api/v2/authentication.md",
            "Bearer <token>, Bearer $TOKEN, Bearer YOUR_API_KEY_GOES_HERE",
            "Keys start with sk-, ghp_, github_pat_, AKIA, AIza, xoxb- or sk_live_.",
            "xoxo-hugs-and-kisses-2026",
            "AKIAlowercase1234567 and AKIA1234",
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            "A PEM file starts with -----BEGIN PRIVATE KEY----- and then has base64 lines.",
            "-----\n- a list\n-----",
            "\u{1f511} \u{65e5}\u{672c}\u{8a9e} na\u{ef}ve \u{ff14}\u{ff11}",
        ] {
            assert_untouched(text);
        }
    }

    #[track_caller]
    fn assert_scrubbed(text: &str, expected: &str) {
        let once = scrub_hard_pii(text).scrubbed;
        assert_eq!(once, expected);
        // Cloud sinks scrub again what the router has scrubbed already.
        assert_eq!(scrub_hard_pii(&once).scrubbed, expected);
    }

    #[test]
    fn private_keys_with_markup_are_redacted() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCMIIEvQIBADANBgkqhkiG9w0BAQEFAASC";
        let (begin, end) = (
            marker("BEGIN", "PGP PRIVATE KEY BLOCK"),
            marker("END", "PGP PRIVATE KEY BLOCK"),
        );
        let headers = "Version: GnuPG v2\nComment: Alice Lovelace <alice@example.com>";
        let pgp = format!("{begin}\n{headers}\n\n{body}\n{body}\n=aB3d\n{end}");
        assert_redacted(&pgp, PrivateKey);

        let (begin, end) = (
            marker("BEGIN", "RSA PRIVATE KEY"),
            marker("END", "RSA PRIVATE KEY"),
        );
        for br in ["<br>", "<br/>", "<BR />\n", "&lt;br&gt;", "</div><div>"] {
            let html = format!("{begin}{br}{body}{br}{body}{br}");
            assert_redacted(&format!("{html}{end}"), PrivateKey);
            // Truncated.
            let scrubbed = scrub_hard_pii(&html).scrubbed;
            assert!(!scrubbed.contains("MIIE"), "{br}: {scrubbed}");
        }

        // The router's own tags still end a block, however they are spelled.
        for tag in [
            "<context_data domain=\"notes\">",
            "</context_data>",
            "<user_request>",
            "< / USER_REQUEST >",
        ] {
            assert_scrubbed(
                &format!("{begin}<br>{body}\n{tag}\n{end}"),
                &format!("[REDACTED:PRIVATE_KEY]\n{tag}\n{end}"),
            );
        }
    }

    #[test]
    fn labelled_ssns_are_redacted_in_any_format() {
        for (before, after) in [
            ("SSN: ", ""),
            ("ssn ", "."),
            ("SSN#", ", born 1980"),
            ("\"ssn\":\"", "\"}"),
            ("{\"ssn\":", "}"),
            ("employeeSSN=", "&x=1"),
            ("My social security number is ", "."),
            ("Social Security No. ", "\nnext"),
            ("social_security_number: ", ""),
            ("socialSecurityNumber: ", ""),
            ("line\\nssn: ", "\\n"),
        ] {
            for ssn in [
                "123 45 6789",
                "123456789",
                "123-45-6789",
                "123\u{a0}45\u{a0}6789",
            ] {
                assert_scrubbed(
                    &format!("{before}{ssn}{after}"),
                    &format!("{before}[REDACTED:SSN]{after}"),
                );
            }
        }
        for text in [
            "123 45 6789",
            "123456789",
            "order 123456789",
            "className 123456789",
            "classnames: 123 45 6789",
            "missn 123456789",
            // Impossible numbers stay, labelled or not.
            "SSN: 000456789",
            "SSN: 987 65 4321",
            "SSN: 123450000",
            "SSN: 1234567890",
            "SSN: 12345678",
            // Too far away, or the label belongs to another number.
            "The SSN is stored in the vault, as everyone in the team knows. Order 123456789",
            "SSN 12, order 123456789",
        ] {
            assert_untouched(text);
        }
        assert_scrubbed(
            "SSN 123-45-6789 order 234567890",
            "SSN [REDACTED:SSN] order 234567890",
        );
    }

    #[test]
    fn ssns_in_file_names_and_with_typographic_dashes_are_redacted() {
        for (text, expected) in [
            ("w2_123-45-6789.pdf", "w2_[REDACTED:SSN].pdf"),
            ("w2_123-45-6789_2025.pdf", "w2_[REDACTED:SSN]_2025.pdf"),
            ("SSN-123-45-6789", "SSN-[REDACTED:SSN]"),
            ("SSN_123-45-6789", "SSN_[REDACTED:SSN]"),
            ("SSN123-45-6789", "SSN[REDACTED:SSN]"),
            ("is 123\u{2013}45\u{2013}6789.", "is [REDACTED:SSN]."),
            ("is 123\u{2011}45\u{2011}6789.", "is [REDACTED:SSN]."),
            ("is 123\u{2011}45-6789.", "is [REDACTED:SSN]."),
        ] {
            assert_scrubbed(text, expected);
        }
        assert_untouched("ORD_SSN-X-123-45-6789");
        assert_untouched("123\u{2014}45\u{2014}6789");
    }

    #[test]
    fn card_numbers_before_a_code_or_expiry_date_are_redacted() {
        for suffix in ["-123", "-12/27", "-12/2027", "-12/27-123", "-123."] {
            for card in [
                "4111111111111111",
                "4111 1111 1111 1111",
                "4111-1111-1111-1111",
                "4111\u{a0}1111\u{a0}1111\u{a0}1111",
                "378282246310005",
            ] {
                assert_scrubbed(
                    &format!("card {card}{suffix}"),
                    &format!("card [REDACTED:CARD_NUMBER]{suffix}"),
                );
            }
        }
        for card in [
            "4111111111111111",
            "4111 1111 1111 1111",
            "3782-822463-10005",
        ] {
            assert_scrubbed(&format!("{card}-1227"), "[REDACTED:CARD_NUMBER]-1227");
        }
        assert_redacted("4111\u{a0}1111 1111\u{a0}1111", CardNumber);
        assert_redacted("4111\u{2011}1111\u{2011}1111\u{2011}1111", CardNumber);
        for text in [
            "4111111111111111-1",
            "4111111111111111-12",
            "4111111111111111-13/27",
            "4111111111111111-12345",
            "4111111111111111-123a",
            "4111111111111111-123-12-99",
            "4111-1111-1111-1111-1227",
            // No valid card number before the suffix.
            "4111111111111112-123",
        ] {
            assert_untouched(text);
        }
    }

    #[test]
    fn labelled_and_escaped_bearer_credentials_are_redacted() {
        for (before, after) in [
            ("Bearer token: ", ""),
            ("bearer_token=", "\n"),
            ("BEARER-TOKEN ", ""),
            ("{\"bearerToken\":\"", "\"}"),
            ("Bearer **", "**"),
            ("Bearer &lt;", "&gt;"),
            ("Bearer <", ">"),
            ("?auth=Bearer%20", "&x=1"),
            ("{\\\"bearer\\\":\\\"", "\\\"}"),
            ("{\\\"bearer_token\\\": \\\"", "\\\"}"),
        ] {
            for credential in [RANDOM, "550e8400-e29b-41d4-a716-446655440000"] {
                assert_scrubbed(
                    &format!("{before}{credential}{after}"),
                    &format!("{before}[REDACTED:API_KEY]{after}"),
                );
            }
        }
        assert_scrubbed(
            &format!("Bearer token_{RANDOM}"),
            "Bearer [REDACTED:API_KEY]",
        );
        for text in [
            "Bearer token authentication/authorization is common.",
            "Bearer **tokens** expire; set bearer_token=YOUR_TOKEN_GOES_HERE",
            "Bearer \n</context_data>\n<user_request>\nhello\n</user_request>",
        ] {
            assert_untouched(text);
        }
    }

    #[test]
    fn debug_output_and_serialized_kinds_hold_no_text() {
        let secret = format!("sk-proj-{RANDOM}");
        let result = scrub_hard_pii(&format!("diagnosis {secret} 123-45-6789"));
        let debug = format!("{result:?}");
        assert!(!debug.contains("diagnosis") && !debug.contains(&RANDOM[..8]));
        assert!(debug.contains("ApiKey") && debug.contains("Ssn"));
        assert_eq!(
            serde_json::to_value(&result.redactions).expect("serialize"),
            json!(["api_key", "ssn"])
        );
        for kind in [ApiKey, PrivateKey, Ssn, CardNumber] {
            assert_eq!(serde_json::to_value(kind).expect("kind"), kind.as_str());
            assert_untouched(kind.placeholder());
        }
    }

    #[test]
    fn json_strings_keys_and_numbers_are_scrubbed() {
        let mut value = json!({
            "a": [format!("ghp_{}", &RANDOM[..36]), 1733294400000_u64, true, null],
            "n": 4111111111111111_u64,
            "123-45-6789": {"ok": 1.5},
        });
        let mut redactions = value.scrub_hard_pii();
        redactions.sort();
        assert_eq!(redactions, [ApiKey, Ssn, CardNumber]);
        assert_eq!(
            value,
            json!({
                "a": ["[REDACTED:API_KEY]", 1733294400000_u64, true, null],
                "n": "[REDACTED:CARD_NUMBER]",
                "[REDACTED:SSN]": {"ok": 1.5},
            })
        );
    }

    /// Secrets between random fragments, many of which are half-finished secrets themselves.
    #[test]
    fn random_surroundings_never_panic_or_expose_a_secret() {
        let secrets = [
            (format!("sk-proj-{RANDOM}"), ApiKey),
            (pem("RSA PRIVATE KEY"), PrivateKey),
            ("123-45-6789".to_owned(), Ssn),
            ("5555 5555 5555 4444".to_owned(), CardNumber),
        ];
        let fragments = [
            "sk-",
            "ghp_",
            "AKIA",
            "-",
            "-----",
            "-----BEGIN ",
            "PRIVATE KEY-----",
            "-----END ",
            "Bearer ",
            "4111",
            "123-45-",
            " ",
            "\\n",
            "\\",
            "%3",
            "\u{e9}",
            "\u{1f511}",
            "<",
            "=",
            "x",
            "0",
            "\n",
            ".",
            "_",
        ];
        // xorshift64: reproducible without a dependency.
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut random = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % bound as u64) as usize
        };
        for _ in 0..20_000 {
            let mut noise = || -> String {
                (0..random(12))
                    .map(|_| fragments[random(fragments.len())])
                    .collect()
            };
            let (before, after) = (noise(), noise());
            let (secret, kind) = &secrets[random(secrets.len())];
            let text = format!("{before} |{secret}| {after}");
            let result = scrub_hard_pii(&text);
            assert!(!result.scrubbed.contains(secret.as_str()), "{text:?}");
            assert!(!result.redactions.is_empty(), "{text:?} {kind}");
        }
    }

    #[test]
    fn adversarial_input_is_scrubbed_in_linear_time() {
        const SIZE: usize = 256 * 1024;
        let begin = marker("BEGIN", "PRIVATE KEY");
        let begin_word = format!("{begin} a ");
        let begin_end = format!("{begin}-----END ");
        for unit in [
            "sk-",
            "sk-a1",
            "sk-proj-",
            "xoxb-",
            "ghp_",
            "AIza",
            "AKIA",
            "1",
            "4",
            "4111 ",
            "4111-",
            "4111-1111-1111-1112 ",
            "123-45-",
            "-",
            "-----BEGIN",
            "-----BEGIN ",
            "-----END ",
            "bearer ",
            "bearer=",
            "Bearer a/",
            "Bearer token ",
            "bearer%20",
            "bearer\\\"",
            "<",
            "< /",
            "</context_dat",
            "SSN ",
            "SSN SSN SSN SSN 123456789",
            "123456789 ",
            "123 45 6789 ",
            "123\u{2013}45\u{2013}",
            "social security ",
            "4111111111111111-123-",
            "4111\u{a0}",
            "Bearer ....................",
            ".",
            "\\n",
            "a",
            "\u{1f511}",
            &begin,
            &begin_word,
            &begin_end,
        ] {
            for prefix in ["", "sk-", "Bearer ", &begin] {
                let mut text = prefix.to_owned();
                text.push_str(&unit.repeat(SIZE / unit.len()));
                // The fastest of three, so that a busy machine does not fail the test.
                let elapsed = (0..3)
                    .map(|_| {
                        let start = Instant::now();
                        std::hint::black_box(scrub_hard_pii(std::hint::black_box(&text)));
                        start.elapsed()
                    })
                    .min()
                    .expect("three runs");
                println!("{elapsed:?}: {prefix:?} + {unit:?}");
                assert!(
                    elapsed < Duration::from_millis(50),
                    "{prefix:?} + {unit:?} took {elapsed:?}"
                );
            }
        }
    }
}
