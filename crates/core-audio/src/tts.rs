//! Local spoken replies (Issue #11b): [`SentenceChunker`], [`strip_markdown_for_speech`] and
//! [`LocalHttpTtsEngine`].
//!
//! The engine talks to an OpenAI-compatible `POST /v1/audio/speech` server on this machine
//! (`Kokoro-FastAPI`, `speaches`, a `Piper` HTTP server). Like [`crate::LocalHttpAsrEngine`] it keeps
//! this crate free of any C build step: the voice model runs in a process the owner installed and
//! started; nothing here downloads anything. Only plain `http://` on loopback is accepted, the client
//! uses no proxy and follows no redirect, and each answer is bounded to [`MAX_TTS_AUDIO_BYTES`].
//!
//! Errors name a failure class only. They never quote the text being spoken, the server's answer
//! or the audio.

use std::{fmt, time::Duration};

use reqwest::{header, redirect, Client, Url};
use serde_json::json;
use zeroize::Zeroizing;

use crate::error::{AudioError, AudioResult};
use crate::http_asr::validate_loopback_endpoint;

/// Path appended to the configured base URL.
pub const SPEECH_PATH: &str = "v1/audio/speech";
/// Largest audio answer accepted for one request (one sentence chunk is a few hundred KiB).
pub const MAX_TTS_AUDIO_BYTES: usize = 8 * 1024 * 1024;
/// Largest text accepted for one request, after markdown is stripped.
pub const MAX_TTS_INPUT_CHARS: usize = 4096;
/// Default time allowed for one request.
pub const DEFAULT_TTS_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest time a request may be allowed.
pub const MAX_TTS_TIMEOUT: Duration = Duration::from_secs(120);
/// Default longest spoken chunk produced by [`SentenceChunker`].
pub const DEFAULT_SENTENCE_MAX_CHARS: usize = 240;
/// Default model name: the OpenAI alias that `Kokoro-FastAPI` and most servers accept.
pub const DEFAULT_TTS_MODEL: &str = "tts-1";
/// Default voice (`Kokoro`'s default American English voice).
pub const DEFAULT_TTS_VOICE: &str = "af_heart";
/// Accepted playback speed range.
pub const TTS_SPEED_RANGE: std::ops::RangeInclusive<f32> = 0.25..=4.0;

const MAX_MODEL_NAME_CHARS: usize = 128;
const MAX_VOICE_CHARS: usize = 64;
/// Fenced code kept in the chunker before it is passed on, so a huge code block cannot grow the
/// buffer without bound.
const MAX_FENCE_BYTES: usize = 8 * 1024;

// ---------------------------------------------------------------------------------------------
// Sentence chunking
// ---------------------------------------------------------------------------------------------

/// Words that end in `.` without ending a sentence (compared lower-case, without the dot).
const ABBREVIATIONS: &[&str] = &[
    "mr", "mrs", "ms", "dr", "prof", "sr", "jr", "st", "vs", "etc", "e.g", "i.e", "eg", "ie",
    "approx", "inc", "ltd", "co", "corp", "no", "fig", "vol", "ca", "cf", "al", "a.m", "p.m",
    "u.s", "u.k", "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept", "oct", "nov",
    "dec", "mt", "ft", "est", "dept", "min", "max",
];

/// Streaming token-to-sentence accumulator for spoken replies.
///
/// Feed model output with [`Self::push`]; complete, naturally spoken chunks come back as soon as a
/// sentence boundary (`. `, `! `, `? ` or a blank line) has arrived. Common abbreviations
/// (`Dr.`, `e.g.`), version numbers (`v0.3`) and list numbers (`1.`) do not end a sentence. A
/// chunk never exceeds `max_chars` characters: a longer run is cut at its last space. Fenced code
/// blocks are kept whole (or re-fenced in bounded pieces) so [`strip_markdown_for_speech`] can drop
/// them. Call [`Self::finish`] at the end of the reply for the rest.
#[derive(Debug, Clone)]
pub struct SentenceChunker {
    buf: String,
    max_chars: usize,
    /// Whether `buf` starts inside a fenced code block.
    in_fence: bool,
    /// Whether `buf` starts at the beginning of a line.
    at_line_start: bool,
}

impl Default for SentenceChunker {
    fn default() -> Self {
        Self::new(DEFAULT_SENTENCE_MAX_CHARS)
    }
}

enum Cut {
    /// Emit `buf[..at]` as prose.
    Prose(usize),
    /// Emit `buf[..at]` as (part of) a fenced block; `closed` when the closing fence is included.
    Fence { at: usize, closed: bool },
}

impl SentenceChunker {
    /// `max_chars` is clamped to at least 16.
    #[must_use]
    pub fn new(max_chars: usize) -> Self {
        Self {
            buf: String::new(),
            max_chars: max_chars.max(16),
            in_fence: false,
            at_line_start: true,
        }
    }

    /// Appends `token` and returns every chunk completed by it, in order.
    pub fn push(&mut self, token: &str) -> Vec<String> {
        self.buf.push_str(token);
        let mut out = Vec::new();
        while let Some(cut) = self.find_cut() {
            self.emit(cut, &mut out);
        }
        out
    }

    /// Returns whatever is left, trimmed, and resets the chunker.
    pub fn finish(&mut self) -> Option<String> {
        let rest = std::mem::take(&mut self.buf);
        let was_fence = self.in_fence;
        self.in_fence = false;
        self.at_line_start = true;
        let trimmed = rest.trim();
        if trimmed.is_empty() {
            None
        } else if was_fence {
            // The rest of a code block split for size: fence it so the stripper drops it.
            Some(format!("```\n{trimmed}\n```"))
        } else {
            Some(trimmed.to_owned())
        }
    }

    fn emit(&mut self, cut: Cut, out: &mut Vec<String>) {
        let (at, as_fence, closes) = match cut {
            Cut::Prose(at) => (at, false, false),
            Cut::Fence { at, closed } => (at, true, closed),
        };
        let head: String = self.buf.drain(..at).collect();
        let starts_in_fence = self.in_fence;
        if as_fence {
            self.in_fence = !closes;
            self.at_line_start = true;
        } else {
            self.at_line_start = head.ends_with('\n');
        }
        let trimmed = head.trim();
        if trimmed.is_empty() {
            return;
        }
        if as_fence {
            // Re-fence pieces of a block split for size, so each piece is recognisably code.
            let mut piece = String::new();
            if starts_in_fence {
                piece.push_str("```\n");
            }
            piece.push_str(trimmed);
            if !closes {
                piece.push_str("\n```");
            }
            out.push(piece);
        } else {
            out.push(trimmed.to_owned());
        }
    }

    fn find_cut(&self) -> Option<Cut> {
        let buf = self.buf.as_str();
        if buf.is_empty() {
            return None;
        }
        let mut in_fence = self.in_fence;
        let mut at_line_start = self.at_line_start;
        let mut chars_seen = 0_usize;
        let mut last_space: Option<usize> = None;
        let mut iter = buf.char_indices().peekable();

        while let Some((i, c)) = iter.next() {
            if at_line_start {
                let rest = &buf[i..];
                let trimmed = rest.trim_start_matches([' ', '\t']);
                if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                    let nl = rest.find('\n')?;
                    let line_end = i + nl + 1;
                    if in_fence {
                        return Some(Cut::Fence {
                            at: line_end,
                            closed: true,
                        });
                    }
                    if i > 0 && !buf[..i].trim().is_empty() {
                        // Prose before the fence goes out first.
                        return Some(Cut::Prose(i));
                    }
                    in_fence = true;
                    // Skip the rest of the opening fence line.
                    while iter.peek().is_some_and(|&(j, _)| j < line_end) {
                        iter.next();
                    }
                    at_line_start = true;
                    continue;
                }
            }
            at_line_start = c == '\n';

            if in_fence {
                if c == '\n' && i + 1 > MAX_FENCE_BYTES {
                    return Some(Cut::Fence {
                        at: i + 1,
                        closed: false,
                    });
                }
                continue;
            }

            chars_seen += 1;
            if c.is_whitespace() {
                last_space = Some(i);
            }

            if c == '\n' && iter.peek().is_some_and(|&(_, next)| next == '\n') {
                return Some(Cut::Prose(i + 2));
            }

            if matches!(c, '.' | '!' | '?' | '…') {
                // Swallow repeated terminators and closing quotes/brackets: `?!`, `."`, `.)`.
                let mut end = i + c.len_utf8();
                let mut ahead = buf[end..].chars();
                let mut next = ahead.next();
                while let Some(n) = next {
                    if matches!(
                        n,
                        '.' | '!' | '?' | '…' | '"' | '\'' | ')' | ']' | '”' | '’' | '»'
                    ) {
                        end += n.len_utf8();
                        next = ahead.next();
                    } else {
                        break;
                    }
                }
                if next.is_some_and(char::is_whitespace)
                    && !(c == '.' && is_non_terminal_period(buf, i))
                {
                    return Some(Cut::Prose(end));
                }
            }

            if chars_seen >= self.max_chars {
                let at = match last_space {
                    Some(space) if space > 0 => space,
                    _ => i + c.len_utf8(),
                };
                return Some(Cut::Prose(at));
            }
        }

        if in_fence && buf.len() > MAX_FENCE_BYTES * 2 {
            // One enormous line inside a fence: pass it on at a char boundary.
            let mut at = MAX_FENCE_BYTES;
            while !buf.is_char_boundary(at) {
                at -= 1;
            }
            return Some(Cut::Fence { at, closed: false });
        }
        None
    }
}

/// Whether the `.` at byte `dot` ends an abbreviation, an initial or a list number.
fn is_non_terminal_period(buf: &str, dot: usize) -> bool {
    let before = &buf[..dot];
    let word_start = before
        .char_indices()
        .rev()
        .find(|&(_, ch)| ch.is_whitespace())
        .map_or(0, |(j, ch)| j + ch.len_utf8());
    let raw_word = &before[word_start..];
    let word = raw_word
        .trim_start_matches(['(', '"', '\'', '[', '“', '‘'])
        .to_lowercase();
    if word.is_empty() {
        return false;
    }
    if ABBREVIATIONS.contains(&word.as_str()) {
        return true;
    }
    let mut chars = word.chars();
    if let (Some(first), None) = (chars.next(), chars.next()) {
        // A single-letter initial: `J. R. R. Tolkien`.
        if first.is_alphabetic() {
            return true;
        }
    }
    // `1.` at the start of a line is a list number.
    if word.len() <= 3 && word.chars().all(|ch| ch.is_ascii_digit()) {
        let line_prefix = before[..word_start].rsplit('\n').next().unwrap_or_default();
        return line_prefix.trim().is_empty();
    }
    false
}

/// Greedily joins consecutive chunks while the result stays within `max_chars`, so short
/// sentences do not each cost a request.
#[must_use]
pub fn pack_chunks(chunks: Vec<String>, max_chars: usize) -> Vec<String> {
    let mut packed: Vec<String> = Vec::new();
    for chunk in chunks {
        match packed.last_mut() {
            Some(last) if last.chars().count() + 1 + chunk.chars().count() <= max_chars => {
                last.push(' ');
                last.push_str(&chunk);
            }
            _ => packed.push(chunk),
        }
    }
    packed
}

// ---------------------------------------------------------------------------------------------
// Markdown stripping
// ---------------------------------------------------------------------------------------------

/// Turns a markdown reply into plain text that reads well aloud.
///
/// Headings, emphasis markers, blockquotes, bullet markers and rules are removed, and GFM pipe
/// tables (`^\s*\|.*\|\s*$` lines) are left out entirely: a table read cell by cell is noise,
/// and the structured cards a reply comes with already show it (Issue #17a);
/// links and images keep only their label; inline code keeps its text; fenced code blocks and bare
/// URLs are left out. Headings and list items get a closing `.` so the voice pauses after them.
/// Works on `char`s throughout, so any UTF-8 input is safe.
#[must_use]
pub fn strip_markdown_for_speech(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_fence = false;
    let mut blank_pending = false;

    for raw_line in text.lines() {
        let line = raw_line.trim_end();
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            blank_pending = !out.is_empty();
            continue;
        }
        if in_fence {
            continue;
        }
        if trimmed.is_empty() {
            blank_pending = !out.is_empty();
            continue;
        }
        if is_rule(trimmed) || is_table_separator(trimmed) || is_pipe_table_row(trimmed) {
            continue;
        }

        let mut body = trimmed;
        let mut needs_stop = false;
        // Blockquotes, possibly nested.
        while let Some(rest) = body.strip_prefix('>') {
            body = rest.trim_start();
        }
        if let Some(rest) = strip_heading(body) {
            body = rest;
            needs_stop = true;
        } else if let Some(rest) = strip_bullet(body) {
            body = rest;
            needs_stop = true;
        }
        // Task list boxes.
        for marker in ["[ ] ", "[x] ", "[X] "] {
            if let Some(rest) = body.strip_prefix(marker) {
                body = rest;
            }
        }
        if is_pipe_table_row(body) {
            continue;
        }

        let spoken = strip_inline(body);
        let spoken = collapse_spaces(&spoken);
        if spoken.is_empty() {
            continue;
        }

        if !out.is_empty() {
            out.push_str(if blank_pending { "\n\n" } else { "\n" });
        }
        blank_pending = false;
        out.push_str(&spoken);
        if needs_stop && !spoken.ends_with(['.', '!', '?', ':', ';', '…']) {
            out.push('.');
        }
    }
    out
}

fn is_rule(line: &str) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    compact.chars().count() >= 3
        && ['-', '*', '_']
            .iter()
            .any(|&marker| compact.chars().all(|c| c == marker))
}

/// A GFM pipe-table line: `^\s*\|.*\|\s*$` (at least two pipes).
fn is_pipe_table_row(line: &str) -> bool {
    let line = line.trim();
    line.len() >= 2 && line.starts_with('|') && line.ends_with('|')
}

fn is_table_separator(line: &str) -> bool {
    line.contains('-')
        && line.contains('|')
        && line
            .chars()
            .all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
}

fn strip_heading(line: &str) -> Option<&str> {
    let hashes = line.chars().take_while(|&c| c == '#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &line[hashes..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    Some(rest.trim().trim_end_matches('#').trim_end())
}

fn strip_bullet(line: &str) -> Option<&str> {
    for marker in ["- ", "* ", "+ ", "• "] {
        if let Some(rest) = line.strip_prefix(marker) {
            return Some(rest.trim_start());
        }
    }
    None
}

/// Removes inline markup from one line.
fn strip_inline(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let n = chars.len();
    // Pieces of text, flagged when they are code (kept verbatim, emphasis markers included).
    let mut pieces: Vec<(String, bool)> = Vec::new();
    let mut text = String::new();
    let mut i = 0;

    while i < n {
        let c = chars[i];
        if c == '`' {
            let run = chars[i..].iter().take_while(|&&ch| ch == '`').count();
            if let Some(close) = find_backtick_run(&chars, i + run, run) {
                pieces.push((std::mem::take(&mut text), false));
                let code: String = chars[i + run..close].iter().collect();
                pieces.push((code.trim().to_owned(), true));
                i = close + run;
            } else {
                i += run;
            }
            continue;
        }
        if c == '!' && chars.get(i + 1) == Some(&'[') {
            if let Some((label, end)) = parse_link(&chars, i + 1) {
                text.push_str(&label);
                i = end;
                continue;
            }
        }
        if c == '[' {
            if let Some((label, end)) = parse_link(&chars, i) {
                text.push_str(&label);
                i = end;
                continue;
            }
        }
        if c == '<' {
            if let Some(close) = chars[i + 1..].iter().position(|&ch| ch == '>') {
                let inner: String = chars[i + 1..i + 1 + close].iter().collect();
                if inner.starts_with("http://")
                    || inner.starts_with("https://")
                    || inner.starts_with("mailto:")
                {
                    text.push_str("link");
                    i += close + 2;
                    continue;
                }
            }
        }
        let at_word_start = i == 0 || chars[i - 1].is_whitespace() || chars[i - 1] == '(';
        if at_word_start
            && (starts_with(&chars, i, "http://") || starts_with(&chars, i, "https://"))
        {
            let len = chars[i..]
                .iter()
                .take_while(|ch| !ch.is_whitespace() && **ch != ')')
                .count();
            text.push_str("link");
            i += len;
            continue;
        }
        text.push(c);
        i += 1;
    }
    pieces.push((text, false));

    let mut out = String::new();
    for (piece, is_code) in pieces {
        if is_code {
            out.push_str(&piece);
        } else {
            out.push_str(&strip_emphasis(&piece));
        }
    }
    out
}

fn starts_with(chars: &[char], at: usize, prefix: &str) -> bool {
    (at..)
        .zip(prefix.chars())
        .all(|(idx, p)| chars.get(idx) == Some(&p))
}

fn find_backtick_run(chars: &[char], from: usize, run: usize) -> Option<usize> {
    let mut j = from;
    while j < chars.len() {
        if chars[j] == '`' {
            let len = chars[j..].iter().take_while(|&&ch| ch == '`').count();
            if len == run {
                return Some(j);
            }
            j += len;
        } else {
            j += 1;
        }
    }
    None
}

/// Parses `[label](target)` starting at the `[` at `open`. Returns the label and the index after
/// the closing `)`.
fn parse_link(chars: &[char], open: usize) -> Option<(String, usize)> {
    let close = open + 1 + chars[open + 1..].iter().position(|&ch| ch == ']')?;
    if chars.get(close + 1) != Some(&'(') {
        return None;
    }
    let mut depth = 0_usize;
    let mut j = close + 2;
    while j < chars.len() {
        match chars[j] {
            '(' => depth += 1,
            ')' if depth == 0 => {
                let label: String = chars[open + 1..close].iter().collect();
                return Some((label, j + 1));
            }
            ')' => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    None
}

/// Removes `*`, `~~` and word-boundary `_` markers. `snake_case` keeps its underscores.
fn strip_emphasis(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '*' => {}
            '~' if chars.get(i + 1) == Some(&'~') => {
                i += 1;
            }
            '_' => {
                let prev_word = i > 0 && chars[i - 1].is_alphanumeric();
                let next_word = chars.get(i + 1).is_some_and(|ch| ch.is_alphanumeric());
                if prev_word && next_word {
                    out.push('_');
                }
            }
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

fn collapse_spaces(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---------------------------------------------------------------------------------------------
// WAV helpers
// ---------------------------------------------------------------------------------------------

/// The PCM layout of a 16-bit WAV file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WavFormat {
    pub sample_rate_hz: u32,
    pub channels: u16,
}

/// Finds the format and the sample bytes of a 16-bit PCM RIFF/WAVE file. Accepts the streaming
/// form whose sizes are placeholders (`0xFFFF_FFFF`) by clamping to the bytes present.
pub fn parse_wav_pcm16(bytes: &[u8]) -> AudioResult<(WavFormat, &[u8])> {
    let bad = |what: &str| AudioError::TtsError(format!("speech audio {what}"));
    if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(bad("is not a WAV file"));
    }
    let mut pos = 12;
    let mut format: Option<WavFormat> = None;
    while pos + 8 <= bytes.len() {
        let id = &bytes[pos..pos + 4];
        let size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let body_start = pos + 8;
        let body_end = body_start.saturating_add(size).min(bytes.len());
        let body = &bytes[body_start..body_end];
        if id == b"fmt " {
            if body.len() < 16 {
                return Err(bad("has a short format chunk"));
            }
            let tag = u16::from_le_bytes([body[0], body[1]]);
            let channels = u16::from_le_bytes([body[2], body[3]]);
            let rate = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
            let bits = u16::from_le_bytes([body[14], body[15]]);
            if !(tag == 1 || tag == 0xFFFE) || bits != 16 {
                return Err(bad("is not 16-bit PCM"));
            }
            if channels == 0 || channels > 8 || !(4_000..=192_000).contains(&rate) {
                return Err(bad("has an unsupported layout"));
            }
            format = Some(WavFormat {
                sample_rate_hz: rate,
                channels,
            });
        } else if id == b"data" {
            let format = format.ok_or_else(|| bad("has no format before its samples"))?;
            let frame = usize::from(format.channels) * 2;
            let usable = body.len() - body.len() % frame;
            return Ok((format, &body[..usable]));
        }
        // Chunks are padded to an even size.
        pos = body_start.saturating_add(size).saturating_add(size % 2);
    }
    Err(bad("has no samples"))
}

/// Writes a 16-bit PCM WAV header for `data_len` bytes of samples.
fn wav_header(format: WavFormat, data_len: u32) -> [u8; 44] {
    let mut h = [0_u8; 44];
    let block_align = format.channels * 2;
    h[..4].copy_from_slice(b"RIFF");
    h[4..8].copy_from_slice(&data_len.saturating_add(36).to_le_bytes());
    h[8..12].copy_from_slice(b"WAVE");
    h[12..16].copy_from_slice(b"fmt ");
    h[16..20].copy_from_slice(&16_u32.to_le_bytes());
    h[20..22].copy_from_slice(&1_u16.to_le_bytes());
    h[22..24].copy_from_slice(&format.channels.to_le_bytes());
    h[24..28].copy_from_slice(&format.sample_rate_hz.to_le_bytes());
    h[28..32].copy_from_slice(&(format.sample_rate_hz * u32::from(block_align)).to_le_bytes());
    h[32..34].copy_from_slice(&block_align.to_le_bytes());
    h[34..36].copy_from_slice(&16_u16.to_le_bytes());
    h[36..40].copy_from_slice(b"data");
    h[40..44].copy_from_slice(&data_len.to_le_bytes());
    h
}

/// Joins 16-bit PCM WAV files of one format into one, within `max_bytes`.
pub fn concat_wav_pcm16(
    parts: &[Zeroizing<Vec<u8>>],
    max_bytes: usize,
) -> AudioResult<Zeroizing<Vec<u8>>> {
    let mut format: Option<WavFormat> = None;
    let mut total = 0_usize;
    let mut datas = Vec::with_capacity(parts.len());
    for part in parts {
        let (fmt, data) = parse_wav_pcm16(part)?;
        if format.is_some_and(|known| known != fmt) {
            return Err(AudioError::TtsError(
                "speech audio chunks have different formats".to_owned(),
            ));
        }
        format = Some(fmt);
        total = total.saturating_add(data.len());
        datas.push(data);
    }
    let format = format.ok_or_else(|| AudioError::TtsError("no speech audio".to_owned()))?;
    if total.saturating_add(44) > max_bytes {
        return Err(AudioError::TtsError("speech audio is too large".to_owned()));
    }
    let data_len = u32::try_from(total)
        .map_err(|_| AudioError::TtsError("speech audio is too large".to_owned()))?;
    let mut out = Zeroizing::new(Vec::with_capacity(44 + total));
    out.extend_from_slice(&wav_header(format, data_len));
    for data in datas {
        out.extend_from_slice(data);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------------------------

/// Checks that `base_url` names a TTS server on this machine and returns the full speech endpoint
/// (`<base_url>/v1/audio/speech`). Same rules as [`crate::validate_stt_endpoint`].
pub fn validate_tts_endpoint(base_url: &str) -> AudioResult<Url> {
    validate_loopback_endpoint(base_url, "tts_base_url", SPEECH_PATH)
}

/// Checks a voice name: 1 to 64 characters of `[A-Za-z0-9_\-+.()]` (Kokoro voice mixes such as
/// `af_bella(2)+af_sky(1)` included).
pub fn validate_tts_voice(voice: &str) -> AudioResult<()> {
    let ok = !voice.is_empty()
        && voice.chars().count() <= MAX_VOICE_CHARS
        && !voice.contains("..")
        && voice
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '.' | '(' | ')'));
    if ok {
        Ok(())
    } else {
        Err(AudioError::InvalidConfig(format!(
            "TTS voice must be 1 to {MAX_VOICE_CHARS} letters, digits or _-+.()"
        )))
    }
}

/// Checks a playback speed.
pub fn validate_tts_speed(speed: f32) -> AudioResult<()> {
    if speed.is_finite() && TTS_SPEED_RANGE.contains(&speed) {
        Ok(())
    } else {
        Err(AudioError::InvalidConfig(format!(
            "TTS speed must be within {}..={}",
            TTS_SPEED_RANGE.start(),
            TTS_SPEED_RANGE.end()
        )))
    }
}

/// Settings for [`LocalHttpTtsEngine`].
#[derive(Clone, PartialEq)]
pub struct LocalHttpTtsConfig {
    /// Base URL of the server, without `/v1`, such as `http://127.0.0.1:8880`.
    pub base_url: String,
    /// Model name sent with each request.
    pub model: String,
    /// Default voice.
    pub voice: String,
    /// Default speed, within [`TTS_SPEED_RANGE`].
    pub speed: f32,
    /// Time allowed for one request.
    pub timeout: Duration,
}

impl LocalHttpTtsConfig {
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            model: DEFAULT_TTS_MODEL.to_owned(),
            voice: DEFAULT_TTS_VOICE.to_owned(),
            speed: 1.0,
            timeout: DEFAULT_TTS_TIMEOUT,
        }
    }

    /// Validates the settings and returns the speech endpoint.
    pub fn validate(&self) -> AudioResult<Url> {
        let endpoint = validate_tts_endpoint(&self.base_url)?;
        let model = self.model.trim();
        if model.is_empty()
            || model.chars().count() > MAX_MODEL_NAME_CHARS
            || model.chars().any(|c| c.is_control() || c == '"')
        {
            return Err(AudioError::InvalidConfig(format!(
                "TTS model must be 1 to {MAX_MODEL_NAME_CHARS} printable characters"
            )));
        }
        validate_tts_voice(self.voice.trim())?;
        validate_tts_speed(self.speed)?;
        if self.timeout.is_zero() || self.timeout > MAX_TTS_TIMEOUT {
            return Err(AudioError::InvalidConfig(format!(
                "TTS timeout must be within 1..={}s",
                MAX_TTS_TIMEOUT.as_secs()
            )));
        }
        Ok(endpoint)
    }
}

impl fmt::Debug for LocalHttpTtsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalHttpTtsConfig")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("voice", &self.voice)
            .field("speed", &self.speed)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Text-to-speech through a local OpenAI-compatible `/v1/audio/speech` server.
pub struct LocalHttpTtsEngine {
    endpoint: Url,
    model: String,
    voice: String,
    speed: f32,
    client: Client,
}

impl fmt::Debug for LocalHttpTtsEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalHttpTtsEngine")
            .field("endpoint", &self.endpoint.as_str())
            .field("model", &self.model)
            .field("voice", &self.voice)
            .finish_non_exhaustive()
    }
}

impl LocalHttpTtsEngine {
    /// Validates `config` and builds the loopback-only client. Sends nothing yet.
    pub fn new(config: &LocalHttpTtsConfig) -> AudioResult<Self> {
        let endpoint = config.validate()?;
        let client = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .timeout(config.timeout)
            .connect_timeout(config.timeout.min(Duration::from_secs(5)))
            .http1_only()
            .build()
            .map_err(|_| AudioError::TtsError("cannot build the TTS HTTP client".to_owned()))?;
        Ok(Self {
            endpoint,
            model: config.model.trim().to_owned(),
            voice: config.voice.trim().to_owned(),
            speed: config.speed,
            client,
        })
    }

    /// The full speech endpoint requests go to.
    #[must_use]
    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// Configured default voice name.
    #[must_use]
    pub fn voice(&self) -> &str {
        &self.voice
    }

    /// Configured default speaking rate.
    #[must_use]
    pub const fn speed(&self) -> f32 {
        self.speed
    }

    /// Speaks `text` (plain text, at most [`MAX_TTS_INPUT_CHARS`]) and returns the WAV audio, in
    /// memory that is wiped when dropped. `voice` and `speed` override the configured defaults.
    pub async fn synthesize(
        &self,
        text: &str,
        voice: Option<&str>,
        speed: Option<f32>,
    ) -> AudioResult<Zeroizing<Vec<u8>>> {
        let text = text.trim();
        if text.is_empty() {
            return Err(AudioError::TtsError("nothing to speak".to_owned()));
        }
        if text.chars().count() > MAX_TTS_INPUT_CHARS {
            return Err(AudioError::TtsError("text is too long".to_owned()));
        }
        let voice = voice.map(str::trim).unwrap_or(self.voice.as_str());
        validate_tts_voice(voice)?;
        let speed = speed.unwrap_or(self.speed);
        validate_tts_speed(speed)?;

        let body = Zeroizing::new(
            serde_json::to_vec(&json!({
                "model": self.model,
                "input": text,
                "voice": voice,
                "speed": speed,
                "response_format": "wav",
            }))
            .map_err(|_| AudioError::TtsError("cannot encode the TTS request".to_owned()))?,
        );
        let failed = |what: &str| AudioError::TtsError(format!("TTS request {what}"));
        let mut response = self
            .client
            .post(self.endpoint.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "audio/wav")
            .body(body.to_vec())
            .send()
            .await
            .map_err(|err| failed(request_failure(&err)))?;
        drop(body);
        let status = response.status();
        if !status.is_success() {
            return Err(failed(&format!("answered with status {}", status.as_u16())));
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_TTS_AUDIO_BYTES as u64)
        {
            return Err(failed("answer is too large"));
        }
        let mut audio = Zeroizing::new(Vec::new());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| failed(request_failure(&err)))?
        {
            if audio.len() + chunk.len() > MAX_TTS_AUDIO_BYTES {
                return Err(failed("answer is too large"));
            }
            audio.extend_from_slice(&chunk);
        }
        parse_wav_pcm16(&audio).map_err(|_| failed("answer is not 16-bit PCM WAV"))?;
        Ok(audio)
    }
}

fn request_failure(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "timed out"
    } else if err.is_connect() {
        "could not connect to the local TTS server"
    } else if err.is_redirect() {
        "was redirected"
    } else if err.is_body() || err.is_decode() {
        "failed while reading the answer"
    } else {
        "failed"
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
        thread,
    };

    use super::*;

    // ---- chunker ------------------------------------------------------------------------

    fn chunk_all(text: &str) -> Vec<String> {
        let mut chunker = SentenceChunker::default();
        let mut out = chunker.push(text);
        out.extend(chunker.finish());
        out
    }

    fn chunk_streamed(text: &str, max: usize) -> Vec<String> {
        let mut chunker = SentenceChunker::new(max);
        let mut out = Vec::new();
        for ch in text.chars() {
            out.extend(chunker.push(&ch.to_string()));
        }
        out.extend(chunker.finish());
        out
    }

    #[test]
    fn chunker_splits_on_sentence_ends_and_blank_lines() {
        assert_eq!(
            chunk_all("Hello there. How are you? Great!\n\nNew paragraph"),
            vec!["Hello there.", "How are you?", "Great!", "New paragraph"]
        );
    }

    #[test]
    fn chunker_waits_for_whitespace_before_cutting() {
        let mut chunker = SentenceChunker::default();
        assert!(chunker.push("It is 3.").is_empty());
        // `3.5` is a number, not a sentence end.
        assert!(chunker.push("5 today").is_empty());
        assert_eq!(chunker.push(". Then"), vec!["It is 3.5 today."]);
        assert_eq!(chunker.finish().as_deref(), Some("Then"));
    }

    #[test]
    fn chunker_respects_abbreviations_versions_and_list_numbers() {
        assert_eq!(
            chunk_all("Dr. Smith met Mr. Jones, e.g. at noon. Ship v0.3 now. Done"),
            vec![
                "Dr. Smith met Mr. Jones, e.g. at noon.",
                "Ship v0.3 now.",
                "Done"
            ]
        );
        assert_eq!(
            chunk_all("Steps:\n1. Buy milk\n2. Pay. Then rest"),
            vec!["Steps:\n1. Buy milk\n2. Pay.", "Then rest"]
        );
        assert_eq!(
            chunk_all("J. R. R. Tolkien wrote it. Yes"),
            vec!["J. R. R. Tolkien wrote it.", "Yes"]
        );
        assert_eq!(
            chunk_all("Really?! \"Yes.\" Fine"),
            vec!["Really?!", "\"Yes.\"", "Fine"]
        );
    }

    #[test]
    fn chunker_bounds_chunk_length_at_word_boundaries() {
        let long = "word ".repeat(200);
        let chunks = chunk_all(&long);
        assert!(chunks.len() > 1);
        for chunk in &chunks {
            assert!(
                chunk.chars().count() <= DEFAULT_SENTENCE_MAX_CHARS,
                "{chunk}"
            );
            assert!(
                !chunk.contains("wor ") && chunk.ends_with("word"),
                "{chunk}"
            );
        }
        // No whitespace at all: cut hard at the limit, still on char boundaries.
        let chunks = chunk_all(&"日".repeat(500));
        assert!(chunks
            .iter()
            .all(|c| c.chars().count() <= DEFAULT_SENTENCE_MAX_CHARS));
        assert_eq!(chunks.concat().chars().count(), 500);
    }

    #[test]
    fn chunker_streamed_char_by_char_matches_whole_text() {
        let text = "Héllo wörld 👋. Ünïcode is fine! Dr. Who? Yes.\n\n## Heading\nMore text e.g. this. End";
        assert_eq!(chunk_streamed(text, 240), chunk_all(text));
        assert_eq!(
            chunk_streamed(text, 240),
            vec![
                "Héllo wörld 👋.",
                "Ünïcode is fine!",
                "Dr. Who?",
                "Yes.",
                "## Heading\nMore text e.g. this.",
                "End"
            ]
        );
    }

    #[test]
    fn chunker_keeps_fenced_code_whole_for_the_stripper() {
        let text = "Run this. Then:\n```rust\nfn main() { println!(\"Hi. There.\"); }\n\nlet x = 1. ;\n```\nAll done. Bye";
        let chunks = chunk_streamed(text, 240);
        assert_eq!(chunks[0], "Run this.");
        assert_eq!(chunks[1], "Then:");
        assert!(
            chunks[2].starts_with("```rust") && chunks[2].ends_with("```"),
            "{chunks:?}"
        );
        assert_eq!(&chunks[3..], ["All done.", "Bye"]);
        let spoken: Vec<String> = chunks
            .iter()
            .map(|c| strip_markdown_for_speech(c))
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(spoken, vec!["Run this.", "Then:", "All done.", "Bye"]);
    }

    #[test]
    fn chunker_bounds_huge_fences_and_closes_unfinished_ones() {
        let mut chunker = SentenceChunker::default();
        let mut out = chunker.push("```\n");
        for _ in 0..2_000 {
            out.extend(chunker.push("let value = compute(); // more. text.\n"));
        }
        assert!(chunker.buf.len() <= MAX_FENCE_BYTES * 2 + 64);
        out.extend(chunker.finish());
        assert!(out.len() > 1);
        for piece in &out {
            assert!(
                strip_markdown_for_speech(piece).is_empty(),
                "{:?}",
                &piece[..piece.len().min(60)]
            );
        }
    }

    #[test]
    fn pack_chunks_joins_short_sentences_within_the_limit() {
        let packed = pack_chunks(
            vec![
                "One.".into(),
                "Two.".into(),
                "x".repeat(20),
                "Three.".into(),
            ],
            12,
        );
        assert_eq!(packed, vec!["One. Two.", &"x".repeat(20), "Three."]);
    }

    // ---- markdown -----------------------------------------------------------------------

    #[test]
    fn strip_markdown_reads_cleanly() {
        let md = "# Title\n\nSome **bold** and _italic_ and ~~gone~~ text with `code` and a [link](https://x.example/a_(b)).\n\n- first item\n* second item!\n> quoted\n\n```python\nprint('secret')\n```\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n---\n![logo](img.png) see https://example.com/path for snake_case_name.";
        let spoken = strip_markdown_for_speech(md);
        assert_eq!(
            spoken,
            "Title.\n\nSome bold and italic and gone text with code and a link.\n\nfirst item.\nsecond item!\nquoted\n\nlogo see link for snake_case_name."
        );
        assert!(!spoken.contains("print"));
    }

    /// Issue #17a: GFM pipe tables are not read aloud at all, also indented or inside a quote;
    /// a sentence that merely contains a pipe is kept.
    #[test]
    fn strip_markdown_drops_gfm_pipe_tables() {
        let md = "Your balances:\n\n| Account | Balance |\n| --- | ---: |\n| Checking | 1,234.56 |\n   | Savings | 9.00 |   \n> | quoted | row |\n\nUse a | b for pipes.";
        let spoken = strip_markdown_for_speech(md);
        assert_eq!(spoken, "Your balances:\n\nUse a | b for pipes.");
        for cell in ["Account", "Checking", "1,234.56", "Savings", "quoted"] {
            assert!(!spoken.contains(cell), "{spoken}");
        }
    }

    #[test]
    fn strip_markdown_never_panics_on_odd_utf8() {
        for input in [
            "",
            "`",
            "``unclosed",
            "[",
            "[a](",
            "![",
            "<",
            "<http://x",
            "# ",
            "######",
            "####### seven",
            "**日本語**",
            "👋_👋_",
            "~~~\nnever closed",
            "\u{0}\u{FEFF}é\u{301}",
            "> > >",
            "| | |",
            "- ",
        ] {
            let _ = strip_markdown_for_speech(input);
        }
        assert_eq!(strip_markdown_for_speech("**日本語**です"), "日本語です");
        assert_eq!(strip_markdown_for_speech("####### seven"), "####### seven");
    }

    // ---- WAV ------------------------------------------------------------------------------

    fn wav(rate: u32, samples: &[i16]) -> Zeroizing<Vec<u8>> {
        let data: Vec<u8> = samples.iter().flat_map(|s| s.to_le_bytes()).collect();
        let mut out = Zeroizing::new(
            wav_header(
                WavFormat {
                    sample_rate_hz: rate,
                    channels: 1,
                },
                u32::try_from(data.len()).unwrap(),
            )
            .to_vec(),
        );
        out.extend_from_slice(&data);
        out
    }

    #[test]
    fn wav_parse_and_concat_roundtrip() {
        let a = wav(24_000, &[1, 2, 3]);
        let b = wav(24_000, &[4, 5]);
        let joined = concat_wav_pcm16(&[a, b], 1024).expect("concat");
        let (format, data) = parse_wav_pcm16(&joined).expect("parse");
        assert_eq!(format.sample_rate_hz, 24_000);
        assert_eq!(data.len(), 10);
        assert_eq!(&data[6..8], &4_i16.to_le_bytes());

        let c = wav(16_000, &[1]);
        assert!(concat_wav_pcm16(&[wav(24_000, &[1]), c], 1024).is_err());
        assert!(concat_wav_pcm16(&[wav(24_000, &[1; 100])], 100).is_err());
        assert!(parse_wav_pcm16(b"RIFF\0\0\0\0WAVEjunk").is_err());
        assert!(parse_wav_pcm16(b"ID3 not wav").is_err());

        // Streaming WAV with placeholder sizes is clamped to what arrived.
        let mut streaming = wav(24_000, &[7, 8, 9]).to_vec();
        streaming[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
        let (_, data) = parse_wav_pcm16(&streaming).expect("streaming");
        assert_eq!(data.len(), 6);
    }

    // ---- engine ---------------------------------------------------------------------------

    struct MockServer {
        url: String,
        hits: Arc<AtomicUsize>,
        requests: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl MockServer {
        fn spawn(answer: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let url = format!("http://{}", listener.local_addr().expect("address"));
            let hits = Arc::new(AtomicUsize::new(0));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let (hits_in, requests_in) = (Arc::clone(&hits), Arc::clone(&requests));
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let request = read_request(&mut stream);
                    hits_in.fetch_add(1, Ordering::SeqCst);
                    let reply = answer(&request);
                    requests_in.lock().expect("lock").push(request);
                    let _ = stream.write_all(&reply);
                }
            });
            Self {
                url,
                hits,
                requests,
            }
        }
    }

    fn http_reply(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn read_request(stream: &mut TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        let mut buf = [0_u8; 8192];
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                return data;
            }
            data.extend_from_slice(&buf[..n]);
            let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if data.len() >= end + 4 + len {
                return data;
            }
        }
    }

    fn engine(url: &str) -> LocalHttpTtsEngine {
        LocalHttpTtsEngine::new(&LocalHttpTtsConfig::new(url)).expect("engine")
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
    }

    #[test]
    fn only_loopback_tts_servers_and_sane_settings_are_accepted() {
        assert_eq!(
            validate_tts_endpoint("http://127.0.0.1:8880/")
                .expect("ok")
                .as_str(),
            "http://127.0.0.1:8880/v1/audio/speech"
        );
        for bad in [
            "https://127.0.0.1:8880",
            "http://10.0.0.2:8880",
            "http://localhost.evil.example",
            "http://user:pw@127.0.0.1:8880",
            "http://127.0.0.1:8880?x=1",
        ] {
            assert!(
                LocalHttpTtsEngine::new(&LocalHttpTtsConfig::new(bad)).is_err(),
                "{bad}"
            );
        }
        let mut config = LocalHttpTtsConfig::new("http://127.0.0.1:8880");
        config.voice = "af_bella(2)+af_sky(1)".into();
        assert!(config.validate().is_ok());
        config.voice = "bad\"voice".into();
        assert!(config.validate().is_err());
        config.voice = DEFAULT_TTS_VOICE.into();
        config.speed = f32::NAN;
        assert!(config.validate().is_err());
        config.speed = 9.0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn synthesize_posts_openai_speech_json_and_returns_wav() {
        let audio = wav(24_000, &[10, -10, 20]);
        let reply = audio.to_vec();
        let server = MockServer::spawn(move |_| http_reply("200 OK", "audio/wav", &reply));
        let tts = engine(&server.url);
        let out = runtime()
            .block_on(tts.synthesize("  Hello there.  ", Some("am_adam"), Some(1.25)))
            .expect("speech");
        assert_eq!(out.as_slice(), audio.as_slice());

        let requests = server.requests.lock().expect("lock");
        let raw = String::from_utf8_lossy(&requests[0]).to_string();
        assert!(raw.starts_with("POST /v1/audio/speech HTTP/1.1"), "{raw}");
        let body: serde_json::Value =
            serde_json::from_str(raw.split("\r\n\r\n").nth(1).expect("body")).expect("json");
        assert_eq!(body["input"], "Hello there.");
        assert_eq!(body["voice"], "am_adam");
        assert_eq!(body["model"], DEFAULT_TTS_MODEL);
        assert_eq!(body["response_format"], "wav");
        assert!((body["speed"].as_f64().unwrap() - 1.25).abs() < 1e-6);
    }

    #[test]
    fn synthesize_refuses_oversized_non_wav_and_redirected_answers_without_leaking() {
        let rt = runtime();
        let secret_text = "my secret diary entry";

        // Declared too large.
        let big = MockServer::spawn(|_| {
            format!(
                "HTTP/1.1 200 OK\r\ncontent-type: audio/wav\r\ncontent-length: {}\r\nconnection: close\r\n\r\nRIFF",
                MAX_TTS_AUDIO_BYTES + 1
            )
            .into_bytes()
        });
        let err = rt
            .block_on(engine(&big.url).synthesize(secret_text, None, None))
            .unwrap_err()
            .to_string();
        assert!(err.contains("too large"), "{err}");

        // Streamed too large without a length.
        let streamed = MockServer::spawn(|_| {
            let mut out =
                b"HTTP/1.1 200 OK\r\ncontent-type: audio/wav\r\nconnection: close\r\n\r\n".to_vec();
            out.extend(std::iter::repeat_n(0_u8, MAX_TTS_AUDIO_BYTES + 10));
            out
        });
        let err = rt
            .block_on(engine(&streamed.url).synthesize(secret_text, None, None))
            .unwrap_err()
            .to_string();
        assert!(err.contains("too large"), "{err}");

        // Not WAV: the body (which echoes the text) must not surface.
        let echo = MockServer::spawn(|request| {
            let body = String::from_utf8_lossy(request).to_string();
            http_reply("200 OK", "text/plain", body.as_bytes())
        });
        let err = rt
            .block_on(engine(&echo.url).synthesize(secret_text, None, None))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not 16-bit PCM WAV") && !err.contains("secret"),
            "{err}"
        );

        // Error status with an echoing body.
        let failing = MockServer::spawn(|request| {
            http_reply("500 Internal Server Error", "text/plain", request)
        });
        let err = rt
            .block_on(engine(&failing.url).synthesize(secret_text, None, None))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("status 500") && !err.contains("secret"),
            "{err}"
        );

        // Redirects are never followed.
        let target = MockServer::spawn(|_| http_reply("200 OK", "audio/wav", b""));
        let location = format!("{}/v1/audio/speech", target.url);
        let redirect = MockServer::spawn(move |_| {
            format!("HTTP/1.1 307 Temporary Redirect\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").into_bytes()
        });
        let err = rt
            .block_on(engine(&redirect.url).synthesize(secret_text, None, None))
            .unwrap_err()
            .to_string();
        assert!(err.contains("status 307"), "{err}");
        assert_eq!(target.hits.load(Ordering::SeqCst), 0);
        assert_eq!(redirect.hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn synthesize_checks_input_before_sending() {
        let server = MockServer::spawn(|_| http_reply("200 OK", "audio/wav", b""));
        let tts = engine(&server.url);
        let rt = runtime();
        assert!(rt.block_on(tts.synthesize("   ", None, None)).is_err());
        let long = "a".repeat(MAX_TTS_INPUT_CHARS + 1);
        assert!(rt.block_on(tts.synthesize(&long, None, None)).is_err());
        assert!(rt
            .block_on(tts.synthesize("hi", Some("x\ny"), None))
            .is_err());
        assert!(rt.block_on(tts.synthesize("hi", None, Some(0.0))).is_err());
        assert_eq!(server.hits.load(Ordering::SeqCst), 0);
    }
}
