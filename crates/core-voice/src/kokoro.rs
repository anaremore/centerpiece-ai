//! Kokoro-82M v1.0 text-to-speech (INT8 ONNX, CPU).
//!
//! Text → phonemes with the pure-Rust `voice-g2p` (a port of misaki's English G2P, dictionaries
//! embedded; its `espeak-ng` fallback is switched off, so nothing is ever spawned) → token ids
//! ([`crate::kokoro_vocab`]) in chunks of at most [`KOKORO_MAX_TOKENS`] → one model run per chunk with
//! the style vector of the (mixed) voice for that token count → 24 kHz mono samples in RAM.

use std::{
    collections::{BTreeMap, HashMap},
    io::Read,
    path::Path,
};

use flate2::read::ZlibDecoder;

use ort::{
    session::{builder::GraphOptimizationLevel, Session},
    value::TensorRef,
};
use zeroize::Zeroizing;

use crate::{
    kokoro_vocab::KOKORO_VOCAB,
    layout::{VoiceComponent, VoiceLayout, TTS_FILES},
    mix::parse_voice_mix,
    npy::{read_voice_pack, STYLE_DIM, STYLE_ROWS},
    TextToSpeech, VoiceError, VoiceResult, INTRA_OP_THREADS,
};

/// Kokoro's output rate.
pub const KOKORO_SAMPLE_RATE_HZ: u32 = 24_000;
/// Phoneme tokens per model run, at most (the model takes 510 with the two pad tokens; the voice
/// pack has a style for each count below [`STYLE_ROWS`]).
pub const KOKORO_MAX_TOKENS: usize = 500;
/// Samples produced for one request, at most (about 3 minutes; the daemon accepts 8 MiB of WAV).
const MAX_OUTPUT_SAMPLES: usize = 4 * 1024 * 1024 - 64;

/// Only the English voices: the G2P is English. `a` American, `b` British; `f`/`m`.
pub fn is_english_voice(name: &str) -> bool {
    ["af_", "am_", "bf_", "bm_"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

pub struct KokoroEngine {
    session: Session,
    voices: BTreeMap<String, Vec<f32>>,
    g2p: voice_g2p::G2P,
}

impl KokoroEngine {
    /// Loads `<voice_dir>/tts/`. Call [`crate::init_runtime`] first.
    pub fn load(layout: &VoiceLayout) -> VoiceResult<Self> {
        if !layout.has_component(VoiceComponent::Tts) {
            return Err(VoiceError::Missing("text-to-speech".to_owned()));
        }
        let dir = layout.component_dir(VoiceComponent::Tts);
        let session = build_session(&dir.join(TTS_FILES[0]))?;
        let pack = std::fs::File::open(dir.join(TTS_FILES[1]))?;
        let voices = read_voice_pack(std::io::BufReader::new(pack), is_english_voice)?;
        Ok(Self {
            session,
            voices,
            g2p: g2p(),
        })
    }
}

/// Compressed TSV (`word\t<misaki IPA>`) of the 76,946 BSD-licensed CMUdict pronunciations
/// missing from `voice-g2p`'s embedded `us_gold`/`us_silver` lexicons. See `data/CMUDICT_LICENSE`.
const CMUDICT_OOV_ZLIB: &[u8] = include_bytes!("../data/cmudict_oov.tsv.zlib");

/// Curated phoneme overrides (misaki IPA notation) applied on top of CMUdict OOV for modern brands
/// and preferred US pronunciations (e.g., `"Los"` as `lˈɔs` rather than CMUdict's primary `lˈOs`).
const G2P_LEXICON_OVERRIDES: &[(&str, &str)] = &[
    ("los", "lˈɔs"),
    ("spotify", "spˈɑɾəfˌI"),
    ("nvidia", "ɛnvˈɪdiə"),
    ("chatgpt", "ʧˈætʤˌipitˈi"),
];

/// The G2P with its `espeak-ng` fallback disabled: a path with a NUL byte can never be spawned, so
/// an unknown word is skipped instead of running a program found on `PATH`. Layers the BSD-licensed
/// CMUdict OOV diff (only words absent from `voice-g2p`, so POS homograph disambiguation is
/// preserved) plus curated overrides.
pub(crate) fn g2p() -> voice_g2p::G2P {
    let mut overrides = HashMap::with_capacity(80_000);
    let mut decoder = ZlibDecoder::new(CMUDICT_OOV_ZLIB);
    let mut raw = String::new();
    if decoder.read_to_string(&mut raw).is_ok() {
        for line in raw.lines() {
            if let Some((word, ipa)) = line.split_once('\t') {
                overrides.insert(word.to_owned(), ipa.to_owned());
            }
        }
    }
    for (word, ipa) in G2P_LEXICON_OVERRIDES {
        overrides.insert((*word).to_owned(), (*ipa).to_owned());
    }
    voice_g2p::G2P::with_config(voice_g2p::G2PConfig {
        espeak_path: "\0".to_owned(),
    })
    .with_overrides(overrides)
}

pub(crate) fn build_session(model: &Path) -> VoiceResult<Session> {
    let runtime = |err: ort::Error| VoiceError::Runtime(err.to_string());
    let intra_threads = std::thread::available_parallelism()
        .map_or(INTRA_OP_THREADS, |n| n.get().clamp(1, INTRA_OP_THREADS));
    Session::builder()
        .map_err(runtime)?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|err| VoiceError::Runtime(err.to_string()))?
        .with_intra_threads(intra_threads)
        .map_err(|err| VoiceError::Runtime(err.to_string()))?
        .with_inter_threads(1)
        .map_err(|err| VoiceError::Runtime(err.to_string()))?
        .commit_from_file(model)
        .map_err(runtime)
}

impl TextToSpeech for KokoroEngine {
    fn voices(&self) -> Vec<String> {
        self.voices.keys().cloned().collect()
    }

    fn sample_rate_hz(&self) -> u32 {
        KOKORO_SAMPLE_RATE_HZ
    }

    fn synthesize(
        &mut self,
        text: &str,
        voice: &str,
        speed: f32,
    ) -> VoiceResult<Zeroizing<Vec<f32>>> {
        let speed = crate::catalog::validate_kokoro_speed(speed)?;
        let normalized = Zeroizing::new(normalize_for_speech(text));
        let phonemes = Zeroizing::new(
            self.g2p
                .convert(&normalized)
                .map_err(|_| VoiceError::invalid("the text cannot be spoken"))?,
        );
        let chunks = phoneme_chunks(&phonemes, KOKORO_MAX_TOKENS);
        if chunks.is_empty() {
            return Err(VoiceError::invalid("the text has nothing to speak"));
        }
        let mut audio = Zeroizing::new(Vec::new());
        for tokens in chunks.iter() {
            let style = mixed_style(&self.voices, voice, tokens.len())?;
            let mut padded = Vec::with_capacity(tokens.len() + 2);
            padded.push(0_i64);
            padded.extend_from_slice(tokens);
            padded.push(0);
            let token_len = i64::try_from(padded.len()).map_err(VoiceError::inference)?;
            let outputs = self
                .session
                .run(ort::inputs![
                    "tokens" => TensorRef::from_array_view(([1_i64, token_len], padded.as_slice()))
                        .map_err(VoiceError::inference)?,
                    "style" => TensorRef::from_array_view(([1_i64, STYLE_DIM as i64], style.as_slice()))
                        .map_err(VoiceError::inference)?,
                    "speed" => TensorRef::from_array_view(([1_i64], [speed].as_slice()))
                        .map_err(VoiceError::inference)?,
                ])
                .map_err(VoiceError::inference)?;
            let (_, samples) = outputs[0]
                .try_extract_tensor::<f32>()
                .map_err(VoiceError::inference)?;
            if audio.len() + samples.len() > MAX_OUTPUT_SAMPLES {
                return Err(VoiceError::invalid("the text is too long to speak at once"));
            }
            append_zeroizing(&mut audio, samples);
        }
        Ok(audio)
    }
}

/// Normalizes numbers, times (`5:36`), temperatures (`72°F`, `-5°C`), percentages (`30%`),
/// decimals (`98.6`), and ordinals (`9th`) into plain English words before `voice-g2p` runs.
/// Because `voice-g2p`'s `espeak-ng` fallback is disabled, raw digits attached to punctuation
/// (`5:36`, `72°F`) are otherwise dropped by G2P / `KOKORO_VOCAB` ("It's 5:36 PM" -> "It's 36 PM").
pub(crate) fn normalize_for_speech(text: &str) -> String {
    let chars: Vec<char> = text
        .chars()
        .map(|c| match c {
            '\u{2018}' | '\u{2019}' => '\'',
            _ => c,
        })
        .collect();
    let mut out = String::with_capacity(text.len() + 32);
    let mut i = 0;

    while i < chars.len() {
        // Signed prefix directly before a digit or currency symbol (`-5°F`, `+$1.50`, `+2.4%`).
        let prev_is_alnum = i > 0 && chars[i - 1].is_ascii_alphanumeric();
        if matches!(chars[i], '-' | '+')
            && !prev_is_alnum
            && i + 1 < chars.len()
            && (chars[i + 1].is_ascii_digit()
                || (matches!(chars[i + 1], '$' | '€' | '£')
                    && i + 2 < chars.len()
                    && chars[i + 2].is_ascii_digit()))
        {
            out.push_str(if chars[i] == '-' { "minus " } else { "plus " });
            i += 1;
            continue;
        }

        // Currency: `$132`, `$132.45`, `$1,234.56`, `$2.5 billion`, `€50`, `£19.99`.
        if matches!(chars[i], '$' | '€' | '£')
            && i + 1 < chars.len()
            && chars[i + 1].is_ascii_digit()
        {
            let symbol = chars[i];
            i = consume_currency(&chars, i + 1, symbol, &mut out);
            continue;
        }

        if chars[i].is_ascii_digit() {
            let (int_str, next_i) = consume_grouped_digits(&chars, i);
            i = next_i;

            // 1. Time: `H:MM` or `HH:MM` (e.g. `5:36`, `12:05`, `5:00`).
            if i + 2 < chars.len()
                && chars[i] == ':'
                && chars[i + 1].is_ascii_digit()
                && chars[i + 2].is_ascii_digit()
                && !(i + 3 < chars.len() && chars[i + 3].is_ascii_digit())
            {
                let min_str: String = chars[i + 1..i + 3].iter().collect();
                if let (Ok(h), Ok(m)) = (int_str.parse::<u64>(), min_str.parse::<u64>()) {
                    if h <= 23 && m <= 59 {
                        out.push_str(&number_to_words(h));
                        if m == 0 {
                            // Leave "5:00 PM" as "five PM", and bare "5:00" as "five o'clock".
                            let rest: String = chars[i + 3..].iter().take(6).collect();
                            let trimmed = rest.trim_start().to_ascii_lowercase();
                            if !(trimmed.starts_with("am")
                                || trimmed.starts_with("pm")
                                || trimmed.starts_with("a.m")
                                || trimmed.starts_with("p.m"))
                            {
                                out.push_str(" o'clock");
                            }
                        } else if m < 10 {
                            out.push_str(" oh ");
                            out.push_str(&number_to_words(m));
                        } else {
                            out.push(' ');
                            out.push_str(&number_to_words(m));
                        }
                        i += 3;
                        continue;
                    }
                }
            }

            // 2. Decimal: `98.6`
            if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                let frac_start = i + 1;
                let mut frac_end = frac_start;
                while frac_end < chars.len() && chars[frac_end].is_ascii_digit() {
                    frac_end += 1;
                }
                if let Ok(whole) = int_str.parse::<u64>() {
                    out.push_str(&number_to_words(whole));
                    out.push_str(" point");
                    for &d in &chars[frac_start..frac_end] {
                        out.push(' ');
                        out.push_str(&number_to_words(u64::from(d as u8 - b'0')));
                    }
                    i = frac_end;
                    i = consume_unit_suffix(&chars, i, &mut out);
                    continue;
                }
            }

            // 3. Ordinals: `1st`, `2nd`, `3rd`, `9th`, `21st`
            if i + 1 < chars.len() {
                let suf: String = chars[i..i + 2].iter().collect();
                let suf_lower = suf.to_ascii_lowercase();
                let after_is_alpha = i + 2 < chars.len() && chars[i + 2].is_ascii_alphabetic();
                if !after_is_alpha && matches!(suf_lower.as_str(), "st" | "nd" | "rd" | "th") {
                    if let Ok(n) = int_str.parse::<u64>() {
                        if n <= 999 {
                            out.push_str(&ordinal_to_words(n));
                            i += 2;
                            continue;
                        }
                    }
                }
            }

            // 4. Plain integer (or temperature/percent suffix right after)
            if let Ok(n) = int_str.parse::<u64>() {
                if n <= 999_999 {
                    out.push_str(&number_to_words(n));
                } else {
                    for (idx, d) in int_str.bytes().enumerate() {
                        if idx > 0 {
                            out.push(' ');
                        }
                        out.push_str(&number_to_words(u64::from(d - b'0')));
                    }
                }
            } else {
                out.push_str(&int_str);
            }

            // Range hyphen between two numbers: `195-205` -> `... to ...`
            if i + 1 < chars.len() && matches!(chars[i], '-' | '–' | '—') && chars[i + 1].is_ascii_digit() {
                out.push_str(" to ");
                i += 1;
                continue;
            }

            i = consume_unit_suffix(&chars, i, &mut out);
            continue;
        }

        // Degree symbol not directly handled above
        if chars[i] == '°' {
            out.push_str(" degrees");
            i += 1;
            continue;
        }

        out.push(chars[i]);
        i += 1;
    }

    out
}

/// Consumes an integer with optional `,DDD` thousands separators (e.g. `1,234` -> `"1234"`).
fn consume_grouped_digits(chars: &[char], mut i: usize) -> (String, usize) {
    let mut digits = String::new();
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            digits.push(chars[i]);
            i += 1;
        } else if chars[i] == ','
            && !digits.is_empty()
            && i + 3 < chars.len()
            && chars[i + 1].is_ascii_digit()
            && chars[i + 2].is_ascii_digit()
            && chars[i + 3].is_ascii_digit()
            && !(i + 4 < chars.len() && chars[i + 4].is_ascii_digit())
        {
            i += 1;
        } else {
            break;
        }
    }
    (digits, i)
}

/// Consumes a currency amount (`$`, `€`, `£`) starting at the first digit after the symbol.
fn consume_currency(chars: &[char], start: usize, symbol: char, out: &mut String) -> usize {
    let (major_sg, major_pl, minor_sg, minor_pl) = match symbol {
        '€' => ("euro", "euros", "cent", "cents"),
        '£' => ("pound", "pounds", "penny", "pence"),
        _ => ("dollar", "dollars", "cent", "cents"),
    };
    let (int_str, mut i) = consume_grouped_digits(chars, start);
    let mut frac_str: Option<String> = None;
    if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
        let mut f = String::new();
        i += 1;
        while i < chars.len() && chars[i].is_ascii_digit() {
            f.push(chars[i]);
            i += 1;
        }
        frac_str = Some(f);
    }

    // Check for trailing magnitude word (`$2.5 billion`, `$4 million`, `$10 thousand`).
    let mut look = i;
    while look < chars.len() && chars[look] == ' ' {
        look += 1;
    }
    let word_start = look;
    while look < chars.len() && chars[look].is_ascii_alphabetic() {
        look += 1;
    }
    let trailing_word: String = chars[word_start..look].iter().collect();
    let is_magnitude = matches!(
        trailing_word.to_ascii_lowercase().as_str(),
        "thousand" | "million" | "billion" | "trillion"
    );

    let Ok(whole) = int_str.parse::<u64>() else {
        out.push_str(&int_str);
        out.push(' ');
        out.push_str(major_pl);
        return i;
    };

    if is_magnitude {
        out.push_str(&number_to_words(whole));
        if let Some(frac) = frac_str {
            out.push_str(" point");
            for b in frac.bytes() {
                out.push(' ');
                out.push_str(&number_to_words(u64::from(b - b'0')));
            }
        }
        out.push(' ');
        out.push_str(&trailing_word);
        out.push(' ');
        out.push_str(major_pl);
        return look;
    }

    match frac_str {
        Some(ref frac) if frac.len() == 2 => {
            let cents = frac.parse::<u64>().unwrap_or(0);
            if whole == 0 && cents > 0 {
                out.push_str(&number_to_words(cents));
                out.push(' ');
                out.push_str(if cents == 1 { minor_sg } else { minor_pl });
            } else {
                out.push_str(&number_to_words(whole));
                out.push(' ');
                out.push_str(if whole == 1 { major_sg } else { major_pl });
                if cents > 0 {
                    out.push_str(" and ");
                    out.push_str(&number_to_words(cents));
                    out.push(' ');
                    out.push_str(if cents == 1 { minor_sg } else { minor_pl });
                }
            }
        }
        Some(ref frac) => {
            out.push_str(&number_to_words(whole));
            out.push_str(" point");
            for b in frac.bytes() {
                out.push(' ');
                out.push_str(&number_to_words(u64::from(b - b'0')));
            }
            out.push(' ');
            out.push_str(major_pl);
        }
        None => {
            out.push_str(&number_to_words(whole));
            out.push(' ');
            out.push_str(if whole == 1 { major_sg } else { major_pl });
        }
    }
    i
}

fn consume_unit_suffix(chars: &[char], i: usize, out: &mut String) -> usize {
    // Allow optional single space before `°` (e.g. `72 °F`).
    let mut look = i;
    if look < chars.len() && chars[look] == ' ' && look + 1 < chars.len() && chars[look + 1] == '°' {
        look += 1;
    }
    if look < chars.len() && chars[look] == '°' {
        look += 1;
        let next = chars.get(look).copied();
        let after_is_alpha = chars.get(look + 1).is_some_and(|c| c.is_ascii_alphabetic());
        if !after_is_alpha && matches!(next, Some('F' | 'f')) {
            out.push_str(" degrees");
            return look + 1;
        }
        if !after_is_alpha && matches!(next, Some('C' | 'c')) {
            out.push_str(" degrees Celsius");
            return look + 1;
        }
        out.push_str(" degrees");
        return look;
    }
    if i < chars.len() && chars[i] == '%' {
        out.push_str(" percent");
        return i + 1;
    }
    // Spoken speed units: `15 mph`, `100 km/h`, `80 kph`.
    let unit_start = if i < chars.len() && chars[i] == ' ' {
        i + 1
    } else {
        i
    };
    let tail: String = chars[unit_start..]
        .iter()
        .take(5)
        .collect::<String>()
        .to_ascii_lowercase();
    for (abbr, spoken) in [
        ("km/h", " kilometers per hour"),
        ("mph", " miles per hour"),
        ("kph", " kilometers per hour"),
    ] {
        let len = abbr.len();
        let after = chars.get(unit_start + len).copied();
        let boundary = after.is_none_or(|c| !c.is_ascii_alphanumeric());
        if tail.starts_with(abbr) && boundary {
            out.push_str(spoken);
            return unit_start + len;
        }
    }
    i
}

fn number_to_words(n: u64) -> String {
    const ONES: &[&str] = &[
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
        "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen",
        "nineteen",
    ];
    const TENS: &[&str] = &[
        "", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
    ];
    match n {
        0..=19 => ONES[n as usize].to_owned(),
        20..=99 => {
            let t = TENS[(n / 10) as usize];
            let r = n % 10;
            if r == 0 {
                t.to_owned()
            } else {
                format!("{t} {}", ONES[r as usize])
            }
        }
        100..=999 => {
            let h = ONES[(n / 100) as usize];
            let r = n % 100;
            if r == 0 {
                format!("{h} hundred")
            } else {
                format!("{h} hundred {}", number_to_words(r))
            }
        }
        1000..=999_999 => {
            let th = number_to_words(n / 1000);
            let r = n % 1000;
            if r == 0 {
                format!("{th} thousand")
            } else {
                format!("{th} thousand {}", number_to_words(r))
            }
        }
        _ => n.to_string(),
    }
}

fn ordinal_to_words(n: u64) -> String {
    match n {
        1 => "first".to_owned(),
        2 => "second".to_owned(),
        3 => "third".to_owned(),
        5 => "fifth".to_owned(),
        8 => "eighth".to_owned(),
        9 => "ninth".to_owned(),
        12 => "twelfth".to_owned(),
        20..=99 if !n.is_multiple_of(10) => {
            let tens = number_to_words((n / 10) * 10);
            format!("{tens} {}", ordinal_to_words(n % 10))
        }
        _ => {
            let base = number_to_words(n);
            if let Some(stem) = base.strip_suffix('y') {
                format!("{stem}ieth")
            } else if let Some(stem) = base.strip_suffix('e') {
                format!("{stem}th")
            } else {
                format!("{base}th")
            }
        }
    }
}

/// Appends without letting a reallocation leave an unwiped copy behind.
pub(crate) fn append_zeroizing(buffer: &mut Zeroizing<Vec<f32>>, more: &[f32]) {
    if buffer.capacity() - buffer.len() < more.len() {
        let mut grown = Zeroizing::new(Vec::with_capacity(
            (buffer.len() + more.len()).max(buffer.capacity() * 2),
        ));
        grown.extend_from_slice(buffer);
        *buffer = grown;
    }
    buffer.extend_from_slice(more);
}

fn vocab_id(c: char) -> Option<i64> {
    KOKORO_VOCAB
        .binary_search_by_key(&c, |(ch, _)| *ch)
        .ok()
        .map(|i| KOKORO_VOCAB[i].1)
}

/// Token ids of a phoneme string, in chunks of at most `max` tokens, each cut after the last space
/// or punctuation that fits. Characters outside the vocabulary are dropped, as Kokoro does.
pub(crate) fn phoneme_chunks(phonemes: &str, max: usize) -> Vec<Vec<i64>> {
    let max = max.clamp(1, STYLE_ROWS - 1);
    let mut chunks = Vec::new();
    let mut current: Vec<(char, i64)> = Vec::new();
    for c in phonemes.chars() {
        let Some(id) = vocab_id(c) else { continue };
        if current.len() == max {
            let cut = current
                .iter()
                .rposition(|(ch, _)| ch.is_whitespace() || ".,;:!?".contains(*ch))
                .map_or(current.len(), |i| i + 1);
            let rest = current.split_off(cut);
            chunks.push(trimmed(&current));
            current = rest;
        }
        current.push((c, id));
    }
    chunks.push(trimmed(&current));
    chunks.retain(|chunk| !chunk.is_empty());
    chunks
}

fn trimmed(chunk: &[(char, i64)]) -> Vec<i64> {
    let start = chunk.iter().position(|(c, _)| !c.is_whitespace());
    let end = chunk.iter().rposition(|(c, _)| !c.is_whitespace());
    match (start, end) {
        (Some(start), Some(end)) => chunk[start..=end].iter().map(|(_, id)| *id).collect(),
        _ => Vec::new(),
    }
}

/// The style vector of `voice` (a name or a mix) for a chunk of `token_count` tokens.
pub(crate) fn mixed_style(
    voices: &BTreeMap<String, Vec<f32>>,
    voice: &str,
    token_count: usize,
) -> VoiceResult<Vec<f32>> {
    let mix = parse_voice_mix(voice)?;
    let row = token_count.min(STYLE_ROWS - 1);
    let mut style = vec![0.0_f32; STYLE_DIM];
    for (name, weight) in &mix.parts {
        let pack = voices
            .get(name)
            .ok_or_else(|| VoiceError::invalid("voice: unknown voice name"))?;
        let vector = &pack[row * STYLE_DIM..(row + 1) * STYLE_DIM];
        for (out, value) in style.iter_mut().zip(vector) {
            *out += weight * value;
        }
    }
    Ok(style)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vocabulary_is_sorted_and_maps_phonemes() {
        assert!(KOKORO_VOCAB.windows(2).all(|w| w[0].0 < w[1].0));
        assert_eq!(vocab_id('a'), Some(43));
        assert_eq!(vocab_id('.'), Some(4));
        assert_eq!(vocab_id(' '), Some(16));
        assert_eq!(vocab_id('Z'), None);
    }

    #[test]
    fn phonemes_are_chunked_at_word_boundaries_within_the_limit() {
        let ids = phoneme_chunks("hˈɛlO wˈɜɹld", KOKORO_MAX_TOKENS);
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].len(), "hˈɛlO wˈɜɹld".chars().count());
        // Unknown characters (digits, capitals not in the vocabulary) are dropped.
        assert_eq!(phoneme_chunks("12", 10), Vec::<Vec<i64>>::new());
        let long = "abc ".repeat(400);
        let chunks = phoneme_chunks(&long, 50);
        assert!(chunks.len() > 1);
        for chunk in &chunks {
            assert!(!chunk.is_empty() && chunk.len() <= 50, "{}", chunk.len());
            assert_ne!(*chunk.last().unwrap(), 16, "no trailing space");
        }
        // Never more than the voice pack has styles for, whatever is asked.
        assert!(phoneme_chunks(&"a".repeat(2000), 10_000)
            .iter()
            .all(|chunk| chunk.len() < STYLE_ROWS));
    }

    #[test]
    fn voice_mixes_average_the_styles_for_the_token_count() {
        let mut voices = BTreeMap::new();
        let ramp = |scale: f32| -> Vec<f32> {
            (0..STYLE_ROWS * STYLE_DIM)
                .map(|i| scale * (i / STYLE_DIM) as f32)
                .collect()
        };
        voices.insert("af_bella".to_owned(), ramp(1.0));
        voices.insert("af_sky".to_owned(), ramp(4.0));
        let style = mixed_style(&voices, "af_bella(2)+af_sky(1)", 10).expect("mix");
        assert_eq!(style.len(), STYLE_DIM);
        // (2 * 10 + 1 * 40) / 3 = 20
        assert!(style.iter().all(|v| (v - 20.0).abs() < 1e-4));
        assert!(mixed_style(&voices, "af_heart", 10).is_err());
        assert!(mixed_style(&voices, "af_bella(", 10).is_err());
        // A count past the pack uses its last row instead of reading out of bounds.
        assert!(mixed_style(&voices, "af_bella", 10_000).is_ok());
    }

    #[test]
    fn only_english_voices_are_offered_and_espeak_is_never_spawned() {
        assert!(is_english_voice("af_heart"));
        assert!(is_english_voice("bm_george"));
        assert!(!is_english_voice("jf_alpha"));
        assert!(!is_english_voice("zf_xiaobei"));
        // A word missing from the dictionaries goes to the fallback, which cannot start a program.
        let g2p = g2p();
        let phonemes = g2p.convert("Hello world").expect("g2p");
        assert!(!phonemes.is_empty());
        assert!(g2p.convert("Zxqvbnmwrtk").is_ok());
    }

    #[test]
    fn appending_keeps_the_samples() {
        let mut buffer = Zeroizing::new(Vec::with_capacity(1));
        append_zeroizing(&mut buffer, &[1.0, 2.0]);
        append_zeroizing(&mut buffer, &[3.0]);
        assert_eq!(buffer.as_slice(), &[1.0, 2.0, 3.0]);
    }

    #[test]
    fn normalize_for_speech_expands_times_temperatures_percentages_and_decimals() {
        assert_eq!(normalize_for_speech("It's 5:36 PM."), "It's five thirty six PM.");
        assert_eq!(normalize_for_speech("It's 5:05 AM."), "It's five oh five AM.");
        assert_eq!(normalize_for_speech("It's 5:00 PM."), "It's five PM.");
        assert_eq!(normalize_for_speech("At 5:00"), "At five o'clock");
        assert_eq!(
            normalize_for_speech("It is 72°F outside, low of -5°C."),
            "It is seventy two degrees outside, low of minus five degrees Celsius."
        );
        assert_eq!(
            normalize_for_speech("Use 195-205°F water at 30% volume."),
            "Use one hundred ninety five to two hundred five degrees water at thirty percent volume."
        );
        assert_eq!(
            normalize_for_speech("Today is December 9th, 98.6 degrees."),
            "Today is December ninth, ninety eight point six degrees."
        );
        assert_eq!(
            normalize_for_speech("$132"),
            "one hundred thirty two dollars"
        );
        assert_eq!(
            normalize_for_speech("$132.45"),
            "one hundred thirty two dollars and forty five cents"
        );
        assert_eq!(normalize_for_speech("$1"), "one dollar");
        assert_eq!(normalize_for_speech("$1.01"), "one dollar and one cent");
        assert_eq!(
            normalize_for_speech("$1,234.05"),
            "one thousand two hundred thirty four dollars and five cents"
        );
        assert_eq!(
            normalize_for_speech("$3.2 trillion"),
            "three point two trillion dollars"
        );
        assert_eq!(normalize_for_speech("-$5"), "minus five dollars");
        assert_eq!(normalize_for_speech("+2.4%"), "plus two point four percent");
        assert_eq!(
            normalize_for_speech("€50 and £19.99"),
            "fifty euros and nineteen pounds and ninety nine pence"
        );
        assert_eq!(
            normalize_for_speech("Winds at 15 mph or 24 km/h."),
            "Winds at fifteen miles per hour or twenty four kilometers per hour."
        );
    }

    #[test]
    fn g2p_overrides_pronounce_missing_us_cities_and_brands() {
        let g2p = g2p();
        assert_eq!(g2p.convert("Los Angeles").expect("g2p"), "lˈɔs ˈænʤəlɪs");
        assert_eq!(g2p.convert("San Jose").expect("g2p"), "sˈæn hˌOzˈA");
        assert_eq!(g2p.convert("Yosemite").expect("g2p"), "jOsˈɛmɪti");
        assert_eq!(g2p.convert("Des Moines").expect("g2p"), "dˈɛs mˈYnz");
        assert_eq!(g2p.convert("Nvidia").expect("g2p"), "ɛnvˈɪdiə");
        // Verify CMUdict OOV never clobbers voice-g2p's POS homograph disambiguation.
        let live_verb = g2p.convert("I live in Houston.").expect("g2p");
        let live_adj = g2p.convert("Live weather data.").expect("g2p");
        assert_ne!(live_verb, live_adj);
        // Possessives with straight or curly apostrophes stem cleanly instead of dropping.
        let straight = g2p
            .convert(&normalize_for_speech("Houston's weather"))
            .expect("g2p");
        let curly = g2p
            .convert(&normalize_for_speech("Houston\u{2019}s weather"))
            .expect("g2p");
        assert_eq!(straight, curly);
        assert!(straight.starts_with("hjˈust"), "unexpected IPA: {straight}");
    }
}
