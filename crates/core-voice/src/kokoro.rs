//! Kokoro-82M v1.0 text-to-speech (INT8 ONNX, CPU).
//!
//! Text → phonemes with the pure-Rust `voice-g2p` (a port of misaki's English G2P, dictionaries
//! embedded; its `espeak-ng` fallback is switched off, so nothing is ever spawned) → token ids
//! ([`crate::kokoro_vocab`]) in chunks of at most [`KOKORO_MAX_TOKENS`] → one model run per chunk with
//! the style vector of the (mixed) voice for that token count → 24 kHz mono samples in RAM.

use std::{collections::BTreeMap, path::Path};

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

/// The G2P with its `espeak-ng` fallback disabled: a path with a NUL byte can never be spawned, so
/// an unknown word is skipped instead of running a program found on `PATH`.
fn g2p() -> voice_g2p::G2P {
    voice_g2p::G2P::with_config(voice_g2p::G2PConfig {
        espeak_path: "\0".to_owned(),
    })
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
        let phonemes = Zeroizing::new(
            self.g2p
                .convert(text)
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
}
