//! Piper VITS fast CPU text-to-speech (`en_US-lessac-medium`, 22.05 kHz, pure Rust + ONNX Runtime).
//!
//! Uses the exact same pinned ONNX Runtime library (`onnxruntime.dll`), pure-Rust `voice-g2p`
//! (with `espeak-ng` disabled), and [`crate::kokoro::normalize_for_speech`] as Kokoro, while
//! running ~30-50x faster on CPU (~60-100 ms/sentence) and using 0 MB of GPU VRAM so the local
//! LLM stays pinned hot on the GPU.

use std::{collections::BTreeMap, path::Path};

use ort::{session::Session, value::TensorRef};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    kokoro::{build_session, g2p, normalize_for_speech},
    TextToSpeech, VoiceError, VoiceResult,
};

/// Default Piper voice id exposed by the sidecar when `<voice_dir>/tts_fast/` is installed.
pub const PIPER_DEFAULT_VOICE: &str = "piper_lessac";
/// Default filename of the Piper ONNX model inside `<voice_dir>/tts_fast/`.
pub const PIPER_MODEL_FILE: &str = "en_US-lessac-medium.onnx";
/// Default filename of the Piper JSON config inside `<voice_dir>/tts_fast/`.
pub const PIPER_CONFIG_FILE: &str = "en_US-lessac-medium.onnx.json";

const MAX_PIPER_OUTPUT_SAMPLES: usize = 4 * 1024 * 1024 - 64;

#[derive(Debug, Deserialize)]
struct PiperConfig {
    audio: PiperAudioConfig,
    inference: PiperInferenceConfig,
    phoneme_id_map: BTreeMap<String, Vec<i64>>,
}

#[derive(Debug, Deserialize)]
struct PiperAudioConfig {
    sample_rate: u32,
}

#[derive(Debug, Deserialize)]
struct PiperInferenceConfig {
    noise_scale: f32,
    length_scale: f32,
    noise_w: f32,
}

pub struct PiperEngine {
    session: Session,
    sample_rate: u32,
    noise_scale: f32,
    length_scale: f32,
    noise_w: f32,
    phoneme_id_map: BTreeMap<char, Vec<i64>>,
    bos_id: i64,
    eos_id: i64,
    pad_id: i64,
    g2p: voice_g2p::G2P,
}

impl PiperEngine {
    /// Loads `<voice_dir>/tts_fast/en_US-lessac-medium.onnx` + `.onnx.json`.
    /// Returns `Ok(None)` when the optional fast voice files are not installed.
    pub fn load_optional(voice_dir: &Path) -> VoiceResult<Option<Self>> {
        let dir = voice_dir.join("tts_fast");
        let model_path = dir.join(PIPER_MODEL_FILE);
        let cfg_path = dir.join(PIPER_CONFIG_FILE);
        if !model_path.is_file() || !cfg_path.is_file() {
            return Ok(None);
        }
        Self::load_from_paths(&model_path, &cfg_path).map(Some)
    }

    pub fn load_from_paths(model_path: &Path, cfg_path: &Path) -> VoiceResult<Self> {
        let raw_cfg = std::fs::read_to_string(cfg_path)?;
        let cfg: PiperConfig = serde_json::from_str(&raw_cfg)
            .map_err(|err| VoiceError::Invalid(format!("invalid Piper config JSON: {err}")))?;
        let mut phoneme_id_map = BTreeMap::new();
        for (sym, ids) in cfg.phoneme_id_map {
            let mut chars = sym.chars();
            if let (Some(c), None) = (chars.next(), chars.next()) {
                phoneme_id_map.insert(c, ids);
            }
        }
        let pad_id = phoneme_id_map
            .get(&'_')
            .and_then(|v| v.first().copied())
            .unwrap_or(0);
        let bos_id = phoneme_id_map
            .get(&'^')
            .and_then(|v| v.first().copied())
            .unwrap_or(1);
        let eos_id = phoneme_id_map
            .get(&'$')
            .and_then(|v| v.first().copied())
            .unwrap_or(2);
        let session = build_session(model_path)?;
        let g2p = g2p();
        Ok(Self {
            session,
            sample_rate: cfg.audio.sample_rate,
            noise_scale: cfg.inference.noise_scale,
            length_scale: cfg.inference.length_scale,
            noise_w: cfg.inference.noise_w,
            phoneme_id_map,
            bos_id,
            eos_id,
            pad_id,
            g2p,
        })
    }

    /// Maps `voice-g2p` (misaki) IPA output to Piper's `espeak` phoneme id sequence with BOS/EOS
    /// and inter-phoneme pad tokens (`0`).
    fn phonemes_to_ids(&self, phonemes: &str) -> Vec<i64> {
        let mut ids = Vec::with_capacity(phonemes.len() * 2 + 4);
        ids.push(self.bos_id);
        ids.push(self.pad_id);

        for c in phonemes.chars() {
            // Expand misaki single-char diphthong/affricate shorthands to standard IPA used by Piper.
            let expanded: &str = match c {
                'A' => "eɪ",
                'I' => "aɪ",
                'O' | 'Q' => "oʊ",
                'W' => "aʊ",
                'Y' => "ɔɪ",
                'T' => "ɾ",
                'ʤ' => "dʒ",
                'ʧ' => "tʃ",
                'g' => "ɡ",
                'ᵊ' => "ə",
                _ => "",
            };
            if !expanded.is_empty() {
                for ec in expanded.chars() {
                    if let Some(mapped) = self.phoneme_id_map.get(&ec) {
                        ids.extend_from_slice(mapped);
                        ids.push(self.pad_id);
                    }
                }
                continue;
            }
            if let Some(mapped) = self.phoneme_id_map.get(&c) {
                ids.extend_from_slice(mapped);
                ids.push(self.pad_id);
            }
        }

        ids.push(self.eos_id);
        ids
    }
}

impl TextToSpeech for PiperEngine {
    fn voices(&self) -> Vec<String> {
        vec![PIPER_DEFAULT_VOICE.to_owned()]
    }

    fn sample_rate_hz(&self) -> u32 {
        self.sample_rate
    }

    fn synthesize(
        &mut self,
        text: &str,
        _voice: &str,
        speed: f32,
    ) -> VoiceResult<Zeroizing<Vec<f32>>> {
        let speed = crate::catalog::validate_kokoro_speed(speed)?;
        let normalized = Zeroizing::new(normalize_for_speech(text));
        let phonemes = Zeroizing::new(
            self.g2p
                .convert(&normalized)
                .map_err(|_| VoiceError::invalid("the text cannot be spoken"))?,
        );
        let ids = self.phonemes_to_ids(&phonemes);
        if ids.len() <= 3 {
            return Err(VoiceError::invalid("the text has nothing to speak"));
        }
        let seq_len = i64::try_from(ids.len()).map_err(VoiceError::inference)?;
        let length_scale = self.length_scale / speed;
        let scales = [self.noise_scale, length_scale, self.noise_w];

        let outputs = self
            .session
            .run(ort::inputs![
                "input" => TensorRef::from_array_view(([1_i64, seq_len], ids.as_slice()))
                    .map_err(VoiceError::inference)?,
                "input_lengths" => TensorRef::from_array_view(([1_i64], [seq_len].as_slice()))
                    .map_err(VoiceError::inference)?,
                "scales" => TensorRef::from_array_view(([3_i64], scales.as_slice()))
                    .map_err(VoiceError::inference)?,
            ])
            .map_err(VoiceError::inference)?;
        let (_, samples) = outputs[0]
            .try_extract_tensor::<f32>()
            .map_err(VoiceError::inference)?;
        if samples.len() > MAX_PIPER_OUTPUT_SAMPLES {
            return Err(VoiceError::invalid("the text is too long to speak at once"));
        }
        let mut audio = Zeroizing::new(Vec::with_capacity(samples.len()));
        audio.extend_from_slice(samples);
        Ok(audio)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Instant;

    #[test]
    #[ignore = "requires %LOCALAPPDATA%\\centerpiece\\voice\\tts_fast and stt models"]
    fn piper_speed_and_parakeet_roundtrip_intelligibility() {
        let local_app = std::env::var("LOCALAPPDATA").expect("LOCALAPPDATA");
        let voice_dir = PathBuf::from(local_app).join("centerpiece").join("voice");
        let layout = crate::VoiceLayout::new(voice_dir.clone());
        crate::init_runtime(&layout.ort_dylib()).expect("init ort");

        let t0 = Instant::now();
        let mut piper = PiperEngine::load_optional(&voice_dir)
            .expect("load piper")
            .expect("tts_fast installed");
        println!("PiperEngine::load = {:.1} ms (sr={} Hz)", t0.elapsed().as_secs_f64() * 1000.0, piper.sample_rate_hz());

        let mut parakeet = crate::ParakeetEngine::load(&layout).expect("load parakeet");

        let cases = [
            "It's 6:40 PM.",
            "It's overcast in Houston with a high of 57°F and a low of 48°F.",
            "Playing Paint It Black by The Rolling Stones on Office Speaker.",
            "Added Buy milk to your tasks.",
            "Use water around 195°F for the best extraction.",
            "NVIDIA is trading at $132.45 today.",
            "It costs $132.",
            "The Rockets play next in Los Angeles.",
            "Flights to San Jose, San Diego, San Antonio, and Las Vegas.",
        ];
        for (i, text) in cases.iter().enumerate() {
            let t = Instant::now();
            let samples = piper.synthesize(text, PIPER_DEFAULT_VOICE, 1.0).expect("synth");
            let dt_ms = t.elapsed().as_secs_f64() * 1000.0;
            let audio_ms = samples.len() as f64 / (piper.sample_rate_hz() as f64 / 1000.0);

            // Resample 22050 -> 16000 (linear) for quick Parakeet intelligibility check
            let n16 = (samples.len() as f64 * 16000.0 / piper.sample_rate_hz() as f64) as usize;
            let mut pcm16 = Vec::with_capacity(n16);
            for j in 0..n16 {
                let pos = j as f64 * piper.sample_rate_hz() as f64 / 16000.0;
                let idx = pos as usize;
                let frac = (pos - idx as f64) as f32;
                let s0 = samples[idx];
                let s1 = samples[(idx + 1).min(samples.len() - 1)];
                pcm16.push(s0 + frac * (s1 - s0));
            }
            let heard = crate::SpeechToText::transcribe(&mut parakeet, &pcm16).expect("stt");
            println!(
                "PIPER[{i}] {dt_ms:5.1} ms | audio={audio_ms:5.0} ms | rtf={:.3}x | in={text:?} -> heard={heard:?}",
                dt_ms / audio_ms
            );
        }
    }
}
