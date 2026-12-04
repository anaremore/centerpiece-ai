use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::buffer::{samples_to_duration_ms, HARD_MAX_SEGMENT_MS, TARGET_SAMPLE_RATE_HZ};
use crate::error::{AudioError, AudioResult};

/// Default Silero VAD v5 frame size at 16 kHz (512 samples = 32 ms).
pub const DEFAULT_VAD_FRAME_SAMPLES: usize = 512;

/// Pluggable Voice Activity Detection (VAD) engine.
///
/// Designed so both the built-in deterministic [`EnergyVad`] and a future Silero VAD ONNX
/// (`ort`) runtime implement the exact same streaming frame interface.
pub trait VadEngine: Send {
    /// Classifies whether `frame` (16 kHz mono `f32` PCM) contains speech.
    fn is_speech(&mut self, frame: &[f32]) -> AudioResult<bool>;

    /// Resets any internal recurrent/streaming state (such as Silero LSTM hidden state).
    fn reset(&mut self) {}

    /// Preferred frame size in samples (defaults to 512 samples = 32 ms at 16 kHz).
    fn frame_samples(&self) -> usize {
        DEFAULT_VAD_FRAME_SAMPLES
    }
}

/// Lightweight deterministic RMS energy VAD for tests, CI, and CPU fallback.
#[derive(Debug, Clone, PartialEq)]
pub struct EnergyVad {
    rms_threshold: f32,
    frame_samples: usize,
}

impl EnergyVad {
    /// Creates an `EnergyVad` with the given RMS amplitude threshold (`0.0..=1.0`).
    pub fn new(rms_threshold: f32) -> AudioResult<Self> {
        Self::with_frame_samples(rms_threshold, DEFAULT_VAD_FRAME_SAMPLES)
    }

    /// Creates an `EnergyVad` with explicit RMS threshold and frame size.
    pub fn with_frame_samples(rms_threshold: f32, frame_samples: usize) -> AudioResult<Self> {
        if !rms_threshold.is_finite() || rms_threshold <= 0.0 || rms_threshold > 1.0 {
            return Err(AudioError::InvalidConfig(format!(
                "rms_threshold must be finite and in (0.0, 1.0], got {rms_threshold}"
            )));
        }
        if frame_samples == 0 {
            return Err(AudioError::InvalidConfig(
                "frame_samples must be > 0".to_owned(),
            ));
        }
        Ok(Self {
            rms_threshold,
            frame_samples,
        })
    }

    #[must_use]
    pub const fn rms_threshold(&self) -> f32 {
        self.rms_threshold
    }
}

impl Default for EnergyVad {
    fn default() -> Self {
        Self {
            rms_threshold: 0.02,
            frame_samples: DEFAULT_VAD_FRAME_SAMPLES,
        }
    }
}

impl VadEngine for EnergyVad {
    fn is_speech(&mut self, frame: &[f32]) -> AudioResult<bool> {
        if frame.is_empty() {
            return Ok(false);
        }
        let mut energy_sum = 0.0_f64;
        for &sample in frame {
            if !sample.is_finite() {
                return Err(AudioError::VadError(
                    "non-finite PCM sample passed to EnergyVad".to_owned(),
                ));
            }
            let s = f64::from(sample);
            energy_sum += s * s;
        }
        let rms = (energy_sum / (frame.len() as f64)).sqrt() as f32;
        Ok(rms >= self.rms_threshold)
    }

    fn frame_samples(&self) -> usize {
        self.frame_samples
    }
}

/// Configuration for a Silero VAD CPU ONNX (`ort`) adapter.
///
/// Weights are supplied locally by the user/operator and are never downloaded automatically.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SileroVadConfig {
    pub model_path: PathBuf,
    pub sample_rate_hz: u32,
    pub frame_samples: usize,
    pub speech_threshold: f32,
    pub intra_op_threads: usize,
}

impl SileroVadConfig {
    /// Validates the ONNX VAD configuration before loading a model.
    pub fn validate(&self) -> AudioResult<()> {
        if self.sample_rate_hz != TARGET_SAMPLE_RATE_HZ {
            return Err(AudioError::InvalidSampleRate {
                expected: TARGET_SAMPLE_RATE_HZ,
                got: self.sample_rate_hz,
            });
        }
        if self.frame_samples == 0 {
            return Err(AudioError::InvalidConfig(
                "Silero VAD frame_samples must be > 0".to_owned(),
            ));
        }
        if !self.speech_threshold.is_finite()
            || self.speech_threshold <= 0.0
            || self.speech_threshold >= 1.0
        {
            return Err(AudioError::InvalidConfig(format!(
                "Silero VAD speech_threshold must be in (0.0, 1.0), got {}",
                self.speech_threshold
            )));
        }
        if self.intra_op_threads == 0 {
            return Err(AudioError::InvalidConfig(
                "Silero VAD intra_op_threads must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Result produced by an [`AsrEngine`] for a single `<= 10s` speech segment.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct TranscriptResult {
    pub text: String,
    pub language: Option<String>,
    pub confidence: Option<f32>,
    pub duration_ms: u64,
}

impl fmt::Debug for TranscriptResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TranscriptResult")
            .field("text", &"[REDACTED]")
            .field("language", &self.language)
            .field("confidence", &self.confidence)
            .field("duration_ms", &self.duration_ms)
            .finish()
    }
}

/// Pluggable Automatic Speech Recognition (ASR) engine.
///
/// Ready for Parakeet TDT / Nemotron CPU ONNX (`ort`) implementations as well as deterministic
/// fixture engines in tests.
pub trait AsrEngine: Send + Sync {
    /// Transcribes a single 16 kHz mono `f32` PCM segment (`<= 10s`).
    fn transcribe(&self, pcm_16k: &[f32]) -> AudioResult<TranscriptResult>;

    /// Human-readable model/engine identifier persisted in capture metadata.
    fn model_name(&self) -> &str;
}

/// Configuration for a Parakeet TDT / Nemotron CPU ONNX (`ort`) ASR engine.
///
/// Model weights are provisioned locally and never downloaded by `core-audio`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParakeetAsrConfig {
    pub model_dir: PathBuf,
    pub model_name: String,
    pub language: Option<String>,
    pub intra_op_threads: usize,
    pub max_segment_ms: u64,
}

impl ParakeetAsrConfig {
    /// Validates the ONNX ASR configuration against `ADR-006` constraints.
    pub fn validate(&self) -> AudioResult<()> {
        if self.model_name.trim().is_empty() {
            return Err(AudioError::InvalidConfig(
                "Parakeet ASR model_name must not be empty".to_owned(),
            ));
        }
        if self.intra_op_threads == 0 {
            return Err(AudioError::InvalidConfig(
                "Parakeet ASR intra_op_threads must be >= 1".to_owned(),
            ));
        }
        if self.max_segment_ms == 0 || self.max_segment_ms > HARD_MAX_SEGMENT_MS {
            return Err(AudioError::InvalidConfig(format!(
                "Parakeet ASR max_segment_ms must be within 1..={HARD_MAX_SEGMENT_MS}, got {}",
                self.max_segment_ms
            )));
        }
        Ok(())
    }
}

/// Deterministic fixture/mock [`AsrEngine`] for unit and integration tests.
///
/// Records every segment duration passed to [`AsrEngine::transcribe`] so tests can verify
/// segmentation invariants (such as the `ADR-006` `<= 10s` hard cut) deterministically.
pub struct FixtureAsrEngine {
    model_name: String,
    responses: Mutex<VecDeque<String>>,
    fallback: String,
    observed_durations_ms: Mutex<Vec<u64>>,
}

impl FixtureAsrEngine {
    /// Creates a fixture engine returning a sequence of canned transcripts in FIFO order.
    /// Once exhausted, returns `fallback`.
    #[must_use]
    pub fn from_sequence(
        responses: impl IntoIterator<Item = impl Into<String>>,
        fallback: impl Into<String>,
    ) -> Self {
        Self {
            model_name: "fixture-asr-v1".to_owned(),
            responses: Mutex::new(responses.into_iter().map(Into::into).collect()),
            fallback: fallback.into(),
            observed_durations_ms: Mutex::new(Vec::new()),
        }
    }

    /// Creates a fixture engine that always returns the same transcript string.
    #[must_use]
    pub fn fixed(text: impl Into<String>) -> Self {
        Self::from_sequence(std::iter::empty::<String>(), text)
    }

    /// Returns the durations (in milliseconds) of all segments transcribed so far.
    #[must_use]
    pub fn observed_durations_ms(&self) -> Vec<u64> {
        self.observed_durations_ms
            .lock()
            .expect("fixture mutex poisoned")
            .clone()
    }

    /// Returns the total number of `transcribe` invocations.
    #[must_use]
    pub fn call_count(&self) -> usize {
        self.observed_durations_ms
            .lock()
            .expect("fixture mutex poisoned")
            .len()
    }
}

impl AsrEngine for FixtureAsrEngine {
    fn transcribe(&self, pcm_16k: &[f32]) -> AudioResult<TranscriptResult> {
        let duration_ms = samples_to_duration_ms(pcm_16k.len(), TARGET_SAMPLE_RATE_HZ);
        self.observed_durations_ms
            .lock()
            .map_err(|_| AudioError::AsrError("fixture mutex poisoned".to_owned()))?
            .push(duration_ms);

        let text = self
            .responses
            .lock()
            .map_err(|_| AudioError::AsrError("fixture mutex poisoned".to_owned()))?
            .pop_front()
            .unwrap_or_else(|| self.fallback.clone());

        Ok(TranscriptResult {
            text,
            language: Some("en".to_owned()),
            confidence: Some(0.95),
            duration_ms,
        })
    }

    fn model_name(&self) -> &str {
        &self.model_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn energy_vad_classifies_silence_vs_speech_and_rejects_nan() {
        let mut vad = EnergyVad::new(0.05).expect("valid threshold");
        let silence = vec![0.0_f32; 512];
        assert!(!vad.is_speech(&silence).expect("silence ok"));

        let speech = vec![0.2_f32; 512];
        assert!(vad.is_speech(&speech).expect("speech ok"));

        let bad = vec![f32::NAN; 16];
        assert!(matches!(vad.is_speech(&bad), Err(AudioError::VadError(_))));
    }

    #[test]
    fn onnx_configs_validate_adr006_invariants() {
        let valid_vad = SileroVadConfig {
            model_path: PathBuf::from("silero_vad.onnx"),
            sample_rate_hz: TARGET_SAMPLE_RATE_HZ,
            frame_samples: DEFAULT_VAD_FRAME_SAMPLES,
            speech_threshold: 0.5,
            intra_op_threads: 1,
        };
        assert!(valid_vad.validate().is_ok());

        let bad_rate = SileroVadConfig {
            sample_rate_hz: 44_100,
            ..valid_vad
        };
        assert!(matches!(
            bad_rate.validate(),
            Err(AudioError::InvalidSampleRate {
                expected: 16_000,
                got: 44_100
            })
        ));

        let bad_asr = ParakeetAsrConfig {
            model_dir: PathBuf::from("models/parakeet"),
            model_name: "parakeet-tdt".to_owned(),
            language: Some("en".to_owned()),
            intra_op_threads: 2,
            max_segment_ms: HARD_MAX_SEGMENT_MS + 1,
        };
        assert!(matches!(bad_asr.validate(), Err(AudioError::InvalidConfig(_))));
    }
}
