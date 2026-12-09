//! Real-time adaptive speech endpointer (`ADR-069`, Issue #108b).
//!
//! Pure-Rust, zero-unsafe, zero-external-dep state machine that consumes streaming 16 kHz mono
//! PCM frames (`i16` or `f32`) and detects speech onset, trailing silence endpointing, maximum
//! utterance duration, and initial no-speech timeouts while adapting to steady background noise
//! (such as laptop fans or HVAC hum).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::buffer::{duration_ms_to_samples, TARGET_SAMPLE_RATE_HZ};
use crate::error::{AudioError, AudioResult};

/// Default recommended streaming frame size at 16 kHz (20 ms = 320 samples).
pub const DEFAULT_ENDPOINT_FRAME_SAMPLES: usize = 320;
/// Default minimum continuous speech duration before entering `Speaking` (180 ms).
pub const DEFAULT_ENDPOINT_MIN_SPEECH_MS: u64 = 180;
/// Default trailing silence duration after speech onset that ends the utterance (850 ms).
pub const DEFAULT_ENDPOINT_TRAILING_SILENCE_MS: u64 = 850;
/// Default maximum utterance duration before forced endpointing (55 s, matches 1.76 MiB cap).
pub const DEFAULT_ENDPOINT_MAX_UTTERANCE_MS: u64 = 55_000;
/// Default maximum initial silence before timing out without speech (8 s).
pub const DEFAULT_ENDPOINT_MAX_INITIAL_SILENCE_MS: u64 = 8_000;
/// Hard upper bound on `max_utterance_ms` (60 s).
pub const HARD_MAX_UTTERANCE_MS: u64 = 60_000;

/// Default minimum normalized RMS floor (`[0.0, 1.0]`) required to classify speech in a quiet room.
const DEFAULT_MIN_RMS_THRESHOLD: f64 = 0.015;
/// Default multiplier above the adaptive noise floor RMS for speech onset.
const DEFAULT_SPEECH_MULTIPLIER: f64 = 2.5;
/// Additive margin above the scaled noise floor to avoid false triggers near zero.
const NOISE_ENTER_MARGIN: f64 = 0.008;
/// Hysteresis multiplier used to keep `Speaking` active across quiet consonants.
const SPEAKING_EXIT_MULTIPLIER: f64 = 1.8;
/// Additive margin for the `Speaking` hold threshold.
const NOISE_EXIT_MARGIN: f64 = 0.004;
/// Maximum initial frame RMS treated as ambient noise rather than immediate speech at frame 0.
const INITIAL_NOISE_CEILING_RMS: f64 = 0.08;
/// Faster downward EMA factor when ambient noise drops.
const NOISE_ALPHA_DOWN: f64 = 0.15;
/// Gentle upward EMA factor when ambient noise rises slowly during non-speech.
const NOISE_ALPHA_UP: f64 = 0.05;

/// Why [`SpeechEndpointer`] ended an utterance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointReason {
    /// Trailing silence after speech onset reached `trailing_silence_ms`.
    Silence,
    /// Utterance duration reached `max_utterance_ms`.
    MaxDuration,
    /// Client explicitly stopped recording (`{"op": "stop"}`).
    ClientStop,
}

impl EndpointReason {
    /// Wire-protocol string emitted in `{"event": "endpoint", "reason": "..."}`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Silence => "silence",
            Self::MaxDuration => "max_duration",
            Self::ClientStop => "client_stop",
        }
    }
}

/// Deterministic state of [`SpeechEndpointer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointState {
    /// Waiting for at least `min_speech_ms` of sustained speech above the adaptive noise floor.
    WaitingForSpeech,
    /// Speech onset detected; tracking trailing silence and maximum utterance duration.
    Speaking,
    /// Utterance finished and ready for transcription.
    Endpointed { reason: EndpointReason },
    /// `max_initial_silence_ms` elapsed without sustained speech onset.
    NoSpeechTimeout,
}

/// Configuration for [`SpeechEndpointer`].
#[derive(Debug, Clone, PartialEq)]
pub struct EndpointerConfig {
    /// Expected PCM sample rate in Hz (must be `16_000`).
    pub sample_rate_hz: u32,
    /// Minimum sustained speech duration in milliseconds before entering `Speaking` (default `180`).
    pub min_speech_ms: u64,
    /// Trailing silence duration in milliseconds that endpoints `Speaking` (default `850`).
    pub trailing_silence_ms: u64,
    /// Maximum total audio duration in milliseconds before `MaxDuration` endpoint (default `55_000`).
    pub max_utterance_ms: u64,
    /// Maximum initial silence before `NoSpeechTimeout` (default `8_000`).
    pub max_initial_silence_ms: u64,
    /// Minimum normalized RMS threshold in `(0.0, 1.0]` for quiet rooms (default `0.015`).
    pub min_rms_threshold: f64,
    /// Multiplier over the adaptive noise-floor RMS required for speech onset (default `2.5`).
    pub speech_multiplier: f64,
}

impl Default for EndpointerConfig {
    fn default() -> Self {
        Self {
            sample_rate_hz: TARGET_SAMPLE_RATE_HZ,
            min_speech_ms: DEFAULT_ENDPOINT_MIN_SPEECH_MS,
            trailing_silence_ms: DEFAULT_ENDPOINT_TRAILING_SILENCE_MS,
            max_utterance_ms: DEFAULT_ENDPOINT_MAX_UTTERANCE_MS,
            max_initial_silence_ms: DEFAULT_ENDPOINT_MAX_INITIAL_SILENCE_MS,
            min_rms_threshold: DEFAULT_MIN_RMS_THRESHOLD,
            speech_multiplier: DEFAULT_SPEECH_MULTIPLIER,
        }
    }
}

impl EndpointerConfig {
    /// Validates all endpointer bounds.
    pub fn validate(&self) -> AudioResult<()> {
        if self.sample_rate_hz != TARGET_SAMPLE_RATE_HZ {
            return Err(AudioError::InvalidSampleRate {
                expected: TARGET_SAMPLE_RATE_HZ,
                got: self.sample_rate_hz,
            });
        }
        if self.max_utterance_ms == 0 || self.max_utterance_ms > HARD_MAX_UTTERANCE_MS {
            return Err(AudioError::InvalidConfig(format!(
                "max_utterance_ms must be within 1..={HARD_MAX_UTTERANCE_MS}, got {}",
                self.max_utterance_ms
            )));
        }
        if self.min_speech_ms == 0 || self.min_speech_ms > self.max_utterance_ms {
            return Err(AudioError::InvalidConfig(format!(
                "min_speech_ms must be within 1..={}, got {}",
                self.max_utterance_ms, self.min_speech_ms
            )));
        }
        if self.trailing_silence_ms == 0 || self.trailing_silence_ms > HARD_MAX_UTTERANCE_MS {
            return Err(AudioError::InvalidConfig(format!(
                "trailing_silence_ms must be within 1..={HARD_MAX_UTTERANCE_MS}, got {}",
                self.trailing_silence_ms
            )));
        }
        if self.max_initial_silence_ms == 0 || self.max_initial_silence_ms > HARD_MAX_UTTERANCE_MS {
            return Err(AudioError::InvalidConfig(format!(
                "max_initial_silence_ms must be within 1..={HARD_MAX_UTTERANCE_MS}, got {}",
                self.max_initial_silence_ms
            )));
        }
        if !self.min_rms_threshold.is_finite()
            || self.min_rms_threshold <= 0.0
            || self.min_rms_threshold > 1.0
        {
            return Err(AudioError::InvalidConfig(format!(
                "min_rms_threshold must be finite and in (0.0, 1.0], got {}",
                self.min_rms_threshold
            )));
        }
        if !self.speech_multiplier.is_finite()
            || self.speech_multiplier < 1.0
            || self.speech_multiplier > 20.0
        {
            return Err(AudioError::InvalidConfig(format!(
                "speech_multiplier must be finite and in [1.0, 20.0], got {}",
                self.speech_multiplier
            )));
        }
        Ok(())
    }
}

/// Streaming real-time speech endpointer with adaptive noise-floor tracking.
///
/// State transitions:
/// - `WaitingForSpeech` -> `Speaking` once continuous above-threshold frames reach `min_speech_ms`.
/// - `WaitingForSpeech` -> `NoSpeechTimeout` if `max_initial_silence_ms` elapses without onset.
/// - `Speaking` -> `Endpointed { reason: Silence }` after `trailing_silence_ms` of below-threshold audio.
/// - `Speaking` -> `Endpointed { reason: MaxDuration }` when total samples reach `max_utterance_ms`.
/// - Any non-terminal state -> `Endpointed { reason: ClientStop }` on [`Self::client_stop`].
#[derive(Debug, Clone)]
pub struct SpeechEndpointer {
    config: EndpointerConfig,
    state: EndpointState,
    min_speech_samples: usize,
    trailing_silence_samples_limit: usize,
    max_utterance_samples: usize,
    max_initial_silence_samples: usize,
    noise_floor_rms: Option<f64>,
    onset_speech_samples: usize,
    trailing_silence_samples: usize,
    total_samples: usize,
}

impl Default for SpeechEndpointer {
    fn default() -> Self {
        Self::new(EndpointerConfig::default()).expect("default EndpointerConfig is valid")
    }
}

impl SpeechEndpointer {
    /// Creates a new [`SpeechEndpointer`] after validating `config`.
    pub fn new(config: EndpointerConfig) -> AudioResult<Self> {
        config.validate()?;
        let min_speech_samples =
            duration_ms_to_samples(config.min_speech_ms, config.sample_rate_hz);
        let trailing_silence_samples_limit =
            duration_ms_to_samples(config.trailing_silence_ms, config.sample_rate_hz);
        let max_utterance_samples =
            duration_ms_to_samples(config.max_utterance_ms, config.sample_rate_hz);
        let max_initial_silence_samples =
            duration_ms_to_samples(config.max_initial_silence_ms, config.sample_rate_hz);
        Ok(Self {
            config,
            state: EndpointState::WaitingForSpeech,
            min_speech_samples,
            trailing_silence_samples_limit,
            max_utterance_samples,
            max_initial_silence_samples,
            noise_floor_rms: None,
            onset_speech_samples: 0,
            trailing_silence_samples: 0,
            total_samples: 0,
        })
    }

    /// Current state of the endpointer.
    #[must_use]
    pub const fn state(&self) -> EndpointState {
        self.state
    }

    /// Current configuration.
    #[must_use]
    pub const fn config(&self) -> &EndpointerConfig {
        &self.config
    }

    /// Current estimated ambient noise-floor RMS in `[0.0, 1.0]`.
    #[must_use]
    pub fn noise_floor_rms(&self) -> f64 {
        self.noise_floor_rms.unwrap_or(0.0)
    }

    /// Total number of samples observed since construction or the last [`Self::reset`].
    #[must_use]
    pub const fn total_samples(&self) -> usize {
        self.total_samples
    }

    /// Whether speech onset has been detected in the current utterance.
    #[must_use]
    pub const fn speech_detected(&self) -> bool {
        matches!(
            self.state,
            EndpointState::Speaking | EndpointState::Endpointed { .. }
        )
    }

    /// Resets all streaming state back to [`EndpointState::WaitingForSpeech`].
    pub fn reset(&mut self) {
        self.state = EndpointState::WaitingForSpeech;
        self.noise_floor_rms = None;
        self.onset_speech_samples = 0;
        self.trailing_silence_samples = 0;
        self.total_samples = 0;
    }

    /// Explicit client stop (`{"op": "stop"}`). Transitions any non-terminal state to
    /// `Endpointed { reason: EndpointReason::ClientStop }`.
    pub fn client_stop(&mut self) -> EndpointState {
        if matches!(
            self.state,
            EndpointState::WaitingForSpeech | EndpointState::Speaking
        ) {
            self.state = EndpointState::Endpointed {
                reason: EndpointReason::ClientStop,
            };
        }
        self.state
    }

    /// Feeds one 16 kHz mono signed 16-bit PCM frame (typically 320 samples = 20 ms).
    ///
    /// Handles empty, silent, and clipped (`i16::MIN` / `i16::MAX`) frames without panicking.
    pub fn push_i16(&mut self, frame: &[i16]) -> EndpointState {
        if frame.is_empty() || self.is_terminal() {
            return self.state;
        }
        let rms = compute_rms_i16(frame);
        self.advance(Some(rms), frame.len())
    }

    /// Feeds one 16 kHz mono normalized `f32` PCM frame (`[-1.0, 1.0]`).
    ///
    /// Non-finite samples (`NaN`, `±Infinity`) are isolated cleanly: the corrupted frame does not
    /// panic, does not poison the adaptive noise floor, and is treated as non-speech.
    pub fn push_f32(&mut self, frame: &[f32]) -> EndpointState {
        if frame.is_empty() || self.is_terminal() {
            return self.state;
        }
        let rms = compute_rms_f32(frame);
        self.advance(rms, frame.len())
    }

    const fn is_terminal(&self) -> bool {
        matches!(
            self.state,
            EndpointState::Endpointed { .. } | EndpointState::NoSpeechTimeout
        )
    }

    fn enter_threshold(&self, noise_floor: f64) -> f64 {
        (noise_floor * self.config.speech_multiplier + NOISE_ENTER_MARGIN)
            .max(self.config.min_rms_threshold)
    }

    fn exit_threshold(&self, noise_floor: f64) -> f64 {
        let ratio = (self.config.speech_multiplier * (SPEAKING_EXIT_MULTIPLIER / DEFAULT_SPEECH_MULTIPLIER))
            .max(1.2);
        (noise_floor * ratio + NOISE_EXIT_MARGIN).max(self.config.min_rms_threshold * 0.7)
    }

    fn update_noise_floor(&mut self, rms: f64, allow_upward: bool) {
        let floor = match self.noise_floor_rms {
            None => {
                // Seed from ambient noise when frame 0 is modest; if loud speech starts at frame 0,
                // keep the floor at the quiet baseline so immediate speech is still detected.
                if rms <= INITIAL_NOISE_CEILING_RMS {
                    rms
                } else {
                    self.config.min_rms_threshold
                }
            }
            Some(prev) => {
                if rms < prev {
                    prev * (1.0 - NOISE_ALPHA_DOWN) + rms * NOISE_ALPHA_DOWN
                } else if allow_upward {
                    prev * (1.0 - NOISE_ALPHA_UP) + rms * NOISE_ALPHA_UP
                } else {
                    prev
                }
            }
        };
        if floor.is_finite() {
            self.noise_floor_rms = Some(floor.clamp(0.0, 1.0));
        }
    }

    fn advance(&mut self, rms: Option<f64>, sample_count: usize) -> EndpointState {
        self.total_samples = self.total_samples.saturating_add(sample_count);

        // Initialize the adaptive noise floor on the very first finite frame.
        if self.noise_floor_rms.is_none() {
            if let Some(level) = rms {
                self.update_noise_floor(level, true);
            }
        }
        let current_floor = self.noise_floor_rms.unwrap_or(self.config.min_rms_threshold);

        match self.state {
            EndpointState::WaitingForSpeech => {
                let enter_thresh = self.enter_threshold(current_floor);
                let is_speech = rms.is_some_and(|level| level >= enter_thresh);

                if is_speech {
                    self.onset_speech_samples =
                        self.onset_speech_samples.saturating_add(sample_count);
                    if self.onset_speech_samples >= self.min_speech_samples {
                        self.state = EndpointState::Speaking;
                        self.trailing_silence_samples = 0;
                        if self.total_samples >= self.max_utterance_samples {
                            self.state = EndpointState::Endpointed {
                                reason: EndpointReason::MaxDuration,
                            };
                        }
                    }
                } else {
                    self.onset_speech_samples = 0;
                    if let Some(level) = rms {
                        self.update_noise_floor(level, true);
                    }
                    if self.total_samples >= self.max_initial_silence_samples
                        || self.total_samples >= self.max_utterance_samples
                    {
                        self.state = EndpointState::NoSpeechTimeout;
                    }
                }
            }
            EndpointState::Speaking => {
                if self.total_samples >= self.max_utterance_samples {
                    self.state = EndpointState::Endpointed {
                        reason: EndpointReason::MaxDuration,
                    };
                    return self.state;
                }

                let exit_thresh = self.exit_threshold(current_floor);
                let is_speech = rms.is_some_and(|level| level >= exit_thresh);

                if is_speech {
                    self.trailing_silence_samples = 0;
                } else {
                    if let Some(level) = rms {
                        self.update_noise_floor(level, false);
                    }
                    self.trailing_silence_samples =
                        self.trailing_silence_samples.saturating_add(sample_count);
                    if self.trailing_silence_samples >= self.trailing_silence_samples_limit {
                        self.state = EndpointState::Endpointed {
                            reason: EndpointReason::Silence,
                        };
                    }
                }
            }
            EndpointState::Endpointed { .. } | EndpointState::NoSpeechTimeout => {}
        }

        self.state
    }
}

fn compute_rms_i16(frame: &[i16]) -> f64 {
    let mut sum_sq = 0.0_f64;
    for &sample in frame {
        let normalized = f64::from(sample) / 32_768.0;
        sum_sq += normalized * normalized;
    }
    (sum_sq / (frame.len() as f64)).sqrt()
}

fn compute_rms_f32(frame: &[f32]) -> Option<f64> {
    let mut sum_sq = 0.0_f64;
    for &sample in frame {
        if !sample.is_finite() {
            return None;
        }
        let clamped = f64::from(sample).clamp(-1.0, 1.0);
        sum_sq += clamped * clamped;
    }
    Some((sum_sq / (frame.len() as f64)).sqrt())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone_i16(duration_ms: u64, amplitude: f64, freq_hz: f64) -> Vec<i16> {
        let samples = duration_ms_to_samples(duration_ms, TARGET_SAMPLE_RATE_HZ);
        (0..samples)
            .map(|i| {
                let t = (i as f64) / f64::from(TARGET_SAMPLE_RATE_HZ);
                let val = (2.0 * std::f64::consts::PI * freq_hz * t).sin() * amplitude;
                (val * 32_767.0).round().clamp(-32_768.0, 32_767.0) as i16
            })
            .collect()
    }

    fn silence_i16(duration_ms: u64) -> Vec<i16> {
        vec![0_i16; duration_ms_to_samples(duration_ms, TARGET_SAMPLE_RATE_HZ)]
    }

    fn feed_frames(ep: &mut SpeechEndpointer, pcm: &[i16]) -> Vec<EndpointState> {
        pcm.chunks(DEFAULT_ENDPOINT_FRAME_SAMPLES)
            .map(|chunk| ep.push_i16(chunk))
            .collect()
    }

    #[test]
    fn steady_background_noise_never_triggers_speech_onset() {
        let mut ep = SpeechEndpointer::default();
        // Steady 60 Hz fan/AC hum at amplitude 0.06 (RMS ~0.042, well above EnergyVad's 0.02).
        let hum = tone_i16(7_000, 0.06, 60.0);
        let states = feed_frames(&mut ep, &hum);
        assert!(
            states.iter().all(|&s| s == EndpointState::WaitingForSpeech),
            "steady fan hum must stay in WaitingForSpeech, got {states:?}"
        );
        assert!(!ep.speech_detected());
        assert!(ep.noise_floor_rms() > 0.035);

        // Once 8_000 ms of steady hum elapses with no speech, it times out cleanly.
        let more_hum = tone_i16(1_500, 0.06, 60.0);
        feed_frames(&mut ep, &more_hum);
        assert_eq!(ep.state(), EndpointState::NoSpeechTimeout);
    }

    #[test]
    fn speech_over_steady_fan_hum_endpoints_when_returning_to_hum() {
        let mut ep = SpeechEndpointer::default();
        // 500 ms fan hum (RMS ~0.035), 600 ms speech (RMS ~0.25), 900 ms fan hum.
        let hum_lead = tone_i16(500, 0.05, 60.0);
        let speech = tone_i16(600, 0.35, 440.0);
        let hum_tail = tone_i16(900, 0.05, 60.0);

        feed_frames(&mut ep, &hum_lead);
        assert_eq!(ep.state(), EndpointState::WaitingForSpeech);

        feed_frames(&mut ep, &speech);
        assert_eq!(ep.state(), EndpointState::Speaking);

        feed_frames(&mut ep, &hum_tail);
        assert_eq!(
            ep.state(),
            EndpointState::Endpointed {
                reason: EndpointReason::Silence
            }
        );
    }

    #[test]
    fn speech_followed_by_850ms_silence_triggers_silence_endpoint() {
        let mut ep = SpeechEndpointer::default();
        let speech = tone_i16(500, 0.3, 440.0);
        feed_frames(&mut ep, &speech);
        assert_eq!(ep.state(), EndpointState::Speaking);

        // 820 ms silence is not enough yet.
        feed_frames(&mut ep, &silence_i16(820));
        assert_eq!(ep.state(), EndpointState::Speaking);

        // Another 40 ms pushes trailing silence past 850 ms -> Endpointed(Silence).
        feed_frames(&mut ep, &silence_i16(40));
        assert_eq!(
            ep.state(),
            EndpointState::Endpointed {
                reason: EndpointReason::Silence
            }
        );
    }

    #[test]
    fn brief_100ms_cough_does_not_trigger_false_onset() {
        let mut ep = SpeechEndpointer::default();
        feed_frames(&mut ep, &silence_i16(200));
        // 100 ms loud click/cough (< default min_speech_ms = 180 ms).
        feed_frames(&mut ep, &tone_i16(100, 0.5, 800.0));
        assert_eq!(ep.state(), EndpointState::WaitingForSpeech);

        // Silence clears the onset accumulator; still waiting.
        feed_frames(&mut ep, &silence_i16(500));
        assert_eq!(ep.state(), EndpointState::WaitingForSpeech);
        assert!(!ep.speech_detected());

        // Subsequent real speech (>= 180 ms) still triggers cleanly.
        feed_frames(&mut ep, &tone_i16(300, 0.35, 440.0));
        assert_eq!(ep.state(), EndpointState::Speaking);
    }

    #[test]
    fn max_utterance_ms_triggers_max_duration_endpoint() {
        let mut ep = SpeechEndpointer::default();
        // 54.96 s of continuous speech stays Speaking.
        let frame = tone_i16(20, 0.3, 440.0);
        for _ in 0..2_748 {
            ep.push_i16(&frame);
        }
        assert_eq!(ep.state(), EndpointState::Speaking);

        // Pushing through 55.00 s triggers Endpointed(MaxDuration).
        ep.push_i16(&frame);
        ep.push_i16(&frame);
        assert_eq!(
            ep.state(),
            EndpointState::Endpointed {
                reason: EndpointReason::MaxDuration
            }
        );
    }

    #[test]
    fn max_initial_silence_ms_triggers_no_speech_timeout() {
        let mut ep = SpeechEndpointer::default();
        feed_frames(&mut ep, &silence_i16(7_960));
        assert_eq!(ep.state(), EndpointState::WaitingForSpeech);

        feed_frames(&mut ep, &silence_i16(40));
        assert_eq!(ep.state(), EndpointState::NoSpeechTimeout);
    }

    #[test]
    fn client_stop_and_reset_transitions() {
        let mut ep = SpeechEndpointer::default();
        feed_frames(&mut ep, &tone_i16(300, 0.3, 440.0));
        assert_eq!(ep.state(), EndpointState::Speaking);
        assert_eq!(
            ep.client_stop(),
            EndpointState::Endpointed {
                reason: EndpointReason::ClientStop
            }
        );
        // Further frames are no-ops once terminal.
        assert_eq!(
            ep.push_i16(&silence_i16(1_000)),
            EndpointState::Endpointed {
                reason: EndpointReason::ClientStop
            }
        );

        ep.reset();
        assert_eq!(ep.state(), EndpointState::WaitingForSpeech);
        assert_eq!(ep.total_samples(), 0);
    }

    #[test]
    fn handles_nan_silent_clipped_and_empty_frames_without_panicking() {
        let mut ep = SpeechEndpointer::default();
        // Empty frames.
        assert_eq!(ep.push_i16(&[]), EndpointState::WaitingForSpeech);
        assert_eq!(ep.push_f32(&[]), EndpointState::WaitingForSpeech);

        // NaN and +/-Inf frames do not panic or corrupt the noise floor.
        assert_eq!(
            ep.push_f32(&[f32::NAN; DEFAULT_ENDPOINT_FRAME_SAMPLES]),
            EndpointState::WaitingForSpeech
        );
        assert_eq!(
            ep.push_f32(&[f32::INFINITY; DEFAULT_ENDPOINT_FRAME_SAMPLES]),
            EndpointState::WaitingForSpeech
        );
        assert_eq!(
            ep.push_f32(&[f32::NEG_INFINITY; DEFAULT_ENDPOINT_FRAME_SAMPLES]),
            EndpointState::WaitingForSpeech
        );
        assert!(ep.noise_floor_rms().is_finite());

        // Clipped i16::MIN and i16::MAX frames do not overflow or panic.
        let clipped_min = [i16::MIN; DEFAULT_ENDPOINT_FRAME_SAMPLES];
        let clipped_max = [i16::MAX; DEFAULT_ENDPOINT_FRAME_SAMPLES];
        for _ in 0..5 {
            ep.push_i16(&clipped_min);
            ep.push_i16(&clipped_max);
        }
        assert_eq!(ep.state(), EndpointState::Speaking);
        assert!(ep.noise_floor_rms().is_finite());
    }

    #[test]
    fn config_validation_rejects_invalid_bounds() {
        assert!(EndpointerConfig::default().validate().is_ok());

        let bad_rate = EndpointerConfig {
            sample_rate_hz: 44_100,
            ..EndpointerConfig::default()
        };
        assert!(matches!(
            bad_rate.validate(),
            Err(AudioError::InvalidSampleRate { .. })
        ));

        let bad_max = EndpointerConfig {
            max_utterance_ms: HARD_MAX_UTTERANCE_MS + 1,
            ..EndpointerConfig::default()
        };
        assert!(matches!(
            bad_max.validate(),
            Err(AudioError::InvalidConfig(_))
        ));

        let bad_rms = EndpointerConfig {
            min_rms_threshold: f64::NAN,
            ..EndpointerConfig::default()
        };
        assert!(matches!(
            bad_rms.validate(),
            Err(AudioError::InvalidConfig(_))
        ));
    }
}
