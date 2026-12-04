use chrono::{DateTime, Duration, Utc};
use tracing::warn;

use crate::buffer::{
    duration_ms_to_samples, samples_to_duration_ms, EphemeralPcmBuffer, HARD_MAX_SEGMENT_MS,
    TARGET_SAMPLE_RATE_HZ,
};
use crate::error::{AudioError, AudioResult};
use crate::traits::{VadEngine, DEFAULT_VAD_FRAME_SAMPLES};

/// Reason a speech segment was closed by [`PauseCutSegmenter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentCutReason {
    /// Trailing silence (or stream timestamp gap) exceeded `silence_pause_ms`.
    SilencePause,
    /// Segment reached the `ADR-006` `max_segment_ms` (`<= 10_000 ms`) hard cap.
    MaxDurationCap,
    /// Caller explicitly flushed the stream.
    StreamFlush,
}

/// Configuration for [`PauseCutSegmenter`] enforcing `ADR-006` `<= 10s` hard cuts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmenterConfig {
    /// Expected PCM sample rate in Hz (must be `16_000`).
    pub sample_rate_hz: u32,
    /// Maximum segment duration in milliseconds (default `10_000`, hard-capped at `10_000`).
    pub max_segment_ms: u64,
    /// Trailing silence duration in milliseconds that closes an active speech segment (default `600`).
    pub silence_pause_ms: u64,
    /// Minimum cumulative speech duration in milliseconds; shorter bursts are dropped (default `300`).
    pub min_speech_ms: u64,
    /// Frame length fed to the [`VadEngine`] (default `512` samples = 32 ms at 16 kHz).
    pub frame_samples: usize,
}

impl Default for SegmenterConfig {
    fn default() -> Self {
        Self {
            sample_rate_hz: TARGET_SAMPLE_RATE_HZ,
            max_segment_ms: HARD_MAX_SEGMENT_MS,
            silence_pause_ms: 600,
            min_speech_ms: 300,
            frame_samples: DEFAULT_VAD_FRAME_SAMPLES,
        }
    }
}

impl SegmenterConfig {
    /// Validates all `ADR-006` bounds.
    pub fn validate(&self) -> AudioResult<()> {
        if self.sample_rate_hz != TARGET_SAMPLE_RATE_HZ {
            return Err(AudioError::InvalidSampleRate {
                expected: TARGET_SAMPLE_RATE_HZ,
                got: self.sample_rate_hz,
            });
        }
        if self.max_segment_ms == 0 || self.max_segment_ms > HARD_MAX_SEGMENT_MS {
            return Err(AudioError::InvalidConfig(format!(
                "max_segment_ms must be within 1..={HARD_MAX_SEGMENT_MS}, got {}",
                self.max_segment_ms
            )));
        }
        if self.min_speech_ms == 0 || self.min_speech_ms > self.max_segment_ms {
            return Err(AudioError::InvalidConfig(format!(
                "min_speech_ms must be within 1..={}, got {}",
                self.max_segment_ms, self.min_speech_ms
            )));
        }
        if self.silence_pause_ms == 0 || self.silence_pause_ms > 60_000 {
            return Err(AudioError::InvalidConfig(format!(
                "silence_pause_ms must be within 1..=60000, got {}",
                self.silence_pause_ms
            )));
        }
        let max_samples = duration_ms_to_samples(self.max_segment_ms, self.sample_rate_hz);
        if self.frame_samples == 0 || self.frame_samples > max_samples {
            return Err(AudioError::InvalidConfig(format!(
                "frame_samples must be within 1..={max_samples}, got {}",
                self.frame_samples
            )));
        }
        Ok(())
    }
}

/// An emitted speech segment backed by an ephemeral RAM-only [`EphemeralPcmBuffer`].
#[derive(Debug)]
pub struct AudioSegment {
    pub buffer: EphemeralPcmBuffer,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub speech_ms: u64,
    pub cut_reason: SegmentCutReason,
}

impl AudioSegment {
    /// Total duration of the segment buffer in milliseconds (guaranteed `<= 10_000 ms`).
    #[must_use]
    pub fn duration_ms(&self) -> u64 {
        self.buffer.duration_ms()
    }
}

struct ActiveSegmentState {
    buffer: EphemeralPcmBuffer,
    started_at: DateTime<Utc>,
    last_frame_end: DateTime<Utc>,
    speech_samples: usize,
    trailing_silence_samples: usize,
    /// Exempts a continuation tail immediately following a `MaxDurationCap` cut from
    /// `min_speech_ms` noise-gating so the final word of a >10s utterance is not dropped.
    exempt_from_min_speech: bool,
}

/// Streaming pause-cut segmenter that enforces `ADR-006`:
/// - Hard-cuts continuous speech at `<= max_segment_ms` (`<= 10_000 ms`).
/// - Closes active speech after `silence_pause_ms` of trailing silence or timestamp gap.
/// - Drops and zeroizes bursts with `< min_speech_ms` of detected speech (except immediate
///   continuation tails following a `MaxDurationCap` cut).
/// - Isolates per-frame VAD errors so already-completed segments in the same push are never lost.
pub struct PauseCutSegmenter<V: VadEngine> {
    config: SegmenterConfig,
    vad: V,
    active: Option<ActiveSegmentState>,
    residual: EphemeralPcmBuffer,
    residual_ended_at: Option<DateTime<Utc>>,
    max_segment_samples: usize,
    silence_pause_samples: usize,
    min_speech_samples: usize,
    continued_from_hard_cut: bool,
    dropped_short_bursts: u64,
    skipped_vad_errors: u64,
}

impl<V: VadEngine> PauseCutSegmenter<V> {
    /// Creates a new `PauseCutSegmenter` after validating `config`.
    pub fn new(config: SegmenterConfig, vad: V) -> AudioResult<Self> {
        config.validate()?;
        let max_segment_samples =
            duration_ms_to_samples(config.max_segment_ms, config.sample_rate_hz);
        let silence_pause_samples =
            duration_ms_to_samples(config.silence_pause_ms, config.sample_rate_hz);
        let min_speech_samples =
            duration_ms_to_samples(config.min_speech_ms, config.sample_rate_hz);
        let residual = EphemeralPcmBuffer::with_max_samples(config.frame_samples)?;

        Ok(Self {
            config,
            vad,
            active: None,
            residual,
            residual_ended_at: None,
            max_segment_samples,
            silence_pause_samples,
            min_speech_samples,
            continued_from_hard_cut: false,
            dropped_short_bursts: 0,
            skipped_vad_errors: 0,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &SegmenterConfig {
        &self.config
    }

    /// Count of sub-`min_speech_ms` clicks/coughs dropped by the noise gate.
    #[must_use]
    pub const fn dropped_short_bursts(&self) -> u64 {
        self.dropped_short_bursts
    }

    /// Count of corrupted/invalid frames skipped due to per-frame VAD errors.
    #[must_use]
    pub const fn skipped_vad_errors(&self) -> u64 {
        self.skipped_vad_errors
    }

    /// Returns the `(started_at, last_frame_end)` interval of the currently open speech segment,
    /// if any. Used by [`crate::AudioPipeline`] to avoid prematurely committing overlapping
    /// `TrustedUser` captures while an untrusted source is still mid-utterance.
    #[must_use]
    pub fn active_interval(&self) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        self.active
            .as_ref()
            .map(|state| (state.started_at, state.last_frame_end))
    }

    /// Feeds an arbitrary-length 16 kHz mono `f32` PCM slice starting at `started_at`.
    ///
    /// Slices PCM into `config.frame_samples` frames, retaining any sub-frame tail in an
    /// ephemeral zeroized residual buffer.
    pub fn push_pcm(
        &mut self,
        pcm_16k: &[f32],
        started_at: DateTime<Utc>,
    ) -> AudioResult<Vec<AudioSegment>> {
        let mut emitted = Vec::new();
        if pcm_16k.is_empty() {
            return Ok(emitted);
        }

        let silence_gap = Duration::milliseconds(self.config.silence_pause_ms as i64);

        // If the stream jumped forward across a long pause (e.g. sleep/mute), clear any stale
        // partial residual so pre-gap samples are not spliced into post-gap speech.
        if let Some(prev_end) = self.residual_ended_at {
            if started_at - prev_end >= silence_gap {
                self.residual.clear_and_zeroize();
                self.residual_ended_at = None;
            }
        }

        let frame_len = self.config.frame_samples;
        let mut offset = 0_usize;

        // If we had residual samples from a previous call, complete that frame first.
        if !self.residual.is_empty() {
            let needed = frame_len.saturating_sub(self.residual.len());
            if pcm_16k.len() < needed {
                self.residual.push_f32(pcm_16k)?;
                let added_ms = samples_to_duration_ms(pcm_16k.len(), self.config.sample_rate_hz);
                self.residual_ended_at = Some(started_at + Duration::milliseconds(added_ms as i64));
                return Ok(emitted);
            }
            let residual_len = self.residual.len();
            self.residual.push_f32(&pcm_16k[..needed])?;
            let frame_start = started_at
                - Duration::milliseconds(
                    samples_to_duration_ms(residual_len, self.config.sample_rate_hz) as i64,
                );
            let mut completed = EphemeralPcmBuffer::with_max_samples(frame_len)?;
            std::mem::swap(&mut self.residual, &mut completed);
            self.residual_ended_at = None;
            self.process_frame(completed.as_f32_slice(), frame_start, &mut emitted)?;
            drop(completed);
            offset = needed;
        }

        while offset + frame_len <= pcm_16k.len() {
            let frame = &pcm_16k[offset..offset + frame_len];
            let frame_ms = samples_to_duration_ms(offset, self.config.sample_rate_hz);
            let frame_ts = started_at + Duration::milliseconds(frame_ms as i64);
            self.process_frame(frame, frame_ts, &mut emitted)?;
            offset += frame_len;
        }

        if offset < pcm_16k.len() {
            let tail = &pcm_16k[offset..];
            self.residual.push_f32(tail)?;
            let total_ms = samples_to_duration_ms(pcm_16k.len(), self.config.sample_rate_hz);
            self.residual_ended_at = Some(started_at + Duration::milliseconds(total_ms as i64));
        }

        Ok(emitted)
    }

    /// Feeds a single frame (at `frame_started_at`) through VAD and the pause-cut state machine.
    pub fn push_frame(
        &mut self,
        frame: &[f32],
        frame_started_at: DateTime<Utc>,
    ) -> AudioResult<Vec<AudioSegment>> {
        let mut emitted = Vec::new();
        if !frame.is_empty() {
            self.process_frame(frame, frame_started_at, &mut emitted)?;
        }
        Ok(emitted)
    }

    /// Flushes any active segment (if it meets `min_speech_ms` or is exempt) and zeroizes all
    /// internal buffers.
    pub fn flush(&mut self) -> Option<AudioSegment> {
        self.residual.clear_and_zeroize();
        self.residual_ended_at = None;
        self.continued_from_hard_cut = false;
        self.vad.reset();
        let state = self.active.take()?;
        self.finalize_state(state, SegmentCutReason::StreamFlush)
    }

    fn process_frame(
        &mut self,
        frame: &[f32],
        frame_started_at: DateTime<Utc>,
        emitted: &mut Vec<AudioSegment>,
    ) -> AudioResult<()> {
        let frame_duration_ms = samples_to_duration_ms(frame.len(), self.config.sample_rate_hz);
        let frame_ended_at = frame_started_at + Duration::milliseconds(frame_duration_ms as i64);
        let silence_gap = Duration::milliseconds(self.config.silence_pause_ms as i64);

        // Close an open segment if the stream jumped ahead by >= silence_pause_ms (e.g. sleep/mute).
        if let Some(ref state) = self.active {
            if frame_started_at - state.last_frame_end >= silence_gap {
                let finished = self.active.take().expect("active checked above");
                self.continued_from_hard_cut = false;
                if let Some(seg) = self.finalize_state(finished, SegmentCutReason::SilencePause) {
                    emitted.push(seg);
                }
            }
        }

        // Isolate per-frame VAD errors so already-completed segments in `emitted` are never lost.
        let is_speech = match self.vad.is_speech(frame) {
            Ok(speech) => speech,
            Err(err) => {
                self.skipped_vad_errors += 1;
                warn!(
                    error = %err,
                    "skipping corrupted audio frame after VAD error"
                );
                return Ok(());
            }
        };

        // If an active segment cannot fit this frame without exceeding `max_segment_samples`,
        // hard-cut and emit the active segment BEFORE processing the new frame.
        if let Some(ref state) = self.active {
            if state.buffer.len() + frame.len() > self.max_segment_samples {
                let finished = self.active.take().expect("active checked above");
                if let Some(seg) = self.finalize_state(finished, SegmentCutReason::MaxDurationCap) {
                    emitted.push(seg);
                    self.continued_from_hard_cut = true;
                }
            }
        }

        match self.active.as_mut() {
            None => {
                if is_speech {
                    let mut buffer =
                        EphemeralPcmBuffer::with_max_samples(self.max_segment_samples)?;
                    buffer.push_f32(frame)?;
                    let exempt = self.continued_from_hard_cut;
                    self.continued_from_hard_cut = false;
                    self.active = Some(ActiveSegmentState {
                        buffer,
                        started_at: frame_started_at,
                        last_frame_end: frame_ended_at,
                        speech_samples: frame.len(),
                        trailing_silence_samples: 0,
                        exempt_from_min_speech: exempt,
                    });
                } else {
                    self.continued_from_hard_cut = false;
                }
            }
            Some(state) => {
                if is_speech {
                    state.buffer.push_f32(frame)?;
                    state.last_frame_end = frame_ended_at;
                    state.speech_samples += frame.len();
                    state.trailing_silence_samples = 0;
                } else {
                    state.trailing_silence_samples += frame.len();
                    if state.trailing_silence_samples >= self.silence_pause_samples {
                        let finished = self.active.take().expect("active checked above");
                        self.continued_from_hard_cut = false;
                        if let Some(seg) =
                            self.finalize_state(finished, SegmentCutReason::SilencePause)
                        {
                            emitted.push(seg);
                        }
                    } else {
                        // Retain short intra-utterance silence to preserve word boundaries.
                        state.buffer.push_f32(frame)?;
                        state.last_frame_end = frame_ended_at;
                    }
                }
            }
        }

        // If the segment just hit the exact `max_segment_samples` boundary, emit immediately.
        if let Some(ref state) = self.active {
            if state.buffer.len() >= self.max_segment_samples {
                let finished = self.active.take().expect("active checked above");
                if let Some(seg) = self.finalize_state(finished, SegmentCutReason::MaxDurationCap) {
                    emitted.push(seg);
                    self.continued_from_hard_cut = true;
                }
            }
        }

        Ok(())
    }

    fn finalize_state(
        &mut self,
        state: ActiveSegmentState,
        cut_reason: SegmentCutReason,
    ) -> Option<AudioSegment> {
        if !state.exempt_from_min_speech && state.speech_samples < self.min_speech_samples {
            self.dropped_short_bursts += 1;
            // Dropping `state.buffer` triggers `ZeroizeOnDrop`.
            drop(state.buffer);
            return None;
        }

        let speech_ms = samples_to_duration_ms(state.speech_samples, self.config.sample_rate_hz);
        Some(AudioSegment {
            buffer: state.buffer,
            started_at: state.started_at,
            ended_at: state.last_frame_end,
            speech_ms,
            cut_reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::EnergyVad;

    fn synth_tone(duration_ms: u64, amplitude: f32) -> Vec<f32> {
        let samples = duration_ms_to_samples(duration_ms, TARGET_SAMPLE_RATE_HZ);
        (0..samples)
            .map(|i| {
                let t = (i as f32) / (TARGET_SAMPLE_RATE_HZ as f32);
                (2.0 * std::f32::consts::PI * 440.0 * t).sin() * amplitude
            })
            .collect()
    }

    fn synth_silence(duration_ms: u64) -> Vec<f32> {
        vec![0.0_f32; duration_ms_to_samples(duration_ms, TARGET_SAMPLE_RATE_HZ)]
    }

    #[test]
    fn continuous_25s_speech_is_hard_cut_into_le_10s_segments() {
        let vad = EnergyVad::default();
        let mut seg = PauseCutSegmenter::new(SegmenterConfig::default(), vad).expect("valid");
        let t0 = DateTime::from_timestamp(1_700_000_000, 0).expect("ts");

        let pcm = synth_tone(25_000, 0.35);
        let mut segments = seg.push_pcm(&pcm, t0).expect("push ok");
        if let Some(tail) = seg.flush() {
            segments.push(tail);
        }

        assert_eq!(
            segments.len(),
            3,
            "25s continuous speech must produce 3 segments"
        );
        assert_eq!(segments[0].cut_reason, SegmentCutReason::MaxDurationCap);
        assert_eq!(segments[1].cut_reason, SegmentCutReason::MaxDurationCap);
        assert_eq!(segments[2].cut_reason, SegmentCutReason::StreamFlush);

        let mut total_ms = 0_u64;
        for (i, s) in segments.iter().enumerate() {
            assert!(
                s.duration_ms() <= HARD_MAX_SEGMENT_MS,
                "segment {i} exceeded 10s hard cap: {} ms",
                s.duration_ms()
            );
            assert!(s.duration_ms() > 0);
            total_ms += s.duration_ms();
        }
        assert!(total_ms >= 24_900, "unexpected sample loss: {total_ms} ms");
    }

    #[test]
    fn drops_100ms_noise_burst_and_splits_two_utterances_across_silence_pause() {
        let vad = EnergyVad::default();
        let mut seg = PauseCutSegmenter::new(SegmenterConfig::default(), vad).expect("valid");
        let t0 = DateTime::from_timestamp(1_700_000_000, 0).expect("ts");

        // 100ms click/cough + 700ms silence + 1000ms speech + 700ms silence + 900ms speech + 700ms silence
        let mut pcm = Vec::new();
        pcm.extend(synth_tone(100, 0.4));
        pcm.extend(synth_silence(700));
        pcm.extend(synth_tone(1_000, 0.4));
        pcm.extend(synth_silence(700));
        pcm.extend(synth_tone(900, 0.4));
        pcm.extend(synth_silence(700));

        let segments = seg.push_pcm(&pcm, t0).expect("push ok");
        assert_eq!(seg.dropped_short_bursts(), 1, "100ms burst must be dropped");
        assert_eq!(segments.len(), 2, "two speech bursts must emit 2 segments");
        assert_eq!(segments[0].cut_reason, SegmentCutReason::SilencePause);
        assert_eq!(segments[1].cut_reason, SegmentCutReason::SilencePause);
        assert!(segments[0].speech_ms >= 900);
        assert!(segments[1].speech_ms >= 800);
    }

    #[test]
    fn preserves_short_tail_after_10s_hard_cut() {
        let vad = EnergyVad::default();
        let mut seg = PauseCutSegmenter::new(SegmenterConfig::default(), vad).expect("valid");
        let t0 = DateTime::from_timestamp(1_700_000_000, 0).expect("ts");

        // 10.2s continuous speech + 700ms silence -> ~9.984s hard cut + ~216ms tail (<300ms).
        // The tail immediately follows a MaxDurationCap cut, so it MUST NOT be dropped.
        let mut pcm = synth_tone(10_200, 0.35);
        pcm.extend(synth_silence(700));

        let segments = seg.push_pcm(&pcm, t0).expect("push ok");
        assert_eq!(
            segments.len(),
            2,
            "10.2s speech must emit the 10s segment AND its short continuation tail"
        );
        assert_eq!(segments[0].cut_reason, SegmentCutReason::MaxDurationCap);
        assert_eq!(segments[1].cut_reason, SegmentCutReason::SilencePause);
        assert!(segments[1].speech_ms < 300);
        assert_eq!(seg.dropped_short_bursts(), 0);
    }

    #[test]
    fn flushes_open_segment_across_3_hour_stream_gap() {
        let vad = EnergyVad::default();
        let mut seg = PauseCutSegmenter::new(SegmenterConfig::default(), vad).expect("valid");
        let t0 = DateTime::from_timestamp(1_700_000_000, 0).expect("ts");

        // Utterance 1 stays open (no trailing silence yet).
        let first = seg.push_pcm(&synth_tone(1_000, 0.35), t0).expect("push 1");
        assert!(first.is_empty());

        // Laptop sleeps 3 hours, then Utterance 2 arrives with trailing silence.
        let t_later = t0 + Duration::hours(3);
        let mut second_pcm = synth_tone(1_000, 0.35);
        second_pcm.extend(synth_silence(700));

        let segments = seg.push_pcm(&second_pcm, t_later).expect("push 2");
        assert_eq!(
            segments.len(),
            2,
            "3-hour gap must close utterance 1 before starting utterance 2"
        );
        assert_eq!(segments[0].started_at, t0);
        assert!(segments[0].ended_at < t0 + Duration::seconds(2));
        assert_eq!(segments[1].started_at, t_later);
    }

    #[test]
    fn isolates_corrupted_nan_frame_without_discarding_completed_segments() {
        let vad = EnergyVad::default();
        let mut seg = PauseCutSegmenter::new(SegmenterConfig::default(), vad).expect("valid");
        let t0 = DateTime::from_timestamp(1_700_000_000, 0).expect("ts");

        let mut pcm = synth_tone(1_000, 0.35);
        pcm.extend(synth_silence(700));
        // Append a corrupted NaN frame after the first utterance is already complete.
        pcm.extend(vec![f32::NAN; DEFAULT_VAD_FRAME_SAMPLES]);

        let segments = seg.push_pcm(&pcm, t0).expect("push must isolate VAD error");
        assert_eq!(segments.len(), 1, "completed segment must not be discarded");
        assert_eq!(seg.skipped_vad_errors(), 1);
    }

    #[test]
    fn rejects_max_segment_above_10s() {
        let cfg = SegmenterConfig {
            max_segment_ms: 10_001,
            ..SegmenterConfig::default()
        };
        assert!(matches!(cfg.validate(), Err(AudioError::InvalidConfig(_))));
    }
}
