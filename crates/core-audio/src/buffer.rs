use std::fmt;
use std::sync::atomic::{compiler_fence, Ordering};

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{AudioError, AudioResult};

/// Canonical sample rate for Silero VAD and Parakeet TDT / Nemotron CPU ONNX pipelines.
pub const TARGET_SAMPLE_RATE_HZ: u32 = 16_000;

/// Hard maximum segment duration per `ADR-006` (10 seconds).
pub const HARD_MAX_SEGMENT_MS: u64 = 10_000;

/// Hard maximum sample count for a single 16 kHz mono segment (`16_000 * 10 = 160_000`).
pub const HARD_MAX_SEGMENT_SAMPLES: usize =
    (TARGET_SAMPLE_RATE_HZ as usize) * (HARD_MAX_SEGMENT_MS as usize) / 1_000;

/// Hard maximum RAM byte budget for a single `f32` PCM segment (`640_000` bytes).
pub const HARD_MAX_BUFFER_BYTES: usize = HARD_MAX_SEGMENT_SAMPLES * std::mem::size_of::<f32>();

/// Ephemeral RAM-only 16 kHz mono PCM buffer (`f32` normalized to `[-1.0, 1.0]`).
///
/// Invariants:
/// - Never writes raw audio to disk (no filesystem APIs).
/// - Enforces a hard upper bound of `<= 10_000 ms` (`HARD_MAX_SEGMENT_SAMPLES` / `HARD_MAX_BUFFER_BYTES`).
/// - Zeroizes sample memory on drop (`ZeroizeOnDrop`) and redacts sample contents from `Debug`.
pub struct EphemeralPcmBuffer {
    samples: Vec<f32>,
    sample_rate_hz: u32,
    max_samples: usize,
}

impl EphemeralPcmBuffer {
    /// Creates an empty 16 kHz mono buffer capped at `HARD_MAX_SEGMENT_MS` (10 seconds).
    #[must_use]
    pub fn new() -> Self {
        Self {
            samples: Vec::new(),
            sample_rate_hz: TARGET_SAMPLE_RATE_HZ,
            max_samples: HARD_MAX_SEGMENT_SAMPLES,
        }
    }

    /// Creates an empty 16 kHz mono buffer capped at `max_duration_ms` (must be in `1..=10_000`).
    pub fn with_max_duration_ms(max_duration_ms: u64) -> AudioResult<Self> {
        if max_duration_ms == 0 || max_duration_ms > HARD_MAX_SEGMENT_MS {
            return Err(AudioError::InvalidConfig(format!(
                "max_duration_ms must be within 1..={HARD_MAX_SEGMENT_MS}, got {max_duration_ms}"
            )));
        }
        let max_samples = duration_ms_to_samples(max_duration_ms, TARGET_SAMPLE_RATE_HZ);
        Self::with_max_samples(max_samples)
    }

    /// Creates an empty 16 kHz mono buffer capped at `max_samples` (must be in `1..=HARD_MAX_SEGMENT_SAMPLES`).
    pub fn with_max_samples(max_samples: usize) -> AudioResult<Self> {
        if max_samples == 0 || max_samples > HARD_MAX_SEGMENT_SAMPLES {
            return Err(AudioError::InvalidConfig(format!(
                "max_samples must be within 1..={HARD_MAX_SEGMENT_SAMPLES}, got {max_samples}"
            )));
        }
        Ok(Self {
            samples: Vec::new(),
            sample_rate_hz: TARGET_SAMPLE_RATE_HZ,
            max_samples,
        })
    }

    /// Creates a buffer pre-populated with 16 kHz mono `f32` samples.
    pub fn from_f32(samples: &[f32], max_duration_ms: u64) -> AudioResult<Self> {
        let mut buf = Self::with_max_duration_ms(max_duration_ms)?;
        buf.push_f32(samples)?;
        Ok(buf)
    }

    /// Creates a buffer pre-populated with 16 kHz mono `i16` PCM samples (normalized to `f32`).
    pub fn from_i16(samples: &[i16], max_duration_ms: u64) -> AudioResult<Self> {
        let mut buf = Self::with_max_duration_ms(max_duration_ms)?;
        buf.push_i16(samples)?;
        Ok(buf)
    }

    /// Appends `f32` PCM samples without exceeding the hard buffer cap.
    pub fn push_f32(&mut self, samples: &[f32]) -> AudioResult<()> {
        let attempted = self.samples.len().saturating_add(samples.len());
        if attempted > self.max_samples {
            return Err(AudioError::BufferCapacityExceeded {
                max_samples: self.max_samples,
                attempted,
            });
        }
        self.samples.extend_from_slice(samples);
        Ok(())
    }

    /// Appends `i16` PCM samples (converted to normalized `f32`) without exceeding the hard cap.
    pub fn push_i16(&mut self, samples: &[i16]) -> AudioResult<()> {
        let attempted = self.samples.len().saturating_add(samples.len());
        if attempted > self.max_samples {
            return Err(AudioError::BufferCapacityExceeded {
                max_samples: self.max_samples,
                attempted,
            });
        }
        self.samples.reserve(samples.len());
        for &sample in samples {
            self.samples.push(f32::from(sample) / 32_768.0);
        }
        Ok(())
    }

    #[must_use]
    pub fn as_f32_slice(&self) -> &[f32] {
        &self.samples
    }

    #[must_use]
    pub const fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    #[must_use]
    pub const fn max_samples(&self) -> usize {
        self.max_samples
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    #[must_use]
    pub fn remaining_capacity(&self) -> usize {
        self.max_samples.saturating_sub(self.samples.len())
    }

    #[must_use]
    pub fn is_full(&self) -> bool {
        self.samples.len() >= self.max_samples
    }

    /// Current occupied sample memory in bytes.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.samples.len() * std::mem::size_of::<f32>()
    }

    /// Maximum allowed sample memory in bytes for this buffer.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_samples * std::mem::size_of::<f32>()
    }

    /// Duration of currently buffered audio in milliseconds (rounded down).
    #[must_use]
    pub fn duration_ms(&self) -> u64 {
        samples_to_duration_ms(self.samples.len(), self.sample_rate_hz)
    }

    /// Explicitly zeroes all sample storage in-place and resets length to 0.
    pub fn clear_and_zeroize(&mut self) {
        self.zeroize();
    }
}

impl Default for EphemeralPcmBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for EphemeralPcmBuffer {
    fn zeroize(&mut self) {
        // Volatile-zero every sample slot so the compiler cannot elide wiping before drop.
        for sample in &mut self.samples {
            // SAFETY: `sample` is a valid, aligned, exclusively borrowed `&mut f32`.
            unsafe {
                std::ptr::write_volatile(sample, 0.0_f32);
            }
        }
        compiler_fence(Ordering::SeqCst);
        self.samples.clear();
    }
}

impl Drop for EphemeralPcmBuffer {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for EphemeralPcmBuffer {}

impl fmt::Debug for EphemeralPcmBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralPcmBuffer")
            .field("sample_rate_hz", &self.sample_rate_hz)
            .field("len_samples", &self.samples.len())
            .field("duration_ms", &self.duration_ms())
            .field("max_samples", &self.max_samples)
            .field("samples", &"[REDACTED]")
            .finish()
    }
}

/// Converts a duration in milliseconds to a sample count at `sample_rate_hz`.
#[must_use]
pub const fn duration_ms_to_samples(duration_ms: u64, sample_rate_hz: u32) -> usize {
    ((duration_ms as u128 * sample_rate_hz as u128) / 1_000) as usize
}

/// Converts a sample count at `sample_rate_hz` to milliseconds.
#[must_use]
pub const fn samples_to_duration_ms(samples: usize, sample_rate_hz: u32) -> u64 {
    if sample_rate_hz == 0 {
        return 0;
    }
    ((samples as u128 * 1_000) / sample_rate_hz as u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn enforces_hard_10s_cap_and_i16_normalization() {
        assert_zeroize_on_drop::<EphemeralPcmBuffer>();

        let mut buf = EphemeralPcmBuffer::new();
        assert_eq!(buf.max_samples(), HARD_MAX_SEGMENT_SAMPLES);
        assert_eq!(buf.max_bytes(), HARD_MAX_BUFFER_BYTES);

        buf.push_i16(&[0, 16_384, -32_768]).expect("within cap");
        assert_eq!(buf.len(), 3);
        assert!((buf.as_f32_slice()[0] - 0.0).abs() < 1e-6);
        assert!((buf.as_f32_slice()[1] - 0.5).abs() < 1e-6);
        assert!((buf.as_f32_slice()[2] + 1.0).abs() < 1e-6);

        // Reject >10s cap at construction.
        assert!(matches!(
            EphemeralPcmBuffer::with_max_duration_ms(HARD_MAX_SEGMENT_MS + 1),
            Err(AudioError::InvalidConfig(_))
        ));
        assert!(matches!(
            EphemeralPcmBuffer::with_max_duration_ms(0),
            Err(AudioError::InvalidConfig(_))
        ));

        // Reject overflowing push.
        let mut small = EphemeralPcmBuffer::with_max_samples(4).expect("valid");
        small.push_f32(&[0.1, 0.2, 0.3]).expect("fits");
        assert!(matches!(
            small.push_f32(&[0.4, 0.5]),
            Err(AudioError::BufferCapacityExceeded {
                max_samples: 4,
                attempted: 5
            })
        ));
        assert_eq!(small.len(), 3);
    }

    #[test]
    fn zeroizes_underlying_sample_storage_and_redacts_debug() {
        let mut buf = EphemeralPcmBuffer::with_max_samples(16).expect("valid");
        buf.push_f32(&[0.75, -0.5, 0.25, 0.99]).expect("fits");

        let dbg = format!("{buf:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("0.75"));
        assert!(!dbg.contains("0.99"));

        let ptr = buf.samples.as_ptr();
        let written_len = buf.samples.len();
        assert!(buf.samples.capacity() >= written_len);

        buf.zeroize();
        assert!(buf.is_empty());

        // SAFETY: `buf` is still alive and `Vec::clear()` retains the backing allocation.
        // All `written_len` slots were initialized to `0.0_f32` by `Zeroize::zeroize`.
        for idx in 0..written_len {
            let val = unsafe { std::ptr::read_volatile(ptr.add(idx)) };
            assert_eq!(val.to_bits(), 0, "sample slot {idx} was not zeroized");
        }
    }
}
