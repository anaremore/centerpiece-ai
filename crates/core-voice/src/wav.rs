//! WAV in (any 16-bit PCM WAV `core-audio` reads, resampled to 16 kHz mono) and WAV out (16-bit PCM
//! mono at the engine's rate). Everything stays in [`Zeroizing`] buffers.

use core_audio::{AudioMemoDecoder, WavPcmDecoder};
use zeroize::Zeroizing;

use crate::{VoiceError, VoiceResult};

/// Size of the canonical `RIFF`/`fmt `/`data` header.
const WAV_HEADER_BYTES: usize = 44;

/// Decodes a 16-bit PCM WAV file (8–48 kHz, mono or stereo) into 16 kHz mono samples. Bounded by
/// `core-audio`'s memo limits (2 MiB in, 10 minutes out).
pub fn decode_wav_16k(wav: &[u8]) -> VoiceResult<Zeroizing<Vec<f32>>> {
    let mut reader = WavPcmDecoder
        .open(wav)
        .map_err(|_| VoiceError::invalid("the file is not a 16-bit PCM WAV file"))?;
    let mut samples = Zeroizing::new(Vec::new());
    while let Some(chunk) = reader
        .next_chunk()
        .map_err(|_| VoiceError::invalid("the WAV file is malformed or too long"))?
    {
        let chunk_samples = chunk.as_f32_slice();
        // Grow into a new zeroized buffer instead of letting `Vec` reallocate, which would leave
        // the old copy behind unwiped.
        if samples.capacity() - samples.len() < chunk_samples.len() {
            let mut grown = Zeroizing::new(Vec::with_capacity(
                (samples.len() + chunk_samples.len()).max(samples.capacity() * 2),
            ));
            grown.extend_from_slice(&samples);
            samples = grown;
        }
        samples.extend_from_slice(chunk_samples);
    }
    if samples.is_empty() {
        return Err(VoiceError::invalid("the WAV file holds no audio"));
    }
    Ok(samples)
}

/// Encodes mono samples in `[-1, 1]` as a 16-bit PCM WAV file at `sample_rate_hz`. `None` when the
/// result would exceed `max_bytes`.
#[must_use]
pub fn encode_wav_pcm16_mono(
    samples: &[f32],
    sample_rate_hz: u32,
    max_bytes: usize,
) -> Option<Zeroizing<Vec<u8>>> {
    let data_len = samples.len().checked_mul(2)?;
    let total = data_len.checked_add(WAV_HEADER_BYTES)?;
    if total > max_bytes {
        return None;
    }
    let data_len_u32 = u32::try_from(data_len).ok()?;
    let mut wav = Zeroizing::new(Vec::with_capacity(total));
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_len_u32).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16_u32.to_le_bytes());
    wav.extend_from_slice(&1_u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1_u16.to_le_bytes()); // mono
    wav.extend_from_slice(&sample_rate_hz.to_le_bytes());
    wav.extend_from_slice(&(sample_rate_hz * 2).to_le_bytes()); // byte rate
    wav.extend_from_slice(&2_u16.to_le_bytes()); // block align
    wav.extend_from_slice(&16_u16.to_le_bytes()); // bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len_u32.to_le_bytes());
    for sample in samples {
        let clamped = if sample.is_finite() {
            sample.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        #[allow(clippy::cast_possible_truncation)]
        let value = (clamped * f32::from(i16::MAX)).round() as i16;
        wav.extend_from_slice(&value.to_le_bytes());
    }
    Some(wav)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wav_framing_is_canonical_and_round_trips() {
        let samples: Vec<f32> = (0..1600).map(|i| ((i as f32) / 50.0).sin() * 0.5).collect();
        let wav = encode_wav_pcm16_mono(&samples, 16_000, usize::MAX).expect("wav");
        assert_eq!(wav.len(), WAV_HEADER_BYTES + samples.len() * 2);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(
            u32::from_le_bytes(wav[4..8].try_into().unwrap()) as usize,
            wav.len() - 8
        );
        assert_eq!(&wav[8..16], b"WAVEfmt ");
        assert_eq!(u16::from_le_bytes([wav[20], wav[21]]), 1, "PCM");
        assert_eq!(u16::from_le_bytes([wav[22], wav[23]]), 1, "mono");
        assert_eq!(u32::from_le_bytes(wav[24..28].try_into().unwrap()), 16_000);
        assert_eq!(&wav[36..40], b"data");
        let back = decode_wav_16k(&wav).expect("decode");
        assert_eq!(back.len(), samples.len());
        for (a, b) in samples.iter().zip(back.iter()) {
            assert!((a - b).abs() < 1e-3);
        }
    }

    #[test]
    fn output_is_bounded_and_clamped() {
        assert!(encode_wav_pcm16_mono(&[0.0; 100], 24_000, WAV_HEADER_BYTES + 199).is_none());
        let wav = encode_wav_pcm16_mono(&[2.0, -2.0, f32::NAN], 24_000, 1024).expect("wav");
        let read = |i: usize| i16::from_le_bytes([wav[44 + 2 * i], wav[45 + 2 * i]]);
        assert_eq!(read(0), i16::MAX);
        assert_eq!(read(1), -i16::MAX);
        assert_eq!(read(2), 0);
    }

    #[test]
    fn garbage_and_empty_audio_are_refused() {
        assert!(decode_wav_16k(b"not a wav file at all").is_err());
        let empty = encode_wav_pcm16_mono(&[], 16_000, 1024).expect("wav");
        assert!(decode_wav_16k(&empty).is_err());
    }
}
