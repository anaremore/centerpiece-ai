//! PCM helpers for satellite audio (Issue #92). Pure Rust, no `unsafe`, nothing written to disk.
//!
//! ESPHome voice satellites stream and play **16 kHz, 16-bit, mono, little-endian PCM** in
//! `VoiceAssistantAudio.data` chunks. The local TTS (Kokoro) answers 24 kHz WAV, and the local
//! STT takes WAV. This module converts between them:
//!
//! - [`wav_to_pcm16_mono`]: a bounded RIFF/WAVE reader (PCM or `WAVE_FORMAT_EXTENSIBLE` PCM,
//!   16-bit, one or two channels, 8–48 kHz; stereo is averaged to mono).
//! - [`resample_to_16k`]: a windowed-sinc low-pass resampler. For 24 kHz -> 16 kHz (3:2) the
//!   anti-aliasing filter removes everything above the new 8 kHz Nyquist frequency instead of
//!   folding it back into the audible band, as naive sample dropping would.
//! - [`tts_wav_to_satellite_pcm`] and [`pcm_chunks`]: a TTS WAV as 16 kHz PCM bytes, in chunks of
//!   [`MIN_CHUNK_BYTES`]..=[`MAX_CHUNK_BYTES`] for `VoiceAssistantAudio`.
//! - [`pcm16_16k_wav`]: microphone PCM wrapped in a 16 kHz mono WAV header for the local STT.
//!
//! Every buffer holding audio is [`Zeroizing`], so it is wiped when dropped.

use zeroize::Zeroizing;

/// The satellite's sample rate.
pub const SATELLITE_SAMPLE_RATE: u32 = 16_000;
/// Bytes per second of satellite audio (16-bit mono).
pub const SATELLITE_BYTES_PER_SECOND: usize = 32_000;
/// Smallest `VoiceAssistantAudio` chunk sent to a satellite (32 ms).
pub const MIN_CHUNK_BYTES: usize = 1024;
/// Largest `VoiceAssistantAudio` chunk sent to a satellite (128 ms).
pub const MAX_CHUNK_BYTES: usize = 4096;
/// Default TTS chunk (64 ms).
pub const TTS_CHUNK_BYTES: usize = 2048;
/// Largest WAV accepted by [`wav_to_pcm16_mono`].
pub const MAX_WAV_BYTES: usize = 24 * 1024 * 1024;
/// Lowest and highest sample rates accepted.
pub const MIN_SAMPLE_RATE: u32 = 8_000;
pub const MAX_SAMPLE_RATE: u32 = 48_000;

/// Length of the canonical PCM WAV header [`pcm16_16k_wav`] writes.
pub const WAV_HEADER_LEN: usize = 44;

const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

/// Why a WAV could not be read. Never carries audio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AudioFormatError {
    #[error("not a RIFF/WAVE file")]
    NotWave,
    #[error("the WAV is truncated")]
    Truncated,
    #[error("the WAV has no fmt chunk before its data")]
    MissingFormat,
    #[error("the WAV has no data chunk")]
    MissingData,
    #[error("only uncompressed PCM WAV is supported")]
    UnsupportedEncoding,
    #[error("only 16-bit samples are supported (got {0})")]
    UnsupportedBitDepth(u16),
    #[error("only mono or stereo is supported (got {0} channels)")]
    UnsupportedChannels(u16),
    #[error("sample rate {0} Hz is not supported")]
    UnsupportedRate(u32),
    #[error("the WAV is larger than the limit")]
    TooLarge,
}

/// Mono 16-bit PCM at `sample_rate`.
pub struct Pcm16 {
    pub sample_rate: u32,
    pub samples: Zeroizing<Vec<i16>>,
}

impl std::fmt::Debug for Pcm16 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pcm16")
            .field("sample_rate", &self.sample_rate)
            .field("samples", &self.samples.len())
            .finish()
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16, AudioFormatError> {
    bytes
        .get(at..at + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or(AudioFormatError::Truncated)
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32, AudioFormatError> {
    bytes
        .get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(AudioFormatError::Truncated)
}

struct Format {
    channels: u16,
    sample_rate: u32,
}

fn parse_format(body: &[u8]) -> Result<Format, AudioFormatError> {
    if body.len() < 16 {
        return Err(AudioFormatError::Truncated);
    }
    let encoding = u16_at(body, 0)?;
    let channels = u16_at(body, 2)?;
    let sample_rate = u32_at(body, 4)?;
    let block_align = u16_at(body, 12)?;
    let bits = u16_at(body, 14)?;
    match encoding {
        WAVE_FORMAT_PCM => {}
        WAVE_FORMAT_EXTENSIBLE => {
            // cbSize(2) validBits(2) channelMask(4) subFormat GUID(16): its first two bytes are
            // the real format tag.
            if body.len() < 40 || u16_at(body, 24)? != WAVE_FORMAT_PCM {
                return Err(AudioFormatError::UnsupportedEncoding);
            }
        }
        _ => return Err(AudioFormatError::UnsupportedEncoding),
    }
    if bits != 16 {
        return Err(AudioFormatError::UnsupportedBitDepth(bits));
    }
    if !(1..=2).contains(&channels) {
        return Err(AudioFormatError::UnsupportedChannels(channels));
    }
    if !(MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&sample_rate) {
        return Err(AudioFormatError::UnsupportedRate(sample_rate));
    }
    if usize::from(block_align) != usize::from(channels) * 2 {
        return Err(AudioFormatError::UnsupportedEncoding);
    }
    Ok(Format {
        channels,
        sample_rate,
    })
}

/// Reads a 16-bit PCM WAV into mono samples (stereo is averaged). Bounded by [`MAX_WAV_BYTES`].
///
/// Tolerates what streaming TTS servers write: a RIFF or `data` size of `0xFFFFFFFF` (or one
/// running past the end) means "to the end of the file", and a trailing odd byte is ignored.
pub fn wav_to_pcm16_mono(wav: &[u8]) -> Result<Pcm16, AudioFormatError> {
    if wav.len() > MAX_WAV_BYTES {
        return Err(AudioFormatError::TooLarge);
    }
    if wav.len() < 12 || &wav[0..4] != b"RIFF" || &wav[8..12] != b"WAVE" {
        return Err(AudioFormatError::NotWave);
    }
    let mut at = 12usize;
    let mut format: Option<Format> = None;
    while at + 8 <= wav.len() {
        let id = &wav[at..at + 4];
        let declared = usize::try_from(u32_at(wav, at + 4)?).unwrap_or(usize::MAX);
        let body_start = at + 8;
        let available = wav.len() - body_start;
        if id == b"data" {
            let format = format.ok_or(AudioFormatError::MissingFormat)?;
            let len = declared.min(available);
            return Ok(Pcm16 {
                sample_rate: format.sample_rate,
                samples: decode_samples(&wav[body_start..body_start + len], format.channels),
            });
        }
        if declared > available {
            return Err(AudioFormatError::Truncated);
        }
        let body = &wav[body_start..body_start + declared];
        if id == b"fmt " {
            format = Some(parse_format(body)?);
        }
        // Chunks are word-aligned: an odd size is followed by one pad byte.
        at = body_start + declared + (declared & 1);
    }
    Err(AudioFormatError::MissingData)
}

fn decode_samples(data: &[u8], channels: u16) -> Zeroizing<Vec<i16>> {
    let frame = usize::from(channels) * 2;
    let mut out = Zeroizing::new(Vec::with_capacity(data.len() / frame));
    for chunk in data.chunks_exact(frame) {
        let left = i16::from_le_bytes([chunk[0], chunk[1]]);
        if channels == 1 {
            out.push(left);
        } else {
            let right = i16::from_le_bytes([chunk[2], chunk[3]]);
            // The average of two i16 always fits in an i16.
            let mixed = (i32::from(left) + i32::from(right)) / 2;
            out.push(i16::try_from(mixed).unwrap_or(0));
        }
    }
    out
}

/// Half-width of the resampling kernel, in input samples at a 1:1 cutoff.
const KERNEL_HALF_WIDTH: f64 = 16.0;
/// Fraction of the output Nyquist frequency the low-pass keeps (the rest is the transition band).
const PASSBAND: f64 = 0.9;

fn sinc(x: f64) -> f64 {
    if x.abs() < 1e-9 {
        1.0
    } else {
        let px = std::f64::consts::PI * x;
        px.sin() / px
    }
}

/// Blackman window over `[-1, 1]`.
fn blackman(x: f64) -> f64 {
    if x.abs() >= 1.0 {
        return 0.0;
    }
    let t = std::f64::consts::PI * (x + 1.0);
    0.42 - 0.5 * t.cos() + 0.08 * (2.0 * t).cos()
}

/// Resamples mono `input` at `from_rate` to 16 kHz with a Blackman-windowed sinc low-pass (cutoff
/// at 90 % of the lower Nyquist frequency, unity DC gain), so tones above 8 kHz are removed instead
/// of aliased. 16 kHz input is copied unchanged.
pub fn resample_to_16k(
    input: &[i16],
    from_rate: u32,
) -> Result<Zeroizing<Vec<i16>>, AudioFormatError> {
    if !(MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&from_rate) {
        return Err(AudioFormatError::UnsupportedRate(from_rate));
    }
    let to_rate = SATELLITE_SAMPLE_RATE;
    if from_rate == to_rate {
        return Ok(Zeroizing::new(input.to_vec()));
    }
    let from = u64::from(from_rate);
    let to = u64::from(to_rate);
    // Cycles per input sample.
    let cutoff = 0.5 * PASSBAND * (f64::from(to_rate) / f64::from(from_rate)).min(1.0);
    // Wider in input samples when decimating, so the kernel spans the same number of lobes.
    let half_width = KERNEL_HALF_WIDTH * (f64::from(from_rate) / f64::from(to_rate)).max(1.0);
    let len = input.len() as u64;
    let out_len = usize::try_from(len * to / from).unwrap_or(0);
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    let reach = half_width.ceil() as i64;
    for n in 0..out_len as u64 {
        // Position of output sample `n` in input samples: n * from / to.
        let whole = (n * from / to) as i64;
        let frac = ((n * from) % to) as f64 / to as f64;
        let mut acc = 0.0f64;
        let mut weight_sum = 0.0f64;
        for k in (whole - reach + 1)..=(whole + reach) {
            let distance = (whole - k) as f64 + frac;
            let window = blackman(distance / half_width);
            if window == 0.0 {
                continue;
            }
            let weight = 2.0 * cutoff * sinc(2.0 * cutoff * distance) * window;
            weight_sum += weight;
            if let Ok(index) = usize::try_from(k) {
                if let Some(sample) = input.get(index) {
                    acc += weight * f64::from(*sample);
                }
            }
        }
        let value = if weight_sum.abs() > f64::EPSILON {
            acc / weight_sum
        } else {
            0.0
        };
        out.push(value.round().clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16);
    }
    Ok(out)
}

/// [`resample_to_16k`] for Kokoro's 24 kHz output.
#[must_use]
pub fn resample_24k_to_16k(input: &[i16]) -> Zeroizing<Vec<i16>> {
    resample_to_16k(input, 24_000).unwrap_or_default()
}

/// Mono samples as 16-bit little-endian bytes.
#[must_use]
pub fn pcm16_le_bytes(samples: &[i16]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(samples.len() * 2));
    for sample in samples {
        out.extend_from_slice(&sample.to_le_bytes());
    }
    out
}

/// A TTS WAV (any supported rate, mono or stereo) as 16 kHz mono 16-bit LE PCM bytes for a
/// satellite.
pub fn tts_wav_to_satellite_pcm(wav: &[u8]) -> Result<Zeroizing<Vec<u8>>, AudioFormatError> {
    let pcm = wav_to_pcm16_mono(wav)?;
    let resampled = resample_to_16k(&pcm.samples, pcm.sample_rate)?;
    Ok(pcm16_le_bytes(&resampled))
}

/// Splits PCM bytes into `VoiceAssistantAudio` chunks of `chunk_bytes`, clamped to
/// [`MIN_CHUNK_BYTES`]..=[`MAX_CHUNK_BYTES`] and rounded down to whole samples. The last chunk may
/// be shorter.
pub fn pcm_chunks(pcm: &[u8], chunk_bytes: usize) -> impl Iterator<Item = &[u8]> {
    let size = chunk_bytes.clamp(MIN_CHUNK_BYTES, MAX_CHUNK_BYTES) & !1;
    pcm.chunks(size)
}

/// Wraps 16 kHz mono 16-bit LE PCM in a canonical 44-byte WAV header (a trailing odd byte is
/// dropped), for the local STT.
#[must_use]
pub fn pcm16_16k_wav(pcm: &[u8]) -> Zeroizing<Vec<u8>> {
    let data = &pcm[..pcm.len() & !1];
    let data_len = u32::try_from(data.len()).unwrap_or(u32::MAX - 36) & !1;
    let data = &data[..data_len as usize];
    let mut out = Zeroizing::new(Vec::with_capacity(WAV_HEADER_LEN + data.len()));
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&WAVE_FORMAT_PCM.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&SATELLITE_SAMPLE_RATE.to_le_bytes());
    out.extend_from_slice(&(SATELLITE_SAMPLE_RATE * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(data);
    out
}

/// A WAV of `samples` at `sample_rate` (mono, 16-bit). For tests and synthesized test tones.
#[must_use]
pub fn pcm16_wav(samples: &[i16], sample_rate: u32) -> Zeroizing<Vec<u8>> {
    let data = pcm16_le_bytes(samples);
    let data_len = u32::try_from(data.len()).unwrap_or(0);
    let mut out = Zeroizing::new(Vec::with_capacity(WAV_HEADER_LEN + data.len()));
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&WAVE_FORMAT_PCM.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&data);
    out
}

/// A short two-tone chime (880 Hz then 1320 Hz, 150 ms each, gentle fade) as 16 kHz PCM bytes,
/// for `POST /satellites/:id/test-chime`. Synthesized; no asset file.
#[must_use]
pub fn test_chime_pcm() -> Zeroizing<Vec<u8>> {
    const TONE_MS: usize = 150;
    let per_tone = SATELLITE_SAMPLE_RATE as usize * TONE_MS / 1000;
    let fade = per_tone / 10;
    let mut samples = Zeroizing::new(Vec::with_capacity(per_tone * 2));
    for freq in [880.0f64, 1320.0] {
        for i in 0..per_tone {
            let t = i as f64 / f64::from(SATELLITE_SAMPLE_RATE);
            let envelope = if i < fade {
                i as f64 / fade as f64
            } else if i + fade > per_tone {
                (per_tone - i) as f64 / fade as f64
            } else {
                1.0
            };
            let value = (2.0 * std::f64::consts::PI * freq * t).sin() * envelope * 0.3;
            samples.push((value * f64::from(i16::MAX)) as i16);
        }
    }
    pcm16_le_bytes(&samples)
}
