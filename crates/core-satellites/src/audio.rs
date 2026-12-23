//! PCM helpers for satellite audio (Issue #92). Pure Rust, no `unsafe`, nothing written to disk.
//!
//! ESPHome voice satellites stream and play **16 kHz, 16-bit, mono, little-endian PCM** in
//! `VoiceAssistantAudio.data` chunks. The local TTS (Kokoro) answers 24 kHz WAV, and the local
//! STT takes WAV. This module converts between them:
//!
//! - [`wav_to_pcm16_mono`]: a bounded RIFF/WAVE reader (PCM or `WAVE_FORMAT_EXTENSIBLE` PCM,
//!   16-bit, one or two channels, 8–48 kHz; stereo is averaged to mono).
//! - [`resample_to_16k`]: a windowed-sinc low-pass resampler with a precomputed polyphase kernel.
//!   For 24 kHz -> 16 kHz (3:2) the anti-aliasing filter removes everything above the new 8 kHz
//!   Nyquist frequency instead of folding it back into the audible band, as naive sample dropping
//!   would. It is CPU work: async callers run it on a blocking thread.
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

/// Rates whose reduced ratio to 16 kHz has more output phases than this are resampled by the
/// direct computation instead of a precomputed polyphase kernel (none of the usual rates: 24 kHz
/// has 2 phases, 44.1 kHz 160, 11.025 kHz 640).
const MAX_POLYPHASE_PHASES: u64 = 1024;

/// The windowed-sinc low-pass for `from_rate` -> 16 kHz: cutoff in cycles per input sample, and
/// the kernel's half-width and reach in input samples.
struct LowPass {
    cutoff: f64,
    half_width: f64,
    reach: i64,
}

impl LowPass {
    fn new(from_rate: u32) -> Self {
        let to_rate = SATELLITE_SAMPLE_RATE;
        let cutoff = 0.5 * PASSBAND * (f64::from(to_rate) / f64::from(from_rate)).min(1.0);
        // Wider in input samples when decimating, so the kernel spans the same number of lobes.
        let half_width = KERNEL_HALF_WIDTH * (f64::from(from_rate) / f64::from(to_rate)).max(1.0);
        Self {
            cutoff,
            half_width,
            reach: half_width.ceil() as i64,
        }
    }

    /// The taps for an output sample `frac` (in `[0, 1)`) past input sample `whole`: one weight
    /// per input sample `whole + j` for `j` in `1 - reach ..= reach`, normalized to unity DC gain
    /// (over the whole kernel, so samples past either end of the input count as silence).
    fn taps(&self, frac: f64) -> Vec<f64> {
        let mut taps: Vec<f64> = (1 - self.reach..=self.reach)
            .map(|j| {
                let distance = frac - j as f64;
                let window = blackman(distance / self.half_width);
                if window == 0.0 {
                    0.0
                } else {
                    2.0 * self.cutoff * sinc(2.0 * self.cutoff * distance) * window
                }
            })
            .collect();
        let sum: f64 = taps.iter().sum();
        if sum.abs() > f64::EPSILON {
            taps.iter_mut().for_each(|tap| *tap /= sum);
        } else {
            taps.iter_mut().for_each(|tap| *tap = 0.0);
        }
        taps
    }
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

fn to_sample(value: f64) -> i16 {
    value.round().clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16
}

/// `taps · input[first..]`, over the overlap only, with four independent accumulators (so the
/// multiply-adds are not one long dependency chain).
fn dot(taps: &[f64], input: &[i16], first: i64) -> f64 {
    let skip = usize::try_from(-first).unwrap_or(0).min(taps.len());
    let start = usize::try_from(first.max(0)).unwrap_or(usize::MAX);
    let Some(samples) = input.get(start..) else {
        return 0.0;
    };
    let taps = &taps[skip..];
    let n = taps.len().min(samples.len());
    let (taps, samples) = (&taps[..n], &samples[..n]);
    let mut acc = [0.0f64; 4];
    let (tap_quads, tap_rest) = taps.as_chunks::<4>();
    let (sample_quads, sample_rest) = samples.as_chunks::<4>();
    for (t, x) in tap_quads.iter().zip(sample_quads) {
        acc[0] += t[0] * f64::from(x[0]);
        acc[1] += t[1] * f64::from(x[1]);
        acc[2] += t[2] * f64::from(x[2]);
        acc[3] += t[3] * f64::from(x[3]);
    }
    for (t, x) in tap_rest.iter().zip(sample_rest) {
        acc[0] += t * f64::from(*x);
    }
    (acc[0] + acc[1]) + (acc[2] + acc[3])
}

/// Resamples mono `input` at `from_rate` to 16 kHz with a Blackman-windowed sinc low-pass (cutoff
/// at 90 % of the lower Nyquist frequency, unity DC gain), so tones above 8 kHz are removed instead
/// of aliased. 16 kHz input is copied unchanged.
///
/// The output positions repeat every `16 000 / gcd(from_rate, 16 000)` samples, so the kernel is
/// computed once per phase and every output sample is one dot product (review S2: for Kokoro's
/// 24 kHz that is 2 phases of 48 taps, instead of a sine and two cosines per tap per sample).
pub fn resample_to_16k(
    input: &[i16],
    from_rate: u32,
) -> Result<Zeroizing<Vec<i16>>, AudioFormatError> {
    if !(MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&from_rate) {
        return Err(AudioFormatError::UnsupportedRate(from_rate));
    }
    if from_rate == SATELLITE_SAMPLE_RATE {
        return Ok(Zeroizing::new(input.to_vec()));
    }
    let common = gcd(u64::from(from_rate), u64::from(SATELLITE_SAMPLE_RATE));
    let (from, to) = (
        u64::from(from_rate) / common,
        u64::from(SATELLITE_SAMPLE_RATE) / common,
    );
    if to > MAX_POLYPHASE_PHASES {
        return Ok(resample_direct(input, from_rate));
    }
    let filter = LowPass::new(from_rate);
    let phases: Vec<Vec<f64>> = (0..to).map(|p| filter.taps(p as f64 / to as f64)).collect();
    let out_len = usize::try_from(input.len() as u64 * to / from).unwrap_or(0);
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    for n in 0..out_len as u64 {
        // Output sample `n` sits at input position n * from / to.
        let whole = (n * from / to) as i64;
        let phase = &phases[((n * from) % to) as usize];
        out.push(to_sample(dot(phase, input, whole + 1 - filter.reach)));
    }
    Ok(out)
}

/// The same filter computed tap by tap (for reduced ratios with too many phases to precompute,
/// and as the reference the polyphase path is tested against).
fn resample_direct(input: &[i16], from_rate: u32) -> Zeroizing<Vec<i16>> {
    let from = u64::from(from_rate);
    let to = u64::from(SATELLITE_SAMPLE_RATE);
    let filter = LowPass::new(from_rate);
    let out_len = usize::try_from(input.len() as u64 * to / from).unwrap_or(0);
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    for n in 0..out_len as u64 {
        let whole = (n * from / to) as i64;
        let frac = ((n * from) % to) as f64 / to as f64;
        let taps = filter.taps(frac);
        out.push(to_sample(dot(&taps, input, whole + 1 - filter.reach)));
    }
    out
}

/// For tests: the direct, tap-by-tap computation of [`resample_to_16k`].
#[cfg(test)]
pub(crate) fn resample_to_16k_direct(input: &[i16], from_rate: u32) -> Zeroizing<Vec<i16>> {
    resample_direct(input, from_rate)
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

/// Builds a 44-byte streaming PCM WAV header with RIFF and `data` chunk sizes set to `0xFFFFFFFF`,
/// which ESPHome's `media_player` (`speaker_media_player`) plays natively as a live HTTP stream.
#[must_use]
pub fn streaming_wav_header(sample_rate: u32, channels: u16, bits_per_sample: u16) -> [u8; WAV_HEADER_LEN] {
    let block_align = channels.saturating_mul(bits_per_sample / 8);
    let byte_rate = sample_rate.saturating_mul(u32::from(block_align));
    let mut out = [0u8; WAV_HEADER_LEN];
    out[0..4].copy_from_slice(b"RIFF");
    out[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out[8..12].copy_from_slice(b"WAVE");
    out[12..16].copy_from_slice(b"fmt ");
    out[16..20].copy_from_slice(&16u32.to_le_bytes());
    out[20..22].copy_from_slice(&WAVE_FORMAT_PCM.to_le_bytes());
    out[22..24].copy_from_slice(&channels.to_le_bytes());
    out[24..28].copy_from_slice(&sample_rate.to_le_bytes());
    out[28..32].copy_from_slice(&byte_rate.to_le_bytes());
    out[32..34].copy_from_slice(&block_align.to_le_bytes());
    out[34..36].copy_from_slice(&bits_per_sample.to_le_bytes());
    out[36..40].copy_from_slice(b"data");
    out[40..44].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out
}

/// A pleasant 400 ms dual-tone harmonic sine chime (523.25 Hz C5 + 659.25 Hz E5 → 783.99 Hz G5 +
/// 1046.5 Hz C6) as 16 kHz mono 16-bit samples in RAM (zero files).
fn test_media_chime_samples() -> Zeroizing<Vec<i16>> {
    const TONE_MS: usize = 200;
    let per_tone = SATELLITE_SAMPLE_RATE as usize * TONE_MS / 1000;
    let fade = per_tone / 8;
    let mut samples = Zeroizing::new(Vec::with_capacity(per_tone * 2));
    for (f1, f2) in [(523.25f64, 659.25f64), (783.99f64, 1046.5f64)] {
        for i in 0..per_tone {
            let t = i as f64 / f64::from(SATELLITE_SAMPLE_RATE);
            let envelope = if i < fade {
                i as f64 / fade as f64
            } else if i + fade > per_tone {
                (per_tone - i) as f64 / fade as f64
            } else {
                1.0
            };
            let wave = 0.5 * (2.0 * std::f64::consts::PI * f1 * t).sin()
                + 0.5 * (2.0 * std::f64::consts::PI * f2 * t).sin();
            let value = wave * envelope * 0.35;
            samples.push((value * f64::from(i16::MAX)) as i16);
        }
    }
    samples
}

/// A pleasant 400 ms dual-tone harmonic sine chime as a complete 16 kHz 16-bit mono WAV in RAM.
#[must_use]
pub fn test_media_chime_wav() -> Zeroizing<Vec<u8>> {
    let samples = test_media_chime_samples();
    pcm16_wav(&samples, SATELLITE_SAMPLE_RATE)
}

/// A subtle 140 ms rising two-note acknowledgement cue (440 Hz A4 -> 554.37 Hz C#5, soft gain)
/// followed by 60 ms of silence, as 16 kHz 16-bit mono LE PCM in RAM. Played when a voice turn
/// needs more than ~450 ms before its first spoken sentence is ready, so the user gets immediate
/// audible feedback without blocking Kokoro TTS.
#[must_use]
pub fn thinking_cue_pcm() -> Zeroizing<Vec<u8>> {
    const NOTE_MS: usize = 70;
    const TAIL_SILENCE_MS: usize = 60;
    let per_note = SATELLITE_SAMPLE_RATE as usize * NOTE_MS / 1000;
    let tail_silence = SATELLITE_SAMPLE_RATE as usize * TAIL_SILENCE_MS / 1000;
    let fade = per_note / 4;
    let mut samples = Zeroizing::new(Vec::with_capacity(per_note * 2 + tail_silence));
    for freq in [440.0f64, 554.37f64] {
        for i in 0..per_note {
            let t = i as f64 / f64::from(SATELLITE_SAMPLE_RATE);
            let envelope = if i < fade {
                i as f64 / fade as f64
            } else if i + fade > per_note {
                (per_note - i) as f64 / fade as f64
            } else {
                1.0
            };
            let value = (2.0 * std::f64::consts::PI * freq * t).sin() * envelope * 0.18;
            samples.push((value * f64::from(i16::MAX)) as i16);
        }
    }
    let new_len = samples.len() + tail_silence;
    samples.resize(new_len, 0);
    pcm16_le_bytes(&samples)
}

/// Length of a minimal FLAC stream header (`"fLaC"` + 4-byte metadata block header + 34-byte
/// `STREAMINFO` block).
pub const FLAC_STREAMINFO_LEN: usize = 42;
/// Maximum samples per channel in a single verbatim FLAC frame emitted by this crate.
/// Kept compact (`1024` frames = `<= 4 KiB` PCM) for ESP32-S3 RAM budgets (`micro_flac`).
pub const FLAC_MAX_BLOCK_SIZE: usize = 1024;

/// RFC 9639 CRC-8 (polynomial `x^8 + x^2 + x + 1` = `0x07`) for FLAC frame headers.
fn flac_crc8(bytes: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &b in bytes {
        crc ^= b;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x07;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// RFC 9639 CRC-16 (polynomial `x^16 + x^15 + x^2 + 1` = `0x8005`) for FLAC frame footers.
fn flac_crc16(bytes: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in bytes {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x8005;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Encodes a 36-bit sample number using FLAC's extended UTF-8 integer coding (RFC 9639 §9.1.5).
fn push_flac_utf8_u64(v: u64, out: &mut Vec<u8>) {
    if v < 0x80 {
        out.push(v as u8);
    } else if v < 0x800 {
        out.push(0xC0 | ((v >> 6) as u8));
        out.push(0x80 | ((v & 0x3F) as u8));
    } else if v < 0x1_0000 {
        out.push(0xE0 | ((v >> 12) as u8));
        out.push(0x80 | (((v >> 6) & 0x3F) as u8));
        out.push(0x80 | ((v & 0x3F) as u8));
    } else if v < 0x20_0000 {
        out.push(0xF0 | ((v >> 18) as u8));
        out.push(0x80 | (((v >> 12) & 0x3F) as u8));
        out.push(0x80 | (((v >> 6) & 0x3F) as u8));
        out.push(0x80 | ((v & 0x3F) as u8));
    } else if v < 0x400_0000 {
        out.push(0xF8 | ((v >> 24) as u8));
        out.push(0x80 | (((v >> 18) & 0x3F) as u8));
        out.push(0x80 | (((v >> 12) & 0x3F) as u8));
        out.push(0x80 | (((v >> 6) & 0x3F) as u8));
        out.push(0x80 | ((v & 0x3F) as u8));
    } else if v < 0x8000_0000 {
        out.push(0xFC | ((v >> 30) as u8));
        out.push(0x80 | (((v >> 24) & 0x3F) as u8));
        out.push(0x80 | (((v >> 18) & 0x3F) as u8));
        out.push(0x80 | (((v >> 12) & 0x3F) as u8));
        out.push(0x80 | (((v >> 6) & 0x3F) as u8));
        out.push(0x80 | ((v & 0x3F) as u8));
    } else {
        out.push(0xFE);
        out.push(0x80 | (((v >> 30) & 0x3F) as u8));
        out.push(0x80 | (((v >> 24) & 0x3F) as u8));
        out.push(0x80 | (((v >> 18) & 0x3F) as u8));
        out.push(0x80 | (((v >> 12) & 0x3F) as u8));
        out.push(0x80 | (((v >> 6) & 0x3F) as u8));
        out.push(0x80 | ((v & 0x3F) as u8));
    }
}

/// Builds a 42-byte RFC 9639 FLAC header (`"fLaC"` + final `STREAMINFO` block) suitable for
/// ESPHome's `micro_flac` decoder on `speaker_media_player`. Pass `total_samples = 0` for
/// indefinite live streams.
#[must_use]
pub fn flac_streaminfo_header(
    sample_rate: u32,
    channels: u16,
    bits_per_sample: u16,
    total_samples: u64,
) -> [u8; FLAC_STREAMINFO_LEN] {
    let mut out = [0u8; FLAC_STREAMINFO_LEN];
    out[0..4].copy_from_slice(b"fLaC");
    // Last-metadata-block flag (0x80) | type 0 (STREAMINFO), length = 34 (0x000022).
    out[4] = 0x80;
    out[5] = 0x00;
    out[6] = 0x00;
    out[7] = 34;
    // min_block_size = 16, max_block_size = FLAC_MAX_BLOCK_SIZE (1024).
    out[8..10].copy_from_slice(&16u16.to_be_bytes());
    out[10..12].copy_from_slice(&(FLAC_MAX_BLOCK_SIZE as u16).to_be_bytes());
    // min_frame_size (3 bytes) = 0, max_frame_size (3 bytes) = 0 (unknown).
    // Bytes 18..26 hold: sample_rate (20b) | (channels-1) (3b) | (bps-1) (5b) | total_samples (36b).
    let sr = sample_rate & 0xF_FFFF;
    let ch = u32::from(channels.saturating_sub(1)) & 0x7;
    let bps = u32::from(bits_per_sample.saturating_sub(1)) & 0x1F;
    let ts = total_samples & 0xF_FFFF_FFFF;
    out[18] = (sr >> 12) as u8;
    out[19] = (sr >> 4) as u8;
    out[20] = (((sr & 0xF) << 4) | (ch << 1) | (bps >> 4)) as u8;
    out[21] = (((bps & 0xF) << 4) as u8) | ((ts >> 32) as u8);
    out[22] = (ts >> 24) as u8;
    out[23] = (ts >> 16) as u8;
    out[24] = (ts >> 8) as u8;
    out[25] = ts as u8;
    // Bytes 26..42: MD5 signature = 0 (unset, standard for streaming FLAC).
    out
}

/// Encodes interleaved 16-bit little-endian PCM (`1` or `2` channels) into one or more RFC 9639
/// verbatim FLAC frames (each `<= FLAC_MAX_BLOCK_SIZE` samples per channel) appended to `out`.
/// Returns the updated `sample_number` cursor for the next chunk.
pub fn encode_pcm16_le_to_verbatim_flac_frames(
    pcm_le: &[u8],
    sample_rate: u32,
    channels: u16,
    mut sample_number: u64,
    out: &mut Vec<u8>,
) -> u64 {
    let ch = usize::from(channels);
    if ch == 0 || ch > 2 {
        return sample_number;
    }
    let frame_bytes = ch * 2;
    let total_frames = pcm_le.len() / frame_bytes;
    let mut offset_frames = 0usize;

    let (sr_code, custom_sr): (u8, Option<u16>) = match sample_rate {
        8_000 => (0b0100, None),
        16_000 => (0b0101, None),
        22_050 => (0b0110, None),
        24_000 => (0b0111, None),
        32_000 => (0b1000, None),
        44_100 => (0b1001, None),
        48_000 => (0b1010, None),
        r if r <= u32::from(u16::MAX) => (0b1101, Some(r as u16)),
        _ => (0b0000, None),
    };
    let ch_code: u8 = (channels - 1) as u8; // 0 = mono, 1 = stereo independent

    while offset_frames < total_frames {
        let block_size = (total_frames - offset_frames).min(FLAC_MAX_BLOCK_SIZE);
        let frame_start = out.len();

        // Frame header: sync 0xFFF9 (variable blocksize), block_size code 0b0111 (16-bit bs-1),
        // sample_rate code, channel assignment, 16-bit sample size (0b100), reserved 0.
        out.push(0xFF);
        out.push(0xF9);
        out.push((0b0111 << 4) | sr_code);
        out.push((ch_code << 4) | (0b100 << 1));
        push_flac_utf8_u64(sample_number, out);
        out.extend_from_slice(&((block_size - 1) as u16).to_be_bytes());
        if let Some(sr16) = custom_sr {
            out.extend_from_slice(&sr16.to_be_bytes());
        }
        let header_crc = flac_crc8(&out[frame_start..]);
        out.push(header_crc);

        // One verbatim subframe per channel: 1-byte subframe header `0x02`
        // (zero bit = 0, type = 000001 VERBATIM, wasted bits = 0) + big-endian i16 samples.
        for c in 0..ch {
            out.push(0x02);
            for i in 0..block_size {
                let idx = (offset_frames + i) * frame_bytes + c * 2;
                // Convert LE i16 -> BE i16 directly (swap bytes).
                out.push(pcm_le[idx + 1]);
                out.push(pcm_le[idx]);
            }
        }

        let footer_crc = flac_crc16(&out[frame_start..]);
        out.extend_from_slice(&footer_crc.to_be_bytes());

        sample_number = sample_number.wrapping_add(block_size as u64);
        offset_frames += block_size;
    }

    sample_number
}

/// A pleasant 400 ms dual-tone harmonic sine chime as a complete 16 kHz 16-bit mono verbatim FLAC
/// stream in RAM (zero files), compatible with stock ESPHome `speaker_media_player` firmwares
/// (Home Assistant Voice PE, Waveshare ESP32-S3-Audio-Board) that compile `FLAC` by default.
#[must_use]
pub fn test_media_chime_flac() -> Zeroizing<Vec<u8>> {
    let samples = test_media_chime_samples();
    let pcm = pcm16_le_bytes(&samples);
    let header = flac_streaminfo_header(SATELLITE_SAMPLE_RATE, 1, 16, samples.len() as u64);
    let mut out = Zeroizing::new(Vec::with_capacity(FLAC_STREAMINFO_LEN + pcm.len() + 256));
    out.extend_from_slice(&header);
    encode_pcm16_le_to_verbatim_flac_frames(&pcm, SATELLITE_SAMPLE_RATE, 1, 0, &mut out);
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
