//! In-RAM voice memo decoding (Lane 2 of the 2-lane voice memo path, Issue #7b).
//!
//! Lane 1 (quick dictation under ~30 s) needs nothing from this crate: the phone's OS keyboard
//! dictates straight into the chat, capture and webhook routes. Lane 2 (long brain-dumps, or strict
//! privacy where the OS dictation service must not hear it) uploads a bounded audio memo that is
//! decoded here, entirely in RAM, into `<= 10 s` [`EphemeralPcmBuffer`] chunks for
//! [`crate::AudioPipeline::ingest_memo`].
//!
//! Invariants:
//! - **Zero disk writes:** decoders read a borrowed byte slice and produce [`EphemeralPcmBuffer`]s
//!   (zeroized on drop). Every intermediate sample buffer is `Zeroizing`.
//! - **Bounded input and output:** inputs over [`MAX_AUDIO_MEMO_BYTES`] are refused before parsing,
//!   and decoded audio is capped at [`MAX_DECODED_DURATION_SECS`]. The cap is checked against the
//!   duration the container *declares* before anything is decoded, and again against the samples
//!   actually produced, so neither a lying header nor a stream of tiny Opus packets can turn 2 MiB
//!   into gigabytes (decompression bomb).
//! - **Never allocates from a declared size:** WAV `data` sizes and Ogg granule positions are only
//!   compared against the caps; buffers are sized from the hard `<= 10 s` chunk limit.
//! - **Pure Rust, no C toolchain:** WAV and raw PCM are decoded here. Ogg framing uses the pure-Rust
//!   `ogg` crate (RustAudio). Opus itself is a pluggable [`OpusPacketDecoder`]: without one,
//!   [`OggOpusDecoder`] refuses the memo with [`AudioError::UnsupportedMemoFormat`], so Windows MSVC
//!   builds never need `cmake` or `libopus`.

use std::fmt;
use std::io::Cursor;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::buffer::{
    samples_to_duration_ms, EphemeralPcmBuffer, HARD_MAX_SEGMENT_SAMPLES, TARGET_SAMPLE_RATE_HZ,
};
use crate::error::{AudioError, AudioResult};
use crate::pipeline::AudioSource;

/// Largest accepted encoded memo (2 MiB): about 10 minutes of 16–24 kbps Opus, or about 60 s of
/// 16 kHz mono 16-bit WAV.
pub const MAX_AUDIO_MEMO_BYTES: usize = 2 * 1024 * 1024;

/// Longest accepted decoded memo (10 minutes).
pub const MAX_DECODED_DURATION_SECS: u64 = 600;

/// [`MAX_DECODED_DURATION_SECS`] in 16 kHz output samples (`9_600_000`).
pub const MAX_DECODED_SAMPLES: usize =
    TARGET_SAMPLE_RATE_HZ as usize * MAX_DECODED_DURATION_SECS as usize;

/// Lowest input sample rate the built-in decoders resample from.
pub const MIN_INPUT_SAMPLE_RATE_HZ: u32 = 8_000;
/// Highest input sample rate the built-in decoders resample from.
pub const MAX_INPUT_SAMPLE_RATE_HZ: u32 = 48_000;

/// Opus always decodes at 48 kHz (RFC 7845 §4).
const OPUS_RATE_HZ: u32 = 48_000;
/// 48 kHz -> 16 kHz is an exact factor of 3.
const OPUS_DECIMATION: u8 = (OPUS_RATE_HZ / TARGET_SAMPLE_RATE_HZ) as u8;
const _: () = assert!(OPUS_RATE_HZ.is_multiple_of(TARGET_SAMPLE_RATE_HZ));
/// Longest Opus packet: 120 ms at 48 kHz, per channel.
pub const MAX_OPUS_PACKET_SAMPLES: usize = 5_760;
/// Samples staged at a time before they are copied into an [`EphemeralPcmBuffer`].
const STAGE_SAMPLES: usize = 1_024;

/// Container/codec of an uploaded memo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioMemoFormat {
    /// RIFF/WAVE, 16-bit PCM, mono or stereo, 8–48 kHz (`audio/wav`).
    WavPcm16,
    /// Headerless 16 kHz mono 16-bit little-endian PCM (`audio/l16; rate=16000;
    /// endianness=little-endian`).
    RawPcm16Le16k,
    /// Headerless 16 kHz mono 16-bit big-endian PCM, the RFC 2586 default for `audio/l16`.
    RawPcm16Be16k,
    /// Ogg-encapsulated Opus, RFC 7845 (`audio/ogg`). Needs an [`OpusPacketDecoder`].
    OpusOgg,
}

impl AudioMemoFormat {
    /// Stable identifier for audit details and API responses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WavPcm16 => "wav_pcm16",
            Self::RawPcm16Le16k => "raw_pcm16le_16k",
            Self::RawPcm16Be16k => "raw_pcm16be_16k",
            Self::OpusOgg => "opus_ogg",
        }
    }
}

impl fmt::Display for AudioMemoFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pluggable memo decoder: validates a whole encoded memo, then yields it as `<= 10 s` chunks.
pub trait AudioMemoDecoder: Send + Sync {
    fn format(&self) -> AudioMemoFormat;

    /// Validates the container and the declared duration. Must not decode audio or allocate in
    /// proportion to any size the input declares.
    fn open<'a>(&self, memo: &'a [u8]) -> AudioResult<Box<dyn MemoChunkReader + 'a>>;
}

/// Streaming 16 kHz mono reader over one opened memo.
pub trait MemoChunkReader: Send {
    /// Duration the container declares, if it declares one.
    fn declared_duration_ms(&self) -> Option<u64>;

    /// The next `<= 10 s` chunk, or `None` at the end of the memo. Enforces
    /// [`MAX_DECODED_SAMPLES`] on what it actually produces.
    fn next_chunk(&mut self) -> AudioResult<Option<EphemeralPcmBuffer>>;
}

/// Returns the built-in decoder for `format`. `opus` supplies the Opus codec, if this build has one.
#[must_use]
pub fn builtin_decoder(
    format: AudioMemoFormat,
    opus: Option<Arc<dyn OpusDecoderFactory>>,
) -> Box<dyn AudioMemoDecoder> {
    match format {
        AudioMemoFormat::WavPcm16 => Box::new(WavPcmDecoder),
        AudioMemoFormat::RawPcm16Le16k => Box::new(RawPcm16Decoder::little_endian()),
        AudioMemoFormat::RawPcm16Be16k => Box::new(RawPcm16Decoder::big_endian()),
        AudioMemoFormat::OpusOgg => Box::new(OggOpusDecoder::new(opus)),
    }
}

fn check_memo_size(memo: &[u8]) -> AudioResult<()> {
    if memo.len() > MAX_AUDIO_MEMO_BYTES {
        return Err(AudioError::MemoTooLarge {
            max_bytes: MAX_AUDIO_MEMO_BYTES,
            got: memo.len(),
        });
    }
    if memo.is_empty() {
        return Err(AudioError::MalformedMemo("memo is empty".to_owned()));
    }
    Ok(())
}

fn too_long(declared_samples_16k: u128) -> AudioError {
    let declared_ms =
        u64::try_from(declared_samples_16k * 1_000 / u128::from(TARGET_SAMPLE_RATE_HZ))
            .unwrap_or(u64::MAX);
    AudioError::MemoTooLong {
        max_secs: MAX_DECODED_DURATION_SECS,
        declared_ms,
    }
}

/// Number of 16 kHz output samples for `frames` input frames at `rate_hz`, refused above the cap.
fn output_len(frames: usize, rate_hz: u32) -> AudioResult<usize> {
    let out = frames as u128 * u128::from(TARGET_SAMPLE_RATE_HZ) / u128::from(rate_hz);
    if out > MAX_DECODED_SAMPLES as u128 {
        return Err(too_long(out));
    }
    Ok(out as usize)
}

// ---------------------------------------------------------------------------------------------
// 16-bit PCM (WAV and raw)
// ---------------------------------------------------------------------------------------------

/// Random-access view of interleaved 16-bit PCM frames inside the borrowed memo.
#[derive(Clone, Copy)]
struct Pcm16View<'a> {
    data: &'a [u8],
    channels: usize,
    big_endian: bool,
    frames: usize,
}

impl<'a> Pcm16View<'a> {
    fn new(data: &'a [u8], channels: usize, big_endian: bool) -> Self {
        let frames = data.len() / (2 * channels);
        Self {
            data,
            channels,
            big_endian,
            frames,
        }
    }

    /// Frame `index`, downmixed to mono and normalized to `[-1.0, 1.0)`.
    fn mono(&self, index: usize) -> f32 {
        let base = index * 2 * self.channels;
        let mut sum = 0.0_f32;
        for ch in 0..self.channels {
            let at = base + 2 * ch;
            let pair = [self.data[at], self.data[at + 1]];
            let sample = if self.big_endian {
                i16::from_be_bytes(pair)
            } else {
                i16::from_le_bytes(pair)
            };
            sum += f32::from(sample) / 32_768.0;
        }
        sum / self.channels as f32
    }
}

/// Resamples a [`Pcm16View`] to 16 kHz on the fly, straight from the borrowed bytes.
///
/// Upsampling interpolates linearly; downsampling averages every input frame that falls into the
/// output period (a box filter, enough to keep speech intelligible to ASR). No intermediate copy of
/// the whole memo is ever made.
struct ResamplingPcmReader<'a> {
    view: Pcm16View<'a>,
    rate_hz: u32,
    out_total: usize,
    out_pos: usize,
}

impl<'a> ResamplingPcmReader<'a> {
    fn new(view: Pcm16View<'a>, rate_hz: u32) -> AudioResult<Self> {
        if view.frames == 0 {
            return Err(AudioError::MalformedMemo(
                "memo contains no audio frames".to_owned(),
            ));
        }
        Ok(Self {
            out_total: output_len(view.frames, rate_hz)?,
            view,
            rate_hz,
            out_pos: 0,
        })
    }

    /// Output sample `j`. Index arithmetic is `u64`: `j * rate` reaches about 4.6e11, which
    /// overflows a 32-bit `usize`. Every result is clamped below `frames`, so the casts back are lossless.
    fn sample(&self, j: usize) -> f32 {
        let rate = u64::from(self.rate_hz);
        let target = u64::from(TARGET_SAMPLE_RATE_HZ);
        if rate == target {
            return self.view.mono(j);
        }
        let j = j as u64;
        let frames = self.view.frames as u64;
        let last = frames - 1;
        if rate < target {
            let num = j * rate;
            let i0 = (num / target).min(last);
            let i1 = (i0 + 1).min(last);
            let frac = (num % target) as f32 / target as f32;
            let (s0, s1) = (self.view.mono(i0 as usize), self.view.mono(i1 as usize));
            s0 + (s1 - s0) * frac
        } else {
            let start = (j * rate / target).min(last) as usize;
            let end = ((j + 1) * rate / target).clamp(start as u64 + 1, frames) as usize;
            let mut sum = 0.0_f32;
            for i in start..end {
                sum += self.view.mono(i);
            }
            sum / (end - start) as f32
        }
    }
}

impl MemoChunkReader for ResamplingPcmReader<'_> {
    fn declared_duration_ms(&self) -> Option<u64> {
        Some(samples_to_duration_ms(
            self.out_total,
            TARGET_SAMPLE_RATE_HZ,
        ))
    }

    fn next_chunk(&mut self) -> AudioResult<Option<EphemeralPcmBuffer>> {
        let n = (self.out_total - self.out_pos).min(HARD_MAX_SEGMENT_SAMPLES);
        if n == 0 {
            return Ok(None);
        }
        let mut chunk = EphemeralPcmBuffer::new();
        let mut stage = Zeroizing::new([0.0_f32; STAGE_SAMPLES]);
        let end = self.out_pos + n;
        while self.out_pos < end {
            let take = (end - self.out_pos).min(STAGE_SAMPLES);
            for (k, slot) in stage[..take].iter_mut().enumerate() {
                *slot = self.sample(self.out_pos + k);
            }
            chunk.push_f32(&stage[..take])?;
            self.out_pos += take;
        }
        Ok(Some(chunk))
    }
}

/// Built-in RIFF/WAVE decoder: 16-bit PCM (`WAVE_FORMAT_PCM` or `WAVE_FORMAT_EXTENSIBLE` with the
/// PCM sub-format), mono or stereo (downmixed), 8–48 kHz (resampled to 16 kHz).
#[derive(Debug, Clone, Copy, Default)]
pub struct WavPcmDecoder;

/// What the `fmt ` chunk says.
#[derive(Debug, Clone, Copy)]
struct WavFormat {
    channels: usize,
    rate_hz: u32,
}

const WAVE_FORMAT_PCM: u16 = 0x0001;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
/// `KSDATAFORMAT_SUBTYPE_PCM`, `00000001-0000-0010-8000-00AA00389B71`, as stored in a file.
const KSDATAFORMAT_SUBTYPE_PCM: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];
/// Chunks examined before giving up on finding `data`.
const MAX_WAV_CHUNKS: usize = 64;

fn le_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn malformed(reason: &str) -> AudioError {
    AudioError::MalformedMemo(reason.to_owned())
}

fn parse_wav_fmt(body: &[u8]) -> AudioResult<WavFormat> {
    if body.len() < 16 {
        return Err(malformed("WAV fmt chunk is too short"));
    }
    let tag = le_u16(body, 0);
    let channels = le_u16(body, 2);
    let rate_hz = le_u32(body, 4);
    let byte_rate = le_u32(body, 8);
    let block_align = le_u16(body, 12);
    let bits = le_u16(body, 14);
    match tag {
        WAVE_FORMAT_PCM => {}
        WAVE_FORMAT_EXTENSIBLE => {
            // cbSize(2) wValidBitsPerSample(2) dwChannelMask(4) SubFormat GUID(16).
            if body.len() < 40 || body[24..40] != KSDATAFORMAT_SUBTYPE_PCM {
                return Err(AudioError::UnsupportedMemoFormat(
                    "WAV must contain integer PCM".to_owned(),
                ));
            }
            let valid_bits = le_u16(body, 18);
            if valid_bits != 16 && valid_bits != 0 {
                return Err(AudioError::UnsupportedMemoFormat(format!(
                    "WAV must use all 16 bits of each sample, got {valid_bits} valid bits"
                )));
            }
        }
        _ => {
            return Err(AudioError::UnsupportedMemoFormat(
                "WAV must contain integer PCM".to_owned(),
            ))
        }
    }
    if bits != 16 {
        return Err(AudioError::UnsupportedMemoFormat(format!(
            "WAV must be 16-bit PCM, got {bits}-bit"
        )));
    }
    if !(1..=2).contains(&channels) {
        return Err(AudioError::UnsupportedMemoFormat(format!(
            "WAV must be mono or stereo, got {channels} channels"
        )));
    }
    if !(MIN_INPUT_SAMPLE_RATE_HZ..=MAX_INPUT_SAMPLE_RATE_HZ).contains(&rate_hz) {
        return Err(AudioError::UnsupportedMemoFormat(format!(
            "WAV sample rate must be within {MIN_INPUT_SAMPLE_RATE_HZ}..={MAX_INPUT_SAMPLE_RATE_HZ} Hz, got {rate_hz} Hz"
        )));
    }
    let expected_align = channels * 2;
    if block_align != expected_align || byte_rate != rate_hz * u32::from(expected_align) {
        return Err(malformed("WAV fmt chunk is inconsistent"));
    }
    Ok(WavFormat {
        channels: usize::from(channels),
        rate_hz,
    })
}

impl AudioMemoDecoder for WavPcmDecoder {
    fn format(&self) -> AudioMemoFormat {
        AudioMemoFormat::WavPcm16
    }

    fn open<'a>(&self, memo: &'a [u8]) -> AudioResult<Box<dyn MemoChunkReader + 'a>> {
        check_memo_size(memo)?;
        if memo.len() < 12 || &memo[0..4] != b"RIFF" || &memo[8..12] != b"WAVE" {
            return Err(malformed("not a RIFF/WAVE file"));
        }
        let mut pos = 12_usize;
        let mut format: Option<WavFormat> = None;
        for _ in 0..MAX_WAV_CHUNKS {
            if memo.len() - pos < 8 {
                break;
            }
            let id = &memo[pos..pos + 4];
            let declared = le_u32(memo, pos + 4) as usize;
            let body_start = pos + 8;
            let available = memo.len() - body_start;
            if id == b"data" {
                let fmt = format.ok_or_else(|| malformed("WAV data chunk precedes fmt"))?;
                // Refuse an over-long declaration first, so a lying header reads as what it is.
                output_len(declared / (2 * fmt.channels), fmt.rate_hz)?;
                if declared > available {
                    return Err(malformed("WAV data chunk is truncated"));
                }
                let data = &memo[body_start..body_start + declared];
                let view = Pcm16View::new(data, fmt.channels, false);
                return Ok(Box::new(ResamplingPcmReader::new(view, fmt.rate_hz)?));
            }
            if declared > available {
                return Err(malformed("WAV chunk is truncated"));
            }
            if id == b"fmt " {
                if format.is_some() {
                    return Err(malformed("WAV has two fmt chunks"));
                }
                format = Some(parse_wav_fmt(&memo[body_start..body_start + declared])?);
            }
            // Chunks are padded to an even length.
            pos = body_start + declared + (declared & 1);
            if pos > memo.len() {
                return Err(malformed("WAV chunk is truncated"));
            }
        }
        Err(malformed("WAV has no data chunk"))
    }
}

/// Built-in headerless 16 kHz mono 16-bit PCM decoder.
#[derive(Debug, Clone, Copy)]
pub struct RawPcm16Decoder {
    big_endian: bool,
}

impl RawPcm16Decoder {
    #[must_use]
    pub const fn little_endian() -> Self {
        Self { big_endian: false }
    }

    #[must_use]
    pub const fn big_endian() -> Self {
        Self { big_endian: true }
    }
}

impl AudioMemoDecoder for RawPcm16Decoder {
    fn format(&self) -> AudioMemoFormat {
        if self.big_endian {
            AudioMemoFormat::RawPcm16Be16k
        } else {
            AudioMemoFormat::RawPcm16Le16k
        }
    }

    fn open<'a>(&self, memo: &'a [u8]) -> AudioResult<Box<dyn MemoChunkReader + 'a>> {
        check_memo_size(memo)?;
        if !memo.len().is_multiple_of(2) {
            return Err(malformed("raw 16-bit PCM must have an even byte length"));
        }
        let view = Pcm16View::new(memo, 1, self.big_endian);
        Ok(Box::new(ResamplingPcmReader::new(
            view,
            TARGET_SAMPLE_RATE_HZ,
        )?))
    }
}

// ---------------------------------------------------------------------------------------------
// Ogg/Opus
// ---------------------------------------------------------------------------------------------

/// Native Opus codec for one stream, plugged into [`OggOpusDecoder`].
pub trait OpusPacketDecoder: Send {
    /// Decodes one Opus packet into `out` (cleared first) as interleaved `f32` at 48 kHz, at most
    /// [`MAX_OPUS_PACKET_SAMPLES`] per channel. Returns the samples per channel written.
    fn decode_packet(&mut self, packet: &[u8], out: &mut Vec<f32>) -> AudioResult<usize>;
}

/// Creates an [`OpusPacketDecoder`] for a stream with `channels` channels (1 or 2).
pub trait OpusDecoderFactory: Send + Sync {
    fn create(&self, channels: u8) -> AudioResult<Box<dyn OpusPacketDecoder>>;
}

/// Ogg/Opus (RFC 7845) memo decoder. Framing is parsed in pure Rust; the codec is pluggable.
#[derive(Clone, Default)]
pub struct OggOpusDecoder {
    codec: Option<Arc<dyn OpusDecoderFactory>>,
}

impl fmt::Debug for OggOpusDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OggOpusDecoder")
            .field("has_codec", &self.codec.is_some())
            .finish()
    }
}

impl OggOpusDecoder {
    #[must_use]
    pub fn new(codec: Option<Arc<dyn OpusDecoderFactory>>) -> Self {
        Self { codec }
    }

    /// Whether this decoder can decode audio, rather than only refuse it.
    #[must_use]
    pub fn has_codec(&self) -> bool {
        self.codec.is_some()
    }
}

/// `OpusHead` fields we rely on (RFC 7845 §5.1).
#[derive(Debug, Clone, Copy)]
struct OpusHead {
    channels: u8,
    pre_skip: u64,
}

fn parse_opus_head(packet: &[u8]) -> AudioResult<OpusHead> {
    if packet.len() < 19 || &packet[0..8] != b"OpusHead" {
        return Err(malformed("Ogg stream does not start with OpusHead"));
    }
    if packet[8] & 0xF0 != 0 {
        return Err(AudioError::UnsupportedMemoFormat(
            "unsupported OpusHead version".to_owned(),
        ));
    }
    let channels = packet[9];
    let mapping_family = packet[18];
    if mapping_family != 0 || !(1..=2).contains(&channels) {
        return Err(AudioError::UnsupportedMemoFormat(
            "only mono or stereo Opus (mapping family 0) is supported".to_owned(),
        ));
    }
    Ok(OpusHead {
        channels,
        pre_skip: u64::from(le_u16(packet, 10)),
    })
}

/// Header type flag of the last page of a logical stream (RFC 3533 §6).
const OGG_EOS: u8 = 0x04;

/// Granule position of the end-of-stream page of stream `serial`, found by scanning backwards.
///
/// A stream without one was cut short, which is refused rather than transcribed in part. The granule
/// is checked against the caps before decoding; the reader then also insists on reaching that page.
fn eos_granule(memo: &[u8], serial: u32) -> AudioResult<u64> {
    let mut end = memo.len();
    while end >= 27 {
        let window = &memo[..end];
        let Some(at) = window.windows(4).rposition(|w| w == b"OggS") else {
            break;
        };
        if at + 27 <= memo.len()
            && memo[at + 4] == 0
            && memo[at + 5] & OGG_EOS != 0
            && le_u32(memo, at + 14) == serial
        {
            let granule = u64::from_le_bytes(memo[at + 6..at + 14].try_into().unwrap_or([0xFF; 8]));
            // -1 says no packet ends on the page, which cannot be true of the last one.
            if granule == u64::MAX {
                return Err(malformed("Ogg end-of-stream page has no granule position"));
            }
            return Ok(granule);
        }
        end = at + 3;
    }
    Err(malformed(
        "Ogg stream is truncated: it has no end-of-stream page",
    ))
}

fn ogg_error(err: ogg::OggReadError) -> AudioError {
    AudioError::MalformedMemo(format!("invalid Ogg framing: {err}"))
}

impl AudioMemoDecoder for OggOpusDecoder {
    fn format(&self) -> AudioMemoFormat {
        AudioMemoFormat::OpusOgg
    }

    fn open<'a>(&self, memo: &'a [u8]) -> AudioResult<Box<dyn MemoChunkReader + 'a>> {
        check_memo_size(memo)?;
        let Some(codec) = self.codec.clone() else {
            return Err(AudioError::UnsupportedMemoFormat(
                "this build has no native Opus decoder".to_owned(),
            ));
        };
        let mut packets = ogg::PacketReader::new(Cursor::new(memo));
        let head = packets
            .read_packet()
            .map_err(ogg_error)?
            .ok_or_else(|| malformed("empty Ogg stream"))?;
        if !head.first_in_stream() {
            return Err(malformed("Ogg stream does not begin with a BOS page"));
        }
        let serial = head.stream_serial();
        let opus_head = parse_opus_head(&head.data)?;

        // Opus granules count 48 kHz samples, including the pre-skip (RFC 7845 §4).
        let granule = eos_granule(memo, serial)?;
        let declared_out =
            u128::from(granule.saturating_sub(opus_head.pre_skip)) / u128::from(OPUS_DECIMATION);
        if declared_out > MAX_DECODED_SAMPLES as u128 {
            return Err(too_long(declared_out));
        }
        if declared_out == 0 {
            return Err(malformed("memo contains no audio frames"));
        }

        // The comment header must follow; its content is irrelevant here.
        let tags = loop {
            let packet = packets
                .read_packet()
                .map_err(ogg_error)?
                .ok_or_else(|| malformed("Ogg stream has no OpusTags"))?;
            if packet.stream_serial() == serial {
                break packet;
            }
        };
        if !tags.data.starts_with(b"OpusTags") {
            return Err(malformed("OpusHead is not followed by OpusTags"));
        }

        let decoder = codec.create(opus_head.channels)?;
        Ok(Box::new(OggOpusReader {
            packets,
            serial,
            channels: usize::from(opus_head.channels),
            decoder,
            pre_skip_left: opus_head.pre_skip,
            declared_out: declared_out as usize,
            seen_last: tags.last_in_stream(),
            produced: 0,
            scratch: Zeroizing::new(Vec::with_capacity(
                MAX_OPUS_PACKET_SAMPLES * usize::from(opus_head.channels),
            )),
            pending: Zeroizing::new(Vec::with_capacity(
                HARD_MAX_SEGMENT_SAMPLES + MAX_OPUS_PACKET_SAMPLES,
            )),
            acc: 0.0,
            acc_len: 0,
            ended: false,
        }))
    }
}

struct OggOpusReader<'a> {
    packets: ogg::PacketReader<Cursor<&'a [u8]>>,
    serial: u32,
    channels: usize,
    decoder: Box<dyn OpusPacketDecoder>,
    pre_skip_left: u64,
    /// End trimming from the final granule position (RFC 7845 §4.4), in 16 kHz samples.
    declared_out: usize,
    /// Whether the packet that ends the stream has been read.
    seen_last: bool,
    /// 16 kHz samples produced so far.
    produced: usize,
    scratch: Zeroizing<Vec<f32>>,
    /// Decoded 16 kHz mono samples not yet handed out.
    pending: Zeroizing<Vec<f32>>,
    /// 48 kHz -> 16 kHz box filter state.
    acc: f32,
    acc_len: u8,
    ended: bool,
}

impl OggOpusReader<'_> {
    /// Decodes one packet of our stream into `pending`. Returns `false` once the packet that ends
    /// the stream has been read; reaching the end of the input before that is an error.
    fn decode_next(&mut self) -> AudioResult<bool> {
        if self.seen_last {
            return Ok(false);
        }
        let packet = loop {
            match self.packets.read_packet().map_err(ogg_error)? {
                None => return Err(malformed("Ogg stream is truncated")),
                Some(packet) if packet.stream_serial() == self.serial => break packet,
                Some(mut other) => other.data.zeroize(),
            }
        };
        self.seen_last = packet.last_in_stream();
        let mut data = Zeroizing::new(packet.data);
        // Past the end the final granule declares nothing is audible: read on to the end of the
        // stream, to know it is complete, but do not decode.
        if self.produced >= self.declared_out {
            data.zeroize();
            return Ok(true);
        }
        let per_channel = self.decoder.decode_packet(&data, &mut self.scratch)?;
        data.zeroize();
        if per_channel > MAX_OPUS_PACKET_SAMPLES
            || self.scratch.len() != per_channel * self.channels
        {
            return Err(AudioError::MalformedMemo(
                "Opus decoder returned an impossible frame".to_owned(),
            ));
        }
        for frame in self.scratch.chunks_exact(self.channels) {
            if self.pre_skip_left > 0 {
                self.pre_skip_left -= 1;
                continue;
            }
            let mono = frame.iter().sum::<f32>() / self.channels as f32;
            self.acc += mono;
            self.acc_len += 1;
            if self.acc_len == OPUS_DECIMATION {
                let sample = self.acc / f32::from(OPUS_DECIMATION);
                self.acc = 0.0;
                self.acc_len = 0;
                if self.produced >= self.declared_out {
                    continue;
                }
                if self.produced >= MAX_DECODED_SAMPLES {
                    return Err(too_long(self.produced as u128 + 1));
                }
                self.pending.push(sample);
                self.produced += 1;
            }
        }
        self.scratch.zeroize();
        Ok(true)
    }
}

impl MemoChunkReader for OggOpusReader<'_> {
    fn declared_duration_ms(&self) -> Option<u64> {
        Some(samples_to_duration_ms(
            self.declared_out,
            TARGET_SAMPLE_RATE_HZ,
        ))
    }

    fn next_chunk(&mut self) -> AudioResult<Option<EphemeralPcmBuffer>> {
        while !self.ended && self.pending.len() < HARD_MAX_SEGMENT_SAMPLES {
            if !self.decode_next()? {
                self.ended = true;
            }
        }
        if self.pending.is_empty() {
            if self.produced == 0 {
                return Err(malformed("memo contains no audio frames"));
            }
            return Ok(None);
        }
        let n = self.pending.len().min(HARD_MAX_SEGMENT_SAMPLES);
        let mut chunk = EphemeralPcmBuffer::new();
        chunk.push_f32(&self.pending[..n])?;
        // Shift the rest down in place (no reallocation), then wipe the vacated tail.
        let len = self.pending.len();
        self.pending.copy_within(n..len, 0);
        self.pending[len - n..].zeroize();
        self.pending.truncate(len - n);
        Ok(Some(chunk))
    }
}

// ---------------------------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------------------------

/// Result of [`crate::AudioPipeline::ingest_memo`].
///
/// `transcripts` holds the tidied text of each persisted capture; it is redacted from `Debug` and
/// zeroized on drop. Audit logs must only ever use the counts.
#[derive(Clone, PartialEq, Eq)]
pub struct MemoIngestSummary {
    pub format: AudioMemoFormat,
    pub source: AudioSource,
    /// 16 kHz audio actually decoded.
    pub decoded_duration_ms: u64,
    /// Segments the ASR engine transcribed successfully.
    pub segments_transcribed: usize,
    pub asr_errors: usize,
    pub captures_persisted: usize,
    pub capture_ids: Vec<Uuid>,
    pub transcripts: Vec<String>,
}

impl fmt::Debug for MemoIngestSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoIngestSummary")
            .field("format", &self.format)
            .field("source", &self.source)
            .field("decoded_duration_ms", &self.decoded_duration_ms)
            .field("segments_transcribed", &self.segments_transcribed)
            .field("asr_errors", &self.asr_errors)
            .field("captures_persisted", &self.captures_persisted)
            .field("capture_ids", &self.capture_ids)
            .field("transcripts", &"[REDACTED]")
            .finish()
    }
}

impl Drop for MemoIngestSummary {
    fn drop(&mut self) {
        self.transcripts.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 16-bit PCM WAV file. `data_len_override` lets tests lie in the `data` header.
    pub(crate) fn wav(
        samples: &[i16],
        channels: u16,
        rate_hz: u32,
        data_len_override: Option<u32>,
    ) -> Vec<u8> {
        let data_len = (samples.len() * 2) as u32;
        let mut out = Vec::new();
        out.extend(b"RIFF");
        out.extend((36 + data_len).to_le_bytes());
        out.extend(b"WAVE");
        out.extend(b"fmt ");
        out.extend(16_u32.to_le_bytes());
        out.extend(1_u16.to_le_bytes());
        out.extend(channels.to_le_bytes());
        out.extend(rate_hz.to_le_bytes());
        out.extend((rate_hz * u32::from(channels) * 2).to_le_bytes());
        out.extend((channels * 2).to_le_bytes());
        out.extend(16_u16.to_le_bytes());
        out.extend(b"data");
        out.extend(data_len_override.unwrap_or(data_len).to_le_bytes());
        for s in samples {
            out.extend(s.to_le_bytes());
        }
        out
    }

    fn drain(reader: &mut dyn MemoChunkReader) -> Vec<usize> {
        let mut lens = Vec::new();
        while let Some(chunk) = reader.next_chunk().expect("chunk") {
            assert!(chunk.len() <= HARD_MAX_SEGMENT_SAMPLES);
            lens.push(chunk.len());
        }
        lens
    }

    #[test]
    fn wav_16k_mono_decodes_into_bounded_chunks() {
        // 25 s of audio -> 10 s + 10 s + 5 s.
        let samples = vec![1_000_i16; 16_000 * 25];
        let memo = wav(&samples, 1, 16_000, None);
        let mut reader = WavPcmDecoder.open(&memo).expect("valid wav");
        assert_eq!(reader.declared_duration_ms(), Some(25_000));
        assert_eq!(drain(reader.as_mut()), vec![160_000, 160_000, 80_000]);
    }

    #[test]
    fn wav_stereo_downmixes_and_48k_resamples() {
        // Stereo, left = 0.5, right = -0.5 -> mono 0.0; 48 kHz -> 16 kHz is exactly 1/3.
        let mut samples = Vec::new();
        for _ in 0..48_000 {
            samples.extend([16_384_i16, -16_384]);
        }
        let memo = wav(&samples, 2, 48_000, None);
        let mut reader = WavPcmDecoder.open(&memo).expect("valid wav");
        let chunk = reader.next_chunk().expect("ok").expect("chunk");
        assert_eq!(chunk.len(), 16_000);
        assert!(chunk.as_f32_slice().iter().all(|s| s.abs() < 1e-6));
        assert!(reader.next_chunk().expect("ok").is_none());

        // 8 kHz mono upsampled -> twice as many samples, values interpolated.
        let memo = wav(&[0, 16_384, 16_384, 0], 1, 8_000, None);
        let mut reader = WavPcmDecoder.open(&memo).expect("valid wav");
        let chunk = reader.next_chunk().expect("ok").expect("chunk");
        let got: Vec<f32> = chunk.as_f32_slice().to_vec();
        assert_eq!(got.len(), 8);
        assert!((got[1] - 0.25).abs() < 1e-6, "{got:?}");
        assert!((got[2] - 0.5).abs() < 1e-6, "{got:?}");
    }

    #[test]
    fn wav_rejects_malformed_and_unsupported_headers() {
        let good = wav(&[1, 2, 3, 4], 1, 16_000, None);
        assert!(WavPcmDecoder.open(&good).is_ok());

        let mut not_riff = good.clone();
        not_riff[0] = b'X';
        let mut eight_bit = good.clone();
        eight_bit[34] = 8;
        let mut bad_align = good.clone();
        bad_align[32] = 4;
        let truncated = wav(&[1, 2, 3, 4], 1, 16_000, Some(100));
        let empty = wav(&[], 1, 16_000, None);
        let cases: [(&[u8], &str); 6] = [
            (&not_riff, "not riff"),
            (&good[..20], "cut header"),
            (&bad_align, "bad align"),
            (&truncated, "truncated data"),
            (&empty, "no frames"),
            (&[], "empty"),
        ];
        for (memo, what) in cases {
            assert!(
                matches!(
                    WavPcmDecoder.open(memo).err(),
                    Some(AudioError::MalformedMemo(_))
                ),
                "{what}"
            );
        }
        assert!(matches!(
            WavPcmDecoder.open(&eight_bit).err(),
            Some(AudioError::UnsupportedMemoFormat(_))
        ));
        let high_rate = wav(&[1, 2], 1, 96_000, None);
        assert!(matches!(
            WavPcmDecoder.open(&high_rate).err(),
            Some(AudioError::UnsupportedMemoFormat(_))
        ));
    }

    #[test]
    fn wav_declaring_more_than_ten_minutes_is_refused_without_allocating() {
        // A tiny file whose header declares ~37 hours of 16 kHz mono (u32::MAX bytes).
        let bomb = wav(&[1, 2, 3, 4], 1, 16_000, Some(u32::MAX - 1));
        let err = WavPcmDecoder.open(&bomb).err().expect("refused");
        assert!(
            matches!(err, AudioError::MemoTooLong { max_secs: 600, declared_ms } if declared_ms > 600_000),
            "{err:?}"
        );
        // Just over the cap at 8 kHz: 600 s + 1 frame.
        let frames = 8_000 * 600 + 2;
        let over = wav(&[0; 2], 1, 8_000, Some(frames * 2));
        assert!(matches!(
            WavPcmDecoder.open(&over).err(),
            Some(AudioError::MemoTooLong { .. })
        ));
    }

    #[test]
    fn oversized_memos_are_refused_before_parsing() {
        let big = vec![0_u8; MAX_AUDIO_MEMO_BYTES + 2];
        for decoder in [
            builtin_decoder(AudioMemoFormat::WavPcm16, None),
            builtin_decoder(AudioMemoFormat::RawPcm16Le16k, None),
            builtin_decoder(AudioMemoFormat::OpusOgg, None),
        ] {
            assert!(matches!(
                decoder.open(&big).err(),
                Some(AudioError::MemoTooLarge { .. })
            ));
        }
    }

    #[test]
    fn raw_pcm_respects_endianness() {
        let le = 16_384_i16.to_le_bytes();
        let be = 16_384_i16.to_be_bytes();
        for (decoder, bytes) in [
            (RawPcm16Decoder::little_endian(), le),
            (RawPcm16Decoder::big_endian(), be),
        ] {
            let mut reader = decoder.open(&bytes).expect("valid");
            let chunk = reader.next_chunk().expect("ok").expect("chunk");
            assert!((chunk.as_f32_slice()[0] - 0.5).abs() < 1e-6);
        }
        assert!(matches!(
            RawPcm16Decoder::little_endian().open(&[1, 2, 3]).err(),
            Some(AudioError::MalformedMemo(_))
        ));
    }

    /// "Opus" whose packets are raw 16-bit LE PCM at 48 kHz, to test the framing around the codec.
    pub(crate) struct PcmAsOpus;

    struct PcmAsOpusDecoder {
        channels: usize,
    }

    impl OpusDecoderFactory for PcmAsOpus {
        fn create(&self, channels: u8) -> AudioResult<Box<dyn OpusPacketDecoder>> {
            Ok(Box::new(PcmAsOpusDecoder {
                channels: usize::from(channels),
            }))
        }
    }

    impl OpusPacketDecoder for PcmAsOpusDecoder {
        fn decode_packet(&mut self, packet: &[u8], out: &mut Vec<f32>) -> AudioResult<usize> {
            out.clear();
            for pair in packet.chunks_exact(2) {
                out.push(f32::from(i16::from_le_bytes([pair[0], pair[1]])) / 32_768.0);
            }
            Ok(out.len() / self.channels)
        }
    }

    fn opus_head(channels: u8, pre_skip: u16) -> Vec<u8> {
        let mut head = b"OpusHead".to_vec();
        head.push(1);
        head.push(channels);
        head.extend(pre_skip.to_le_bytes());
        head.extend(48_000_u32.to_le_bytes());
        head.extend(0_i16.to_le_bytes());
        head.push(0);
        head
    }

    /// An Ogg/Opus stream of `packets` 20 ms mono packets with value `value`. The final granule is
    /// `final_granule` if given.
    pub(crate) fn ogg_opus(packets: usize, value: i16, final_granule: Option<u64>) -> Vec<u8> {
        use ogg::{PacketWriteEndInfo, PacketWriter};
        let mut out = Vec::new();
        {
            let mut writer = PacketWriter::new(&mut out);
            let serial = 0x5eed;
            writer
                .write_packet(opus_head(1, 0), serial, PacketWriteEndInfo::EndPage, 0)
                .expect("head");
            writer
                .write_packet(
                    b"OpusTags\0\0\0\0\0\0\0\0".to_vec(),
                    serial,
                    PacketWriteEndInfo::EndPage,
                    0,
                )
                .expect("tags");
            let mut pcm = Vec::new();
            for _ in 0..960 {
                pcm.extend(value.to_le_bytes());
            }
            for i in 0..packets {
                let last = i + 1 == packets;
                let granule = if last {
                    final_granule.unwrap_or(960 * (i as u64 + 1))
                } else {
                    960 * (i as u64 + 1)
                };
                let end = if last {
                    PacketWriteEndInfo::EndStream
                } else if i % 25 == 24 {
                    PacketWriteEndInfo::EndPage
                } else {
                    PacketWriteEndInfo::NormalPacket
                };
                writer
                    .write_packet(pcm.clone(), serial, end, granule)
                    .expect("packet");
            }
        }
        out
    }

    /// Codec that turns every packet, however small, into the longest legal Opus frame.
    /// Codec that turns every packet, however small, into the longest legal Opus frame, and counts
    /// its calls.
    #[derive(Clone, Default)]
    struct Expanding(Arc<std::sync::atomic::AtomicUsize>);

    impl OpusDecoderFactory for Expanding {
        fn create(&self, _channels: u8) -> AudioResult<Box<dyn OpusPacketDecoder>> {
            Ok(Box::new(self.clone()))
        }
    }

    impl OpusPacketDecoder for Expanding {
        fn decode_packet(&mut self, _packet: &[u8], out: &mut Vec<f32>) -> AudioResult<usize> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            out.clear();
            out.resize(MAX_OPUS_PACKET_SAMPLES, 0.1);
            Ok(MAX_OPUS_PACKET_SAMPLES)
        }
    }

    /// `packets` one-byte packets; the end-of-stream page declares `final_granule`.
    fn tiny_packets(packets: usize, pre_skip: u16, final_granule: u64) -> Vec<u8> {
        use ogg::{PacketWriteEndInfo, PacketWriter};
        let mut out = Vec::new();
        {
            let mut writer = PacketWriter::new(&mut out);
            let serial = 7;
            writer
                .write_packet(
                    opus_head(1, pre_skip),
                    serial,
                    PacketWriteEndInfo::EndPage,
                    0,
                )
                .expect("head");
            let tags_end = if packets == 0 {
                PacketWriteEndInfo::EndStream
            } else {
                PacketWriteEndInfo::EndPage
            };
            writer
                .write_packet(b"OpusTags".to_vec(), serial, tags_end, final_granule)
                .expect("tags");
            for i in 0..packets {
                let (end, granule) = if i + 1 == packets {
                    (PacketWriteEndInfo::EndStream, final_granule)
                } else {
                    (PacketWriteEndInfo::NormalPacket, u64::MAX)
                };
                writer
                    .write_packet(vec![0xF8], serial, end, granule)
                    .expect("packet");
            }
        }
        assert!(out.len() < MAX_AUDIO_MEMO_BYTES);
        out
    }

    fn drain_err(reader: &mut dyn MemoChunkReader) -> AudioError {
        loop {
            match reader.next_chunk() {
                Ok(Some(_)) => {}
                Ok(None) => panic!("decoded to the end"),
                Err(err) => return err,
            }
        }
    }

    #[test]
    fn ogg_opus_needs_a_codec() {
        let memo = ogg_opus(5, 100, None);
        assert!(matches!(
            OggOpusDecoder::new(None).open(&memo).err(),
            Some(AudioError::UnsupportedMemoFormat(_))
        ));
    }

    #[test]
    fn ogg_opus_framing_decodes_through_a_pluggable_codec() {
        // 600 packets * 20 ms = 12 s -> 10 s + 2 s at 16 kHz.
        let memo = ogg_opus(600, 16_384, None);
        let decoder = OggOpusDecoder::new(Some(Arc::new(PcmAsOpus)));
        let mut reader = decoder.open(&memo).expect("valid ogg");
        assert_eq!(reader.declared_duration_ms(), Some(12_000));
        let mut total = 0;
        while let Some(chunk) = reader.next_chunk().expect("chunk") {
            assert!(chunk.len() <= HARD_MAX_SEGMENT_SAMPLES);
            assert!(chunk.as_f32_slice().iter().all(|s| (s - 0.5).abs() < 1e-6));
            total += chunk.len();
        }
        assert_eq!(total, 16_000 * 12);

        // End trimming: the final granule says only 1 s of the 12 s is real.
        let trimmed = ogg_opus(600, 1, Some(48_000));
        let mut reader = decoder.open(&trimmed).expect("valid ogg");
        assert_eq!(drain(reader.as_mut()), vec![16_000]);
    }

    #[test]
    fn ogg_opus_bombs_are_refused() {
        let decoder = OggOpusDecoder::new(Some(Arc::new(PcmAsOpus)));
        // Declared: 11 minutes.
        let declared = ogg_opus(3, 1, Some(48_000 * 660));
        assert!(matches!(
            decoder.open(&declared).err(),
            Some(AudioError::MemoTooLong { .. })
        ));
        // An end-of-stream page that declares nothing (-1).
        let undeclared = tiny_packets(10, 0, u64::MAX);
        assert!(matches!(
            decoder.open(&undeclared).err(),
            Some(AudioError::MalformedMemo(_))
        ));
        // 6000 tiny packets that each expand to 120 ms (12 minutes), declared as 1 s: the output is
        // trimmed to 1 s and decoding stops there.
        let codec = Expanding::default();
        let bomb = OggOpusDecoder::new(Some(Arc::new(codec.clone())));
        let memo = tiny_packets(6_000, 0, 48_000);
        let mut reader = bomb.open(&memo).expect("framing is valid");
        assert_eq!(drain(reader.as_mut()), vec![16_000]);
        let calls = codec.0.load(std::sync::atomic::Ordering::SeqCst);
        assert!(calls <= 9, "decoded {calls} packets");
        // Not a valid Ogg stream at all.
        assert!(matches!(
            decoder.open(b"OggS but not really").err(),
            Some(AudioError::MalformedMemo(_))
        ));
    }

    #[test]
    fn truncated_ogg_streams_are_refused() {
        let decoder = OggOpusDecoder::new(Some(Arc::new(PcmAsOpus)));
        let memo = ogg_opus(600, 100, None);
        // Cut inside the end-of-stream page (seen once reading reaches it), or before it (refused
        // at once).
        for cut in [memo.len() - 10, memo.len() / 2, 2_000] {
            let err = match decoder.open(&memo[..cut]) {
                Ok(mut reader) => drain_err(reader.as_mut()),
                Err(err) => err,
            };
            assert!(
                matches!(err, AudioError::MalformedMemo(_)),
                "{cut}: {err:?}"
            );
        }
        for cut in [memo.len() / 2, 2_000] {
            assert!(decoder.open(&memo[..cut]).is_err(), "{cut}");
        }
        // Cut in the middle, with the header of the end-of-stream page glued on after: the declared
        // length looks fine, but the stream never reaches that page.
        let last_page = memo.windows(4).rposition(|w| w == b"OggS").expect("page");
        let mut spliced = memo[..memo.len() / 2].to_vec();
        spliced.extend(&memo[last_page..last_page + 27]);
        let mut reader = decoder.open(&spliced).expect("declares an end");
        let err = drain_err(reader.as_mut());
        assert!(matches!(err, AudioError::MalformedMemo(_)), "{err:?}");
    }

    #[test]
    fn ogg_streams_without_audio_are_refused() {
        let decoder = OggOpusDecoder::new(Some(Arc::new(PcmAsOpus)));
        // OpusHead and OpusTags only.
        let header_only = tiny_packets(0, 0, 0);
        let err = decoder.open(&header_only).err();
        assert!(matches!(err, Some(AudioError::MalformedMemo(_))), "{err:?}");
        // All audio falls inside the pre-skip.
        let pre_skip_only = tiny_packets(1, 312, 300);
        let err = decoder.open(&pre_skip_only).err();
        assert!(matches!(err, Some(AudioError::MalformedMemo(_))), "{err:?}");
        // Declares audio, but its packets decode to nothing.
        // (`PcmAsOpus` reads the one-byte packet as zero samples.)
        let silent = tiny_packets(1, 0, 960);
        let mut reader = decoder.open(&silent).expect("declares 20 ms");
        let err = drain_err(reader.as_mut());
        assert!(matches!(err, AudioError::MalformedMemo(_)), "{err:?}");
    }

    /// `WAVE_FORMAT_EXTENSIBLE` mono 16 kHz with the given sub-format GUID and valid bits.
    fn extensible_wav(guid: [u8; 16], valid_bits: u16) -> Vec<u8> {
        let samples = [100_i16; 32];
        let mut out = Vec::new();
        out.extend(b"RIFF");
        out.extend((4 + 8 + 40 + 8 + 64_u32).to_le_bytes());
        out.extend(b"WAVEfmt ");
        out.extend(40_u32.to_le_bytes());
        out.extend(WAVE_FORMAT_EXTENSIBLE.to_le_bytes());
        out.extend(1_u16.to_le_bytes());
        out.extend(16_000_u32.to_le_bytes());
        out.extend(32_000_u32.to_le_bytes());
        out.extend(2_u16.to_le_bytes());
        out.extend(16_u16.to_le_bytes());
        out.extend(22_u16.to_le_bytes());
        out.extend(valid_bits.to_le_bytes());
        out.extend(4_u32.to_le_bytes());
        out.extend(guid);
        out.extend(b"data");
        out.extend(64_u32.to_le_bytes());
        for s in samples {
            out.extend(s.to_le_bytes());
        }
        out
    }

    #[test]
    fn extensible_wav_needs_the_pcm_guid_and_16_valid_bits() {
        for valid_bits in [16, 0] {
            let wav = extensible_wav(KSDATAFORMAT_SUBTYPE_PCM, valid_bits);
            assert!(WavPcmDecoder.open(&wav).is_ok(), "{valid_bits}");
        }
        let mut other_guid = KSDATAFORMAT_SUBTYPE_PCM;
        other_guid[15] ^= 0xFF;
        let mut float_guid = KSDATAFORMAT_SUBTYPE_PCM;
        float_guid[0] = 0x03;
        for wav in [
            extensible_wav(other_guid, 16),
            extensible_wav(float_guid, 16),
            extensible_wav(KSDATAFORMAT_SUBTYPE_PCM, 12),
        ] {
            assert!(matches!(
                WavPcmDecoder.open(&wav).err(),
                Some(AudioError::UnsupportedMemoFormat(_))
            ));
        }
    }

    #[test]
    fn resampling_indices_do_not_overflow_near_the_cap() {
        // 9.9 minutes at 48 kHz: `j * rate` near the end is ~4.6e11.
        let frames = 48_000 * 594;
        let data = vec![0_u8; frames * 2];
        let view = Pcm16View::new(&data, 1, false);
        let reader = ResamplingPcmReader::new(view, 48_000).expect("within cap");
        let last = reader.out_total - 1;
        assert_eq!(reader.sample(last), 0.0);
        let upsampled = ResamplingPcmReader::new(Pcm16View::new(&data[..16_000], 1, false), 8_000)
            .expect("valid");
        assert_eq!(upsampled.sample(upsampled.out_total - 1), 0.0);
    }
}
