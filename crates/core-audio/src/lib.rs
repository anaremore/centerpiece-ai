//! CPU ONNX speech-to-text pipeline (`core-audio`, `ADR-006` + `ADR-009`).
//!
//! Architecture invariants:
//! - **Ephemeral RAM-only audio buffers:** [`EphemeralPcmBuffer`] pre-allocates once up to the
//!   hard `<= 10s` cap (zero reallocations), zeroizes sample storage on drop (`ZeroizeOnDrop`),
//!   and never writes raw audio to disk.
//! - **Pluggable VAD & ASR traits:** [`VadEngine`] (with deterministic [`EnergyVad`] and
//!   [`SileroVadConfig`]) and [`AsrEngine`] (with [`ParakeetAsrConfig`] and [`FixtureAsrEngine`]).
//! - **Pause-cut segmentation (`<= 10s`):** [`PauseCutSegmenter`] enforces the `ADR-006` 10-second
//!   hard cap, configurable silence pause cut, stream-gap flushing, and minimum speech noise gate
//!   (exempting immediate continuation tails after hard cuts).
//! - **Deterministic zero-LLM tidying:** [`tidy_transcript`] strips `[BLANK_AUDIO]`/`[MUSIC]`/filler
//!   noise and normalizes spacing/capitalization without invoking an LLM.
//! - **Multi-source `TrustTaint` + `±5s` overlap deduplication:** [`AudioPipeline`] tags
//!   [`AudioSource::UserMic`] as `TrustedUser` and [`AudioSource::SystemLoopback`] /
//!   [`AudioSource::MeetingFeed`] as `UntrustedExternal`, deduplicates cross-source overlapping
//!   speech within `±5s`, propagates `UntrustedExternal` across partial speaker bleed, and
//!   persists accepted transcripts into `core_store::RawCaptureStore` (`DomainTag::Audio`) for
//!   Stage-3 consolidation.
//! - **In-RAM voice memos (Lane 2, Issue #7b):** [`memo`] decodes bounded uploads (16-bit PCM WAV,
//!   raw 16 kHz PCM, Ogg/Opus with a pluggable codec) into `<= 10s` chunks without touching disk,
//!   capped at [`MAX_AUDIO_MEMO_BYTES`] in and [`MAX_DECODED_DURATION_SECS`] out, and
//!   [`AudioPipeline::ingest_memo`] runs them through the same pipeline as live audio.
//! - **Local STT over loopback HTTP (Issue #9b):** [`LocalHttpAsrEngine`] encodes each segment as an
//!   in-RAM WAV and posts it to an OpenAI-compatible `/v1/audio/transcriptions` server on this
//!   machine (`whisper-server`, `speaches`, `parakeet-mlx`, `LocalAI`). Loopback-only, no proxy, no
//!   redirects, bounded time and answer size; no C toolchain and no model download.

// Production code has no `unsafe`. One test-only check in `buffer.rs` reads freed-to-zero memory
// with `read_volatile` to prove the buffer is wiped on drop.
#![cfg_attr(not(test), forbid(unsafe_code))]

pub mod buffer;
pub mod error;
pub mod http_asr;
pub mod memo;
pub mod pipeline;
pub mod segmenter;
pub mod tidy;
pub mod traits;

pub use buffer::{
    duration_ms_to_samples, samples_to_duration_ms, EphemeralPcmBuffer, HARD_MAX_BUFFER_BYTES,
    HARD_MAX_SEGMENT_MS, HARD_MAX_SEGMENT_SAMPLES, TARGET_SAMPLE_RATE_HZ,
};
pub use error::{AudioError, AudioResult};
pub use http_asr::{
    encode_wav_pcm16, validate_stt_endpoint, LocalHttpAsrConfig, LocalHttpAsrEngine,
    DEFAULT_STT_TIMEOUT, MAX_SEGMENT_WAV_BYTES, MAX_STT_RESPONSE_BYTES, MAX_STT_TIMEOUT,
    TRANSCRIPTIONS_PATH,
};
pub use memo::{
    builtin_decoder, AudioMemoDecoder, AudioMemoFormat, MemoChunkReader, MemoIngestSummary,
    OggOpusDecoder, OpusDecoderFactory, OpusPacketDecoder, RawPcm16Decoder, WavPcmDecoder,
    MAX_AUDIO_MEMO_BYTES, MAX_DECODED_DURATION_SECS, MAX_DECODED_SAMPLES,
};
pub use pipeline::{
    normalized_token_containment, normalized_token_jaccard, transcribe_memo_ephemeral,
    AudioPipeline, AudioPipelineConfig, AudioSource, DedupDecision, EphemeralTranscriptSummary,
    IngestStats, OverlapDedupConfig, OverlapDeduplicator, StagedUtterance, UtteranceInput,
    MAX_CAPTURE_TTL_DAYS, MAX_DEDUP_WINDOW_SECS,
};
pub use segmenter::{AudioSegment, PauseCutSegmenter, SegmentCutReason, SegmenterConfig};
pub use tidy::tidy_transcript;
pub use traits::{
    AsrEngine, EnergyVad, FixtureAsrEngine, ParakeetAsrConfig, SileroVadConfig, TranscriptResult,
    VadEngine, DEFAULT_VAD_FRAME_SAMPLES,
};
