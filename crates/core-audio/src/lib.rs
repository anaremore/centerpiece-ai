//! CPU ONNX speech-to-text pipeline (`core-audio`, `ADR-006` + `ADR-009`).
//!
//! Architecture invariants:
//! - **Ephemeral RAM-only audio buffers:** [`EphemeralPcmBuffer`] enforces a hard `<= 10s` cap,
//!   zeroizes sample storage on drop (`ZeroizeOnDrop`), and never writes raw audio to disk.
//! - **Pluggable VAD & ASR traits:** [`VadEngine`] (with deterministic [`EnergyVad`] and
//!   [`SileroVadConfig`]) and [`AsrEngine`] (with [`ParakeetAsrConfig`] and [`FixtureAsrEngine`]).
//! - **Pause-cut segmentation (`<= 10s`):** [`PauseCutSegmenter`] enforces the `ADR-006` 10-second
//!   hard cap, configurable silence pause cut, and minimum speech noise gate.
//! - **Deterministic zero-LLM tidying:** [`tidy_transcript`] strips `[BLANK_AUDIO]`/`[MUSIC]`/filler
//!   noise and normalizes spacing/capitalization without invoking an LLM.
//! - **Multi-source `TrustTaint` + `±5s` overlap deduplication:** [`AudioPipeline`] tags
//!   [`AudioSource::UserMic`] as `TrustedUser` and [`AudioSource::SystemLoopback`] /
//!   [`AudioSource::MeetingFeed`] as `UntrustedExternal`, deduplicates overlapping speech within
//!   `±5s` while monotonically preserving `UntrustedExternal` taint, and persists accepted
//!   transcripts into `core_store::RawCaptureStore` (`DomainTag::Audio`) for Stage-3 consolidation.

pub mod buffer;
pub mod error;
pub mod pipeline;
pub mod segmenter;
pub mod tidy;
pub mod traits;

pub use buffer::{
    duration_ms_to_samples, samples_to_duration_ms, EphemeralPcmBuffer, HARD_MAX_BUFFER_BYTES,
    HARD_MAX_SEGMENT_MS, HARD_MAX_SEGMENT_SAMPLES, TARGET_SAMPLE_RATE_HZ,
};
pub use error::{AudioError, AudioResult};
pub use pipeline::{
    normalized_token_jaccard, AudioPipeline, AudioPipelineConfig, AudioSource, DedupDecision,
    IngestStats, OverlapDedupConfig, OverlapDeduplicator, StagedUtterance, UtteranceInput,
};
pub use segmenter::{AudioSegment, PauseCutSegmenter, SegmentCutReason, SegmenterConfig};
pub use tidy::tidy_transcript;
pub use traits::{
    AsrEngine, EnergyVad, FixtureAsrEngine, ParakeetAsrConfig, SileroVadConfig, TranscriptResult,
    VadEngine, DEFAULT_VAD_FRAME_SAMPLES,
};
