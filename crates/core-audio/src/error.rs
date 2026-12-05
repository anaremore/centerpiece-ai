use core_store::StoreError;
use thiserror::Error;

/// Errors returned by the local speech-to-text pipeline (`core-audio`).
#[derive(Debug, Error)]
pub enum AudioError {
    #[error("unsupported sample rate: expected {expected} Hz, got {got} Hz")]
    InvalidSampleRate { expected: u32, got: u32 },

    #[error(
        "ephemeral PCM buffer capacity exceeded: max {max_samples} samples, attempted {attempted}"
    )]
    BufferCapacityExceeded {
        max_samples: usize,
        attempted: usize,
    },

    #[error("invalid audio pipeline configuration: {0}")]
    InvalidConfig(String),

    #[error("VAD engine error: {0}")]
    VadError(String),

    #[error("ASR engine error: {0}")]
    AsrError(String),

    /// Text-to-speech failed. The message names the failure class only, never text or audio.
    #[error("TTS engine error: {0}")]
    TtsError(String),

    #[error("audio memo is malformed: {0}")]
    MalformedMemo(String),

    #[error("audio memo format is not supported: {0}")]
    UnsupportedMemoFormat(String),

    #[error("audio memo is too large: max {max_bytes} bytes, got {got}")]
    MemoTooLarge { max_bytes: usize, got: usize },

    #[error("audio memo is too long: max {max_secs} s, declared or decoded {declared_ms} ms")]
    MemoTooLong { max_secs: u64, declared_ms: u64 },

    #[error("store error: {0}")]
    Store(#[from] StoreError),
}

/// Convenience result alias for `core-audio`.
pub type AudioResult<T> = Result<T, AudioError>;
