//! Errors name a failure class only: never the audio, the text being spoken or a transcript.

use thiserror::Error;

pub type VoiceResult<T> = Result<T, VoiceError>;

#[derive(Debug, Error)]
pub enum VoiceError {
    /// The request is malformed or out of bounds. The message is safe to return to the client.
    #[error("{0}")]
    Invalid(String),
    /// The voice directory lacks a file a component needs.
    #[error("the voice files are missing or incomplete: {0}")]
    Missing(String),
    /// ONNX Runtime could not be loaded or a session could not be built.
    #[error("the ONNX runtime failed: {0}")]
    Runtime(String),
    /// A model run failed or returned something unexpected.
    #[error("inference failed: {0}")]
    Inference(String),
    /// The server may only listen on loopback.
    #[error("the voice server only listens on loopback (127.0.0.1 or ::1)")]
    NonLoopbackBind,
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

impl VoiceError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }

    pub(crate) fn inference(err: impl std::fmt::Display) -> Self {
        Self::Inference(err.to_string())
    }
}
