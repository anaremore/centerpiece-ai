//! The managed local voice sidecar (Issue #35a, ADR-024).
//!
//! `<daemon> voice-serve` runs this crate in a child process of the daemon: speech-to-text with
//! NVIDIA Parakeet TDT 0.6B v3 and text-to-speech with Kokoro-82M v1.0, both as INT8 ONNX graphs on
//! the CPU, behind a small OpenAI-compatible HTTP server on loopback ([`serve_voice`]).
//!
//! - ONNX Runtime is loaded at run time from `<voice_dir>/lib/` (`ort` with `load-dynamic`), so
//!   neither `cargo build` nor `cargo test` downloads or compiles anything native. The library and
//!   the weights are put there by the daemon's pinned, SHA-256-verified installer, only when the
//!   user asks for it; nothing here ever reaches the network.
//! - Audio stays in RAM, in [`zeroize::Zeroizing`] buffers, and is never written to disk. One
//!   transcription and one synthesis run at a time.
//! - The server refuses any bind address that is not loopback.
#![forbid(unsafe_code)]

mod catalog;
mod engine;
mod error;
mod kokoro;
mod kokoro_vocab;
mod layout;
mod mix;
mod npy;
mod parakeet;
mod piper;
mod server;
mod wav;

pub use catalog::{
    installed_voice_pack_ids, is_valid_kokoro_voice_id_syntax, kokoro_voice_catalog,
    kokoro_voices_for_pack, kokoro_voices_in_layout, speed_bucket, validate_kokoro_speed,
    validate_kokoro_voice_id, KokoroVoiceInfo, DEFAULT_KOKORO_SPEED, KOKORO_SPEED_MAX,
    KOKORO_SPEED_MIN, KOKORO_SPEED_RANGE, MAX_KOKORO_VOICE_ID_LEN,
};
pub use core_audio::DEFAULT_TTS_VOICE;
pub use engine::{SpeechToText, TextToSpeech};
pub use error::{VoiceError, VoiceResult};
pub use kokoro::{is_english_voice, KokoroEngine, KOKORO_MAX_TOKENS, KOKORO_SAMPLE_RATE_HZ};
pub use layout::{ort_dylib_name, VoiceComponent, VoiceLayout, STT_FILES, TTS_FILES};
pub use mix::{parse_voice_mix, VoiceMix, MAX_VOICE_MIX_PARTS};
pub use npy::{read_voice_pack, read_voice_pack_names};
pub use parakeet::{decode_tokens, parse_vocab, ParakeetEngine, PARAKEET_SAMPLE_RATE_HZ};
pub use piper::{PiperEngine, PIPER_CONFIG_FILE, PIPER_DEFAULT_VOICE, PIPER_MODEL_FILE};
pub use server::{
    loopback_bind, ready_line, router, serve_voice, VoiceServerState, KOKORO_MODEL_ID,
    MAX_SPEECH_BODY_BYTES, MAX_TRANSCRIPTION_BYTES, PARAKEET_MODEL_ID, READY_PREFIX,
};
pub use wav::{decode_wav_16k, encode_wav_pcm16_mono};

/// Threads of each ONNX Runtime session (`intra_op_num_threads`).
/// Measured sweet spot on multi-core CPUs (6 avoids cross-CCD overhead while outperforming 4).
pub const INTRA_OP_THREADS: usize = 6;

/// Loads ONNX Runtime from `dylib` (the pinned library in `<voice_dir>/lib/`) and commits the
/// process-wide environment. Call it once, before any engine is loaded.
pub fn init_runtime(dylib: &std::path::Path) -> VoiceResult<()> {
    let path = dylib
        .to_str()
        .ok_or_else(|| VoiceError::Runtime("the library path is not UTF-8".to_owned()))?;
    ort::init_from(path)
        .with_name("voice")
        .commit()
        .map(|_| ())
        .map_err(|err| VoiceError::Runtime(err.to_string()))
}
