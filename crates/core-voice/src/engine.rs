//! The two engines the server drives. The ONNX ones are [`crate::ParakeetEngine`] and
//! [`crate::KokoroEngine`]; tests use fakes, so that no weights are needed to test the server.

use zeroize::Zeroizing;

use crate::VoiceResult;

/// Speech-to-text over 16 kHz mono samples in `[-1, 1]`.
pub trait SpeechToText: Send {
    fn transcribe(&mut self, pcm_16k: &[f32]) -> VoiceResult<String>;
}

/// Text-to-speech to mono samples at [`Self::sample_rate_hz`].
pub trait TextToSpeech: Send {
    /// The voices [`Self::synthesize`] accepts, sorted.
    fn voices(&self) -> Vec<String>;

    fn sample_rate_hz(&self) -> u32;

    /// `voice` is a voice name or a mix (`af_bella(2)+af_sky(1)`); `speed` is already validated.
    fn synthesize(
        &mut self,
        text: &str,
        voice: &str,
        speed: f32,
    ) -> VoiceResult<Zeroizing<Vec<f32>>>;
}
