//! Runs the real ONNX models when a voice directory is given (`CORE_VOICE_TEST_DIR`, laid out like
//! `<data_dir>/voice/`). Ignored by default: CI has no weights and must not download any.
//!
//! `CORE_VOICE_TEST_DIR=<dir> cargo test -p core-voice --test real_models -- --ignored --nocapture`

use core_voice::{
    KokoroEngine, ParakeetEngine, SpeechToText, TextToSpeech, VoiceComponent, VoiceLayout,
    KOKORO_SAMPLE_RATE_HZ,
};

fn layout() -> Option<VoiceLayout> {
    std::env::var_os("CORE_VOICE_TEST_DIR").map(VoiceLayout::new)
}

#[test]
#[ignore = "needs CORE_VOICE_TEST_DIR with the ONNX runtime and the Kokoro files"]
fn kokoro_speaks_with_the_pinned_runtime() {
    let Some(layout) = layout() else { return };
    core_voice::init_runtime(&layout.ort_dylib()).expect("load onnxruntime");
    let mut tts = KokoroEngine::load(&layout).expect("kokoro");
    assert!(tts.voices().contains(&"af_heart".to_owned()));
    let started = std::time::Instant::now();
    let samples = tts
        .synthesize("Hello from the managed voice sidecar.", "af_heart", 1.0)
        .expect("speech");
    let seconds = samples.len() as f32 / KOKORO_SAMPLE_RATE_HZ as f32;
    let peak = samples.iter().fold(0.0_f32, |m, s| m.max(s.abs()));
    println!(
        "kokoro: {} samples ({seconds:.2} s of audio, peak {peak:.3}) in {:?}",
        samples.len(),
        started.elapsed()
    );
    assert!(seconds > 1.0 && seconds < 10.0, "{seconds}");
    assert!(peak > 0.01, "not silence");
    let mixed = tts
        .synthesize("A mixed voice.", "af_bella(2)+af_sky(1)", 1.2)
        .expect("mix");
    assert!(!mixed.is_empty());
}

#[test]
#[ignore = "needs CORE_VOICE_TEST_DIR with the ONNX runtime and the Parakeet files"]
fn parakeet_transcribes_kokoro_speech() {
    let Some(layout) = layout() else { return };
    if !layout.has_component(VoiceComponent::Stt) || !layout.has_component(VoiceComponent::Tts) {
        eprintln!("skipped: both components are needed");
        return;
    }
    core_voice::init_runtime(&layout.ort_dylib()).expect("load onnxruntime");
    let mut tts = KokoroEngine::load(&layout).expect("kokoro");
    let speech = tts
        .synthesize(
            "The quick brown fox jumps over the lazy dog.",
            "af_heart",
            1.0,
        )
        .expect("speech");
    // 24 kHz to 16 kHz through the WAV decoder's resampler.
    let wav =
        core_voice::encode_wav_pcm16_mono(&speech, KOKORO_SAMPLE_RATE_HZ, usize::MAX).expect("wav");
    let pcm = core_voice::decode_wav_16k(&wav).expect("pcm");
    let mut stt = ParakeetEngine::load(&layout).expect("parakeet");
    let text = stt.transcribe(&pcm).expect("transcript");
    println!("parakeet: {text}");
    assert!(text.to_lowercase().contains("fox"), "{text}");
}

/// The preprocessor and the decoder-joint graphs have the inputs [`ParakeetEngine`] feeds, with
/// these element types. Needs only the two small graphs, not the 652 MB encoder.
#[test]
#[ignore = "needs CORE_VOICE_TEST_DIR with the ONNX runtime, nemo128.onnx and the decoder"]
fn parakeet_small_graphs_match_the_engine() {
    use ort::{session::Session, value::ValueType};

    let Some(layout) = layout() else { return };
    core_voice::init_runtime(&layout.ort_dylib()).expect("load onnxruntime");
    let dir = layout.component_dir(VoiceComponent::Stt);
    let types = |file: &str| -> Vec<(String, String)> {
        let session = Session::builder()
            .unwrap()
            .commit_from_file(dir.join(file))
            .expect(file);
        session
            .inputs
            .iter()
            .map(|input| {
                let ty = match &input.input_type {
                    ValueType::Tensor { ty, shape, .. } => format!("{ty:?}{shape:?}"),
                    other => format!("{other:?}"),
                };
                (input.name.clone(), ty)
            })
            .collect()
    };
    let pre = types("nemo128.onnx");
    println!("nemo128: {pre:?}");
    assert_eq!(pre[0].0, "waveforms");
    assert!(pre[0].1.starts_with("Float32"));
    assert!(pre[1].1.starts_with("Int64"));
    let dec = types("decoder_joint-model.int8.onnx");
    println!("decoder: {dec:?}");
    let ty = |name: &str| dec.iter().find(|(n, _)| n == name).expect(name).1.clone();
    assert!(ty("encoder_outputs").starts_with("Float32"));
    assert!(ty("targets").starts_with("Int32"));
    assert!(ty("target_length").starts_with("Int32"));
    assert!(ty("input_states_1").starts_with("Float32"));
    assert!(ty("input_states_2").starts_with("Float32"));
}
