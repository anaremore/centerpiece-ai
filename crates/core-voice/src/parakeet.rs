//! NVIDIA Parakeet TDT 0.6B v3 speech-to-text (INT8 ONNX export by `istupakov`, CPU).
//!
//! Three graphs: `nemo128.onnx` turns 16 kHz samples into 128 log-mel features, the encoder turns
//! those into one vector per 80 ms frame, and the decoder-joint network is run greedily over the
//! frames as a Token-and-Duration Transducer: each step yields a token (or blank) and how many
//! frames to skip. The same algorithm as `onnx-asr`'s `NemoConformerTdt`.

use ort::{
    session::Session,
    value::{Tensor, TensorRef, ValueType},
};
use zeroize::Zeroizing;

use crate::{
    kokoro::build_session,
    layout::{VoiceComponent, VoiceLayout, STT_FILES},
    SpeechToText, VoiceError, VoiceResult,
};

/// Parakeet's input rate.
pub const PARAKEET_SAMPLE_RATE_HZ: u32 = 16_000;
/// Tokens emitted on one frame, at most, before the decoder is moved on.
const MAX_TOKENS_PER_STEP: usize = 10;
/// Vocabulary entries accepted, at most.
const MAX_VOCAB: usize = 65_536;
/// Shortest input passed to the model (a quarter second); shorter input is padded with silence.
const MIN_SAMPLES: usize = 4_000;

pub struct ParakeetEngine {
    preprocessor: Session,
    encoder: Session,
    decoder: Session,
    vocab: Vec<String>,
    blank: usize,
    /// Shapes of the decoder's two LSTM states, batch 1.
    state_shapes: [Vec<i64>; 2],
}

impl ParakeetEngine {
    /// Loads `<voice_dir>/stt/`. Call [`crate::init_runtime`] first.
    pub fn load(layout: &VoiceLayout) -> VoiceResult<Self> {
        if !layout.has_component(VoiceComponent::Stt) {
            return Err(VoiceError::Missing("speech-to-text".to_owned()));
        }
        let dir = layout.component_dir(VoiceComponent::Stt);
        let vocab_text = std::fs::read_to_string(dir.join(STT_FILES[3]))?;
        let (vocab, blank) = parse_vocab(&vocab_text)?;
        let preprocessor = build_session(&dir.join(STT_FILES[0]))?;
        let encoder = build_session(&dir.join(STT_FILES[1]))?;
        let decoder = build_session(&dir.join(STT_FILES[2]))?;
        let state_shape = |name: &str| -> VoiceResult<Vec<i64>> {
            let outlet = decoder
                .inputs
                .iter()
                .find(|input| input.name == name)
                .ok_or_else(|| VoiceError::Missing(format!("decoder input {name}")))?;
            let ValueType::Tensor { shape, .. } = &outlet.input_type else {
                return Err(VoiceError::Missing(format!("decoder input {name}")));
            };
            // The batch dimension is dynamic (-1); it is 1 here.
            Ok(shape.iter().map(|d| if *d < 0 { 1 } else { *d }).collect())
        };
        let state_shapes = [
            state_shape("input_states_1")?,
            state_shape("input_states_2")?,
        ];
        Ok(Self {
            preprocessor,
            encoder,
            decoder,
            vocab,
            blank,
            state_shapes,
        })
    }

    fn features(&mut self, pcm: &[f32]) -> VoiceResult<(Vec<f32>, [usize; 3], i64)> {
        let len = i64::try_from(pcm.len()).map_err(VoiceError::inference)?;
        let outputs = self
            .preprocessor
            .run(ort::inputs![
                "waveforms" => TensorRef::from_array_view(([1, len], pcm)).map_err(VoiceError::inference)?,
                "waveforms_lens" => TensorRef::from_array_view(([1_i64], [len].as_slice())).map_err(VoiceError::inference)?,
            ])
            .map_err(VoiceError::inference)?;
        let (shape, data) = outputs["features"]
            .try_extract_tensor::<f32>()
            .map_err(VoiceError::inference)?;
        let dims = dims3(shape)?;
        let (_, lens) = outputs["features_lens"]
            .try_extract_tensor::<i64>()
            .map_err(VoiceError::inference)?;
        let features_len = *lens
            .first()
            .ok_or_else(|| VoiceError::inference("no length"))?;
        Ok((data.to_vec(), dims, features_len))
    }

    fn encode(
        &mut self,
        features: &[f32],
        dims: [usize; 3],
        features_len: i64,
    ) -> VoiceResult<(Vec<f32>, usize, usize)> {
        let shape = dims.map(|d| d as i64);
        let outputs = self
            .encoder
            .run(ort::inputs![
                "audio_signal" => TensorRef::from_array_view((shape, features)).map_err(VoiceError::inference)?,
                "length" => TensorRef::from_array_view(([1_i64], [features_len].as_slice())).map_err(VoiceError::inference)?,
            ])
            .map_err(VoiceError::inference)?;
        let (shape, data) = outputs["outputs"]
            .try_extract_tensor::<f32>()
            .map_err(VoiceError::inference)?;
        // [1, D, T]
        let [_, dim, frames] = dims3(shape)?;
        let (_, lens) = outputs["encoded_lengths"]
            .try_extract_tensor::<i64>()
            .map_err(VoiceError::inference)?;
        let valid = lens
            .first()
            .and_then(|len| usize::try_from(*len).ok())
            .unwrap_or(frames)
            .min(frames);
        // Frame-major, so that each step reads one contiguous vector.
        let mut by_frame = vec![0.0_f32; dim * valid];
        for d in 0..dim {
            for t in 0..valid {
                by_frame[t * dim + d] = data[d * frames + t];
            }
        }
        Ok((by_frame, dim, valid))
    }

    /// One decoder-joint step: `(token logits, duration logits, new states)`.
    fn step(
        &mut self,
        frame: &[f32],
        prev_token: i32,
        states: &[Vec<f32>; 2],
    ) -> VoiceResult<(usize, usize, [Vec<f32>; 2])> {
        let dim = i64::try_from(frame.len()).map_err(VoiceError::inference)?;
        let outputs = self
            .decoder
            .run(ort::inputs![
                "encoder_outputs" => TensorRef::from_array_view(([1, dim, 1], frame)).map_err(VoiceError::inference)?,
                "targets" => Tensor::from_array(([1_i64, 1], vec![prev_token])).map_err(VoiceError::inference)?,
                "target_length" => Tensor::from_array(([1_i64], vec![1_i32])).map_err(VoiceError::inference)?,
                "input_states_1" => TensorRef::from_array_view((self.state_shapes[0].clone(), states[0].as_slice())).map_err(VoiceError::inference)?,
                "input_states_2" => TensorRef::from_array_view((self.state_shapes[1].clone(), states[1].as_slice())).map_err(VoiceError::inference)?,
            ])
            .map_err(VoiceError::inference)?;
        let (_, logits) = outputs["outputs"]
            .try_extract_tensor::<f32>()
            .map_err(VoiceError::inference)?;
        let vocab_size = self.vocab.len();
        if logits.len() <= vocab_size {
            return Err(VoiceError::inference("the joint network has no durations"));
        }
        let token = argmax(&logits[..vocab_size]);
        let duration = argmax(&logits[vocab_size..]);
        let next = |name: &str| -> VoiceResult<Vec<f32>> {
            Ok(outputs[name]
                .try_extract_tensor::<f32>()
                .map_err(VoiceError::inference)?
                .1
                .to_vec())
        };
        Ok((
            token,
            duration,
            [next("output_states_1")?, next("output_states_2")?],
        ))
    }
}

fn dims3(shape: &[i64]) -> VoiceResult<[usize; 3]> {
    match shape {
        [a, b, c] => Ok([*a, *b, *c].map(|d| usize::try_from(d).unwrap_or(0))),
        _ => Err(VoiceError::inference("unexpected tensor rank")),
    }
}

fn argmax(values: &[f32]) -> usize {
    values
        .iter()
        .enumerate()
        .fold((0, f32::NEG_INFINITY), |best, (i, v)| {
            if *v > best.1 {
                (i, *v)
            } else {
                best
            }
        })
        .0
}

impl SpeechToText for ParakeetEngine {
    fn transcribe(&mut self, pcm_16k: &[f32]) -> VoiceResult<String> {
        let padded;
        let pcm = if pcm_16k.len() < MIN_SAMPLES {
            let mut short = Zeroizing::new(vec![0.0_f32; MIN_SAMPLES]);
            short[..pcm_16k.len()].copy_from_slice(pcm_16k);
            padded = short;
            padded.as_slice()
        } else {
            pcm_16k
        };
        let (features, dims, features_len) = self.features(pcm)?;
        let features = Zeroizing::new(features);
        let (frames, dim, count) = self.encode(&features, dims, features_len)?;
        drop(features);
        let frames = Zeroizing::new(frames);
        let mut states = [
            vec![0.0_f32; self.state_shapes[0].iter().product::<i64>().max(0) as usize],
            vec![0.0_f32; self.state_shapes[1].iter().product::<i64>().max(0) as usize],
        ];
        let blank = self.blank;
        let mut tokens: Vec<usize> = Vec::new();
        let mut t = 0;
        let mut emitted = 0;
        while t < count {
            let prev = tokens.last().copied().unwrap_or(blank);
            let prev = i32::try_from(prev).map_err(VoiceError::inference)?;
            let frame = &frames[t * dim..(t + 1) * dim];
            let (token, duration, next_states) = self.step(frame, prev, &states)?;
            if token != blank {
                states = next_states;
                tokens.push(token);
                emitted += 1;
            }
            if duration > 0 {
                t += duration;
                emitted = 0;
            } else if token == blank || emitted == MAX_TOKENS_PER_STEP {
                t += 1;
                emitted = 0;
            }
        }
        Ok(decode_tokens(&self.vocab, &tokens))
    }
}

/// Reads `vocab.txt` (`<piece> <id>` per line, ids `0..n`). Returns the pieces and the id of
/// `<blk>`, the blank (the last one).
pub fn parse_vocab(text: &str) -> VoiceResult<(Vec<String>, usize)> {
    let bad = |what: &str| VoiceError::Missing(format!("vocab.txt {what}"));
    let mut vocab: Vec<Option<String>> = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let (piece, id) = line.rsplit_once(' ').ok_or_else(|| bad("is malformed"))?;
        let id: usize = id.trim().parse().map_err(|_| bad("is malformed"))?;
        if id >= MAX_VOCAB {
            return Err(bad("is too large"));
        }
        if vocab.len() <= id {
            vocab.resize(id + 1, None);
        }
        vocab[id] = Some(piece.to_owned());
    }
    let vocab: Vec<String> = vocab
        .into_iter()
        .collect::<Option<_>>()
        .ok_or_else(|| bad("has gaps"))?;
    let blank = vocab
        .iter()
        .position(|piece| piece == "<blk>")
        .ok_or_else(|| bad("has no <blk>"))?;
    Ok((vocab, blank))
}

/// Joins SentencePiece pieces: `▁` starts a word. Special `<…>` tokens are dropped.
#[must_use]
pub fn decode_tokens(vocab: &[String], tokens: &[usize]) -> String {
    let mut text = String::new();
    for piece in tokens.iter().filter_map(|t| vocab.get(*t)) {
        if piece.starts_with('<') && piece.ends_with('>') {
            continue;
        }
        text.push_str(&piece.replace('\u{2581}', " "));
    }
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vocabulary_parses_and_finds_the_blank() {
        let text = "<unk> 0\n\u{2581}hel 1\nlo 2\n\u{2581}world 3\n, 4\n<blk> 5\n";
        let (vocab, blank) = parse_vocab(text).expect("vocab");
        assert_eq!(vocab.len(), 6);
        assert_eq!(blank, 5);
        assert_eq!(decode_tokens(&vocab, &[1, 2, 4, 3, 0, 5]), "hello, world");
        assert!(parse_vocab("a 0\nb 2\n<blk> 3\n").is_err(), "gap");
        assert!(parse_vocab("a 0\n").is_err(), "no blank");
        assert!(parse_vocab("a x\n").is_err(), "not a number");
        assert!(parse_vocab("a 999999\n").is_err(), "too large");
    }

    #[test]
    fn argmax_picks_the_first_largest() {
        assert_eq!(argmax(&[0.1, 0.9, 0.9, -1.0]), 1);
        assert_eq!(argmax(&[f32::NAN, 0.5]), 1);
    }
}
