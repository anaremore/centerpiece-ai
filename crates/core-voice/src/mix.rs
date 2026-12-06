//! Kokoro voice names and mixes: `af_heart`, or `af_bella(2)+af_sky(1)` for a weighted average of
//! voice styles (the syntax `Kokoro-FastAPI` uses).

use crate::{VoiceError, VoiceResult};

/// Voices in one mix, at most.
pub const MAX_VOICE_MIX_PARTS: usize = 8;
const MAX_VOICE_SPEC_CHARS: usize = 256;
const MAX_VOICE_NAME_CHARS: usize = 32;
const MAX_WEIGHT: f32 = 100.0;

/// A parsed voice mix: names with weights that sum to 1.
#[derive(Debug, Clone, PartialEq)]
pub struct VoiceMix {
    pub parts: Vec<(String, f32)>,
}

/// Parses `name` or `name(weight)+name(weight)+…`. Names are `[a-z0-9_]`; weights are positive
/// numbers up to 100, `1` when left out.
pub fn parse_voice_mix(spec: &str) -> VoiceResult<VoiceMix> {
    let bad = |what: &str| VoiceError::invalid(format!("voice: {what}"));
    let spec = spec.trim();
    if spec.is_empty() || spec.len() > MAX_VOICE_SPEC_CHARS {
        return Err(bad(
            "must be a voice name or a mix such as af_bella(2)+af_sky(1)",
        ));
    }
    let mut parts: Vec<(String, f32)> = Vec::new();
    for part in spec.split('+') {
        if parts.len() == MAX_VOICE_MIX_PARTS {
            return Err(bad("too many voices in the mix"));
        }
        let part = part.trim();
        let (name, weight) = match part.split_once('(') {
            Some((name, rest)) => {
                let number = rest
                    .strip_suffix(')')
                    .ok_or_else(|| bad("a weight must be closed with ')'"))?;
                let weight: f32 = number
                    .trim()
                    .parse()
                    .map_err(|_| bad("a weight must be a number"))?;
                (name.trim(), weight)
            }
            None => (part, 1.0),
        };
        if name.is_empty()
            || name.len() > MAX_VOICE_NAME_CHARS
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(bad("unknown voice name"));
        }
        if !weight.is_finite() || weight <= 0.0 || weight > MAX_WEIGHT {
            return Err(bad("a weight must be above 0 and at most 100"));
        }
        if let Some(existing) = parts.iter_mut().find(|(n, _)| n == name) {
            existing.1 += weight;
        } else {
            parts.push((name.to_owned(), weight));
        }
    }
    let total: f32 = parts.iter().map(|(_, w)| w).sum();
    for part in &mut parts {
        part.1 /= total;
    }
    Ok(VoiceMix { parts })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_weighted_mixes_parse() {
        let single = parse_voice_mix("af_heart").expect("single");
        assert_eq!(single.parts, vec![("af_heart".to_owned(), 1.0)]);
        let mix = parse_voice_mix("af_bella(2)+af_sky(1)").expect("mix");
        assert_eq!(mix.parts.len(), 2);
        assert!((mix.parts[0].1 - 2.0 / 3.0).abs() < 1e-6);
        assert!((mix.parts[1].1 - 1.0 / 3.0).abs() < 1e-6);
        let spaced = parse_voice_mix(" af_bella ( 1.5 ) + am_adam ").expect("spaced");
        assert_eq!(spaced.parts[0].0, "af_bella");
        // The same voice twice adds up.
        let twice = parse_voice_mix("af_sky+af_sky(3)").expect("twice");
        assert_eq!(twice.parts, vec![("af_sky".to_owned(), 1.0)]);
    }

    #[test]
    fn malformed_mixes_are_refused() {
        for bad in [
            "",
            "+",
            "af_bella(",
            "af_bella(2",
            "af_bella(x)",
            "af_bella(0)",
            "af_bella(-1)",
            "af_bella(1000)",
            "af_bella(NaN)",
            "af_bella(inf)",
            "../etc/passwd",
            "AF_BELLA",
            "af bella",
            "af_heart+",
            &"a+".repeat(MAX_VOICE_MIX_PARTS + 1),
            &"x".repeat(MAX_VOICE_SPEC_CHARS + 1),
        ] {
            assert!(parse_voice_mix(bad).is_err(), "{bad}");
        }
    }
}
