//! Curated Kokoro-82M v1.0 voice catalog and strict voice/speed validation (Issue #108a, ADR-068).
//!
//! Kokoro-82M's pinned `voices-v1.0.bin` pack already bundles multiple English voices and the ONNX
//! graph natively accepts a scalar `speed` input. This module exposes a curated catalog of those
//! bundled voices, dynamically filters it against the installed pack when present, and validates
//! voice IDs and speaking rates strictly before synthesis or persistence.

use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};

use crate::{
    kokoro::is_english_voice,
    layout::{VoiceComponent, VoiceLayout, TTS_FILES},
    npy::read_voice_pack_names,
    VoiceError, VoiceResult,
};

/// Slowest Kokoro speaking rate accepted by the UI and settings API.
pub const KOKORO_SPEED_MIN: f32 = 0.75;
/// Fastest Kokoro speaking rate accepted by the UI and settings API.
pub const KOKORO_SPEED_MAX: f32 = 1.50;
/// Accepted Kokoro speaking-rate range (`0.75..=1.50`).
pub const KOKORO_SPEED_RANGE: RangeInclusive<f32> = KOKORO_SPEED_MIN..=KOKORO_SPEED_MAX;
/// Default Kokoro speaking rate.
pub const DEFAULT_KOKORO_SPEED: f32 = 1.0;
/// Longest Kokoro voice id (`[a-z0-9_]{1,32}`).
pub const MAX_KOKORO_VOICE_ID_LEN: usize = 32;

/// Metadata for one selectable Kokoro voice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KokoroVoiceInfo {
    pub id: String,
    pub label: String,
    pub accent: String,
    pub gender: String,
}

struct VoiceSpec {
    id: &'static str,
    label: &'static str,
    accent: &'static str,
    gender: &'static str,
}

impl VoiceSpec {
    fn to_info(&self) -> KokoroVoiceInfo {
        KokoroVoiceInfo {
            id: self.id.to_owned(),
            label: self.label.to_owned(),
            accent: self.accent.to_owned(),
            gender: self.gender.to_owned(),
        }
    }
}

/// Curated high-quality English voices bundled in Kokoro-82M v1.0 (`voices-v1.0.bin`).
const CURATED_VOICES: &[VoiceSpec] = &[
    VoiceSpec {
        id: "af_heart",
        label: "Heart (US, warm)",
        accent: "US",
        gender: "female",
    },
    VoiceSpec {
        id: "af_bella",
        label: "Bella (US)",
        accent: "US",
        gender: "female",
    },
    VoiceSpec {
        id: "af_nicole",
        label: "Nicole (US, soft)",
        accent: "US",
        gender: "female",
    },
    VoiceSpec {
        id: "af_sarah",
        label: "Sarah (US)",
        accent: "US",
        gender: "female",
    },
    VoiceSpec {
        id: "af_sky",
        label: "Sky (US, crisp)",
        accent: "US",
        gender: "female",
    },
    VoiceSpec {
        id: "am_adam",
        label: "Adam (US)",
        accent: "US",
        gender: "male",
    },
    VoiceSpec {
        id: "am_michael",
        label: "Michael (US)",
        accent: "US",
        gender: "male",
    },
    VoiceSpec {
        id: "bf_emma",
        label: "Emma (UK)",
        accent: "UK",
        gender: "female",
    },
    VoiceSpec {
        id: "bf_isabella",
        label: "Isabella (UK)",
        accent: "UK",
        gender: "female",
    },
    VoiceSpec {
        id: "bm_george",
        label: "George (UK)",
        accent: "UK",
        gender: "male",
    },
    VoiceSpec {
        id: "bm_lewis",
        label: "Lewis (UK)",
        accent: "UK",
        gender: "male",
    },
];

/// Full curated Kokoro English voice catalog, in display order (`af_heart` first).
#[must_use]
pub fn kokoro_voice_catalog() -> Vec<KokoroVoiceInfo> {
    CURATED_VOICES.iter().map(VoiceSpec::to_info).collect()
}

/// Curated Kokoro voices filtered to those actually present in `pack_voices`, preserving display
/// order.
#[must_use]
pub fn kokoro_voices_for_pack(pack_voices: &[String]) -> Vec<KokoroVoiceInfo> {
    CURATED_VOICES
        .iter()
        .filter(|spec| pack_voices.iter().any(|id| id == spec.id))
        .map(VoiceSpec::to_info)
        .collect()
}

/// Reads the English voice IDs present in `<voice_dir>/tts/voices-v1.0.bin` without decoding the
/// style tensors. Returns `None` when TTS is not installed or the file is not a valid voice pack.
#[must_use]
pub fn installed_voice_pack_ids(layout: &VoiceLayout) -> Option<Vec<String>> {
    if !layout.has_component(VoiceComponent::Tts) {
        return None;
    }
    let path = layout.component_dir(VoiceComponent::Tts).join(TTS_FILES[1]);
    let file = std::fs::File::open(path).ok()?;
    read_voice_pack_names(std::io::BufReader::new(file), is_english_voice).ok()
}

/// Curated Kokoro voices available for `layout`: filtered against the installed `voices-v1.0.bin`
/// when present and valid, otherwise the full curated catalog.
#[must_use]
pub fn kokoro_voices_in_layout(layout: &VoiceLayout) -> Vec<KokoroVoiceInfo> {
    match installed_voice_pack_ids(layout) {
        Some(ids) => {
            let filtered = kokoro_voices_for_pack(&ids);
            if filtered.is_empty() {
                kokoro_voice_catalog()
            } else {
                filtered
            }
        }
        None => kokoro_voice_catalog(),
    }
}

/// Strict syntax check for a single Kokoro voice id: `[a-z0-9_]{1,32}`.
#[must_use]
pub fn is_valid_kokoro_voice_id_syntax(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_KOKORO_VOICE_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Validates a Kokoro voice id strictly (`[a-z0-9_]{1,32}` and known in `available`, or in the
/// curated catalog when `available` is `None`).
pub fn validate_kokoro_voice_id(id: &str, available: Option<&[String]>) -> VoiceResult<()> {
    if !is_valid_kokoro_voice_id_syntax(id) {
        return Err(VoiceError::invalid(
            "voice must be 1 to 32 lowercase letters, digits or underscores",
        ));
    }
    let known = match available {
        Some(loaded) => loaded.iter().any(|voice| voice == id),
        None => CURATED_VOICES.iter().any(|spec| spec.id == id),
    };
    if known {
        Ok(())
    } else {
        Err(VoiceError::invalid("voice: unknown Kokoro voice id"))
    }
}

/// Validates a Kokoro speaking rate (`speed: f32`, finite, within `0.75..=1.50`).
pub fn validate_kokoro_speed(speed: f32) -> VoiceResult<f32> {
    if speed.is_finite() && KOKORO_SPEED_RANGE.contains(&speed) {
        Ok(speed)
    } else {
        Err(VoiceError::invalid(format!(
            "speed must be a finite number between {KOKORO_SPEED_MIN:.2} and {KOKORO_SPEED_MAX:.2}"
        )))
    }
}

/// Coarse speaking-rate bucket for PII-free logs and audit events.
#[must_use]
pub fn speed_bucket(speed: f32) -> &'static str {
    if !speed.is_finite() {
        "invalid"
    } else if speed < 0.90 {
        "slow"
    } else if speed <= 1.10 {
        "normal"
    } else if speed <= 1.30 {
        "fast"
    } else {
        "very_fast"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::npy::tests::pack;

    #[test]
    fn curated_catalog_contains_expected_bundled_voices_with_valid_syntax() {
        let catalog = kokoro_voice_catalog();
        assert_eq!(catalog.len(), 11);
        assert_eq!(catalog[0].id, crate::DEFAULT_TTS_VOICE);
        for voice in &catalog {
            assert!(
                is_valid_kokoro_voice_id_syntax(&voice.id),
                "invalid id {}",
                voice.id
            );
            assert!(!voice.label.is_empty());
            assert!(matches!(voice.accent.as_str(), "US" | "UK"));
            assert!(matches!(voice.gender.as_str(), "female" | "male"));
            assert!(validate_kokoro_voice_id(&voice.id, None).is_ok());
        }
    }

    #[test]
    fn voice_id_validation_accepts_known_bundled_voices_and_rejects_bad_ones() {
        for good in ["af_heart", "af_bella", "am_adam", "bf_emma", "bm_george"] {
            assert!(validate_kokoro_voice_id(good, None).is_ok(), "{good}");
        }
        for bad in [
            "",
            " ",
            "unknown_voice",
            "jf_alpha",
            "../etc/passwd",
            "af_heart/../../x",
            "AF_HEART",
            "af-heart",
            "af heart",
            "af_heart\n",
            "af_bella(2)+af_sky(1)",
            &"a".repeat(MAX_KOKORO_VOICE_ID_LEN + 1),
        ] {
            assert!(validate_kokoro_voice_id(bad, None).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn voice_id_validation_and_catalog_filter_respect_loaded_pack() {
        let loaded = vec![
            "af_bella".to_owned(),
            "af_heart".to_owned(),
            "bm_george".to_owned(),
        ];
        assert!(validate_kokoro_voice_id("af_bella", Some(&loaded)).is_ok());
        // Valid in the full catalog, but absent from this loaded pack: rejected.
        assert!(validate_kokoro_voice_id("am_adam", Some(&loaded)).is_err());
        // Path traversal / malformed still rejected even if somehow listed.
        let poisoned = vec!["../evil".to_owned()];
        assert!(validate_kokoro_voice_id("../evil", Some(&poisoned)).is_err());

        let filtered = kokoro_voices_for_pack(&loaded);
        let ids: Vec<&str> = filtered.iter().map(|v| v.id.as_str()).collect();
        // Curated display order (`af_heart` first) is preserved.
        assert_eq!(ids, vec!["af_heart", "af_bella", "bm_george"]);
    }

    #[test]
    fn layout_catalog_reads_real_voice_pack_names_without_decoding_tensors() {
        let dir = tempfile::tempdir().expect("dir");
        let layout = VoiceLayout::new(dir.path());
        // Not installed yet -> full curated catalog.
        assert_eq!(kokoro_voices_in_layout(&layout).len(), 11);

        let tts_dir = layout.component_dir(VoiceComponent::Tts);
        std::fs::create_dir_all(&tts_dir).expect("mkdir");
        std::fs::write(tts_dir.join(TTS_FILES[0]), b"onnx").expect("model");
        std::fs::write(
            tts_dir.join(TTS_FILES[1]),
            pack(&[("bf_emma", 0.1), ("af_heart", 0.2), ("zf_xiaobei", 0.3)]),
        )
        .expect("pack");

        let ids = installed_voice_pack_ids(&layout).expect("pack ids");
        assert_eq!(ids, vec!["af_heart", "bf_emma"]);
        let catalog = kokoro_voices_in_layout(&layout);
        let catalog_ids: Vec<&str> = catalog.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(catalog_ids, vec!["af_heart", "bf_emma"]);
    }

    #[test]
    fn speed_validation_enforces_finite_kokoro_bounds() {
        for good in [0.75_f32, 0.85, 1.0, 1.15, 1.3, 1.5] {
            assert_eq!(validate_kokoro_speed(good).expect("valid"), good);
        }
        for bad in [
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            -1.0,
            0.0,
            0.1,
            0.74,
            1.51,
            2.0,
            5.0,
        ] {
            assert!(validate_kokoro_speed(bad).is_err(), "{bad}");
        }
        assert_eq!(speed_bucket(0.8), "slow");
        assert_eq!(speed_bucket(1.0), "normal");
        assert_eq!(speed_bucket(1.2), "fast");
        assert_eq!(speed_bucket(1.45), "very_fast");
        assert_eq!(speed_bucket(f32::NAN), "invalid");
    }
}
