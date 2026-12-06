//! Where the managed voice files live under `<data_dir>/voice/`. The installer in `core-api` writes
//! exactly these paths; the sidecar only reads them.

use std::path::{Path, PathBuf};

/// The two parts of the managed voice, installable on their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VoiceComponent {
    /// Speech-to-text: Parakeet TDT 0.6B v3.
    Stt,
    /// Text-to-speech: Kokoro-82M v1.0.
    Tts,
}

impl VoiceComponent {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stt => "stt",
            Self::Tts => "tts",
        }
    }
}

/// Files of the Parakeet component, in `<voice_dir>/stt/`.
pub const STT_FILES: [&str; 5] = [
    "nemo128.onnx",
    "encoder-model.int8.onnx",
    "decoder_joint-model.int8.onnx",
    "vocab.txt",
    "config.json",
];

/// Files of the Kokoro component, in `<voice_dir>/tts/`.
pub const TTS_FILES: [&str; 2] = ["kokoro-v1.0.int8.onnx", "voices-v1.0.bin"];

/// The file name of the ONNX Runtime shared library on this operating system.
#[must_use]
pub const fn ort_dylib_name() -> &'static str {
    if cfg!(windows) {
        "onnxruntime.dll"
    } else if cfg!(target_os = "macos") {
        "libonnxruntime.dylib"
    } else {
        "libonnxruntime.so"
    }
}

/// Paths inside one voice directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceLayout {
    root: PathBuf,
}

impl VoiceLayout {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `<voice_dir>/lib/<ort_dylib_name>`.
    #[must_use]
    pub fn ort_dylib(&self) -> PathBuf {
        self.root.join("lib").join(ort_dylib_name())
    }

    /// `<voice_dir>/stt` or `<voice_dir>/tts`.
    #[must_use]
    pub fn component_dir(&self, component: VoiceComponent) -> PathBuf {
        self.root.join(component.as_str())
    }

    /// Every file of `component`, in its directory.
    #[must_use]
    pub fn component_files(&self, component: VoiceComponent) -> Vec<PathBuf> {
        let dir = self.component_dir(component);
        let names: &[&str] = match component {
            VoiceComponent::Stt => &STT_FILES,
            VoiceComponent::Tts => &TTS_FILES,
        };
        names.iter().map(|name| dir.join(name)).collect()
    }

    /// Whether every file of `component` is a regular file (not a link) that is not empty. Sizes
    /// and digests are the installer's job, recorded in `manifest.json`.
    #[must_use]
    pub fn has_component(&self, component: VoiceComponent) -> bool {
        self.component_files(component)
            .iter()
            .all(|path| is_regular_nonempty(path))
    }

    /// `<voice_dir>/manifest.json`, written last by the installer.
    #[must_use]
    pub fn manifest(&self) -> PathBuf {
        self.root.join("manifest.json")
    }

    /// `<voice_dir>/.staging`, where downloads stream before they are verified and renamed.
    #[must_use]
    pub fn staging(&self) -> PathBuf {
        self.root.join(".staging")
    }
}

fn is_regular_nonempty(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file() && meta.len() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_component_counts_only_when_every_file_is_there() {
        let dir = tempfile::tempdir().expect("dir");
        let layout = VoiceLayout::new(dir.path());
        assert!(!layout.has_component(VoiceComponent::Tts));
        std::fs::create_dir_all(layout.component_dir(VoiceComponent::Tts)).expect("mkdir");
        let files = layout.component_files(VoiceComponent::Tts);
        std::fs::write(&files[0], b"x").expect("write");
        assert!(!layout.has_component(VoiceComponent::Tts));
        // An empty file is a failed download, not a model.
        std::fs::write(&files[1], b"").expect("write");
        assert!(!layout.has_component(VoiceComponent::Tts));
        std::fs::write(&files[1], b"x").expect("write");
        assert!(layout.has_component(VoiceComponent::Tts));
        assert!(layout.ort_dylib().starts_with(dir.path().join("lib")));
    }
}
