#![allow(dead_code)] // Each test binary uses a different part of this module.

use std::collections::hash_map::DefaultHasher;
use std::env::consts::EXE_SUFFIX;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use core_mcp::{McpToolCall, StdioServerConfig};
use serde_json::Value;
use tempfile::TempDir;

/// Compiles the fake server on first use. It is not a Cargo target, because Cargo would then also
/// build it into `target/release` next to the real programs.
fn fake_server_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let mut hasher = DefaultHasher::new();
        include_str!("fake_server.rs").hash(&mut hasher);
        let name = format!("fake-mcp-{:016x}{EXE_SUFFIX}", hasher.finish());
        let target_dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let binary = target_dir.join(&name);
        if binary.exists() {
            return binary;
        }

        // Built elsewhere and then moved, so that another test process never sees half a file.
        let build_dir = TempDir::new_in(target_dir).expect("build dir");
        let unfinished = build_dir.path().join(&name);
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let output = Command::new(rustc)
            .args([
                "--edition=2021",
                "-Dwarnings",
                "--crate-name=fake_mcp",
                "-o",
            ])
            .arg(&unfinished)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/fake_server.rs"))
            .output()
            .expect("run rustc");
        assert!(
            output.status.success(),
            "could not compile the fake server: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let moved = fs::rename(&unfinished, &binary);
        assert!(moved.is_ok() || binary.exists(), "{moved:?}");
        binary
    })
}

/// Configuration of a fake server, and the log of what it receives.
pub struct FakeServer {
    dir: TempDir,
}

impl FakeServer {
    pub fn new() -> Self {
        Self {
            dir: TempDir::new().expect("temp dir"),
        }
    }

    pub fn config(&self) -> StdioServerConfig {
        let mut config = StdioServerConfig::new(fake_server_binary());
        config.args = vec![self.log_path().into()];
        config
    }

    fn log_path(&self) -> PathBuf {
        self.dir.path().join("log")
    }

    pub fn log(&self) -> Vec<String> {
        fs::read_to_string(self.log_path())
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// How many signs of life the descendant started by the `hang` tool has given.
    pub fn descendant_beats(&self) -> u64 {
        fs::metadata(self.dir.path().join("log.descendant")).map_or(0, |meta| meta.len())
    }
}

pub fn call(server: &str, tool: &str, arguments: Value) -> McpToolCall {
    McpToolCall::new(server, tool, arguments.as_object().expect("object")).expect("call")
}
