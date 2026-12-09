//! Optional local `librespot` child supervisor for ESPHome voice satellites (Issue #116, ADR-073).
//!
//! - **Zero auto-downloads:** Detects an already-installed `librespot` binary from optional
//!   `[daemon.satellites] librespot_path` or `PATH`. When absent, `is_available()` returns `false`
//!   and the daemon degrades cleanly with no errors and no background tasks.
//! - **Hardened child management:** Spawns `librespot --name "<Room> Speaker" --backend pipe
//!   --format S16 --bitrate 160 --disable-audio-cache` with `.env_clear()` + a small OS allowlist,
//!   `stdin(null)`, `stdout(piped)`, `stderr(null)`, and `process-wrap` (`KillOnDrop` + Job Object
//!   / `CREATE_NO_WINDOW` on Windows, `ProcessGroup::leader()` on Unix).
//! - **RAM-only PCM pipe:** Reads 4-byte-aligned 44.1 kHz stereo S16LE PCM frames directly from
//!   `stdout` into [`SatelliteAudioBridge::publish_pcm`] (zero disk writes) and fires `on_activity`
//!   when non-silent playback begins so the satellite's ESPHome `media_player` starts streaming.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use core_api::{LibrespotBridgeControl, SatelliteAudioBridge, MAX_PCM_CHUNK_BYTES};
use process_wrap::tokio::{ChildWrapper, CommandWrap};
use tokio::io::AsyncReadExt;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// Silence gap after which new non-silent PCM re-triggers `play_media_url` on the satellite.
const ACTIVITY_RETRIGGER_IDLE: Duration = Duration::from_secs(5);
/// Bound on waiting for a stopped `librespot` child task to finish before aborting.
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
/// Bytes per stereo 16-bit PCM frame (`2 channels * 2 bytes`).
const STEREO_S16_FRAME_BYTES: usize = 4;

/// Safe OS environment allowlist inherited by `librespot` (never daemon tokens/keys).
#[cfg(windows)]
const INHERITED_ENV: &[&str] = &[
    "SystemRoot",
    "SystemDrive",
    "windir",
    "PATH",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
];

/// Safe OS environment allowlist inherited by `librespot` (never daemon tokens/keys).
#[cfg(not(windows))]
const INHERITED_ENV: &[&str] = &["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"];

/// Detects an already-installed `librespot` binary (never downloads anything).
/// Checks `configured` first if provided; otherwise searches `PATH`.
#[must_use]
pub(crate) fn detect_librespot(configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = configured {
        return path.is_file().then(|| path.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    detect_librespot_in_path(&path_var)
}

fn detect_librespot_in_path(path_var: &std::ffi::OsStr) -> Option<PathBuf> {
    #[cfg(windows)]
    const NAMES: &[&str] = &["librespot.exe", "librespot"];
    #[cfg(not(windows))]
    const NAMES: &[&str] = &["librespot"];

    for dir in std::env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for name in NAMES {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Builds the exact `librespot` arguments for piping 44.1 kHz stereo S16LE PCM to stdout with
/// zero disk audio cache.
#[must_use]
pub(crate) fn build_librespot_args(speaker_name: &str) -> Vec<OsString> {
    vec![
        "--name".into(),
        speaker_name.into(),
        "--backend".into(),
        "pipe".into(),
        "--format".into(),
        "S16".into(),
        "--bitrate".into(),
        "160".into(),
        "--disable-audio-cache".into(),
    ]
}

/// Whether `pcm` contains any non-zero audio sample bytes (distinguishes active audio from pure
/// zero silence).
#[must_use]
pub(crate) fn has_nonzero_pcm(pcm: &[u8]) -> bool {
    pcm.iter().any(|&b| b != 0)
}

/// Hardened `CommandWrap` for `librespot`: cleared env + safe allowlist, null stdin/stderr, piped
/// stdout, `KillOnDrop` (+ Job Object & `CREATE_NO_WINDOW` on Windows, `ProcessGroup` on Unix).
fn wrapped_command(program: &Path, args: &[OsString]) -> CommandWrap {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for name in INHERITED_ENV {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    let mut wrap = CommandWrap::from(cmd);
    #[cfg(windows)]
    {
        use process_wrap::tokio::{CreationFlags, JobObject, KillOnDrop};
        wrap.wrap(CreationFlags(
            windows::Win32::System::Threading::CREATE_NO_WINDOW.0,
        ));
        wrap.wrap(JobObject);
        wrap.wrap(KillOnDrop);
    }
    #[cfg(unix)]
    {
        use process_wrap::tokio::{KillOnDrop, ProcessGroup};
        wrap.wrap(ProcessGroup::leader());
        wrap.wrap(KillOnDrop);
    }
    wrap
}

struct ManagedBridge {
    speaker_name: String,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ManagedBridge {
    async fn stop(mut self) {
        self.stop.send_replace(true);
        if tokio::time::timeout(STOP_TIMEOUT, &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
            let _ = (&mut self.task).await;
        }
    }
}

/// Daemon-side supervisor managing optional per-satellite `librespot` bridge child processes.
pub(crate) struct LibrespotSupervisor {
    binary: Option<PathBuf>,
    running: Mutex<HashMap<String, ManagedBridge>>,
}

impl LibrespotSupervisor {
    /// Probes for an already-installed `librespot` binary (from `configured_path` or `PATH`).
    /// Never downloads anything.
    #[must_use]
    pub(crate) fn detect(configured_path: Option<&Path>) -> Self {
        let binary = detect_librespot(configured_path);
        if binary.is_some() {
            info!("detected local librespot binary for optional satellite Spotify Connect bridge");
        } else {
            debug!("librespot not installed; satellite Spotify Connect bridge will remain inactive");
        }
        Self {
            binary,
            running: Mutex::default(),
        }
    }
}

#[async_trait]
impl LibrespotBridgeControl for LibrespotSupervisor {
    fn is_available(&self) -> bool {
        self.binary.is_some()
    }

    async fn ensure_running(
        &self,
        satellite_id: &str,
        speaker_name: &str,
        audio: Arc<SatelliteAudioBridge>,
        on_activity: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<(), String> {
        let Some(binary) = self.binary.clone() else {
            return Err("librespot is not installed on this machine".to_owned());
        };
        let mut guard = self.running.lock().await;
        if let Some(existing) = guard.get(satellite_id) {
            if existing.speaker_name == speaker_name && !existing.task.is_finished() {
                return Ok(());
            }
        }
        if let Some(old) = guard.remove(satellite_id) {
            old.stop().await;
        }

        let args = build_librespot_args(speaker_name);
        let mut child = wrapped_command(&binary, &args)
            .spawn()
            .map_err(|err| format!("failed to spawn librespot: {err}"))?;
        let Some(stdout) = child.stdout().take() else {
            let _ = child.start_kill();
            return Err("librespot stdout pipe unavailable".to_owned());
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let sat_id = satellite_id.to_owned();
        let task = tokio::spawn(pipe_librespot_pcm(
            sat_id,
            child,
            stdout,
            audio,
            on_activity,
            stop_rx,
        ));
        guard.insert(
            satellite_id.to_owned(),
            ManagedBridge {
                speaker_name: speaker_name.to_owned(),
                stop: stop_tx,
                task,
            },
        );
        Ok(())
    }

    async fn stop(&self, satellite_id: &str) {
        let old = self.running.lock().await.remove(satellite_id);
        if let Some(old) = old {
            old.stop().await;
        }
    }

    async fn shutdown(&self) {
        let all: Vec<ManagedBridge> = {
            let mut guard = self.running.lock().await;
            guard.drain().map(|(_, bridge)| bridge).collect()
        };
        for bridge in all {
            bridge.stop().await;
        }
    }
}

/// Pipes stereo 16-bit PCM from `librespot`'s stdout directly into `audio` (bounded RAM, zero
/// disk writes) until `stop` is signalled or the child exits. Dropping `child` kills `librespot`
/// immediately via `KillOnDrop`.
async fn pipe_librespot_pcm(
    satellite_id: String,
    mut child: Box<dyn ChildWrapper>,
    mut stdout: tokio::process::ChildStdout,
    audio: Arc<SatelliteAudioBridge>,
    on_activity: Arc<dyn Fn() + Send + Sync>,
    mut stop: watch::Receiver<bool>,
) {
    let mut read_buf = vec![0u8; MAX_PCM_CHUNK_BYTES];
    let mut carry = [0u8; STEREO_S16_FRAME_BYTES];
    let mut carry_len = 0usize;
    let mut last_activity: Option<Instant> = None;

    loop {
        let read = tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => break,
            res = stdout.read(&mut read_buf[carry_len..]) => res,
        };
        let n = match read {
            Ok(0) => {
                debug!(%satellite_id, "librespot stdout closed");
                break;
            }
            Ok(n) => n,
            Err(err) => {
                warn!(%satellite_id, kind = ?err.kind(), "error reading librespot PCM stream");
                break;
            }
        };
        if carry_len > 0 {
            read_buf[..carry_len].copy_from_slice(&carry[..carry_len]);
        }
        let total = carry_len + n;
        let aligned = total - (total % STEREO_S16_FRAME_BYTES);
        carry_len = total - aligned;
        if carry_len > 0 {
            carry[..carry_len].copy_from_slice(&read_buf[aligned..total]);
        }
        if aligned == 0 {
            continue;
        }
        let pcm = &read_buf[..aligned];
        if has_nonzero_pcm(pcm) {
            let now = Instant::now();
            let trigger = last_activity
                .is_none_or(|prev| now.saturating_duration_since(prev) >= ACTIVITY_RETRIGGER_IDLE);
            last_activity = Some(now);
            audio.publish_pcm(&satellite_id, pcm);
            if trigger {
                on_activity();
            }
        }
    }

    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_librespot_checks_configured_path_and_never_downloads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("does-not-exist-librespot");
        assert!(detect_librespot(Some(&missing)).is_none());
        assert!(!missing.exists(), "must never create or download a binary");

        let fake = dir.path().join("librespot");
        std::fs::write(&fake, b"stub").expect("write");
        assert_eq!(detect_librespot(Some(&fake)).as_deref(), Some(fake.as_path()));
    }

    #[test]
    fn detect_librespot_in_path_finds_binary_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(detect_librespot_in_path(dir.path().as_os_str()).is_none());

        #[cfg(windows)]
        let bin = dir.path().join("librespot.exe");
        #[cfg(not(windows))]
        let bin = dir.path().join("librespot");
        std::fs::write(&bin, b"stub").expect("write");

        let found = detect_librespot_in_path(dir.path().as_os_str()).expect("found");
        assert_eq!(found, bin);
    }

    #[test]
    fn librespot_cli_args_match_pipe_s16_no_disk_cache_contract() {
        let args: Vec<String> = build_librespot_args("Kitchen Speaker")
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "--name",
                "Kitchen Speaker",
                "--backend",
                "pipe",
                "--format",
                "S16",
                "--bitrate",
                "160",
                "--disable-audio-cache",
            ]
        );
    }

    #[test]
    fn silence_detection_distinguishes_zero_frames_from_audio() {
        assert!(!has_nonzero_pcm(&[0u8; 16]));
        assert!(has_nonzero_pcm(&[0, 0, 1, 0]));
    }

    #[tokio::test]
    async fn unavailable_supervisor_degrades_gracefully() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("no-librespot");
        let supervisor = LibrespotSupervisor::detect(Some(&missing));
        assert!(!supervisor.is_available());
        let audio = Arc::new(SatelliteAudioBridge::default());
        let err = supervisor
            .ensure_running("kitchen", "Kitchen Speaker", audio, Arc::new(|| {}))
            .await
            .expect_err("unavailable");
        assert!(err.contains("not installed"));
        supervisor.shutdown().await;
    }
}
