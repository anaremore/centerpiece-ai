//! Optional local `librespot` child supervisor for ESPHome voice satellites (Issue #116, ADR-073).
//!
//! - **Zero auto-downloads:** Detects an already-installed `librespot` binary from optional
//!   `[daemon.satellites] librespot_path` or `PATH`. When absent, `is_available()` returns `false`
//!   and the daemon degrades cleanly with no errors and no background tasks.
//! - **Hardened child management:** Spawns `librespot --name=<Room> Speaker --backend pipe
//!   --format S16 --bitrate 160 --disable-audio-cache` with `.env_clear()` + a small OS allowlist,
//!   `stdin(null)`, `stdout(piped)`, `stderr(null)`, and `process-wrap` (`KillOnDrop` + Job Object
//!   / `CREATE_NO_WINDOW` on Windows, `ProcessGroup::leader()` on Unix), supervised with bounded
//!   exponential backoff on unexpected exits.
//! - **Real-time paced, RAM-only PCM pipe:** Reads 4-byte-aligned 44.1 kHz stereo S16LE PCM frames
//!   from `stdout` paced to real-time (`176_400` bytes/sec with a 250 ms prebuffer) directly into
//!   [`SatelliteAudioBridge::publish_pcm`] (zero disk writes). Once active audio starts, silent
//!   frames are forwarded continuously across quiet musical passages and only transition back to
//!   idle after a sustained silence window (`SILENCE_IDLE_TIMEOUT`).

use std::collections::HashMap;
use std::ffi::OsString;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use core_api::{LibrespotBridgeControl, SatelliteAudioBridge, MAX_PCM_CHUNK_BYTES};
use process_wrap::tokio::{ChildWrapper, CommandWrap};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

/// Real-time byte rate of `librespot --backend pipe --format S16` (44.1 kHz * 2 ch * 2 bytes).
pub(crate) const LIBRESPOT_BYTES_PER_SECOND: usize = 44_100 * 2 * 2;
/// Small initial prebuffer (`250 ms` = `44_100` bytes) before wall-clock pacing holds 1.0x speed.
const PCM_PACER_PREBUFFER: Duration = Duration::from_millis(250);
/// Sustained continuous zero-PCM window after which playback returns to idle and new non-zero PCM
/// re-triggers `play_media_url` on the satellite. Quiet passages shorter than this are forwarded
/// continuously without dropping frames.
const SILENCE_IDLE_TIMEOUT: Duration = Duration::from_secs(8);
/// Bound on waiting for a stopped `librespot` child task to finish before aborting.
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
/// Bytes per stereo 16-bit PCM frame (`2 channels * 2 bytes`).
const STEREO_S16_FRAME_BYTES: usize = 4;
/// Initial delay before restarting an unexpectedly exited `librespot` child.
const RESTART_BACKOFF_MIN: Duration = Duration::from_secs(2);
/// Maximum delay between restarts.
const RESTART_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Child uptime that resets the consecutive crash counter and backoff.
const STABLE_RUNTIME: Duration = Duration::from_secs(30);
/// Maximum consecutive fast crashes before the supervisor stops restarting and surfaces an error.
const MAX_CONSECUTIVE_CRASHES: u32 = 5;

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
/// zero disk audio cache. Uses `--name=<value>` as a single argument so a room/speaker name
/// starting with `-` is never parsed as a CLI flag.
#[must_use]
pub(crate) fn build_librespot_args(speaker_name: &str) -> Vec<OsString> {
    vec![
        format!("--name={speaker_name}").into(),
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

/// Wall-clock pacer keeping `librespot --backend pipe` reads at real-time playback speed
/// (`176_400` bytes/sec with a small initial prebuffer) so the OS pipe backpressures `librespot`
/// cleanly at 1.0x speed and the ESPHome HTTP stream client does not lag or drop frames.
struct PcmPacer {
    started: Option<Instant>,
    sent: Duration,
    prebuffer: Duration,
    bytes_per_second: usize,
}

impl PcmPacer {
    fn new(prebuffer: Duration, bytes_per_second: usize) -> Self {
        Self {
            started: None,
            sent: Duration::ZERO,
            prebuffer,
            bytes_per_second: bytes_per_second.max(1),
        }
    }

    fn reset(&mut self) {
        self.started = None;
        self.sent = Duration::ZERO;
    }

    /// Waits until publishing `bytes` will stay at most `prebuffer` ahead of real time.
    /// Returns `false` if `stop` fired while waiting.
    async fn pace(&mut self, bytes: usize, stop: &mut watch::Receiver<bool>) -> bool {
        let now = Instant::now();
        let started = *self.started.get_or_insert(now);
        let elapsed = now.saturating_duration_since(started);
        if elapsed > self.sent + self.prebuffer {
            // Producer paused/stalled: re-anchor so the next burst cannot build unbounded credit.
            self.started = Some(now);
            self.sent = Duration::ZERO;
        } else {
            let ahead = self.sent.saturating_sub(elapsed);
            if ahead > self.prebuffer {
                let wait = ahead - self.prebuffer;
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|s| *s) => return false,
                    () = tokio::time::sleep(wait) => {}
                }
            }
        }
        self.sent += Duration::from_secs_f64(bytes as f64 / self.bytes_per_second as f64);
        true
    }
}

/// Bounded exponential backoff tracker for unexpected `librespot` child exits.
#[derive(Debug, Clone)]
struct RestartBackoff {
    min: Duration,
    max: Duration,
    stable_runtime: Duration,
    max_consecutive_crashes: u32,
    consecutive_crashes: u32,
}

impl RestartBackoff {
    const fn new(
        min: Duration,
        max: Duration,
        stable_runtime: Duration,
        max_consecutive_crashes: u32,
    ) -> Self {
        Self {
            min,
            max,
            stable_runtime,
            max_consecutive_crashes,
            consecutive_crashes: 0,
        }
    }

    /// Records an unexpected exit after `runtime`. Returns `Some(delay)` if the supervisor should
    /// retry after `delay`, or `None` once consecutive fast crashes exceed the cap.
    fn on_exit(&mut self, runtime: Duration) -> Option<Duration> {
        if runtime >= self.stable_runtime {
            self.consecutive_crashes = 0;
        }
        self.consecutive_crashes = self.consecutive_crashes.saturating_add(1);
        if self.consecutive_crashes > self.max_consecutive_crashes {
            return None;
        }
        let factor = 1u32 << self.consecutive_crashes.saturating_sub(1).min(16);
        Some(self.min.saturating_mul(factor).min(self.max))
    }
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

fn spawn_librespot_child(
    binary: &Path,
    args: &[OsString],
) -> Result<(Box<dyn ChildWrapper>, tokio::process::ChildStdout), String> {
    let mut child = wrapped_command(binary, args)
        .spawn()
        .map_err(|err| format!("failed to spawn librespot: {err}"))?;
    let Some(stdout) = child.stdout().take() else {
        let _ = child.start_kill();
        return Err("librespot stdout pipe unavailable".to_owned());
    };
    Ok((child, stdout))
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
    errors: Arc<StdMutex<HashMap<String, String>>>,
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
            errors: Arc::default(),
        }
    }

    fn clear_error(&self, satellite_id: &str) {
        self.errors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(satellite_id);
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
        self.clear_error(satellite_id);

        let args = build_librespot_args(speaker_name);
        let initial = spawn_librespot_child(&binary, &args)?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let sat_id = satellite_id.to_owned();
        let errors = Arc::clone(&self.errors);
        let task = tokio::spawn(supervise_librespot(
            sat_id,
            binary,
            args,
            initial,
            audio,
            on_activity,
            errors,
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
        self.clear_error(satellite_id);
        let old = self.running.lock().await.remove(satellite_id);
        if let Some(old) = old {
            old.stop().await;
        }
    }

    async fn shutdown(&self) {
        self.errors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        let all: Vec<ManagedBridge> = {
            let mut guard = self.running.lock().await;
            guard.drain().map(|(_, bridge)| bridge).collect()
        };
        for bridge in all {
            bridge.stop().await;
        }
    }

    fn last_error(&self, satellite_id: &str) -> Option<String> {
        self.errors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(satellite_id)
            .cloned()
    }
}

/// Runs a `librespot` child and restarts it with bounded exponential backoff (`2s -> 4s -> ... ->
/// 60s`, reset after `30s` of stable runtime, capped at `MAX_CONSECUTIVE_CRASHES` fast crashes)
/// until `stop` is signalled or the crash cap is exceeded.
#[allow(clippy::too_many_arguments)]
async fn supervise_librespot(
    satellite_id: String,
    binary: PathBuf,
    args: Vec<OsString>,
    initial: (Box<dyn ChildWrapper>, tokio::process::ChildStdout),
    audio: Arc<SatelliteAudioBridge>,
    on_activity: Arc<dyn Fn() + Send + Sync>,
    errors: Arc<StdMutex<HashMap<String, String>>>,
    mut stop: watch::Receiver<bool>,
) {
    let mut initial = Some(initial);
    let backoff = RestartBackoff::new(
        RESTART_BACKOFF_MIN,
        RESTART_BACKOFF_MAX,
        STABLE_RUNTIME,
        MAX_CONSECUTIVE_CRASHES,
    );
    let result = run_supervised_loop(
        backoff,
        &mut stop,
        |mut stop_rx| {
            let sat_id = satellite_id.clone();
            let binary = binary.clone();
            let args = args.clone();
            let audio = Arc::clone(&audio);
            let on_activity = Arc::clone(&on_activity);
            let next_child = initial.take();
            async move {
                let (mut child, stdout) = match next_child {
                    Some(pair) => pair,
                    None => spawn_librespot_child(&binary, &args)?,
                };
                pipe_pcm_stream(
                    &sat_id,
                    stdout,
                    &audio,
                    on_activity.as_ref(),
                    &mut stop_rx,
                    PCM_PACER_PREBUFFER,
                    SILENCE_IDLE_TIMEOUT,
                )
                .await;
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                Ok(())
            }
        },
        |delay, attempt| {
            warn!(
                %satellite_id,
                delay_secs = delay.as_secs(),
                attempt,
                "librespot child exited unexpectedly; scheduling restart"
            );
        },
    )
    .await;

    if let Err(message) = result {
        warn!(%satellite_id, reason = %message, "librespot bridge stopped after repeated crashes");
        errors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(satellite_id, message);
    }
}

/// Generic bounded crash-restart loop (tested directly with mock child runners and paused tokio
/// time). Returns `Ok(())` on clean stop or `Err(status)` once consecutive fast crashes exceed
/// `backoff.max_consecutive_crashes`.
async fn run_supervised_loop<F, Fut, OnRetry>(
    mut backoff: RestartBackoff,
    stop: &mut watch::Receiver<bool>,
    mut run_once: F,
    mut on_retry: OnRetry,
) -> Result<(), String>
where
    F: FnMut(watch::Receiver<bool>) -> Fut,
    Fut: Future<Output = Result<(), String>>,
    OnRetry: FnMut(Duration, u32),
{
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        let started = Instant::now();
        let outcome = run_once(stop.clone()).await;
        if *stop.borrow() {
            return Ok(());
        }
        let runtime = started.elapsed();
        let Some(delay) = backoff.on_exit(runtime) else {
            let reason = match outcome {
                Err(err) => format!("librespot failed repeatedly: {err}"),
                Ok(()) => "librespot exited repeatedly and was stopped".to_owned(),
            };
            return Err(reason);
        };
        on_retry(delay, backoff.consecutive_crashes);
        tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => return Ok(()),
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// Pipes stereo 16-bit PCM from `reader` directly into `audio` (bounded RAM, zero disk writes),
/// paced to 44.1 kHz stereo S16 real-time playback rate with a small initial prebuffer.
///
/// Once non-zero audio starts, silent frames are forwarded continuously so quiet musical passages
/// are never dropped; playback returns to idle only after `silence_idle_timeout` of continuous
/// zero PCM (at which point subsequent non-zero audio re-triggers `on_activity`).
async fn pipe_pcm_stream<R: AsyncRead + Unpin>(
    satellite_id: &str,
    mut reader: R,
    audio: &SatelliteAudioBridge,
    on_activity: &(dyn Fn() + Send + Sync),
    stop: &mut watch::Receiver<bool>,
    prebuffer: Duration,
    silence_idle_timeout: Duration,
) {
    let mut read_buf = vec![0u8; MAX_PCM_CHUNK_BYTES];
    let mut carry = [0u8; STEREO_S16_FRAME_BYTES];
    let mut carry_len = 0usize;
    let mut active = false;
    let mut last_nonzero: Option<Instant> = None;
    let mut pacer = PcmPacer::new(prebuffer, LIBRESPOT_BYTES_PER_SECOND);

    loop {
        let read = tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => break,
            res = reader.read(&mut read_buf[carry_len..]) => res,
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
        let now = Instant::now();
        let timed_out = last_nonzero
            .is_none_or(|prev| now.saturating_duration_since(prev) >= silence_idle_timeout);
        if has_nonzero_pcm(pcm) {
            let trigger = !active || timed_out;
            if trigger {
                active = true;
                pacer.reset();
            }
            if !pacer.pace(pcm.len(), stop).await {
                break;
            }
            last_nonzero = Some(Instant::now());
            audio.publish_pcm(satellite_id, pcm);
            if trigger {
                on_activity();
            }
        } else if active {
            if timed_out {
                active = false;
                pacer.reset();
            } else {
                if !pacer.pace(pcm.len(), stop).await {
                    break;
                }
                audio.publish_pcm(satellite_id, pcm);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use core_api::{AudioStreamFormat, ResolvedAudioStream};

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
                "--name=Kitchen Speaker",
                "--backend",
                "pipe",
                "--format",
                "S16",
                "--bitrate",
                "160",
                "--disable-audio-cache",
            ]
        );

        // N-7: a room/speaker name starting with '-' stays bound to --name= and cannot be parsed
        // as an option flag.
        let dash_args: Vec<String> = build_librespot_args("-evil Speaker")
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(dash_args[0], "--name=-evil Speaker");
    }

    #[test]
    fn silence_detection_distinguishes_zero_frames_from_audio() {
        assert!(!has_nonzero_pcm(&[0u8; 16]));
        assert!(has_nonzero_pcm(&[0, 0, 1, 0]));
    }

    #[tokio::test]
    async fn pcm_pacer_holds_realtime_rate_and_preserves_quiet_passages() {
        let audio = Arc::new(SatelliteAudioBridge::default());
        let token = audio.ensure_slot("kitchen", AudioStreamFormat::LIBRESPOT_PCM);
        let Some(ResolvedAudioStream::Live { mut rx, .. }) = audio.lookup_token(&token) else {
            panic!("expected live stream");
        };

        // 0.25 s audio (0x11) + 0.25 s pure silence (0x00) + 0.25 s audio (0x22) = 0.75 s total
        // at 44.1 kHz stereo S16 (176_400 B/s). With a 250 ms prebuffer, wall-clock pacing holds
        // total runtime to ~500 ms (~176.4 KB/s after prebuffer).
        let quarter_sec = LIBRESPOT_BYTES_PER_SECOND / 4;
        let mut input = Vec::with_capacity(quarter_sec * 3);
        input.extend(std::iter::repeat_n(0x11u8, quarter_sec));
        input.extend(std::iter::repeat_n(0x00u8, quarter_sec));
        input.extend(std::iter::repeat_n(0x22u8, quarter_sec));
        let expected_len = input.len();

        let activities = Arc::new(AtomicUsize::new(0));
        let act_clone = Arc::clone(&activities);
        let (_stop_tx, mut stop_rx) = watch::channel(false);

        let received = Arc::new(StdMutex::new(Vec::<u8>::new()));
        let recv_clone = Arc::clone(&received);
        let collector = tokio::spawn(async move {
            while let Ok(chunk) = rx.recv().await {
                recv_clone
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(&chunk);
            }
        });

        let started = Instant::now();
        pipe_pcm_stream(
            "kitchen",
            std::io::Cursor::new(input),
            &audio,
            &move || {
                act_clone.fetch_add(1, Ordering::SeqCst);
            },
            &mut stop_rx,
            PCM_PACER_PREBUFFER,
            SILENCE_IDLE_TIMEOUT,
        )
        .await;
        let elapsed = started.elapsed();

        audio.remove_slot("kitchen");
        let _ = collector.await;

        // 0.75 s of PCM with a 250 ms prebuffer must take ~500 ms (strictly paced, never instant).
        assert!(
            elapsed >= Duration::from_millis(380) && elapsed <= Duration::from_millis(1_500),
            "expected ~500ms paced runtime for 0.75s PCM with 250ms prebuffer, got {elapsed:?}"
        );

        let collected = received.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            collected.len(),
            expected_len,
            "silent passage between non-zero passages must be preserved without dropping frames"
        );
        assert!(collected[..quarter_sec].iter().all(|&b| b == 0x11));
        assert!(collected[quarter_sec..quarter_sec * 2].iter().all(|&b| b == 0x00));
        assert!(collected[quarter_sec * 2..].iter().all(|&b| b == 0x22));
        assert_eq!(
            activities.load(Ordering::SeqCst),
            1,
            "short silent passage must not re-trigger on_activity"
        );
    }

    #[tokio::test]
    async fn sustained_silence_transitions_to_idle_and_retriggers_on_next_track() {
        let audio = Arc::new(SatelliteAudioBridge::default());
        let token = audio.ensure_slot("kitchen", AudioStreamFormat::LIBRESPOT_PCM);
        let Some(ResolvedAudioStream::Live { mut rx, .. }) = audio.lookup_token(&token) else {
            panic!("expected live stream");
        };

        // 50 ms audio + 500 ms continuous silence (exceeds 150 ms test idle window) + 50 ms audio.
        let chunk_50ms = (LIBRESPOT_BYTES_PER_SECOND / 20) & !3;
        let silence_500ms = (LIBRESPOT_BYTES_PER_SECOND / 2) & !3;
        let mut input = Vec::with_capacity(chunk_50ms * 2 + silence_500ms);
        input.extend(std::iter::repeat_n(0x33u8, chunk_50ms));
        input.extend(std::iter::repeat_n(0x00u8, silence_500ms));
        input.extend(std::iter::repeat_n(0x44u8, chunk_50ms));

        let activities = Arc::new(AtomicUsize::new(0));
        let act_clone = Arc::clone(&activities);
        let (_stop_tx, mut stop_rx) = watch::channel(false);

        let received_bytes = Arc::new(AtomicUsize::new(0));
        let recv_clone = Arc::clone(&received_bytes);
        let collector = tokio::spawn(async move {
            while let Ok(chunk) = rx.recv().await {
                recv_clone.fetch_add(chunk.len(), Ordering::SeqCst);
            }
        });

        pipe_pcm_stream(
            "kitchen",
            std::io::Cursor::new(input),
            &audio,
            &move || {
                act_clone.fetch_add(1, Ordering::SeqCst);
            },
            &mut stop_rx,
            Duration::from_millis(40),
            Duration::from_millis(150),
        )
        .await;

        audio.remove_slot("kitchen");
        let _ = collector.await;

        assert_eq!(
            activities.load(Ordering::SeqCst),
            2,
            "new audio after sustained silence must re-trigger on_activity"
        );
        // Idle silence past the 150 ms window must NOT be forwarded endlessly.
        let forwarded = received_bytes.load(Ordering::SeqCst);
        assert!(
            forwarded < chunk_50ms * 2 + silence_500ms,
            "expected idle silence past window to stop forwarding, forwarded {forwarded}"
        );
    }

    #[test]
    fn restart_backoff_doubles_caps_and_resets_after_stable_runtime() {
        let mut b = RestartBackoff::new(
            Duration::from_secs(2),
            Duration::from_secs(60),
            Duration::from_secs(30),
            7,
        );
        let fast = Duration::from_secs(1);
        assert_eq!(b.on_exit(fast), Some(Duration::from_secs(2)));
        assert_eq!(b.on_exit(fast), Some(Duration::from_secs(4)));
        assert_eq!(b.on_exit(fast), Some(Duration::from_secs(8)));
        assert_eq!(b.on_exit(fast), Some(Duration::from_secs(16)));
        assert_eq!(b.on_exit(fast), Some(Duration::from_secs(32)));
        assert_eq!(b.on_exit(fast), Some(Duration::from_secs(60)));
        assert_eq!(b.on_exit(fast), Some(Duration::from_secs(60)));
        assert_eq!(b.on_exit(fast), None, "must stop after max consecutive fast crashes");

        // Stable runtime >= 30s resets consecutive crashes and backoff to 2s.
        let mut resettable = RestartBackoff::new(
            Duration::from_secs(2),
            Duration::from_secs(60),
            Duration::from_secs(30),
            5,
        );
        assert_eq!(resettable.on_exit(fast), Some(Duration::from_secs(2)));
        assert_eq!(resettable.on_exit(fast), Some(Duration::from_secs(4)));
        assert_eq!(
            resettable.on_exit(Duration::from_secs(35)),
            Some(Duration::from_secs(2)),
            "stable runtime resets backoff"
        );
    }

    #[tokio::test]
    async fn supervised_loop_retries_with_backoff_and_surfaces_error_at_cap() {
        let (_stop_tx, mut stop_rx) = watch::channel(false);
        let runs = Arc::new(AtomicUsize::new(0));
        let delays = Arc::new(StdMutex::new(Vec::<Duration>::new()));

        let runs_clone = Arc::clone(&runs);
        let delays_clone = Arc::clone(&delays);
        let backoff = RestartBackoff::new(
            Duration::from_millis(10),
            Duration::from_millis(80),
            STABLE_RUNTIME,
            MAX_CONSECUTIVE_CRASHES,
        );

        let outcome = run_supervised_loop(
            backoff,
            &mut stop_rx,
            move |_stop| {
                let runs = Arc::clone(&runs_clone);
                async move {
                    runs.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Ok(())
                }
            },
            move |delay, _attempt| {
                delays_clone
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(delay);
            },
        )
        .await;

        assert!(outcome.is_err(), "crash cap must surface error status");
        assert_eq!(
            runs.load(Ordering::SeqCst),
            (MAX_CONSECUTIVE_CRASHES + 1) as usize
        );
        assert_eq!(
            *delays.lock().unwrap_or_else(PoisonError::into_inner),
            vec![
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_millis(40),
                Duration::from_millis(80),
                Duration::from_millis(80),
            ]
        );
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
        assert!(supervisor.last_error("kitchen").is_none());
        supervisor.shutdown().await;
    }
}
