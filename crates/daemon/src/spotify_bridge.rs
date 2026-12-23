//! Local `librespot` Spotify Connect bridge for ESPHome voice satellites (Issue #116 / #116b,
//! ADR-073).
//!
//! - **Built-in pure-Rust receiver by default (`embedded-spotify-bridge`):** Announces each
//!   enabled satellite over LAN Zeroconf (`libmdns`) as a Spotify Connect speaker (`DeviceType::Speaker`),
//!   decodes Spotify audio in pure Rust (`librespot-core`, `librespot-connect`, `librespot-playback`,
//!   `librespot-discovery`), and pipes 4-byte-aligned 44.1 kHz stereo S16LE PCM directly into
//!   [`SatelliteAudioBridge::publish_pcm`] via a custom RAM-only [`SatelliteAudioSink`] (no
//!   persistent audio cache or credential files; `librespot-audio` may use transient encrypted
//!   temp files during streaming, zero native audio drivers).
//! - **Optional external binary override (`[daemon.satellites] librespot_path`):** If an explicit
//!   `librespot_path` is configured in `config.toml` (or when built without `embedded-spotify-bridge`
//!   and `librespot` is on `PATH`), falls back to the hardened child supervisor (`process-wrap` with
//!   `KillOnDrop` + Job Object / `CREATE_NO_WINDOW` on Windows, `ProcessGroup::leader()` on Unix).
//!   Never auto-downloads any binary.
//! - **Real-time paced, RAM-only PCM:** Both backends share [`PcmPacer`] (`176_400` bytes/sec with
//!   a 250 ms prebuffer) and [`SILENCE_IDLE_TIMEOUT`] (8 s), forwarding quiet musical passages
//!   continuously and re-triggering `on_activity` on idle→active transitions.

use std::collections::HashMap;
use std::ffi::OsString;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::{Duration, Instant as StdInstant};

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

/// Wall-clock pacer keeping `librespot` PCM delivery at real-time playback speed
/// (`176_400` bytes/sec with a small initial prebuffer) so backpressure holds 1.0x speed and
/// the ESPHome HTTP stream client does not lag or drop frames.
struct PcmPacer {
    started: Option<StdInstant>,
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

    /// Computes how long to wait so publishing `bytes` stays at most `prebuffer` ahead of real
    /// time, then accounts for `bytes` in `self.sent`.
    fn next_wait(&mut self, bytes: usize, now: StdInstant) -> Option<Duration> {
        let started = *self.started.get_or_insert(now);
        let elapsed = now.saturating_duration_since(started);
        let wait = if elapsed > self.sent + self.prebuffer {
            // Producer paused/stalled: re-anchor so the next burst cannot build unbounded credit.
            self.started = Some(now);
            self.sent = Duration::ZERO;
            None
        } else {
            let ahead = self.sent.saturating_sub(elapsed);
            (ahead > self.prebuffer).then(|| ahead - self.prebuffer)
        };
        self.sent += Duration::from_secs_f64(bytes as f64 / self.bytes_per_second as f64);
        wait
    }

    /// Waits asynchronously until publishing `bytes` stays at most `prebuffer` ahead of real time.
    /// Returns `false` if `stop` fired while waiting.
    async fn pace(&mut self, bytes: usize, stop: &mut watch::Receiver<bool>) -> bool {
        if let Some(wait) = self.next_wait(bytes, StdInstant::now()) {
            tokio::select! {
                biased;
                _ = stop.wait_for(|s| *s) => return false,
                () = tokio::time::sleep(wait) => {}
            }
        }
        true
    }

    /// Waits synchronously (interruptible via [`StopSignal`]) until publishing `bytes` stays at
    /// most `prebuffer` ahead of real time. Returns `false` if `stop` fired.
    #[cfg(feature = "embedded-spotify-bridge")]
    fn pace_sync(&mut self, bytes: usize, stop: &embedded::StopSignal) -> bool {
        if stop.is_stopped() {
            return false;
        }
        if let Some(wait) = self.next_wait(bytes, StdInstant::now()) {
            return stop.sleep_interruptible(wait);
        }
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

/// Selected Spotify Connect backend for [`LibrespotSupervisor`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum BridgeBackend {
    /// Embedded pure-Rust `librespot` receiver (default when `embedded-spotify-bridge` is enabled
    /// and no explicit `[daemon.satellites] librespot_path` override is configured).
    #[cfg(feature = "embedded-spotify-bridge")]
    Embedded,
    /// External `librespot` child binary (explicit `librespot_path` override, or `PATH` fallback
    /// when built without `embedded-spotify-bridge`).
    External(PathBuf),
    /// No bridge backend available (missing explicit `librespot_path`, or built without
    /// `embedded-spotify-bridge` and no `librespot` on `PATH`).
    Unavailable,
}

/// Daemon-side supervisor managing per-satellite Spotify Connect receivers (embedded pure-Rust
/// `librespot` by default, or optional external `librespot` child processes).
pub(crate) struct LibrespotSupervisor {
    backend: BridgeBackend,
    running: Mutex<HashMap<String, ManagedBridge>>,
    errors: Arc<StdMutex<HashMap<String, String>>>,
}

impl LibrespotSupervisor {
    /// Resolves the Spotify Connect bridge backend (never downloads anything):
    /// 1. If `[daemon.satellites] librespot_path` is explicitly configured and exists, uses the
    ///    external child supervisor (power-user / test override). If configured but missing,
    ///    degrades gracefully (`is_available() == false`).
    /// 2. Otherwise, when compiled with `embedded-spotify-bridge` (default), uses the built-in
    ///    pure-Rust `librespot` receiver.
    /// 3. Otherwise (compiled without `embedded-spotify-bridge`), searches `PATH` for `librespot`.
    #[must_use]
    pub(crate) fn detect(configured_path: Option<&Path>) -> Self {
        let backend = match configured_path {
            Some(path) => match detect_librespot(Some(path)) {
                Some(found) => {
                    info!("using configured external librespot binary for satellite Spotify Connect bridge");
                    BridgeBackend::External(found)
                }
                None => {
                    warn!("configured [daemon.satellites] librespot_path was not found; satellite Spotify Connect bridge inactive");
                    BridgeBackend::Unavailable
                }
            },
            None => {
                #[cfg(feature = "embedded-spotify-bridge")]
                {
                    info!("using built-in pure-Rust librespot receiver for satellite Spotify Connect bridge");
                    BridgeBackend::Embedded
                }
                #[cfg(not(feature = "embedded-spotify-bridge"))]
                {
                    match detect_librespot(None) {
                        Some(found) => {
                            info!("detected local librespot binary for optional satellite Spotify Connect bridge");
                            BridgeBackend::External(found)
                        }
                        None => {
                            debug!("librespot not installed; satellite Spotify Connect bridge will remain inactive");
                            BridgeBackend::Unavailable
                        }
                    }
                }
            }
        };
        Self {
            backend,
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
        !matches!(self.backend, BridgeBackend::Unavailable)
    }

    async fn ensure_running(
        &self,
        satellite_id: &str,
        speaker_name: &str,
        audio: Arc<SatelliteAudioBridge>,
        on_activity: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<(), String> {
        if matches!(self.backend, BridgeBackend::Unavailable) {
            return Err("librespot is not installed on this machine".to_owned());
        }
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

        let (stop_tx, stop_rx) = watch::channel(false);
        let sat_id = satellite_id.to_owned();
        let errors = Arc::clone(&self.errors);
        let task = match &self.backend {
            #[cfg(feature = "embedded-spotify-bridge")]
            BridgeBackend::Embedded => {
                let (session_config, initial_discovery) =
                    embedded::prepare_embedded_discovery(&sat_id, speaker_name)?;
                tokio::spawn(embedded::supervise_embedded_librespot(
                    sat_id,
                    speaker_name.to_owned(),
                    session_config,
                    initial_discovery,
                    audio,
                    on_activity,
                    errors,
                    stop_rx,
                ))
            }
            BridgeBackend::External(binary) => {
                let binary = binary.clone();
                let args = build_librespot_args(speaker_name);
                let initial = spawn_librespot_child(&binary, &args)?;
                tokio::spawn(supervise_librespot(
                    sat_id,
                    binary,
                    args,
                    initial,
                    audio,
                    on_activity,
                    errors,
                    stop_rx,
                ))
            }
            BridgeBackend::Unavailable => {
                return Err("librespot is not installed on this machine".to_owned());
            }
        };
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

#[cfg(feature = "embedded-spotify-bridge")]
pub(crate) mod embedded {
    use std::collections::HashMap;
    use std::fmt::Write as _;
    use std::sync::{Arc, Condvar, Mutex as StdMutex, PoisonError};
    use std::time::{Duration, Instant as StdInstant};

    use core_api::{SatelliteAudioBridge, MAX_PCM_CHUNK_BYTES};
    use futures_util::StreamExt;
    use librespot_connect::{ConnectConfig, Spirc};
    use librespot_core::authentication::Credentials;
    use librespot_core::config::{DeviceType, SessionConfig};
    use librespot_core::session::Session;
    use librespot_discovery::Discovery;
    use librespot_playback::audio_backend::{Sink, SinkError, SinkResult};
    use librespot_playback::config::{Bitrate, PlayerConfig};
    use librespot_playback::convert::Converter;
    use librespot_playback::decoder::AudioPacket;
    use librespot_playback::mixer::softmixer::SoftMixer;
    use librespot_playback::mixer::{Mixer, MixerConfig};
    use librespot_playback::player::Player;
    use sha2::{Digest, Sha256};
    use tokio::runtime::Runtime;
    use tokio::sync::watch;
    use tokio::task::JoinHandle;
    use tracing::{debug, info, warn};

    use super::{
        has_nonzero_pcm, run_supervised_loop, PcmPacer, RestartBackoff, LIBRESPOT_BYTES_PER_SECOND,
        MAX_CONSECUTIVE_CRASHES, PCM_PACER_PREBUFFER, RESTART_BACKOFF_MAX, RESTART_BACKOFF_MIN,
        SILENCE_IDLE_TIMEOUT, STABLE_RUNTIME, STEREO_S16_FRAME_BYTES,
    };

    /// Bounded timeout for waiting on `Spirc` / `Player` / `Discovery` shutdown so total teardown
    /// stays strictly within `STOP_TIMEOUT` (2 s).
    const SPIRC_SHUTDOWN_WAIT: Duration = Duration::from_millis(600);
    const PLAYER_DROP_WAIT: Duration = Duration::from_millis(600);
    const DISCOVERY_SHUTDOWN_WAIT: Duration = Duration::from_millis(500);

    /// Interruptible synchronous stop signal shared between the async bridge supervisor and
    /// [`SatelliteAudioSink`] running on `librespot_playback`'s dedicated player thread.
    #[derive(Clone, Default)]
    pub(crate) struct StopSignal {
        inner: Arc<(StdMutex<bool>, Condvar)>,
    }

    impl StopSignal {
        pub(crate) fn is_stopped(&self) -> bool {
            *self.inner.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        pub(crate) fn trigger(&self) {
            let mut stopped = self.inner.0.lock().unwrap_or_else(PoisonError::into_inner);
            *stopped = true;
            self.inner.1.notify_all();
        }

        /// Sleeps up to `duration`, returning `true` when the wait completes normally or `false`
        /// immediately if [`Self::trigger`] fires.
        pub(crate) fn sleep_interruptible(&self, duration: Duration) -> bool {
            let (lock, cvar) = &*self.inner;
            let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            if *guard {
                return false;
            }
            let (guard, _) = cvar
                .wait_timeout_while(guard, duration, |stopped| !*stopped)
                .unwrap_or_else(PoisonError::into_inner);
            !*guard
        }
    }

    /// Derives a deterministic, non-reversible Spotify Connect `device_id` (64-char lowercase hex)
    /// from `satellite_id` using `SHA-256("{SLUG}-spotify-bridge-v1:{satellite_id}")` (never raw
    /// MAC addresses or secrets).
    #[must_use]
    pub(crate) fn derive_spotify_device_id(satellite_id: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(core_types::SLUG.as_bytes());
        hasher.update(b"-spotify-bridge-v1:");
        hasher.update(satellite_id.as_bytes());
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(digest.len() * 2);
        for byte in digest {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    /// Pure-Rust, RAM-only `librespot_playback::audio_backend::Sink` publishing 4-byte-aligned
    /// 44.1 kHz stereo S16LE PCM directly into [`SatelliteAudioBridge`] with real-time pacing and
    /// quiet-passage / sustained-silence tracking. Zero disk writes.
    pub(crate) struct SatelliteAudioSink {
        satellite_id: String,
        audio: Arc<SatelliteAudioBridge>,
        on_activity: Arc<dyn Fn() + Send + Sync>,
        stop: StopSignal,
        pacer: PcmPacer,
        silence_idle_timeout: Duration,
        active: bool,
        last_nonzero: Option<StdInstant>,
        carry: [u8; STEREO_S16_FRAME_BYTES],
        carry_len: usize,
        pcm_buf: Vec<u8>,
    }

    impl SatelliteAudioSink {
        pub(crate) fn new(
            satellite_id: String,
            audio: Arc<SatelliteAudioBridge>,
            on_activity: Arc<dyn Fn() + Send + Sync>,
            stop: StopSignal,
        ) -> Self {
            Self::with_timing(
                satellite_id,
                audio,
                on_activity,
                stop,
                PCM_PACER_PREBUFFER,
                SILENCE_IDLE_TIMEOUT,
            )
        }

        pub(crate) fn with_timing(
            satellite_id: String,
            audio: Arc<SatelliteAudioBridge>,
            on_activity: Arc<dyn Fn() + Send + Sync>,
            stop: StopSignal,
            prebuffer: Duration,
            silence_idle_timeout: Duration,
        ) -> Self {
            Self {
                satellite_id,
                audio,
                on_activity,
                stop,
                pacer: PcmPacer::new(prebuffer, LIBRESPOT_BYTES_PER_SECOND),
                silence_idle_timeout,
                active: false,
                last_nonzero: None,
                carry: [0u8; STEREO_S16_FRAME_BYTES],
                carry_len: 0,
                pcm_buf: Vec::with_capacity(MAX_PCM_CHUNK_BYTES),
            }
        }
    }

    impl Sink for SatelliteAudioSink {
        fn start(&mut self) -> SinkResult<()> {
            if self.stop.is_stopped() {
                return Err(SinkError::NotConnected(
                    "spotify bridge stopped".to_owned(),
                ));
            }
            self.carry_len = 0;
            self.pacer.reset();
            Ok(())
        }

        fn stop(&mut self) -> SinkResult<()> {
            self.active = false;
            self.last_nonzero = None;
            self.carry_len = 0;
            self.pacer.reset();
            Ok(())
        }

        fn write(&mut self, packet: AudioPacket, converter: &mut Converter) -> SinkResult<()> {
            if self.stop.is_stopped() {
                return Err(SinkError::NotConnected(
                    "spotify bridge stopped".to_owned(),
                ));
            }

            self.pcm_buf.clear();
            if self.carry_len > 0 {
                self.pcm_buf
                    .extend_from_slice(&self.carry[..self.carry_len]);
            }
            match packet {
                AudioPacket::Samples(samples) => {
                    let byte_len = samples.len().saturating_mul(2);
                    self.pcm_buf.reserve(byte_len);
                    // Preserve pure digital silence as exact zero bytes even if `converter`
                    // carries a ditherer, so silence-idle tracking remains deterministic.
                    if samples.iter().all(|&s| s == 0.0) {
                        self.pcm_buf.resize(self.pcm_buf.len() + byte_len, 0);
                    } else {
                        let converted = converter.f64_to_s16(&samples);
                        for sample in converted {
                            self.pcm_buf.extend_from_slice(&sample.to_le_bytes());
                        }
                    }
                }
                AudioPacket::Raw(raw) => {
                    self.pcm_buf.extend_from_slice(&raw);
                }
            }

            let total = self.pcm_buf.len();
            let aligned = total - (total % STEREO_S16_FRAME_BYTES);
            self.carry_len = total - aligned;
            if self.carry_len > 0 {
                self.carry[..self.carry_len]
                    .copy_from_slice(&self.pcm_buf[aligned..total]);
            }
            if aligned == 0 {
                return Ok(());
            }

            let mut offset = 0;
            while offset < aligned {
                let end = (offset + MAX_PCM_CHUNK_BYTES).min(aligned);
                let chunk_len = end - offset;
                let nonzero = has_nonzero_pcm(&self.pcm_buf[offset..end]);
                let now = StdInstant::now();
                let timed_out = self.last_nonzero.is_none_or(|prev| {
                    now.saturating_duration_since(prev) >= self.silence_idle_timeout
                });
                if nonzero {
                    let trigger = !self.active || timed_out;
                    if trigger {
                        self.active = true;
                        self.pacer.reset();
                    }
                    if !self.pacer.pace_sync(chunk_len, &self.stop) {
                        return Err(SinkError::NotConnected(
                            "spotify bridge stopped".to_owned(),
                        ));
                    }
                    self.last_nonzero = Some(StdInstant::now());
                    self.audio
                        .publish_pcm(&self.satellite_id, &self.pcm_buf[offset..end]);
                    if trigger {
                        (self.on_activity)();
                    }
                } else if self.active {
                    if timed_out {
                        self.active = false;
                        self.pacer.reset();
                    } else {
                        if !self.pacer.pace_sync(chunk_len, &self.stop) {
                            return Err(SinkError::NotConnected(
                                "spotify bridge stopped".to_owned(),
                            ));
                        }
                        self.audio
                            .publish_pcm(&self.satellite_id, &self.pcm_buf[offset..end]);
                    }
                }
                offset = end;
            }
            Ok(())
        }
    }

    /// Prepares the deterministic `SessionConfig` and starts pure-Rust `libmdns` Zeroconf
    /// Spotify Connect discovery for `satellite_id` under `speaker_name`.
    pub(crate) fn prepare_embedded_discovery(
        satellite_id: &str,
        speaker_name: &str,
    ) -> Result<(SessionConfig, Discovery), String> {
        let session_config = SessionConfig {
            device_id: derive_spotify_device_id(satellite_id),
            ..SessionConfig::default()
        };
        let discovery = launch_discovery(&session_config, speaker_name)?;
        Ok((session_config, discovery))
    }

    /// The runtime discovery runs on, kept until the process ends. `libmdns` panics twice, which
    /// aborts the process, when its responder's runtime ends before the responder has started or
    /// stopped, as can happen when the hub shuts down.
    fn discovery_runtime() -> Result<&'static Runtime, String> {
        static RUNTIME: StdMutex<Option<&'static Runtime>> = StdMutex::new(None);
        let mut slot = RUNTIME.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(runtime) = *slot {
            return Ok(runtime);
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("spotify-discovery")
            .enable_all()
            .build()
            .map_err(|err| format!("failed to start the Spotify Connect discovery runtime: {err}"))?;
        Ok(*slot.insert(Box::leak(Box::new(runtime))))
    }

    fn launch_discovery(
        session_config: &SessionConfig,
        speaker_name: &str,
    ) -> Result<Discovery, String> {
        // Everything `launch` spawns goes to that runtime.
        let _on_discovery_runtime = discovery_runtime()?.enter();
        Discovery::builder(
            session_config.device_id.clone(),
            session_config.client_id.clone(),
        )
        .name(speaker_name.to_owned())
        .device_type(DeviceType::Speaker)
        .launch()
        .map_err(|err| format!("failed to start embedded Spotify Connect discovery: {err}"))
    }

    struct ActiveSpircSession {
        spirc: Spirc,
        spirc_handle: JoinHandle<()>,
        player: Arc<Player>,
        session: Session,
        sink_stop: StopSignal,
    }

    /// Awaits or aborts `spirc_handle` unless it was already polled to completion (e.g., by the
    /// `LoopEvent::SessionEnded` select arm — polling a completed `JoinHandle` a second time
    /// panics in Tokio).
    pub(crate) async fn finish_spirc_handle(
        mut spirc_handle: JoinHandle<()>,
        already_completed: bool,
    ) {
        if already_completed {
            return;
        }
        if tokio::time::timeout(SPIRC_SHUTDOWN_WAIT, &mut spirc_handle)
            .await
            .is_err()
        {
            spirc_handle.abort();
            let _ = spirc_handle.await;
        }
    }

    async fn shutdown_active_session(active: ActiveSpircSession, spirc_already_ended: bool) {
        let ActiveSpircSession {
            spirc,
            spirc_handle,
            player,
            session,
            sink_stop,
        } = active;
        // Wake any paced `SatelliteAudioSink::write` immediately before stopping Player/Spirc.
        sink_stop.trigger();
        let _ = spirc.shutdown();
        player.stop();
        session.shutdown();
        finish_spirc_handle(spirc_handle, spirc_already_ended).await;
        // `Player::drop` joins its dedicated OS thread synchronously; keep that off Tokio workers.
        let drop_player = tokio::task::spawn_blocking(move || drop(player));
        let _ = tokio::time::timeout(PLAYER_DROP_WAIT, drop_player).await;
        drop(session);
    }

    async fn start_spirc_session(
        satellite_id: &str,
        speaker_name: &str,
        session_config: &SessionConfig,
        credentials: Credentials,
        audio: Arc<SatelliteAudioBridge>,
        on_activity: Arc<dyn Fn() + Send + Sync>,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<Option<ActiveSpircSession>, String> {
        // Explicitly pass `cache: None` so Spotify credentials and persistent audio cache are
        // never written to disk; credentials live strictly in RAM for the duration of this session
        // (`librespot-audio` may still use transient encrypted temp files during streaming).
        let session = Session::new(session_config.clone(), None);
        let mixer: Arc<dyn Mixer> = Arc::new(
            SoftMixer::open(MixerConfig::default())
                .map_err(|err| format!("failed to initialize soft mixer: {err}"))?,
        );
        let sink_stop = StopSignal::default();
        let sink_stop_for_player = sink_stop.clone();
        let sat_id_for_sink = satellite_id.to_owned();
        let player_config = PlayerConfig {
            bitrate: Bitrate::Bitrate160,
            ditherer: None,
            ..PlayerConfig::default()
        };
        let player = Player::new(
            player_config,
            session.clone(),
            mixer.get_soft_volume(),
            move || {
                Box::new(SatelliteAudioSink::new(
                    sat_id_for_sink,
                    audio,
                    on_activity,
                    sink_stop_for_player,
                ))
            },
        );
        let connect_config = ConnectConfig {
            name: speaker_name.to_owned(),
            device_type: DeviceType::Speaker,
            ..ConnectConfig::default()
        };

        let spirc_init = Spirc::new(
            connect_config,
            session.clone(),
            credentials,
            Arc::clone(&player),
            mixer,
        );
        let outcome = tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => None,
            res = spirc_init => Some(res),
        };
        match outcome {
            None => {
                sink_stop.trigger();
                player.stop();
                session.shutdown();
                let drop_player = tokio::task::spawn_blocking(move || drop(player));
                let _ = tokio::time::timeout(PLAYER_DROP_WAIT, drop_player).await;
                drop(session);
                Ok(None)
            }
            Some(Ok((spirc, spirc_task))) => {
                let spirc_handle = tokio::spawn(spirc_task);
                Ok(Some(ActiveSpircSession {
                    spirc,
                    spirc_handle,
                    player,
                    session,
                    sink_stop,
                }))
            }
            Some(Err(err)) => {
                sink_stop.trigger();
                player.stop();
                session.shutdown();
                let drop_player = tokio::task::spawn_blocking(move || drop(player));
                let _ = tokio::time::timeout(PLAYER_DROP_WAIT, drop_player).await;
                drop(session);
                Err(format!("Spotify Connect session failed: {err}"))
            }
        }
    }

    async fn run_embedded_once(
        satellite_id: &str,
        speaker_name: &str,
        session_config: &SessionConfig,
        mut discovery: Discovery,
        audio: &Arc<SatelliteAudioBridge>,
        on_activity: &Arc<dyn Fn() + Send + Sync>,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<(), String> {
        let mut active: Option<ActiveSpircSession> = None;
        let mut exit_result: Result<(), String> = Ok(());

        loop {
            if *stop.borrow() {
                break;
            }
            enum LoopEvent {
                Stop,
                SessionEnded,
                Credentials(Credentials),
                DiscoveryClosed,
            }

            let event = tokio::select! {
                biased;
                _ = stop.wait_for(|s| *s) => LoopEvent::Stop,
                () = async {
                    if let Some(running) = active.as_mut() {
                        let _ = (&mut running.spirc_handle).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if active.is_some() => LoopEvent::SessionEnded,
                next_creds = discovery.next() => match next_creds {
                    Some(creds) => LoopEvent::Credentials(creds),
                    None => LoopEvent::DiscoveryClosed,
                },
            };

            match event {
                LoopEvent::Stop => break,
                LoopEvent::SessionEnded => {
                    debug!(%satellite_id, "embedded Spotify Connect session ended; awaiting next connection");
                    if let Some(ended) = active.take() {
                        shutdown_active_session(ended, true).await;
                    }
                }
                LoopEvent::DiscoveryClosed => {
                    exit_result = Err("embedded Spotify Connect discovery stopped".to_owned());
                    break;
                }
                LoopEvent::Credentials(credentials) => {
                    if let Some(prev) = active.take() {
                        shutdown_active_session(prev, false).await;
                    }
                    match start_spirc_session(
                        satellite_id,
                        speaker_name,
                        session_config,
                        credentials,
                        Arc::clone(audio),
                        Arc::clone(on_activity),
                        stop,
                    )
                    .await
                    {
                        Ok(Some(started)) => {
                            info!(%satellite_id, %speaker_name, "embedded Spotify Connect session connected");
                            active = Some(started);
                        }
                        Ok(None) => break,
                        Err(err) => {
                            warn!(%satellite_id, reason = %err, "embedded Spotify Connect login failed");
                        }
                    }
                }
            }
        }

        if let Some(running) = active.take() {
            shutdown_active_session(running, false).await;
        }
        let _ = tokio::time::timeout(DISCOVERY_SHUTDOWN_WAIT, discovery.shutdown()).await;
        exit_result
    }

    /// Supervises the embedded pure-Rust Spotify Connect receiver with bounded exponential backoff
    /// on unexpected discovery failures until `stop` is signalled.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn supervise_embedded_librespot(
        satellite_id: String,
        speaker_name: String,
        session_config: SessionConfig,
        initial_discovery: Discovery,
        audio: Arc<SatelliteAudioBridge>,
        on_activity: Arc<dyn Fn() + Send + Sync>,
        errors: Arc<StdMutex<HashMap<String, String>>>,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut initial = Some(initial_discovery);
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
                let speaker = speaker_name.clone();
                let cfg = session_config.clone();
                let audio = Arc::clone(&audio);
                let on_activity = Arc::clone(&on_activity);
                let next_discovery = initial.take();
                async move {
                    let discovery = match next_discovery {
                        Some(d) => d,
                        None => launch_discovery(&cfg, &speaker)?,
                    };
                    run_embedded_once(
                        &sat_id,
                        &speaker,
                        &cfg,
                        discovery,
                        &audio,
                        &on_activity,
                        &mut stop_rx,
                    )
                    .await
                }
            },
            |delay, attempt| {
                warn!(
                    %satellite_id,
                    delay_secs = delay.as_secs(),
                    attempt,
                    "embedded Spotify Connect receiver exited unexpectedly; scheduling restart"
                );
            },
        )
        .await;

        if let Err(message) = result {
            warn!(%satellite_id, reason = %message, "embedded Spotify Connect bridge stopped after repeated failures");
            errors
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(satellite_id, message);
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

    #[cfg(feature = "embedded-spotify-bridge")]
    mod embedded_tests {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use librespot_playback::audio_backend::Sink;
        use librespot_playback::config::{mk_ditherer, TriangularDitherer};
        use librespot_playback::convert::Converter;
        use librespot_playback::decoder::AudioPacket;

        use super::*;
        use crate::spotify_bridge::embedded::{
            derive_spotify_device_id, SatelliteAudioSink, StopSignal,
        };

        #[test]
        fn embedded_bridge_is_available_by_default_without_external_binary() {
            let supervisor = LibrespotSupervisor::detect(None);
            assert!(
                supervisor.is_available(),
                "embedded-spotify-bridge must make is_available() true out of the box"
            );
            assert_eq!(supervisor.backend, BridgeBackend::Embedded);

            // Explicit librespot_path override takes precedence when the file exists.
            let dir = tempfile::tempdir().expect("tempdir");
            let fake = dir.path().join("librespot");
            std::fs::write(&fake, b"stub").expect("write");
            let override_sup = LibrespotSupervisor::detect(Some(&fake));
            assert!(override_sup.is_available());
            assert_eq!(override_sup.backend, BridgeBackend::External(fake));
        }

        #[test]
        fn device_id_derivation_is_deterministic_hex_and_distinct_per_satellite() {
            let kitchen_a = derive_spotify_device_id("kitchen");
            let kitchen_b = derive_spotify_device_id("kitchen");
            let office = derive_spotify_device_id("office");

            assert_eq!(kitchen_a, kitchen_b, "device_id must be stable per satellite_id");
            assert_ne!(kitchen_a, office, "device_id must differ across satellites");
            assert_eq!(kitchen_a.len(), 64, "SHA-256 hex digest must be 64 chars");
            assert!(
                kitchen_a.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "device_id must be lowercase ASCII hex"
            );
            assert!(
                !kitchen_a.contains("kitchen"),
                "device_id must be hashed, not raw satellite_id"
            );
        }

        #[tokio::test]
        async fn satellite_audio_sink_converts_s16le_paces_preserves_quiet_passages_and_idles() {
            let audio = Arc::new(SatelliteAudioBridge::default());
            let token = audio.ensure_slot("office", AudioStreamFormat::LIBRESPOT_PCM);
            let Some(ResolvedAudioStream::Live { mut rx, .. }) = audio.lookup_token(&token) else {
                panic!("expected live stream");
            };

            let received = Arc::new(StdMutex::new(Vec::<Vec<u8>>::new()));
            let recv_clone = Arc::clone(&received);
            let collector = tokio::spawn(async move {
                while let Ok(chunk) = rx.recv().await {
                    recv_clone
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(chunk.to_vec());
                }
            });

            let activities = Arc::new(AtomicUsize::new(0));
            let act_clone = Arc::clone(&activities);
            let stop = StopSignal::default();

            // Run synchronous Sink calls on a blocking thread (matching librespot's player thread).
            let audio_for_sink = Arc::clone(&audio);
            let (elapsed_quiet_run, after_first_act, after_quiet_act, after_retrigger_act) =
                tokio::task::spawn_blocking(move || {
                    let mut sink = SatelliteAudioSink::with_timing(
                        "office".to_owned(),
                        audio_for_sink,
                        Arc::new(move || {
                            act_clone.fetch_add(1, Ordering::SeqCst);
                        }),
                        stop,
                        Duration::from_millis(60),
                        Duration::from_millis(180),
                    );
                    sink.start().expect("start");
                    // Include a ditherer to prove pure 0.0 silence still yields exact zero bytes.
                    let mut converter =
                        Converter::new(Some(mk_ditherer::<TriangularDitherer>));

                    // Verify exact S16LE conversion & 4-byte carry alignment with an odd sample count.
                    let mut raw_converter = Converter::new(None);
                    sink.write(AudioPacket::Samples(vec![0.5, -0.5, 0.25]), &mut raw_converter)
                        .expect("odd packet");
                    sink.write(AudioPacket::Samples(vec![-0.25]), &mut raw_converter)
                        .expect("completing odd packet");
                    let act1 = activities.load(Ordering::SeqCst);

                    // 60 ms audio + 80 ms short quiet passage (< 180 ms idle timeout) + 60 ms audio
                    // = 200 ms total with 60 ms prebuffer -> paced >= 90 ms, single activity trigger.
                    let samples_60ms = (LIBRESPOT_BYTES_PER_SECOND / 2) * 60 / 1000;
                    let samples_80ms = (LIBRESPOT_BYTES_PER_SECOND / 2) * 80 / 1000;
                    let started = StdInstant::now();
                    sink.write(
                        AudioPacket::Samples(vec![0.25; samples_60ms]),
                        &mut converter,
                    )
                    .expect("audio 1");
                    sink.write(
                        AudioPacket::Samples(vec![0.0; samples_80ms]),
                        &mut converter,
                    )
                    .expect("short quiet passage");
                    sink.write(
                        AudioPacket::Samples(vec![0.125; samples_60ms]),
                        &mut converter,
                    )
                    .expect("audio 2");
                    let quiet_elapsed = started.elapsed();
                    let act2 = activities.load(Ordering::SeqCst);

                    // Sustained silence exceeding 180 ms transitions back to idle and stops forwarding.
                    std::thread::sleep(Duration::from_millis(210));
                    sink.write(AudioPacket::Samples(vec![0.0; 2048]), &mut converter)
                        .expect("idle silence");
                    // Next non-zero packet re-triggers on_activity.
                    sink.write(AudioPacket::Samples(vec![0.5; 256]), &mut converter)
                        .expect("retrigger audio");
                    let act3 = activities.load(Ordering::SeqCst);

                    sink.stop().expect("stop");
                    (quiet_elapsed, act1, act2, act3)
                })
                .await
                .expect("sink blocking task");

            audio.remove_slot("office");
            let _ = collector.await;

            assert_eq!(after_first_act, 1, "first non-zero audio triggers on_activity");
            assert_eq!(
                after_quiet_act, 1,
                "short quiet passage must not re-trigger on_activity"
            );
            assert_eq!(
                after_retrigger_act, 2,
                "non-zero audio after sustained silence must re-trigger on_activity"
            );
            assert!(
                elapsed_quiet_run >= Duration::from_millis(70),
                "expected real-time pacing over 200ms PCM with 60ms prebuffer, got {elapsed_quiet_run:?}"
            );

            let chunks = received.lock().unwrap_or_else(PoisonError::into_inner);
            assert!(!chunks.is_empty(), "expected published PCM chunks in RAM");
            for chunk in chunks.iter() {
                assert_eq!(
                    chunk.len() % STEREO_S16_FRAME_BYTES,
                    0,
                    "every published PCM chunk must be 4-byte stereo S16 frame aligned"
                );
                assert!(
                    chunk.len() <= MAX_PCM_CHUNK_BYTES,
                    "chunk must respect MAX_PCM_CHUNK_BYTES"
                );
            }

            // First 8 bytes decode to the exact expected S16LE samples [16384, -16384, 8192, -8192].
            let all_bytes: Vec<u8> = chunks.iter().flatten().copied().collect();
            let first_four: Vec<i16> = all_bytes[..8]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| i16::from_le_bytes(pair))
                .collect();
            assert_eq!(first_four, vec![16_384, -16_384, 8_192, -8_192]);
        }

        #[tokio::test]
        async fn stop_signal_interrupts_paced_sink_write_immediately() {
            let audio = Arc::new(SatelliteAudioBridge::default());
            let _token = audio.ensure_slot("den", AudioStreamFormat::LIBRESPOT_PCM);
            let stop = StopSignal::default();
            let stop_for_trigger = stop.clone();
            let (writing_tx, writing_rx) = tokio::sync::oneshot::channel();

            let handle = tokio::task::spawn_blocking(move || {
                let mut sink = SatelliteAudioSink::with_timing(
                    "den".to_owned(),
                    audio,
                    Arc::new(|| {}),
                    stop,
                    Duration::from_millis(10),
                    SILENCE_IDLE_TIMEOUT,
                );
                sink.start().expect("start");
                let mut converter = Converter::new(None);
                // 1 second of stereo audio would otherwise pace for ~990 ms; StopSignal must cut
                // it short promptly.
                let one_sec_samples = LIBRESPOT_BYTES_PER_SECOND / 2;
                writing_tx.send(()).expect("the test waits");
                let started = StdInstant::now();
                let res = sink.write(
                    AudioPacket::Samples(vec![0.25; one_sec_samples]),
                    &mut converter,
                );
                (res, started.elapsed())
            });

            // On a busy machine the thread may take longer than any fixed delay to get there.
            writing_rx.await.expect("the write begins");
            tokio::time::sleep(Duration::from_millis(40)).await;
            stop_for_trigger.trigger();
            let (res, elapsed) = handle.await.expect("join");
            assert!(res.is_err(), "stopped sink write must return SinkError");
            assert!(
                elapsed < Duration::from_millis(400),
                "StopSignal must interrupt paced write promptly, took {elapsed:?}"
            );
        }

        #[tokio::test]
        async fn embedded_supervisor_stop_and_shutdown_cancel_cleanly_without_hanging() {
            let supervisor = LibrespotSupervisor::detect(None);
            assert!(supervisor.is_available());
            let audio = Arc::new(SatelliteAudioBridge::default());
            let _token = audio.ensure_slot("office", AudioStreamFormat::LIBRESPOT_PCM);

            supervisor
                .ensure_running("office", "Office Speaker", Arc::clone(&audio), Arc::new(|| {}))
                .await
                .expect("start embedded office bridge");
            // Idempotent re-call with same speaker name succeeds without restarting.
            supervisor
                .ensure_running("office", "Office Speaker", Arc::clone(&audio), Arc::new(|| {}))
                .await
                .expect("idempotent ensure_running");

            let stop_started = StdInstant::now();
            tokio::time::timeout(STOP_TIMEOUT + Duration::from_secs(1), supervisor.stop("office"))
                .await
                .expect("stop must complete promptly without hanging");
            assert!(
                stop_started.elapsed() <= STOP_TIMEOUT + Duration::from_millis(250),
                "stop exceeded STOP_TIMEOUT: {:?}",
                stop_started.elapsed()
            );

            // Re-start and verify full shutdown() also completes promptly.
            supervisor
                .ensure_running("office", "Office Speaker", audio, Arc::new(|| {}))
                .await
                .expect("restart embedded office bridge");
            let shutdown_started = StdInstant::now();
            tokio::time::timeout(STOP_TIMEOUT + Duration::from_secs(1), supervisor.shutdown())
                .await
                .expect("shutdown must complete promptly without hanging");
            assert!(
                shutdown_started.elapsed() <= STOP_TIMEOUT + Duration::from_millis(250),
                "shutdown exceeded STOP_TIMEOUT: {:?}",
                shutdown_started.elapsed()
            );
            assert!(supervisor.last_error("office").is_none());
        }

        /// `libmdns` panics twice, which aborts the whole process, when the runtime its responder
        /// runs on ends before the responder has started or stopped. Without the runtime of its
        /// own in `launch_discovery` this kills the test program instead of failing one test.
        #[test]
        fn a_runtime_that_ends_while_discovery_starts_or_stops_never_aborts_the_process() {
            // The moment that matters depends on the machine, so many are tried.
            for pause_ms in (0..5).flat_map(|_| [0, 0, 1, 2, 3, 5, 8, 12, 20, 40]) {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                let discovery = runtime
                    .block_on(async { embedded::prepare_embedded_discovery("office", "Office") })
                    .expect("discovery");
                std::thread::sleep(Duration::from_millis(pause_ms));
                drop(discovery);
                drop(runtime);
            }
        }

        #[tokio::test]
        async fn finish_spirc_handle_does_not_repoll_completed_join_handle() {
            // Regression test for Issue #116b B1: when `LoopEvent::SessionEnded` polls
            // `spirc_handle` to completion, tearing down the session must NOT poll that
            // `JoinHandle` a second time (which panics in Tokio with
            // "JoinHandle polled after completion").
            let mut handle = tokio::spawn(async {});
            (&mut handle).await.expect("initial completion");
            embedded::finish_spirc_handle(handle, true).await;

            // Active handles are still awaited/aborted cleanly when `already_completed` is false.
            let active = tokio::spawn(async {
                tokio::time::sleep(Duration::from_millis(10)).await;
            });
            embedded::finish_spirc_handle(active, false).await;
        }
    }
}
