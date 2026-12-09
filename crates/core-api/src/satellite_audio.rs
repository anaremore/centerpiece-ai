//! RAM-only LAN audio streaming bridge for ESPHome `media_player` voice satellites (Issue #116,
//! ADR-073).
//!
//! - **Zero disk writes:** All PCM frames live exclusively in bounded RAM `broadcast` channels
//!   (`<= 512 KiB` per active satellite); slow consumers skip dropped oldest frames (`Lagged`)
//!   without stalling the producer or growing memory.
//! - **LAN-only & constant-time authenticated:** `GET /lan/satellite-audio/:token` rejects any
//!   peer outside loopback or RFC 1918 / IPv6 ULA unicast (`is_lan_unicast_ip`) with `403`,
//!   verifies the 256-bit random stream token in constant time (`subtle::ConstantTimeEq`), and
//!   returns `401` on mismatch. It is NEVER mounted on `remote_app()`.
//! - **Streaming WAV framing:** Live PCM slots emit a 44-byte WAV header with `0xFFFFFFFF`
//!   streaming chunk lengths (`audio/wav`, `Cache-Control: no-store`) followed by live PCM chunks,
//!   which ESPHome's `speaker_media_player` plays natively over HTTP.
//! - **Pure-Rust test chime:** `register_test_chime` generates a 400 ms dual-tone sine chime WAV
//!   in RAM (zero files) behind a short-lived 256-bit token for `POST /api/v1/satellites/:id/test-media`.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{
    atomic::{AtomicU16, Ordering},
    Arc, Mutex as StdMutex, PoisonError, RwLock as StdRwLock,
};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use core_connectors::lan_guard::is_lan_unicast_ip;
use core_satellites::audio::{
    encode_pcm16_le_to_verbatim_flac_frames, flac_streaminfo_header, test_media_chime_flac,
};
use futures_util::stream;
use rand::{rngs::OsRng, RngCore};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tower::ServiceExt;
use tracing::{debug, info};
use zeroize::Zeroizing;

/// Exact URL path prefix for LAN satellite audio streams.
pub const SATELLITE_AUDIO_PATH_PREFIX: &str = "/lan/satellite-audio/";
/// 256-bit random stream token length in raw bytes.
pub const STREAM_TOKEN_BYTES: usize = 32;
/// Base64url-unpadded length of a 256-bit stream token.
pub const STREAM_TOKEN_LEN: usize = 43;
/// Largest single PCM chunk pushed into a satellite broadcast slot (8 KiB).
pub const MAX_PCM_CHUNK_BYTES: usize = 8 * 1024;
/// Broadcast channel capacity per satellite (`64 * 8 KiB = 512 KiB` hard RAM ceiling).
pub const AUDIO_CHANNEL_CAPACITY: usize = 64;
/// Hard per-satellite RAM buffer ceiling in bytes (512 KiB).
pub const MAX_BUFFER_BYTES_PER_SATELLITE: usize = MAX_PCM_CHUNK_BYTES * AUDIO_CHANNEL_CAPACITY;
/// Most concurrent one-shot test chimes held in RAM at once.
pub const MAX_ONE_SHOT_CHIMES: usize = 16;
/// How long a one-shot test chime token stays valid before expiring.
pub const CHIME_TTL: Duration = Duration::from_secs(30);
/// Most concurrent HTTP connections served by the dedicated LAN audio listener.
pub const MAX_AUDIO_CONNECTIONS: usize = 16;
/// Maximum time allowed for an unauthenticated LAN host to send HTTP request headers.
pub const AUDIO_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Lowest explicit non-zero port accepted for the LAN audio listener.
pub const MIN_AUDIO_PORT: u16 = 1024;

const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

/// Audio stream parameters for the WAV header emitted to ESPHome `media_player`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioStreamFormat {
    pub sample_rate: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
}

impl AudioStreamFormat {
    /// Standard `librespot --backend pipe --format S16` output: 44.1 kHz, stereo, 16-bit LE PCM.
    pub const LIBRESPOT_PCM: Self = Self {
        sample_rate: 44_100,
        channels: 2,
        bits_per_sample: 16,
    };

    /// 16 kHz, mono, 16-bit LE PCM (voice / test chime format).
    pub const MONO_16K_PCM: Self = Self {
        sample_rate: 16_000,
        channels: 1,
        bits_per_sample: 16,
    };

    /// Bytes per PCM frame (`channels * bits_per_sample / 8`).
    #[must_use]
    pub const fn frame_bytes(self) -> usize {
        (self.channels as usize) * ((self.bits_per_sample / 8) as usize)
    }
}

/// Optional supervisor controlling per-satellite local `librespot` child processes (implemented in
/// `crates/daemon` using `process-wrap` so `core-api` stays dependency-minimal).
#[async_trait]
pub trait LibrespotBridgeControl: Send + Sync {
    /// Whether an already-installed `librespot` binary was detected (never auto-downloaded).
    fn is_available(&self) -> bool;

    /// Ensures a `librespot` child process is running for `satellite_id` advertising
    /// `speaker_name`, piping PCM into `audio` and invoking `on_activity` when playback begins.
    async fn ensure_running(
        &self,
        satellite_id: &str,
        speaker_name: &str,
        audio: Arc<SatelliteAudioBridge>,
        on_activity: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<(), String>;

    /// Stops and kills the `librespot` child for `satellite_id`, if running.
    async fn stop(&self, satellite_id: &str);

    /// Stops and kills every running `librespot` child (daemon shutdown).
    async fn shutdown(&self);

    /// Last surfaced supervisor error for `satellite_id` (for example after repeated fast crashes).
    fn last_error(&self, _satellite_id: &str) -> Option<String> {
        None
    }
}

/// Default no-op `librespot` controller when `librespot` is absent or not wired.
#[derive(Debug, Default)]
pub struct NoopLibrespotBridge;

#[async_trait]
impl LibrespotBridgeControl for NoopLibrespotBridge {
    fn is_available(&self) -> bool {
        false
    }

    async fn ensure_running(
        &self,
        _satellite_id: &str,
        _speaker_name: &str,
        _audio: Arc<SatelliteAudioBridge>,
        _on_activity: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<(), String> {
        Err("librespot is not installed on this machine".to_owned())
    }

    async fn stop(&self, _satellite_id: &str) {}

    async fn shutdown(&self) {}
}

struct LiveAudioSlot {
    token: Zeroizing<String>,
    format: AudioStreamFormat,
    tx: broadcast::Sender<Bytes>,
}

struct OneShotChime {
    token: Zeroizing<String>,
    wav: Arc<Zeroizing<Vec<u8>>>,
    expires_at: Instant,
}

/// Resolved audio stream after constant-time token validation.
pub enum ResolvedAudioStream {
    Live {
        format: AudioStreamFormat,
        rx: broadcast::Receiver<Bytes>,
    },
    OneShotWav(Arc<Zeroizing<Vec<u8>>>),
}

struct LanAudioListener {
    port: u16,
    bound_ips: Vec<IpAddr>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl LanAudioListener {
    async fn shutdown(mut self) {
        self.stop.send_replace(true);
        if tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
            let _ = (&mut self.task).await;
        }
    }
}

impl Drop for LanAudioListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// RAM-only broadcast PCM→WAV hub for ESPHome `media_player` satellites.
pub struct SatelliteAudioBridge {
    slots: StdRwLock<HashMap<String, LiveAudioSlot>>,
    chimes: StdMutex<Vec<OneShotChime>>,
    lan_listener: tokio::sync::Mutex<Option<LanAudioListener>>,
    configured_port: AtomicU16,
    /// Optional fixed base URL override (used by tests serving over loopback).
    base_url_override: StdRwLock<Option<String>>,
    /// Bounds concurrent HTTP audio streams served by this bridge.
    stream_slots: Arc<Semaphore>,
}

impl std::fmt::Debug for SatelliteAudioBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let slot_count = self
            .slots
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("SatelliteAudioBridge")
            .field("active_slots", &slot_count)
            .field("configured_port", &self.configured_port.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for SatelliteAudioBridge {
    fn default() -> Self {
        Self::new(0)
    }
}

fn generate_stream_token() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; STREAM_TOKEN_BYTES]);
    OsRng.fill_bytes(&mut *raw);
    Zeroizing::new(Base64UrlUnpadded::encode_string(&*raw))
}

/// Whether `ip` is permitted to fetch `GET /lan/satellite-audio/:token`:
/// strictly loopback (`127.0.0.1`, `::1`) or RFC 1918 / IPv6 ULA unicast (`is_lan_unicast_ip`).
#[must_use]
pub fn is_allowed_audio_peer(ip: IpAddr) -> bool {
    ip.is_loopback() || is_lan_unicast_ip(ip)
}

/// Private LAN unicast IP addresses currently up on this host, sorted.
#[must_use]
pub fn local_lan_addresses() -> Vec<IpAddr> {
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let set: BTreeSet<IpAddr> = interfaces
        .iter()
        .filter(|intf| !intf.is_loopback() && intf.is_oper_up())
        .map(if_addrs::Interface::ip)
        .filter(|ip| is_lan_unicast_ip(*ip))
        .collect();
    set.into_iter().collect()
}

/// Picks the best local LAN IP from `candidates` for reaching `target_ip`: prefers the same IP
/// family and same IPv4 `/24` subnet, then same family, then any LAN unicast IP.
#[must_use]
pub fn pick_lan_ip_for_target(candidates: &[IpAddr], target_ip: IpAddr) -> Option<IpAddr> {
    if let IpAddr::V4(target_v4) = target_ip {
        let t = target_v4.octets();
        if let Some(ip) = candidates.iter().copied().find(|c| {
            matches!(c, IpAddr::V4(v4) if v4.octets()[0..3] == t[0..3])
        }) {
            return Some(ip);
        }
        if let Some(ip) = candidates.iter().copied().find(IpAddr::is_ipv4) {
            return Some(ip);
        }
    } else if let Some(ip) = candidates.iter().copied().find(IpAddr::is_ipv6) {
        return Some(ip);
    }
    candidates.first().copied()
}

fn format_http_url(ip: IpAddr, port: u16, token: &str) -> String {
    match ip {
        IpAddr::V4(v4) => format!("http://{v4}:{port}{SATELLITE_AUDIO_PATH_PREFIX}{token}"),
        IpAddr::V6(v6) => format!("http://[{v6}]:{port}{SATELLITE_AUDIO_PATH_PREFIX}{token}"),
    }
}

impl SatelliteAudioBridge {
    /// Creates a new bridge. `configured_port == 0` picks an OS-assigned ephemeral port on the LAN
    /// audio listener when started; otherwise must be `>= MIN_AUDIO_PORT`.
    #[must_use]
    pub fn new(configured_port: u16) -> Self {
        let port = if configured_port == 0 || configured_port >= MIN_AUDIO_PORT {
            configured_port
        } else {
            0
        };
        Self {
            slots: StdRwLock::default(),
            chimes: StdMutex::default(),
            lan_listener: tokio::sync::Mutex::default(),
            configured_port: AtomicU16::new(port),
            base_url_override: StdRwLock::default(),
            stream_slots: Arc::new(Semaphore::new(MAX_AUDIO_CONNECTIONS)),
        }
    }

    /// Sets the configured LAN audio port (`0` for ephemeral, or `>= 1024`).
    pub fn set_configured_port(&self, port: u16) {
        if port == 0 || port >= MIN_AUDIO_PORT {
            self.configured_port.store(port, Ordering::Relaxed);
        }
    }

    /// Overrides the advertised stream base URL (e.g. `http://127.0.0.1:<port>` in tests).
    #[cfg(test)]
    pub(crate) fn set_base_url_override(&self, base_url: Option<String>) {
        *self
            .base_url_override
            .write()
            .unwrap_or_else(PoisonError::into_inner) = base_url;
    }

    /// Ensures a live broadcast slot exists for `satellite_id` with `format` and returns its
    /// 256-bit stream token. Reuses the existing token if `format` matches.
    pub fn ensure_slot(
        &self,
        satellite_id: &str,
        format: AudioStreamFormat,
    ) -> Zeroizing<String> {
        let mut slots = self.slots.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = slots.get(satellite_id) {
            if existing.format == format {
                return existing.token.clone();
            }
        }
        let token = generate_stream_token();
        let (tx, _rx) = broadcast::channel(AUDIO_CHANNEL_CAPACITY);
        slots.insert(
            satellite_id.to_owned(),
            LiveAudioSlot {
                token: token.clone(),
                format,
                tx,
            },
        );
        token
    }

    /// Returns the existing 256-bit stream token for `satellite_id`, if a live slot is active.
    #[must_use]
    pub fn slot_token(&self, satellite_id: &str) -> Option<Zeroizing<String>> {
        self.slots
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(satellite_id)
            .map(|slot| slot.token.clone())
    }

    /// Rotates and returns a fresh 256-bit stream token for an existing live slot, invalidating
    /// any previously advertised URL for new HTTP fetches while preserving the broadcast channel.
    pub fn rotate_slot_token(&self, satellite_id: &str) -> Option<Zeroizing<String>> {
        let mut slots = self.slots.write().unwrap_or_else(PoisonError::into_inner);
        let slot = slots.get_mut(satellite_id)?;
        let next = generate_stream_token();
        slot.token = next.clone();
        Some(next)
    }

    /// Removes the live broadcast slot for `satellite_id`, closing any active HTTP stream for it.
    pub fn remove_slot(&self, satellite_id: &str) {
        self.slots
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(satellite_id);
    }

    /// Pushes raw PCM bytes into `satellite_id`'s bounded RAM broadcast channel.
    /// Splits large buffers into `<= MAX_PCM_CHUNK_BYTES` frame-aligned chunks so total buffered
    /// RAM stays strictly `<= MAX_BUFFER_BYTES_PER_SATELLITE` (512 KiB). Returns `true` if the
    /// slot exists.
    pub fn publish_pcm(&self, satellite_id: &str, pcm: &[u8]) -> bool {
        let slots = self.slots.read().unwrap_or_else(PoisonError::into_inner);
        let Some(slot) = slots.get(satellite_id) else {
            return false;
        };
        let frame = slot.format.frame_bytes().max(2);
        let aligned_len = pcm.len() - (pcm.len() % frame);
        if aligned_len == 0 {
            return true;
        }
        let max_chunk = MAX_PCM_CHUNK_BYTES - (MAX_PCM_CHUNK_BYTES % frame);
        for chunk in pcm[..aligned_len].chunks(max_chunk) {
            // Ignore SendError (means no HTTP consumer is connected right now).
            let _ = slot.tx.send(Bytes::copy_from_slice(chunk));
        }
        true
    }

    /// Registers a pure-Rust 400 ms dual-tone sine chime FLAC in RAM behind a fresh 256-bit token
    /// (valid for [`CHIME_TTL`], zero disk writes).
    pub fn register_test_chime(&self) -> Zeroizing<String> {
        let token = generate_stream_token();
        let wav = Arc::new(test_media_chime_flac());
        let now = Instant::now();
        let mut chimes = self.chimes.lock().unwrap_or_else(PoisonError::into_inner);
        chimes.retain(|entry| entry.expires_at > now);
        while chimes.len() >= MAX_ONE_SHOT_CHIMES {
            chimes.remove(0);
        }
        chimes.push(OneShotChime {
            token: token.clone(),
            wav,
            expires_at: now + CHIME_TTL,
        });
        token
    }

    /// Constant-time lookup of a 256-bit stream token across all active live slots and one-shot
    /// chimes. Never short-circuits on match so timing reveals nothing about valid tokens.
    #[must_use]
    pub fn lookup_token(&self, candidate: &str) -> Option<ResolvedAudioStream> {
        if candidate.len() != STREAM_TOKEN_LEN || !candidate.is_ascii() {
            return None;
        }
        let candidate_bytes = candidate.as_bytes();
        let mut live_match: Option<ResolvedAudioStream> = None;
        {
            let slots = self.slots.read().unwrap_or_else(PoisonError::into_inner);
            for slot in slots.values() {
                if slot.token.len() == STREAM_TOKEN_LEN
                    && bool::from(slot.token.as_bytes().ct_eq(candidate_bytes))
                {
                    live_match = Some(ResolvedAudioStream::Live {
                        format: slot.format,
                        rx: slot.tx.subscribe(),
                    });
                }
            }
        }
        let mut chime_match: Option<Arc<Zeroizing<Vec<u8>>>> = None;
        {
            let now = Instant::now();
            let mut chimes = self.chimes.lock().unwrap_or_else(PoisonError::into_inner);
            chimes.retain(|entry| entry.expires_at > now);
            let mut matched_idx: Option<usize> = None;
            for (idx, entry) in chimes.iter().enumerate() {
                if entry.token.len() == STREAM_TOKEN_LEN
                    && bool::from(entry.token.as_bytes().ct_eq(candidate_bytes))
                {
                    chime_match = Some(Arc::clone(&entry.wav));
                    matched_idx = Some(idx);
                }
            }
            if let Some(idx) = matched_idx {
                // True one-shot consumption: remove the chime token on first valid fetch.
                chimes.swap_remove(idx);
            }
        }
        live_match.or_else(|| chime_match.map(ResolvedAudioStream::OneShotWav))
    }

    /// Ensures the dedicated LAN-only HTTP audio listener is bound on this host's RFC 1918 / ULA
    /// interfaces and returns `(port, bound_ips)`.
    async fn ensure_lan_listener(self: &Arc<Self>) -> Result<(u16, Vec<IpAddr>), String> {
        let mut guard = self.lan_listener.lock().await;
        if let Some(existing) = guard.as_ref() {
            if !existing.task.is_finished() && !existing.bound_ips.is_empty() {
                return Ok((existing.port, existing.bound_ips.clone()));
            }
        }
        if let Some(old) = guard.take() {
            old.shutdown().await;
        }
        let candidates = local_lan_addresses();
        if candidates.is_empty() {
            return Err("no private LAN network interface is active on this machine".to_owned());
        }
        let wanted_port = self.configured_port.load(Ordering::Relaxed);
        let mut bound_listeners: Vec<(IpAddr, TcpListener)> = Vec::new();
        let mut chosen_port = wanted_port;
        for ip in candidates {
            match TcpListener::bind((ip, chosen_port)).await {
                Ok(listener) => {
                    if let Ok(local) = listener.local_addr() {
                        if chosen_port == 0 {
                            chosen_port = local.port();
                        }
                        bound_listeners.push((ip, listener));
                    }
                }
                Err(err) => {
                    debug!(kind = ?err.kind(), "could not bind LAN satellite audio listener on an interface");
                }
            }
        }
        if bound_listeners.is_empty() || chosen_port < MIN_AUDIO_PORT {
            return Err("could not bind the LAN satellite audio stream listener".to_owned());
        }
        let bound_ips: Vec<IpAddr> = bound_listeners.iter().map(|(ip, _)| *ip).collect();
        let (stop_tx, stop_rx) = watch::channel(false);
        let router = satellite_audio_router(Arc::clone(self));
        let conn_slots = Arc::new(Semaphore::new(MAX_AUDIO_CONNECTIONS));
        let task = tokio::spawn(run_lan_audio_listeners_with(
            bound_listeners,
            router,
            conn_slots,
            AUDIO_HEADER_READ_TIMEOUT,
            stop_rx,
        ));
        info!(port = chosen_port, interfaces = bound_ips.len(), "LAN satellite audio bridge listening");
        *guard = Some(LanAudioListener {
            port: chosen_port,
            bound_ips: bound_ips.clone(),
            stop: stop_tx,
            task,
        });
        Ok((chosen_port, bound_ips))
    }

    /// Resolves the HTTP URL that a satellite at `target_ip` should fetch for `token`.
    pub async fn stream_url_for(
        self: &Arc<Self>,
        target_ip: IpAddr,
        token: &str,
    ) -> Result<String, String> {
        if let Some(base) = self
            .base_url_override
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            let trimmed = base.trim_end_matches('/');
            return Ok(format!("{trimmed}{SATELLITE_AUDIO_PATH_PREFIX}{token}"));
        }
        let (port, bound_ips) = self.ensure_lan_listener().await?;
        let local_ip = pick_lan_ip_for_target(&bound_ips, target_ip)
            .ok_or_else(|| "no matching private LAN IP found for satellite".to_owned())?;
        Ok(format_http_url(local_ip, port, token))
    }

    /// Stops the LAN audio listener and drops all live slots and RAM-only test chimes.
    pub async fn shutdown(&self) {
        self.slots
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.chimes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        let old = self.lan_listener.lock().await.take();
        if let Some(old) = old {
            old.shutdown().await;
        }
    }
}

/// Dedicated minimal router serving ONLY `GET /lan/satellite-audio/:token` (no `/api/*`, no web app).
pub fn satellite_audio_router(bridge: Arc<SatelliteAudioBridge>) -> Router {
    Router::new()
        .route("/lan/satellite-audio/:token", get(serve_satellite_audio))
        .with_state(bridge)
}

/// Axum handler mounted on the local router (`app()`) that delegates to [`serve_satellite_audio`].
pub(crate) async fn serve_from_app_state(
    State(state): State<crate::AppState>,
    path: Path<String>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
) -> Response {
    serve_satellite_audio(
        State(state.satellites().audio_bridge()),
        path,
        connect_info,
    )
    .await
}

/// `GET /lan/satellite-audio/:token`:
/// 1. Rejects non-LAN / non-loopback peers with `403 Forbidden` (fail-closed if peer IP missing).
/// 2. Constant-time verifies the 256-bit stream token (`401 Unauthorized` on mismatch).
/// 3. Streams RAM-only WAV (`audio/wav`, `Cache-Control: no-store`) directly from the bridge.
pub async fn serve_satellite_audio(
    State(bridge): State<Arc<SatelliteAudioBridge>>,
    Path(token): Path<String>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
) -> Response {
    let Some(ConnectInfo(peer)) = connect_info else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !is_allowed_audio_peer(peer.ip()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(resolved) = bridge.lookup_token(&token) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(permit) = Arc::clone(&bridge.stream_slots).try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut response = match resolved {
        ResolvedAudioStream::OneShotWav(wav) => {
            drop(permit);
            Response::new(Body::from(wav.as_slice().to_vec()))
        }
        ResolvedAudioStream::Live { format, rx } => {
            let header_bytes = Bytes::copy_from_slice(&flac_streaminfo_header(
                format.sample_rate,
                format.channels,
                format.bits_per_sample,
                0,
            ));
            let body_stream = stream::unfold(
                (Some(header_bytes), rx, permit, 0u64, format),
                |(mut initial, mut rx, permit, mut sample_number, format)| async move {
                    if let Some(first) = initial.take() {
                        return Some((
                            Ok::<Bytes, std::io::Error>(first),
                            (None, rx, permit, sample_number, format),
                        ));
                    }
                    loop {
                        match rx.recv().await {
                            Ok(chunk) => {
                                let mut framed = Vec::with_capacity(chunk.len() + 64);
                                sample_number = encode_pcm16_le_to_verbatim_flac_frames(
                                    &chunk,
                                    format.sample_rate,
                                    format.channels,
                                    sample_number,
                                    &mut framed,
                                );
                                if framed.is_empty() {
                                    continue;
                                }
                                return Some((
                                    Ok(Bytes::from(framed)),
                                    (None, rx, permit, sample_number, format),
                                ));
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => return None,
                        }
                    }
                },
            );
            Response::new(Body::from_stream(body_stream))
        }
    };
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("audio/flac"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Runs the LAN-only audio HTTP listeners until `stop` becomes `true`.
///
/// Every accepted TCP connection is checked against [`is_allowed_audio_peer`] and must acquire a
/// `conn_slots` semaphore permit (`MAX_AUDIO_CONNECTIONS`) **before** spawning an HTTP/1.1 handler
/// (matching `crates/core-api/src/lan.rs`), and each connection enforces `header_read_timeout` with
/// keep-alive disabled so unauthenticated LAN hosts cannot exhaust file descriptors or hold slots.
pub(crate) async fn run_lan_audio_listeners_with(
    listeners: Vec<(IpAddr, TcpListener)>,
    router: Router,
    conn_slots: Arc<Semaphore>,
    header_read_timeout: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let max_permits = u32::try_from(conn_slots.available_permits()).unwrap_or(u32::MAX);
    let mut set = JoinSet::new();
    for (_ip, listener) in listeners {
        let router = router.clone();
        let slots = Arc::clone(&conn_slots);
        let mut listener_stop = stop.clone();
        set.spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = listener_stop.wait_for(|s| *s) => break,
                    res = listener.accept() => res,
                };
                let Ok((tcp, peer)) = accepted else {
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                    continue;
                };
                if !is_allowed_audio_peer(peer.ip()) {
                    drop(tcp);
                    continue;
                }
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    drop(tcp);
                    continue;
                };
                let router = router.clone();
                let mut conn_stop = listener_stop.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tcp.set_nodelay(true);
                    let svc = hyper::service::service_fn(
                        move |mut req: hyper::Request<hyper::body::Incoming>| {
                            let router = router.clone();
                            async move {
                                req.extensions_mut().insert(ConnectInfo(peer));
                                let req = req.map(Body::new);
                                router.oneshot(req).await
                            }
                        },
                    );
                    let conn = hyper::server::conn::http1::Builder::new()
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(header_read_timeout)
                        .keep_alive(false)
                        .serve_connection(hyper_util::rt::TokioIo::new(tcp), svc);
                    tokio::select! {
                        biased;
                        _ = conn_stop.wait_for(|s| *s) => {}
                        _ = conn => {}
                    }
                });
            }
        });
    }
    let _ = stop.wait_for(|s| *s).await;
    set.abort_all();
    while set.join_next().await.is_some() {}
    let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, conn_slots.acquire_many(max_permits)).await;
}
