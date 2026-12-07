//! Keeps the daemon reachable through the relay.
//!
//! One task per room connects outbound, waits for a device, runs the handshake and serves the session.
//! The manager compares the rooms that are wanted with those that exist, whenever something changes and
//! once a second. The latter also rotates rooms when the hour changes and closes expired offers, and it
//! does so correctly after a suspend or a clock change.
//!
//! Room ids let their holder occupy the room, so they are never logged. Neither are connection errors
//! from the WebSocket library, whose text can contain the URL.

use std::{collections::HashMap, future::Future, sync::Arc, time::Duration};

use axum::Router;
use core_e2ee::{RoomId, MAX_FRAME_LEN};
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use rustls::{crypto::ring, ClientConfig, RootCertStore};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::watch,
    task::{AbortHandle, JoinHandle, JoinSet},
    time::{interval_at, sleep, timeout, Instant},
};
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::{self, protocol::WebSocketConfig, Message},
    Connector, MaybeTlsStream, WebSocketStream,
};
use tracing::{debug, info, warn};

use crate::{
    devices::{Admission, DeviceService, RelayStatus, RoomPurpose, RoomState},
    error::ApiError,
    remote_app, rpc, AppState,
};

pub(crate) type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// How often each connection is pinged.
pub(crate) const PING_EVERY: Duration = Duration::from_secs(25);
/// A connection on which nothing arrives for this long, not even a pong, is dead.
pub(crate) const SILENCE_LIMIT: Duration = Duration::from_secs(80);

const RECONCILE_EVERY: Duration = Duration::from_secs(1);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// From a device's first message to its last.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Also the pause before a room is reopened, because the relay takes a moment to clear it.
const MIN_RETRY: Duration = Duration::from_millis(50);
const MAX_RETRY: Duration = Duration::from_secs(30);

/// The daemon's connections to the relay. Dropping it cuts them all.
pub struct RelayClient {
    stop: watch::Sender<bool>,
    manager: JoinHandle<()>,
}

impl RelayClient {
    /// Starts connecting in the background. `None` if no relay is configured.
    pub fn spawn(state: AppState) -> Option<Self> {
        let devices = Arc::clone(&state.devices);
        let shared = Arc::new(Shared {
            relay_url: devices.relay_url()?.trim_end_matches('/').to_owned(),
            tls: tls_config(),
            api: remote_app(state),
            devices,
        });
        // From here on, pairing requests wait for their rooms.
        let rooms = RelayStatus::Running(HashMap::new());
        shared.devices.relay_status.send_replace(rooms);
        let (stop, stopped) = watch::channel(false);
        let manager = tokio::spawn(manage(Running(shared), stopped));
        Some(Self { stop, manager })
    }

    /// Ends every session with an encrypted close, and leaves all rooms.
    pub async fn shutdown(mut self) {
        self.stop.send_replace(true);
        if timeout(SHUTDOWN_TIMEOUT, &mut self.manager).await.is_err() {
            // Waits for the abort too, so that the manager has marked the relay as stopped before
            // a client that replaces it marks it as running (Issue #42).
            self.manager.abort();
            let _ = (&mut self.manager).await;
        }
    }
}

/// The one relay client of a running daemon (Issue #42). Settings → Devices replaces it live when
/// the relay URL changes, so pairing works without a restart.
#[derive(Default)]
pub(crate) struct RelaySupervisor {
    client: tokio::sync::Mutex<Option<RelayClient>>,
}

/// Starts the relay client for the relay in force, replacing one that runs. With no relay, only
/// stops it. Returns whether a client runs afterwards.
pub async fn start_relay(state: &AppState) -> bool {
    let mut client = state.relay.client.lock().await;
    if let Some(old) = client.take() {
        old.shutdown().await;
    }
    *client = RelayClient::spawn(state.clone());
    client.is_some()
}

/// Ends every session through the relay and leaves all rooms. At shutdown, and when the relay is
/// removed in Settings.
pub async fn stop_relay(state: &AppState) {
    let mut client = state.relay.client.lock().await;
    if let Some(old) = client.take() {
        old.shutdown().await;
    }
}

/// Switches to `url` (`None`: no relay) and restarts the relay client on it, all under the
/// supervisor's lock, so two changes cannot interleave. The old client stops before the URL
/// changes, so it never dials the new relay with the old rooms. Does nothing if `url` is the relay
/// in force and its client runs.
pub(crate) async fn apply_relay_url(state: &AppState, url: Option<String>) -> Result<(), ApiError> {
    let mut client = state.relay.client.lock().await;
    if let Some(url) = &url {
        state.devices.check_relay_url(url)?;
    }
    if state.devices.relay_url() == url && client.is_some() == url.is_some() {
        return Ok(());
    }
    if let Some(old) = client.take() {
        old.shutdown().await;
    }
    state.devices.set_relay_url(url)?;
    *client = RelayClient::spawn(state.clone());
    match &*client {
        Some(_) => info!("relay changed in Settings; the relay client restarted"),
        None => info!("relay removed in Settings; remote access through it has stopped"),
    }
    Ok(())
}

impl Drop for RelayClient {
    fn drop(&mut self) {
        // The manager owns the room tasks, so this ends them too.
        self.manager.abort();
    }
}

struct Shared {
    devices: Arc<DeviceService>,
    api: Router,
    relay_url: String,
    tls: Arc<ClientConfig>,
}

impl Shared {
    fn set_state(&self, room: &RoomId, state: Option<RoomState>) {
        self.devices.relay_status.send_if_modified(|status| {
            let RelayStatus::Running(rooms) = status else {
                return false;
            };
            let previous = match state {
                Some(state) => rooms.insert(*room, state),
                None => rooms.remove(room),
            };
            previous != state
        });
    }
}

/// Marks the relay client as stopped however the manager ends, even if it never got to run.
struct Running(Arc<Shared>);

impl Drop for Running {
    fn drop(&mut self) {
        let status = &self.0.devices.relay_status;
        status.send_replace(RelayStatus::Stopped);
    }
}

/// What the manager tells a room's task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    Wait,
    /// Nobody new may be let in. A session that began in the room goes on.
    Leave,
    /// Close the session as well.
    Stop,
}

async fn manage(running: Running, mut stopped: watch::Receiver<bool>) {
    let shared = &running.0;
    let mut tasks = JoinSet::new();
    let mut rooms: HashMap<RoomId, (watch::Sender<Signal>, AbortHandle)> = HashMap::new();
    info!("relay client started");
    loop {
        while tasks.try_join_next().is_some() {}
        rooms.retain(|_, (_, task)| !task.is_finished());
        let wanted = shared.devices.wanted_rooms();
        for (room, (signal, _)) in &rooms {
            let now = if wanted.contains_key(room) {
                Signal::Wait
            } else {
                Signal::Leave
            };
            signal.send_if_modified(|signal| std::mem::replace(signal, now) != now);
        }
        for (room, purpose) in wanted {
            rooms.entry(room).or_insert_with(|| {
                let (signal, receiver) = watch::channel(Signal::Wait);
                let task = tasks.spawn(keep_room(Arc::clone(shared), room, purpose, receiver));
                (signal, task)
            });
        }
        tokio::select! {
            _ = stopped.wait_for(|stopped| *stopped) => break,
            () = shared.devices.rooms_changed.notified() => {}
            () = sleep(RECONCILE_EVERY) => {}
        }
    }
    for (signal, _) in rooms.values() {
        signal.send_replace(Signal::Stop);
    }
    while tasks.join_next().await.is_some() {}
}

/// Resolves when no new device may be let in.
async fn left(signal: &mut watch::Receiver<Signal>) {
    let _ = signal.wait_for(|signal| *signal != Signal::Wait).await;
}

/// Resolves when the session has to end too.
async fn stopped(mut signal: watch::Receiver<Signal>) {
    let _ = signal.wait_for(|signal| *signal == Signal::Stop).await;
}

/// Waits in one room, again and again, for as long as it is wanted.
async fn keep_room(
    shared: Arc<Shared>,
    room: RoomId,
    purpose: RoomPurpose,
    mut signal: watch::Receiver<Signal>,
) {
    let mut retry = MIN_RETRY;
    loop {
        let dialled = tokio::select! {
            biased;
            () = left(&mut signal) => break,
            dialled = dial(&shared, &room) => dialled,
        };
        match dialled {
            Ok(mut ws) => {
                shared.set_state(&room, Some(RoomState::Open));
                let opened = Instant::now();
                // Admission is the last step of `meet` and nothing is awaited after it, so an admitted
                // device is never dropped here.
                let admitted = tokio::select! {
                    biased;
                    () = left(&mut signal) => None,
                    admitted = meet(&shared, &room, purpose, &mut ws) => admitted,
                };
                shared.set_state(&room, None);
                if let Some(admission) = admitted {
                    run_session(&shared, purpose, admission, ws, signal.clone()).await;
                    retry = MIN_RETRY;
                } else {
                    let _ = timeout(CLOSE_TIMEOUT, ws.close(None)).await;
                    drop(ws);
                    if purpose == RoomPurpose::Pin {
                        shared.devices.end_attempt(&room).await;
                    }
                    if opened.elapsed() > MAX_RETRY {
                        retry = MIN_RETRY;
                    }
                }
            }
            Err(error) => {
                let state = (error == DialError::Occupied).then_some(RoomState::Occupied);
                shared.set_state(&room, state);
                if retry == MAX_RETRY {
                    // After half a minute of failures, then once per attempt.
                    warn!(%error, "cannot wait for devices at the relay");
                } else {
                    debug!(%error, "cannot open a room at the relay");
                }
            }
        }
        // Spread out, so that all rooms do not return in the same instant after a relay restart.
        let pause = retry.mul_f64(rand::thread_rng().gen_range(0.5..=1.0));
        retry = (retry * 2).min(MAX_RETRY);
        tokio::select! {
            biased;
            () = left(&mut signal) => break,
            () = sleep(pause) => {}
        }
    }
    shared.set_state(&room, None);
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum DialError {
    /// Another daemon is in the room, or the relay has not cleared our previous connection yet.
    #[error("the room is occupied")]
    Occupied,
    #[error("the relay refused with status {0}")]
    Refused(u16),
    #[error("the relay cannot be reached")]
    Unreachable,
}

async fn dial(shared: &Shared, room: &RoomId) -> Result<Ws, DialError> {
    let url = format!("{}/v1/room/{room}/daemon", shared.relay_url);
    let config = WebSocketConfig {
        max_message_size: Some(MAX_FRAME_LEN),
        max_frame_size: Some(MAX_FRAME_LEN),
        ..WebSocketConfig::default()
    };
    let connector = Connector::Rustls(Arc::clone(&shared.tls));
    let connecting = connect_async_tls_with_config(url, Some(config), true, Some(connector));
    match timeout(DIAL_TIMEOUT, connecting).await {
        Ok(Ok((ws, _))) => Ok(ws),
        Ok(Err(tungstenite::Error::Http(response))) => Err(match response.status().as_u16() {
            409 => DialError::Occupied,
            status => DialError::Refused(status),
        }),
        Ok(Err(_)) | Err(_) => Err(DialError::Unreachable),
    }
}

/// The provider is named explicitly, because rustls panics if it has to guess between several.
///
/// rustls deprecates `ring` for its lack of post-quantum key exchange. Here TLS only hides room ids from
/// the network; what passes through is protected by `core-e2ee`, which does have one.
#[allow(deprecated)]
fn tls_config() -> Arc<ClientConfig> {
    let roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// Waits for a device and runs the handshake with it.
async fn meet(
    shared: &Shared,
    room: &RoomId,
    purpose: RoomPurpose,
    ws: &mut Ws,
) -> Option<Admission> {
    handshake(&shared.devices, room, purpose, ws).await
}

/// Runs the handshake for `room` with the device on `ws`: its hello, the daemon's answer, its
/// finish. Shared by the relay and the LAN-direct listener (Issue #86), so both admit devices by
/// exactly the same `core-e2ee` rules.
pub(crate) async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    devices: &DeviceService,
    room: &RoomId,
    purpose: RoomPurpose,
    ws: &mut WebSocketStream<S>,
) -> Option<Admission> {
    let hello = next_frame(ws).await?;
    let handshake = async {
        let (handshake, reply) = devices.answer(room, purpose, &hello).map_err(Some)?;
        ws.send(Message::Binary(reply)).await.map_err(|_| None)?;
        let finish = next_frame(ws).await.ok_or(None)?;
        devices
            .admit(room, purpose, handshake, &finish)
            .map_err(Some)
    };
    match timeout(HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(admission)) => Some(admission),
        Ok(Err(error)) => {
            info!(?purpose, ?error, "handshake with a remote device failed");
            None
        }
        Err(_) => {
            info!(?purpose, "handshake with a remote device timed out");
            None
        }
    }
}

/// The next binary message, or `None` once the connection is over.
async fn next_frame<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
) -> Option<Vec<u8>> {
    let mut ping = interval_at(Instant::now() + PING_EVERY, PING_EVERY);
    let mut heard = Instant::now();
    loop {
        tokio::select! {
            message = ws.next() => match message? {
                Ok(Message::Binary(frame)) => return Some(frame),
                Ok(Message::Text(_)) | Err(_) => return None,
                Ok(_) => heard = Instant::now(),
            },
            _ = ping.tick() => {
                if heard.elapsed() > SILENCE_LIMIT {
                    return None;
                }
                let sent = timeout(PING_EVERY, ws.send(Message::Ping(Vec::new()))).await;
                sent.ok()?.ok()?;
            }
        }
    }
}

/// Saves the device if it is new, lets it in and serves it. Ends at once when it is revoked.
async fn run_session(
    shared: &Shared,
    purpose: RoomPurpose,
    admission: Admission,
    ws: Ws,
    signal: watch::Receiver<Signal>,
) {
    let api = shared.api.clone();
    serve_admitted(
        &shared.devices,
        api,
        purpose,
        admission,
        ws,
        stopped(signal),
    )
    .await;
}

/// Records an admitted device, sends it the accept and serves its requests over the RPC
/// multiplexer until it leaves, `stop` resolves or it is revoked. Shared by the relay and the
/// LAN-direct listener (Issue #86).
pub(crate) async fn serve_admitted<S: AsyncRead + AsyncWrite + Unpin>(
    devices: &Arc<DeviceService>,
    api: Router,
    purpose: RoomPurpose,
    admission: Admission,
    mut ws: WebSocketStream<S>,
    stop: impl Future<Output = ()>,
) {
    let Admission {
        session,
        accept,
        token,
    } = admission;
    let device = token.device_id();
    let serve = async {
        let recorder = Arc::clone(devices);
        // In its own task, so that neither a revocation nor a stop leaves it half done.
        let recorded = tokio::spawn(async move {
            match purpose {
                RoomPurpose::Reconnect => {
                    // Not worth refusing the device for.
                    let _ = recorder.mark_seen(device).await;
                    Ok(())
                }
                RoomPurpose::Qr | RoomPurpose::Pin => recorder.save_paired(device, purpose).await,
            }
        });
        if !matches!(recorded.await, Ok(Ok(()))) {
            return;
        }
        let sent = timeout(HANDSHAKE_TIMEOUT, ws.send(Message::Binary(accept))).await;
        if !matches!(sent, Ok(Ok(()))) {
            return;
        }
        let now = || devices.now();
        rpc::serve(ws, session, api, token.clone(), now, stop).await;
    };
    tokio::select! {
        biased;
        () = token.revoked() => info!("dropped the connection of a revoked device"),
        () = serve => {}
    }
}
