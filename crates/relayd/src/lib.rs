//! Stateless WebSocket relay that joins one daemon and one client per room and forwards opaque
//! binary frames between them.
//!
//! `GET /v1/room/{room_id}/daemon` opens a room and waits; `GET /v1/room/{room_id}/client` joins
//! it. When either side leaves, the other is disconnected and the room is gone. Nothing else is
//! served apart from an empty `GET /healthz`: in particular no HTML or JavaScript, so a compromised
//! relay cannot hand code to a browser.
//!
//! The relay never parses, stores or logs frames, room ids or addresses. It listens in plaintext
//! and is meant to sit behind a TLS terminator; see [`RelayConfig::trusted_proxies`].
#![forbid(unsafe_code)]

mod connection;
mod limits;
mod rooms;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    extract::{ws::WebSocketUpgrade, Extension, Path, State},
    http::{HeaderMap, StatusCode},
    middleware::map_response,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{watch, OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tracing::{debug, info};

use limits::{ConnectionGuard, IpLimits};
use rooms::{JoinError, Role, RoomKey, Rooms};

/// Largest WebSocket message the relay forwards.
pub const MAX_FRAME_LEN: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Open TCP connections overall.
    pub max_connections: usize,
    /// Open connections per client address (IPv6: per /64).
    pub max_connections_per_ip: usize,
    /// Rooms held open per client address.
    pub max_rooms_per_ip: usize,
    /// Sustained inbound bytes per second per client address, over all its connections. Senders
    /// above it are slowed down, not disconnected.
    pub bytes_per_sec_per_ip: u32,
    /// Bytes an address may send at once before the sustained rate applies.
    pub burst_bytes_per_ip: u32,
    /// A connection that shows no sign of life for this long, not even a pong, is dropped.
    pub idle_timeout: Duration,
    /// Time allowed from accepting a connection to finishing its WebSocket upgrade.
    pub upgrade_timeout: Duration,
    /// Reverse proxies whose last `X-Forwarded-For` entry is used as the client address. Empty
    /// means the header is ignored, which is right when the relay is exposed directly.
    pub trusted_proxies: Vec<IpAddr>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_connections: 10_000,
            max_connections_per_ip: 64,
            max_rooms_per_ip: 32,
            bytes_per_sec_per_ip: 4 * 1024 * 1024,
            burst_bytes_per_ip: 8 * 1024 * 1024,
            idle_timeout: Duration::from_secs(90),
            upgrade_timeout: Duration::from_secs(10),
            trusted_proxies: Vec::new(),
        }
    }
}

/// A running relay. Dropping it stops the relay and disconnects everyone.
pub struct RelayHandle {
    addr: SocketAddr,
    relay: Arc<Relay>,
    _stop: watch::Sender<()>,
}

impl RelayHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Base URL for clients on this machine.
    pub fn ws_url(&self) -> String {
        format!("ws://{}", self.addr)
    }

    /// Number of rooms currently open.
    pub fn open_rooms(&self) -> usize {
        self.relay.rooms.len()
    }
}

/// Starts a relay with default limits on a free loopback port.
pub async fn spawn_local() -> io::Result<RelayHandle> {
    spawn_local_with(RelayConfig::default()).await
}

/// Starts a relay on a free loopback port.
pub async fn spawn_local_with(config: RelayConfig) -> io::Result<RelayHandle> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    spawn(listener, config)
}

/// Starts a relay on an already bound listener, on the current Tokio runtime.
pub fn spawn(listener: TcpListener, mut config: RelayConfig) -> io::Result<RelayHandle> {
    // Peers are compared in canonical form, where an IPv4-mapped IPv6 address is plain IPv4.
    for proxy in &mut config.trusted_proxies {
        *proxy = proxy.to_canonical();
    }
    let addr = listener.local_addr()?;
    let (stop, stopped) = watch::channel(());
    let relay = Arc::new(Relay {
        ips: IpLimits::new(&config),
        rooms: Rooms::default(),
        config,
        stopped,
    });
    tokio::spawn(accept_loop(listener, relay.clone()));
    info!(%addr, "relay listening");
    Ok(RelayHandle {
        addr,
        relay,
        _stop: stop,
    })
}

struct Relay {
    config: RelayConfig,
    ips: Arc<IpLimits>,
    rooms: Rooms,
    stopped: watch::Receiver<()>,
}

impl Relay {
    /// Resolves once the [`RelayHandle`] is gone.
    async fn stopped(&self) {
        let mut stopped = self.stopped.clone();
        while stopped.changed().await.is_ok() {}
    }
}

/// Accounting for one TCP connection, held until its WebSocket is finished.
#[derive(Clone)]
struct Peer {
    ip: IpAddr,
    /// Missing only behind a trusted proxy, where the client is known after reading the headers.
    guard: Option<Arc<ConnectionGuard>>,
    _slot: Arc<OwnedSemaphorePermit>,
}

async fn accept_loop(listener: TcpListener, relay: Arc<Relay>) {
    let slots = Arc::new(Semaphore::new(relay.config.max_connections));
    let router = Router::new()
        .route("/v1/room/:room/:role", get(join_room))
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route("/health", get(|| async { StatusCode::NO_CONTENT }))
        .with_state(relay.clone())
        .layer(map_response(without_body));
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            () = relay.stopped() => return,
        };
        let (stream, addr) = match accepted {
            Ok(accepted) => accepted,
            Err(_) => {
                // Typically out of file descriptors; give connections a chance to finish.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let ip = addr.ip().to_canonical();
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            debug!("connection refused: relay is full");
            continue;
        };
        // Counted before a single byte is read, so stalled requests are limited as well.
        let guard = if relay.config.trusted_proxies.contains(&ip) {
            None
        } else if let Some(guard) = relay.ips.connect(ip) {
            Some(Arc::new(guard))
        } else {
            debug!("connection refused: per-address limit");
            continue;
        };
        let peer = Peer {
            ip,
            guard,
            _slot: Arc::new(slot),
        };
        tokio::spawn(serve_http(
            stream,
            router.clone().layer(Extension(peer)),
            relay.config.upgrade_timeout,
        ));
    }
}

/// Runs the HTTP phase of a connection: one request, after which the connection is either closed or
/// an upgraded WebSocket that continues in its own task. The deadline covers slow requests.
async fn serve_http(stream: TcpStream, router: Router, deadline: Duration) {
    let _ = stream.set_nodelay(true);
    let connection = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(router))
        .with_upgrades();
    let _ = timeout(deadline, connection).await;
}

async fn join_room(
    State(relay): State<Arc<Relay>>,
    Extension(mut peer): Extension<Peer>,
    Path((room, role)): Path<(String, String)>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let Some(room) = RoomKey::parse(&room) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let role = match role.as_str() {
        "daemon" => Role::Daemon,
        "client" => Role::Client,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let guard = match peer.guard.take() {
        Some(guard) => guard,
        None => {
            let Some(client) = forwarded_for(&headers) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            peer.ip = client;
            match relay.ips.connect(client) {
                Some(guard) => Arc::new(guard),
                None => return StatusCode::TOO_MANY_REQUESTS.into_response(),
            }
        }
    };
    let (seat, incoming) = match relay.rooms.join(room, role, &guard) {
        Ok(place) => place,
        Err(JoinError::NoSuchRoom) => return StatusCode::NOT_FOUND.into_response(),
        Err(JoinError::Occupied) => return StatusCode::CONFLICT.into_response(),
        Err(JoinError::TooManyRooms) => return StatusCode::TOO_MANY_REQUESTS.into_response(),
    };
    upgrade
        .max_message_size(MAX_FRAME_LEN)
        .max_frame_size(MAX_FRAME_LEN)
        .on_upgrade(move |socket| async move {
            let idle = relay.config.idle_timeout;
            tokio::select! {
                () = connection::run(socket, seat, incoming, &guard, idle) => {}
                () = relay.stopped() => {}
            }
            drop(peer);
        })
}

/// Reduces everything except a WebSocket upgrade to its status code, including the error texts the
/// framework writes by itself.
async fn without_body(response: Response) -> Response {
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        response
    } else {
        response.status().into_response()
    }
}

/// The address the trusted proxy itself saw: the last entry of the last header. Earlier entries are
/// supplied by the client.
fn forwarded_for(headers: &HeaderMap) -> Option<IpAddr> {
    let value = headers.get_all("x-forwarded-for").iter().next_back()?;
    let last = value.to_str().ok()?.rsplit(',').next()?;
    last.trim().parse().ok().map(|ip: IpAddr| ip.to_canonical())
}
