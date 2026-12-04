//! Local adversarial harness: a real `relayd`, a minimal daemon and device built on `core-e2ee`, and
//! [`EvilRelay`], which sits on the device's connection and sees and controls every frame.
//!
//! Everything runs on `127.0.0.1` with a fixed clock and seeded RNGs.

#![allow(dead_code)] // each test binary uses a different part

use std::{
    result::Result,
    sync::{Arc, Mutex},
};

use core_e2ee::*;
use futures_util::{SinkExt, StreamExt};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_tungstenite::{
    accept_hdr_async, connect_async,
    tungstenite::{handshake::server, Message},
    MaybeTlsStream, WebSocketStream,
};

pub const NOW: u64 = 1_800_000_000;

pub type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub async fn dial(base: &str, room: &RoomId, role: &str) -> Result<Ws, tungstenite::Error> {
    connect_async(format!("{base}/v1/room/{room}/{role}"))
        .await
        .map(|(ws, _)| ws)
}

pub use tokio_tungstenite::tungstenite;

pub async fn send(ws: &mut Ws, frame: Vec<u8>) {
    // A failure shows up as the end of the stream on the next receive.
    let _ = ws.send(Message::Binary(frame)).await;
}

/// Next binary frame, or `None` once the connection is over, however it ended.
pub async fn recv(ws: &mut Ws) -> Option<Vec<u8>> {
    loop {
        match ws.next().await? {
            Ok(Message::Binary(frame)) => return Some(frame),
            Ok(_) => {}
            Err(_) => return None,
        }
    }
}

/// What a test party reports when the connection ends before the handshake does.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Protocol(Error),
    Disconnected,
    Refused,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Protocol(error)
    }
}

/// How the daemon authenticates whoever shows up in a room.
#[derive(Clone)]
pub enum Auth {
    Qr(Arc<QrOffer>),
    Pin(Arc<Mutex<PinOffer>>),
    Reconnect(RoomId),
}

impl Auth {
    pub fn room(&self) -> RoomId {
        match self {
            Auth::Qr(offer) => *offer.room(),
            Auth::Pin(offer) => offer.lock().unwrap().rooms()[0],
            Auth::Reconnect(room) => *room,
        }
    }
}

pub struct Daemon {
    pub identity: Identity,
    pub registry: Mutex<DeviceRegistry>,
    rng: Mutex<ChaCha20Rng>,
    relay: String,
}

impl Daemon {
    pub fn new(relay: &relayd::RelayHandle) -> Arc<Self> {
        let mut rng = ChaCha20Rng::seed_from_u64(0xDAE);
        Arc::new(Self {
            identity: Identity::generate(&mut rng),
            registry: Mutex::default(),
            rng: Mutex::new(rng),
            relay: relay.ws_url(),
        })
    }

    pub fn offer_qr(&self) -> Auth {
        let registry = self.registry.lock().unwrap();
        let rng = &mut *self.rng.lock().unwrap();
        Auth::Qr(Arc::new(QrOffer::issue(&registry, NOW, rng)))
    }

    /// The offer and the code as shown to the user.
    pub fn offer_pin(&self) -> (Auth, String) {
        let registry = self.registry.lock().unwrap();
        let rng = &mut *self.rng.lock().unwrap();
        let offer = PinOffer::issue(&registry, NOW, rng);
        let code = offer.display_code().unwrap().to_string();
        (Auth::Pin(Arc::new(Mutex::new(offer))), code)
    }

    /// Opens the room, then serves one connection in the background: every message is answered with
    /// its reverse, a close with a close. The task's result is how the connection ended.
    pub async fn serve(self: &Arc<Self>, auth: Auth) -> JoinHandle<Result<(), Failure>> {
        let room = auth.room();
        // The relay needs a moment to clear a room whose previous connection just ended.
        let mut ws = loop {
            match dial(&self.relay, &room, "daemon").await {
                Ok(ws) => break ws,
                Err(tungstenite::Error::Http(response)) if response.status() == 409 => {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                Err(error) => panic!("daemon cannot reach the relay: {error}"),
            }
        };
        let daemon = self.clone();
        tokio::spawn(async move { daemon.connection(&mut ws, auth).await })
    }

    async fn connection(&self, ws: &mut Ws, auth: Auth) -> Result<(), Failure> {
        let hello = recv(ws).await.ok_or(Failure::Disconnected)?;
        let room = auth.room();
        let (handshake, reply) = {
            let registry = &*self.registry.lock().unwrap();
            let identity = &self.identity;
            let rng = &mut *self.rng.lock().unwrap();
            match &auth {
                Auth::Qr(offer) => {
                    DaemonHandshake::pair_qr(offer, registry, identity, &hello, NOW, rng)?
                }
                Auth::Pin(offer) => {
                    let offer = &mut *offer.lock().unwrap();
                    DaemonHandshake::pair_pin(offer, &room, registry, identity, &hello, NOW, rng)?
                }
                Auth::Reconnect(_) => {
                    DaemonHandshake::reconnect(&room, registry, identity, &hello, NOW, rng)?
                }
            }
        };
        send(ws, reply).await;
        let finish = recv(ws).await.ok_or(Failure::Disconnected)?;
        let (mut session, accept) = {
            let mut registry = self.registry.lock().unwrap();
            let rng = &mut *self.rng.lock().unwrap();
            handshake.finish(&finish, &mut registry, NOW, rng)?
        };
        send(ws, accept).await;

        let revocation = session.revocation().unwrap().clone();
        loop {
            let frame = tokio::select! {
                () = revocation.revoked() => return Err(Error::DeviceRevoked.into()),
                frame = recv(ws) => frame,
            };
            let Some(frame) = frame else {
                return Ok(session.on_transport_eof()?);
            };
            let reply = match session.open(&frame)? {
                Event::Data(mut data) => {
                    data.reverse();
                    session.seal(&data, NOW)?
                }
                Event::Close => session.close(NOW)?,
            };
            send(ws, reply).await;
        }
    }
}

pub struct Device {
    pub identity: Identity,
    pub rng: ChaCha20Rng,
}

pub struct Connection {
    pub ws: Ws,
    pub session: Session,
}

impl Device {
    pub fn new(seed: u64) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        Self {
            identity: Identity::generate(&mut rng),
            rng,
        }
    }

    /// Pairs through the URL a phone would scan, including its relay address.
    pub async fn pair_qr(&mut self, url: &str) -> Result<(Connection, PairedDaemon), Failure> {
        let invite = QrInvite::parse(url, NOW)?;
        let (handshake, hello) = ClientHandshake::pair_qr(&invite, NOW, &mut self.rng)?;
        let relay = invite.relay_url().to_owned();
        let (connection, paired) = self
            .establish(&relay, invite.room(), handshake, hello)
            .await?;
        Ok((connection, paired.expect("pairing returns credentials")))
    }

    /// Pairs with nothing but the code the user typed and the default relay.
    pub async fn pair_pin(
        &mut self,
        relay: &str,
        typed: &str,
    ) -> Result<(Connection, PairedDaemon), Failure> {
        let code: ManualCode = typed.parse()?;
        let room = code.nameplate.rooms(NOW)[0];
        let (handshake, hello) = ClientHandshake::pair_pin(&room, code.pin, &mut self.rng);
        let (connection, paired) = self.establish(relay, &room, handshake, hello).await?;
        Ok((connection, paired.expect("pairing returns credentials")))
    }

    pub async fn reconnect(
        &mut self,
        relay: &str,
        paired: &PairedDaemon,
    ) -> Result<Connection, Failure> {
        let room = paired.routing_secret.rooms(NOW)[0];
        let (handshake, hello) = ClientHandshake::reconnect(paired, &room, &mut self.rng);
        let (connection, _) = self.establish(relay, &room, handshake, hello).await?;
        Ok(connection)
    }

    async fn establish(
        &mut self,
        relay: &str,
        room: &RoomId,
        handshake: ClientHandshake,
        hello: Vec<u8>,
    ) -> Result<(Connection, Option<PairedDaemon>), Failure> {
        let mut ws = dial(relay, room, "client")
            .await
            .map_err(|_| Failure::Refused)?;
        send(&mut ws, hello).await;
        let reply = recv(&mut ws).await.ok_or(Failure::Disconnected)?;
        let (handshake, finish) = handshake.respond(&reply, &self.identity)?;
        send(&mut ws, finish).await;
        let accept = recv(&mut ws).await.ok_or(Failure::Disconnected)?;
        let (session, paired) = handshake.finish(&accept, NOW)?;
        Ok((Connection { ws, session }, paired))
    }
}

impl Connection {
    pub async fn send(&mut self, message: &[u8]) {
        let frame = self.session.seal(message, NOW).unwrap();
        send(&mut self.ws, frame).await;
    }

    pub async fn recv(&mut self) -> Result<Event, Error> {
        match recv(&mut self.ws).await {
            Some(frame) => self.session.open(&frame),
            None => Err(self.session.on_transport_eof().unwrap_err()),
        }
    }

    /// Sends a message and checks that the daemon's answer comes back.
    pub async fn round_trip(&mut self, message: &[u8]) {
        self.send(message).await;
        let reversed = message.iter().rev().copied().collect();
        assert_eq!(self.recv().await, Ok(Event::Data(reversed)));
    }

    /// Closes both directions and checks that both ends saw an authenticated end.
    pub async fn close_cleanly(mut self) {
        let frame = self.session.close(NOW).unwrap();
        send(&mut self.ws, frame).await;
        assert_eq!(self.recv().await, Ok(Event::Close));
        drop(self.ws);
        assert_eq!(self.session.on_transport_eof(), Ok(()));
    }
}

/// What the attacker does with an intercepted frame. Actions run in order.
pub enum Act {
    /// Send this onwards in the direction the intercepted frame was going.
    Forward(Vec<u8>),
    /// Send this back to whoever sent the intercepted frame.
    Reflect(Vec<u8>),
    /// End both connections with an ordinary WebSocket close.
    Cut,
}

/// Called with the direction, the frame's index in that direction, and the frame. Indices 0 and 1
/// are the handshake; session frames start at 2.
pub type Tamper = Box<dyn FnMut(Direction, usize, Vec<u8>) -> Vec<Act> + Send>;

/// A hostile relay in front of the real one.
pub struct EvilRelay {
    url: String,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl EvilRelay {
    /// Accepts device connections and passes them on to `relay`, subject to `tamper`.
    pub async fn start(relay: &relayd::RelayHandle, tamper: Tamper) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let upstream = relay.ws_url();
        let log = seen.clone();
        tokio::spawn(async move {
            let mut tamper = tamper;
            while let Ok((stream, _)) = listener.accept().await {
                intercept(stream, &upstream, &log, &mut tamper).await;
            }
        });
        Self { url, seen }
    }

    /// A relay that only watches.
    pub async fn passive(relay: &relayd::RelayHandle) -> Self {
        Self::start(relay, Box::new(|_, _, frame| vec![Act::Forward(frame)])).await
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// Everything observed so far: request paths and frames, in order.
    pub fn seen(&self) -> Vec<Vec<u8>> {
        self.seen.lock().unwrap().clone()
    }
}

async fn intercept(
    stream: TcpStream,
    upstream: &str,
    seen: &Mutex<Vec<Vec<u8>>>,
    tamper: &mut Tamper,
) {
    let mut path = String::new();
    #[allow(clippy::result_large_err)] // signature fixed by tungstenite
    let read_path = |request: &server::Request, response: server::Response| {
        path = request.uri().to_string();
        Ok(response)
    };
    let mut device = accept_hdr_async(MaybeTlsStream::Plain(stream), read_path)
        .await
        .unwrap();
    seen.lock().unwrap().push(path.clone().into_bytes());
    let Ok((mut relay, _)) = connect_async(format!("{upstream}{path}")).await else {
        return;
    };
    let mut counts = [0; 2];
    loop {
        let (direction, frame) = tokio::select! {
            frame = recv(&mut device) => (Direction::ClientToDaemon, frame),
            frame = recv(&mut relay) => (Direction::DaemonToClient, frame),
        };
        let mut acts = match frame {
            Some(frame) => {
                seen.lock().unwrap().push(frame.clone());
                let count = &mut counts[direction as usize - 1];
                *count += 1;
                tamper(direction, *count - 1, frame)
            }
            None => vec![Act::Cut],
        }
        .into_iter();
        let (onwards, back) = match direction {
            Direction::ClientToDaemon => (&mut relay, &mut device),
            Direction::DaemonToClient => (&mut device, &mut relay),
        };
        for act in acts.by_ref() {
            match act {
                Act::Forward(frame) => send(onwards, frame).await,
                Act::Reflect(frame) => send(back, frame).await,
                Act::Cut => {
                    let _ = onwards.close(None).await;
                    let _ = back.close(None).await;
                    return;
                }
            }
        }
    }
}

pub async fn relay() -> relayd::RelayHandle {
    relayd::spawn_local().await.unwrap()
}

/// The URL a phone would scan, with `relay` as the relay it should use.
pub fn qr_url(daemon: &Daemon, offer: &Auth, relay: &str) -> String {
    let Auth::Qr(offer) = offer else {
        panic!("not a QR offer")
    };
    let pk = daemon.identity.public_key();
    offer
        .url("https://app.example", relay, &pk)
        .unwrap()
        .to_string()
}

/// The same nameplate with a different PIN.
pub fn wrong_pin(typed: &str) -> String {
    let (nameplate, pin) = typed.split_once('-').unwrap();
    let pin = if pin == "123456" { "654321" } else { "123456" };
    format!("{nameplate}-{pin}")
}
