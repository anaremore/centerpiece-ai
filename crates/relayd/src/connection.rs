use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use tokio::{
    sync::mpsc,
    time::{interval_at, sleep, timeout, Instant},
};

use crate::{limits::ConnectionGuard, rooms::Seat};

/// How long to keep discarding input after the final frame was written. Closing a socket with
/// unread input resets it, and the reset could destroy that frame before the peer reads it.
const LINGER: Duration = Duration::from_secs(2);

enum End {
    /// This connection failed, went silent or broke the rules.
    Dropped,
    /// The other side left; what it already sent is still worth delivering.
    PeerLeft,
}

/// Pumps frames between a socket and its room until either side is done.
///
/// Reading and writing run independently: if one waited for the other, two peers sending at full
/// speed could block each other.
pub(crate) async fn run(
    socket: WebSocket,
    seat: Seat,
    incoming: mpsc::Receiver<Vec<u8>>,
    connection: &ConnectionGuard,
    idle_timeout: Duration,
) {
    let (sink, mut stream) = socket.split();
    let mut write = std::pin::pin!(write_frames(sink, incoming, idle_timeout));
    tokio::select! {
        end = read_frames(&mut stream, &seat, connection, idle_timeout) => match end {
            End::Dropped => return,
            End::PeerLeft => write.await,
        },
        () = &mut write => {}
    }
    drop(seat);
    let _ = timeout(LINGER, async {
        while let Some(Ok(_)) = stream.next().await {}
    })
    .await;
}

async fn read_frames(
    stream: &mut SplitStream<WebSocket>,
    seat: &Seat,
    connection: &ConnectionGuard,
    idle_timeout: Duration,
) -> End {
    loop {
        // Oversized messages surface here as an error, before they are buffered.
        let Ok(Some(Ok(message))) = timeout(idle_timeout, stream.next()).await else {
            return End::Dropped;
        };
        let (frame, len) = match message {
            Message::Binary(frame) => {
                let len = frame.len();
                (Some(frame), len)
            }
            Message::Ping(payload) | Message::Pong(payload) => (None, payload.len()),
            // Reading on lets the WebSocket layer answer the close and then report the end.
            Message::Close(_) => (None, 0),
            Message::Text(_) => return End::Dropped,
        };
        let delay = connection.charge(len);
        if !delay.is_zero() {
            sleep(delay).await;
        }
        if let Some(frame) = frame {
            if !seat.has_peer() {
                return End::Dropped;
            }
            if seat.outgoing.send(frame).await.is_err() {
                return End::PeerLeft;
            }
        }
    }
}

/// Returns after the other side left and everything it sent was written, or on a write failure.
async fn write_frames(
    mut sink: SplitSink<WebSocket, Message>,
    mut incoming: mpsc::Receiver<Vec<u8>>,
    idle_timeout: Duration,
) {
    let period = idle_timeout / 3;
    let mut ping = interval_at(Instant::now() + period, period);
    loop {
        let message = tokio::select! {
            frame = incoming.recv() => frame.map(Message::Binary),
            _ = ping.tick() => Some(Message::Ping(Vec::new())),
        };
        let last = message.is_none();
        let message = message.unwrap_or(Message::Close(None));
        let sent = timeout(idle_timeout, sink.send(message)).await;
        if last || !matches!(sent, Ok(Ok(()))) {
            return;
        }
    }
}
