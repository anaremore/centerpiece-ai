//! A full-duplex session driver (Issue #92).
//!
//! [`spawn_session`] moves an established, verified [`SatelliteClient`] into its own task and
//! hands back a cloneable [`SessionSender`] and a [`SessionReceiver`]. The task runs one
//! `tokio::select!` loop over two sources:
//!
//! - **Outbound** messages from any number of [`SessionSender`]s (pipeline events, TTS audio,
//!   keepalive pings). Each is written to completion inside the task, bounded by the cumulative
//!   write deadline ([`crate::WRITE_TIMEOUT`]); its sender is told whether it went out.
//! - **Inbound** messages from [`SatelliteClient::recv_message`], which is cancel-safe: the
//!   select may drop it whenever an outbound message is ready, losing no bytes and no
//!   half-written automatic `PingResponse` (the device's keepalives are answered inside the
//!   client and never surface here).
//!
//! So the daemon can stream TTS audio to a satellite while it keeps receiving microphone audio,
//! a barge-in `VoiceAssistantRequest` and keepalives, without ever having two futures write to the
//! Noise session at once (the session is single-owner; nonce order is the task's order).
//!
//! The task ends, and the socket is closed, when the session fails (the error is the task's
//! output), when the device disconnects, or when the receiver and every sender are dropped (a
//! polite, bounded `DisconnectRequest` first). Outbound messages are refused with
//! [`SatelliteError::Closed`] from then on.
//!
//! **The task never waits on the consumer outside its `select!`** (Issue #92 review B1). A
//! consumer may itself be waiting in [`SessionSender::send`] for this task to write (the voice
//! loop answers a wake word with events before it reads on), so a task parked on a full inbound
//! queue would deadlock both. Instead a received message that does not fit is held in a one-slot
//! `pending` buffer; while it is held the task stops reading the socket (real TCP backpressure to
//! the device) but keeps writing outbound messages, and it hands the message over through
//! `Sender::reserve` as an arm of the same `select!`, so a freed slot wakes it at once.
//!
//! Known limit: while one outbound frame is being written the task does not read. Frames are at
//! most a few KiB and the write is bounded, so this delays reads by milliseconds; a device that
//! stops reading *and* floods writes is cut off by the write deadline rather than deadlocking.

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::client::SatelliteClient;
use crate::error::{SatelliteError, SatelliteResult};
use crate::proto::Message;

/// Inbound messages buffered between the session task and its consumer. When full, the task holds
/// one more and stops reading the socket (TCP backpressure to the device), while still writing.
pub const SESSION_INBOUND_CAPACITY: usize = 64;
/// Outbound messages queued before [`SessionSender::send`] waits.
pub const SESSION_OUTBOUND_CAPACITY: usize = 16;

struct Outbound {
    message: Message,
    written: oneshot::Sender<SatelliteResult<()>>,
}

/// Sends messages through a running session. Cheap to clone.
#[derive(Clone)]
pub struct SessionSender {
    tx: mpsc::Sender<Outbound>,
}

impl std::fmt::Debug for SessionSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionSender")
            .field("closed", &self.tx.is_closed())
            .finish()
    }
}

impl SessionSender {
    /// Queues `message` and waits until the session task wrote it to the socket.
    ///
    /// [`SatelliteError::Closed`] if the session ended before or while writing it (the task's
    /// own output says why). Dropping this future after the message was queued does not unqueue
    /// it: it is still written, in order, but nobody waits for it.
    pub async fn send(&self, message: Message) -> SatelliteResult<()> {
        let (written, wait) = oneshot::channel();
        self.tx
            .send(Outbound { message, written })
            .await
            .map_err(|_| SatelliteError::Closed)?;
        wait.await.unwrap_or(Err(SatelliteError::Closed))
    }

    /// Whether the session task has ended.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// Receives the device's messages from a running session.
#[derive(Debug)]
pub struct SessionReceiver {
    rx: mpsc::Receiver<Message>,
}

impl SessionReceiver {
    /// The next message from the device, or `None` once the session ended (the task's output
    /// says why).
    pub async fn recv(&mut self) -> Option<Message> {
        self.rx.recv().await
    }
}

/// Moves `client` into a session task (see the module docs). The `JoinHandle` resolves to
/// `Ok(())` after a polite shutdown, or to the error that ended the session.
pub fn spawn_session<S>(
    client: SatelliteClient<S>,
) -> (SessionSender, SessionReceiver, JoinHandle<SatelliteResult<()>>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (out_tx, out_rx) = mpsc::channel(SESSION_OUTBOUND_CAPACITY);
    let (in_tx, in_rx) = mpsc::channel(SESSION_INBOUND_CAPACITY);
    let task = tokio::spawn(drive(client, out_rx, in_tx));
    (
        SessionSender { tx: out_tx },
        SessionReceiver { rx: in_rx },
        task,
    )
}

async fn drive<S>(
    mut client: SatelliteClient<S>,
    mut outbound: mpsc::Receiver<Outbound>,
    inbound: mpsc::Sender<Message>,
) -> SatelliteResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // A received message the consumer has no room for yet. While it is held the socket is not
    // read; outbound messages keep going out.
    let mut pending: Option<Message> = None;
    loop {
        tokio::select! {
            // Outbound first: a device flooding audio must not starve our events or keepalives.
            biased;
            next = outbound.recv() => {
                let Some(Outbound { message, written }) = next else {
                    // Every sender is gone: nobody can speak on this session any more.
                    outbound.close();
                    let _ = client.disconnect().await;
                    return Ok(());
                };
                match client.send_message(&message).await {
                    Ok(()) => {
                        let _ = written.send(Ok(()));
                    }
                    Err(err) => {
                        let _ = written.send(Err(SatelliteError::Closed));
                        outbound.close();
                        return Err(err);
                    }
                }
            }
            // Cancel-safe (this task is the only sender, so losing a queue place costs nothing):
            // wakes as soon as the consumer frees a slot.
            permit = inbound.reserve(), if pending.is_some() => {
                let Ok(permit) = permit else {
                    // The consumer is gone.
                    outbound.close();
                    let _ = client.disconnect().await;
                    return Ok(());
                };
                if let Some(message) = pending.take() {
                    permit.send(message);
                }
            }
            // Cancel-safe: dropped whenever an outbound message is ready. Not polled while a
            // message is pending, so at most one message waits outside the queue.
            received = client.recv_message(), if pending.is_none() => {
                let message = match received {
                    Ok(message) => message,
                    Err(err) => {
                        outbound.close();
                        return Err(err);
                    }
                };
                match inbound.try_send(message) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(message)) => pending = Some(message),
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        // The consumer is gone.
                        outbound.close();
                        let _ = client.disconnect().await;
                        return Ok(());
                    }
                }
            }
        }
    }
}
