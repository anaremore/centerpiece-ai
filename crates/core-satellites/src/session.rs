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
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::client::SatelliteClient;
use crate::error::{SatelliteError, SatelliteResult};
use crate::proto::{
    ListEntitiesMediaPlayerResponse, MediaPlayerCommand, MediaPlayerCommandRequest,
    MediaPlayerState, MediaPlayerStateResponse, Message, MAX_STRING_LEN,
};

/// Inbound messages buffered between the session task and its consumer. When full, the task holds
/// one more and stops reading the socket (TCP backpressure to the device), while still writing.
pub const SESSION_INBOUND_CAPACITY: usize = 64;
/// Outbound messages queued before [`SessionSender::send`] waits.
pub const SESSION_OUTBOUND_CAPACITY: usize = 16;

struct Outbound {
    message: Message,
    written: oneshot::Sender<SatelliteResult<()>>,
}

/// Live view of a satellite's discovered ESPHome `media_player` entity and its latest state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MediaPlayerSnapshot {
    pub entity: Option<ListEntitiesMediaPlayerResponse>,
    pub state: Option<MediaPlayerStateResponse>,
}

impl MediaPlayerSnapshot {
    #[must_use]
    pub fn key(&self) -> Option<u32> {
        self.entity.as_ref().map(|e| e.key)
    }

    #[must_use]
    pub const fn ready(&self) -> bool {
        self.entity.is_some()
    }

    #[must_use]
    pub fn state(&self) -> Option<MediaPlayerState> {
        self.state.as_ref().map(|s| s.state)
    }

    #[must_use]
    pub fn volume(&self) -> Option<f32> {
        self.state.as_ref().map(|s| s.volume)
    }

    #[must_use]
    pub fn muted(&self) -> Option<bool> {
        self.state.as_ref().map(|s| s.muted)
    }
}

/// Sends messages through a running session. Cheap to clone.
#[derive(Clone)]
pub struct SessionSender {
    tx: mpsc::Sender<Outbound>,
    media_player: watch::Receiver<MediaPlayerSnapshot>,
}

impl std::fmt::Debug for SessionSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionSender")
            .field("closed", &self.tx.is_closed())
            .field("media_player_key", &self.media_player_key())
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

    /// Latest discovered `media_player` entity and state on this session.
    #[must_use]
    pub fn media_player(&self) -> MediaPlayerSnapshot {
        self.media_player.borrow().clone()
    }

    /// Discovered ESPHome `media_player` entity key, if the device exposes one.
    #[must_use]
    pub fn media_player_key(&self) -> Option<u32> {
        self.media_player.borrow().key()
    }

    /// Latest reported `MediaPlayerState`, if any.
    #[must_use]
    pub fn media_player_state(&self) -> Option<MediaPlayerState> {
        self.media_player.borrow().state()
    }

    /// Subscribe to live updates of the discovered `media_player` entity and state.
    #[must_use]
    pub fn media_player_updates(&self) -> watch::Receiver<MediaPlayerSnapshot> {
        self.media_player.clone()
    }

    /// Sends `ListEntitiesRequest` so the device reports its entities (`ListEntitiesMediaPlayerResponse`).
    pub async fn request_entities(&self) -> SatelliteResult<()> {
        self.send(Message::ListEntitiesRequest).await
    }

    /// Sends `SubscribeStatesRequest` so the device pushes entity state updates
    /// (`MediaPlayerStateResponse`).
    pub async fn subscribe_states(&self) -> SatelliteResult<()> {
        self.send(Message::SubscribeStatesRequest).await
    }

    /// Dispatches a `MediaPlayerCommandRequest` on this session.
    pub async fn send_media_player_command(
        &self,
        command: MediaPlayerCommandRequest,
    ) -> SatelliteResult<()> {
        self.send(Message::MediaPlayerCommandRequest(command)).await
    }

    fn require_media_player_key(&self) -> SatelliteResult<u32> {
        self.media_player_key()
            .ok_or(SatelliteError::Protocol("satellite has no media_player entity"))
    }

    /// Tells the satellite's `media_player` to play `url` (`announcement` selects ESPHome's
    /// announcement pipeline when supported).
    pub async fn play_media_url(&self, url: &str, announcement: bool) -> SatelliteResult<()> {
        if url.is_empty() || url.len() > MAX_STRING_LEN || url.chars().any(char::is_control) {
            return Err(SatelliteError::InvalidConfig("media_url"));
        }
        let key = self.require_media_player_key()?;
        self.send_media_player_command(MediaPlayerCommandRequest {
            key,
            has_media_url: true,
            media_url: url.to_owned(),
            has_announcement: true,
            announcement,
            ..MediaPlayerCommandRequest::default()
        })
        .await
    }

    /// Sets the satellite `media_player` volume (`0.0..=1.0`).
    pub async fn set_volume(&self, volume: f32) -> SatelliteResult<()> {
        if !volume.is_finite() || !(0.0..=1.0).contains(&volume) {
            return Err(SatelliteError::InvalidConfig("volume"));
        }
        let key = self.require_media_player_key()?;
        self.send_media_player_command(MediaPlayerCommandRequest {
            key,
            has_volume: true,
            volume,
            ..MediaPlayerCommandRequest::default()
        })
        .await
    }

    async fn send_simple_media_command(&self, command: MediaPlayerCommand) -> SatelliteResult<()> {
        let key = self.require_media_player_key()?;
        self.send_media_player_command(MediaPlayerCommandRequest {
            key,
            has_command: true,
            command,
            ..MediaPlayerCommandRequest::default()
        })
        .await
    }

    /// Pauses playback on the satellite's `media_player`.
    pub async fn pause(&self) -> SatelliteResult<()> {
        self.send_simple_media_command(MediaPlayerCommand::Pause)
            .await
    }

    /// Resumes / starts playback on the satellite's `media_player`.
    pub async fn play(&self) -> SatelliteResult<()> {
        self.send_simple_media_command(MediaPlayerCommand::Play)
            .await
    }

    /// Stops playback on the satellite's `media_player`.
    pub async fn stop(&self) -> SatelliteResult<()> {
        self.send_simple_media_command(MediaPlayerCommand::Stop)
            .await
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

/// A full-duplex satellite session holding the discovered `media_player` state and control methods.
pub struct SatelliteSession {
    sender: SessionSender,
    receiver: SessionReceiver,
    task: JoinHandle<SatelliteResult<()>>,
}

impl SatelliteSession {
    /// Discovers any `MediaPlayer` entity (`ListEntitiesRequest` → `ListEntitiesDoneResponse`)
    /// on `client`, subscribes to entity state updates (`SubscribeStatesRequest`), then spawns the
    /// full-duplex session task seeded with that entity.
    pub async fn connect_and_discover<S>(mut client: SatelliteClient<S>) -> SatelliteResult<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let media_player = client.list_media_players().await?.into_iter().next();
        client.send_message(&Message::SubscribeStatesRequest).await?;
        let (sender, receiver, task) = spawn_session_with_media_player(client, media_player);
        Ok(Self {
            sender,
            receiver,
            task,
        })
    }

    /// Spawns a session without running `ListEntitiesRequest` up front.
    pub fn spawn<S>(client: SatelliteClient<S>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, receiver, task) = spawn_session(client);
        Self {
            sender,
            receiver,
            task,
        }
    }

    #[must_use]
    pub const fn sender(&self) -> &SessionSender {
        &self.sender
    }

    pub fn receiver_mut(&mut self) -> &mut SessionReceiver {
        &mut self.receiver
    }

    #[must_use]
    pub fn into_parts(self) -> (SessionSender, SessionReceiver, JoinHandle<SatelliteResult<()>>) {
        (self.sender, self.receiver, self.task)
    }

    #[must_use]
    pub fn media_player(&self) -> MediaPlayerSnapshot {
        self.sender.media_player()
    }

    #[must_use]
    pub fn media_player_key(&self) -> Option<u32> {
        self.sender.media_player_key()
    }

    #[must_use]
    pub fn media_player_state(&self) -> Option<MediaPlayerState> {
        self.sender.media_player_state()
    }

    pub async fn play_media_url(&self, url: &str, announcement: bool) -> SatelliteResult<()> {
        self.sender.play_media_url(url, announcement).await
    }

    pub async fn set_volume(&self, volume: f32) -> SatelliteResult<()> {
        self.sender.set_volume(volume).await
    }

    pub async fn pause(&self) -> SatelliteResult<()> {
        self.sender.pause().await
    }

    pub async fn play(&self) -> SatelliteResult<()> {
        self.sender.play().await
    }

    pub async fn stop(&self) -> SatelliteResult<()> {
        self.sender.stop().await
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
    spawn_session_with_media_player(client, None)
}

/// Like [`spawn_session`], seeded with a `media_player` entity discovered during setup.
pub fn spawn_session_with_media_player<S>(
    client: SatelliteClient<S>,
    media_player: Option<ListEntitiesMediaPlayerResponse>,
) -> (SessionSender, SessionReceiver, JoinHandle<SatelliteResult<()>>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (out_tx, out_rx) = mpsc::channel(SESSION_OUTBOUND_CAPACITY);
    let (in_tx, in_rx) = mpsc::channel(SESSION_INBOUND_CAPACITY);
    let (mp_tx, mp_rx) = watch::channel(MediaPlayerSnapshot {
        entity: media_player,
        state: None,
    });
    let task = tokio::spawn(drive(client, out_rx, in_tx, mp_tx));
    (
        SessionSender {
            tx: out_tx,
            media_player: mp_rx,
        },
        SessionReceiver { rx: in_rx },
        task,
    )
}

async fn drive<S>(
    mut client: SatelliteClient<S>,
    mut outbound: mpsc::Receiver<Outbound>,
    inbound: mpsc::Sender<Message>,
    media_player: watch::Sender<MediaPlayerSnapshot>,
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
                match &message {
                    Message::ListEntitiesMediaPlayerResponse(entity) => {
                        media_player.send_modify(|snap| {
                            if snap.entity.is_none() {
                                snap.entity = Some(entity.clone());
                            }
                        });
                    }
                    Message::MediaPlayerStateResponse(state) => {
                        media_player.send_modify(|snap| {
                            if snap
                                .entity
                                .as_ref()
                                .is_none_or(|entity| entity.key == state.key)
                            {
                                snap.state = Some(state.clone());
                            }
                        });
                    }
                    _ => {}
                }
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
