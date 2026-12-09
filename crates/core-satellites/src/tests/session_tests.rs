//! The full-duplex session driver (Issue #92) against the in-process mock device.

use std::time::Duration;

use super::mock;
use super::{psk, CLIENT_INFO, PSK_BYTES};
use crate::client::SatelliteClient;
use crate::error::SatelliteError;
use crate::proto::{
    ListEntitiesMediaPlayerResponse, MediaPlayerCommand, MediaPlayerState,
    MediaPlayerStateResponse, Message, VoiceAssistantAudio, VoiceAssistantEvent,
    VoiceAssistantEventData, VoiceAssistantEventResponse,
};
use crate::session::{spawn_session, SatelliteSession};

const LONG: Duration = Duration::from_secs(5);

fn numbered_event(i: usize) -> Message {
    Message::VoiceAssistantEventResponse(VoiceAssistantEventResponse {
        event_type: VoiceAssistantEvent::IntentProgress,
        data: vec![VoiceAssistantEventData {
            name: "i".into(),
            value: i.to_string(),
        }],
    })
}

fn audio(byte: u8, end: bool) -> Message {
    Message::VoiceAssistantAudio(VoiceAssistantAudio {
        data: vec![byte; 1024],
        end,
        data2: Vec::new(),
    })
}

/// Events go out while microphone audio and a keepalive come in: the device's ping is answered
/// inside the session (never surfaced), every event arrives intact and in order, and every audio
/// chunk reaches the consumer.
#[tokio::test]
async fn session_sends_and_receives_at_once() {
    const EVENTS: usize = 40;
    const CHUNKS: u8 = 12;
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        s.send_message(&Message::PingRequest).await;
        for i in 0..CHUNKS {
            s.send_message(&audio(i, i + 1 == CHUNKS)).await;
        }
        let mut events = Vec::new();
        let mut pongs = 0;
        while events.len() < EVENTS || pongs == 0 {
            match s.recv_message().await {
                Message::PingResponse => pongs += 1,
                Message::VoiceAssistantEventResponse(event) => {
                    events.push(event.data[0].value.parse::<usize>().expect("index"));
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(pongs, 1, "the keepalive is answered exactly once");
        assert_eq!(events, (0..EVENTS).collect::<Vec<_>>(), "events in order");
    })
    .await;
    let client = SatelliteClient::connect_loopback_for_test(addr, &psk(), CLIENT_INFO, LONG)
        .await
        .expect("handshake");
    let (sender, mut receiver, task) = spawn_session(client);
    let writer = {
        let sender = sender.clone();
        tokio::spawn(async move {
            for i in 0..EVENTS {
                sender.send(numbered_event(i)).await.expect("written");
            }
        })
    };
    for i in 0..CHUNKS {
        let message = tokio::time::timeout(LONG, receiver.recv())
            .await
            .expect("bounded")
            .expect("open");
        let Message::VoiceAssistantAudio(chunk) = message else {
            panic!("the ping must not surface: {message:?}");
        };
        assert_eq!(chunk.data, vec![i; 1024]);
        assert_eq!(chunk.end, i + 1 == CHUNKS);
    }
    writer.await.expect("all events written");
    server.await.expect("device saw every event and one pong");
    drop((sender, receiver));
    let _ = tokio::time::timeout(LONG, task).await.expect("task ends");
}

/// Dropping every handle ends the session politely: the device gets a `DisconnectRequest`.
#[tokio::test]
async fn dropping_every_handle_disconnects() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        assert!(matches!(s.recv_message().await, Message::DisconnectRequest(_)));
        s.send_message(&Message::DisconnectResponse).await;
    })
    .await;
    let client = SatelliteClient::connect_loopback_for_test(addr, &psk(), CLIENT_INFO, LONG)
        .await
        .expect("handshake");
    let (sender, receiver, task) = spawn_session(client);
    drop(sender);
    drop(receiver);
    let outcome = tokio::time::timeout(LONG, task).await.expect("bounded").expect("joined");
    assert!(outcome.is_ok(), "{outcome:?}");
    server.await.expect("device saw the goodbye");
}

/// A session the device breaks ends with its error; the receiver ends and later sends are
/// refused with `Closed` instead of hanging.
#[tokio::test]
async fn a_failed_session_refuses_sends() {
    let (addr, server) = mock::spawn(|conn| async move {
        let s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        drop(s);
    })
    .await;
    let client = SatelliteClient::connect_loopback_for_test(addr, &psk(), CLIENT_INFO, LONG)
        .await
        .expect("handshake");
    let (sender, mut receiver, task) = spawn_session(client);
    server.await.expect("device hung up");
    assert!(tokio::time::timeout(LONG, receiver.recv()).await.expect("bounded").is_none());
    let outcome = tokio::time::timeout(LONG, task).await.expect("bounded").expect("joined");
    assert!(matches!(outcome, Err(SatelliteError::ConnectionClosed { .. })), "{outcome:?}");
    assert!(sender.is_closed());
    assert!(matches!(sender.send(Message::PingRequest).await, Err(SatelliteError::Closed)));
}

/// Issue #92 review B1: a device that bursts more messages than the inbound queue holds while the
/// consumer is itself waiting to send must not deadlock the session. The consumer here does what
/// the voice loop does on a wake word: it sends (and waits for the write) before it reads on.
/// Before the fix the task parked on the full inbound queue and never wrote, so the send hung.
#[tokio::test]
async fn an_inbound_burst_never_blocks_outbound_writes() {
    const BURST: usize = crate::session::SESSION_INBOUND_CAPACITY + 16;
    let (burst_sent, burst_done) = tokio::sync::oneshot::channel();
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        for i in 0..BURST {
            s.send_message(&audio((i % 251) as u8, i + 1 == BURST)).await;
        }
        let _ = burst_sent.send(());
        match s.recv_message().await {
            Message::VoiceAssistantEventResponse(event) => assert_eq!(event.data[0].value, "0"),
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(s.recv_message().await, Message::DisconnectRequest(_)));
        s.send_message(&Message::DisconnectResponse).await;
    })
    .await;
    let client = SatelliteClient::connect_loopback_for_test(addr, &psk(), CLIENT_INFO, LONG)
        .await
        .expect("handshake");
    let (sender, mut receiver, task) = spawn_session(client);
    burst_done.await.expect("the device sent its burst");
    // Let the session task fill the inbound queue while nobody reads it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    tokio::time::timeout(LONG, sender.send(numbered_event(0)))
        .await
        .expect("the write is not stuck behind the full inbound queue")
        .expect("written");
    for i in 0..BURST {
        let message = tokio::time::timeout(LONG, receiver.recv())
            .await
            .expect("bounded")
            .expect("open");
        let Message::VoiceAssistantAudio(chunk) = message else {
            panic!("unexpected {message:?}");
        };
        assert_eq!(chunk.data, vec![(i % 251) as u8; 1024], "every chunk, in order");
    }
    drop((sender, receiver));
    let outcome = tokio::time::timeout(LONG, task).await.expect("bounded").expect("joined");
    assert!(outcome.is_ok(), "{outcome:?}");
    server.await.expect("device saw the event and the goodbye");
}

#[tokio::test]
async fn satellite_session_discovers_media_player_and_dispatches_commands() {
    const MP_KEY: u32 = 0x1234_5678;
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        assert_eq!(s.recv_message().await, Message::ListEntitiesRequest);
        // Unrelated entity (e.g. a light or binary sensor) is skipped.
        s.send(12, &[0x0a, 0x03, b'l', b'e', b'd']).await;
        s.send_message(&Message::ListEntitiesMediaPlayerResponse(
            ListEntitiesMediaPlayerResponse {
                object_id: "media_player".into(),
                key: MP_KEY,
                name: "Kitchen Speaker".into(),
                unique_id: "kitchen-mp".into(),
                supports_pause: true,
                feature_flags: 0x3f,
            },
        ))
        .await;
        s.send_message(&Message::ListEntitiesDoneResponse).await;

        // Device only pushes MediaPlayerStateResponse after receiving SubscribeStatesRequest.
        assert!(
            !s.send_media_player_state(&MediaPlayerStateResponse {
                key: MP_KEY,
                state: MediaPlayerState::Idle,
                volume: 0.5,
                muted: false,
            })
            .await,
            "mock must refuse to emit state before SubscribeStatesRequest"
        );
        assert_eq!(s.recv_message().await, Message::SubscribeStatesRequest);
        s.states_subscribed = true;
        assert!(
            s.send_media_player_state(&MediaPlayerStateResponse {
                key: MP_KEY,
                state: MediaPlayerState::Playing,
                volume: 0.6,
                muted: false,
            })
            .await
        );

        let Message::MediaPlayerCommandRequest(play_url) = s.recv_message().await else {
            panic!("expected play_media_url command");
        };
        assert_eq!(play_url.key, MP_KEY);
        assert!(play_url.has_media_url);
        assert_eq!(play_url.media_url, "http://192.168.1.10:49000/lan/satellite-audio/tok");
        assert!(play_url.has_announcement && play_url.announcement);

        let Message::MediaPlayerCommandRequest(vol) = s.recv_message().await else {
            panic!("expected set_volume command");
        };
        assert_eq!(vol.key, MP_KEY);
        assert!(vol.has_volume && (vol.volume - 0.45).abs() < 1e-6);

        for expected in [
            MediaPlayerCommand::Pause,
            MediaPlayerCommand::Play,
            MediaPlayerCommand::Stop,
        ] {
            let Message::MediaPlayerCommandRequest(cmd) = s.recv_message().await else {
                panic!("expected media command {expected:?}");
            };
            assert_eq!(cmd.key, MP_KEY);
            assert!(cmd.has_command && cmd.command == expected);
        }

        assert!(matches!(s.recv_message().await, Message::DisconnectRequest(_)));
        s.send_message(&Message::DisconnectResponse).await;
    })
    .await;

    let client = SatelliteClient::connect_loopback_for_test(addr, &psk(), CLIENT_INFO, LONG)
        .await
        .expect("handshake");
    let mut session = SatelliteSession::connect_and_discover(client)
        .await
        .expect("discover");
    assert_eq!(session.media_player_key(), Some(MP_KEY));

    // Wait for the state update to be processed.
    let msg = tokio::time::timeout(LONG, session.receiver_mut().recv())
        .await
        .expect("bounded")
        .expect("open");
    assert!(matches!(msg, Message::MediaPlayerStateResponse(_)));
    assert_eq!(session.media_player_state(), Some(MediaPlayerState::Playing));

    session
        .play_media_url("http://192.168.1.10:49000/lan/satellite-audio/tok", true)
        .await
        .expect("play_media_url");
    session.set_volume(0.45).await.expect("set_volume");
    assert!(session.set_volume(1.5).await.is_err());
    assert!(session.set_volume(f32::NAN).await.is_err());
    session.pause().await.expect("pause");
    session.play().await.expect("play");
    session.stop().await.expect("stop");

    let (sender, receiver, task) = session.into_parts();
    drop((sender, receiver));
    let outcome = tokio::time::timeout(LONG, task).await.expect("bounded").expect("joined");
    assert!(outcome.is_ok(), "{outcome:?}");
    server.await.expect("device finished");
}
