//! The full-duplex session driver (Issue #92) against the in-process mock device.

use std::time::Duration;

use super::mock;
use super::{psk, CLIENT_INFO, PSK_BYTES};
use crate::client::SatelliteClient;
use crate::error::SatelliteError;
use crate::proto::{
    Message, VoiceAssistantAudio, VoiceAssistantEvent, VoiceAssistantEventData,
    VoiceAssistantEventResponse,
};
use crate::session::spawn_session;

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
