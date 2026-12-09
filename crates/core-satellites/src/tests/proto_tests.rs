//! Protobuf codec: round trips, adversarial inputs and a deterministic fuzz loop.

use crate::proto::wire::varint;
use crate::proto::{
    msg_type, ConnectRequest, ConnectResponse, DeviceInfoResponse, DisconnectRequest,
    HelloRequest, HelloResponse, ListEntitiesMediaPlayerResponse, MediaPlayerCommand,
    MediaPlayerCommandRequest, MediaPlayerState, MediaPlayerStateResponse, Message, ProtoError,
    SubscribeVoiceAssistantRequest, VoiceAssistantAudio, VoiceAssistantAudioSettings,
    VoiceAssistantEvent, VoiceAssistantEventData, VoiceAssistantEventResponse,
    VoiceAssistantRequest, VoiceAssistantResponse, MAX_AUDIO_CHUNK, MAX_EVENT_DATA, MAX_STRING_LEN,
};

fn samples() -> Vec<Message> {
    vec![
        Message::HelloRequest(HelloRequest {
            client_info: "test-hub".into(),
            api_version_major: 1,
            api_version_minor: 10,
        }),
        Message::HelloResponse(HelloResponse {
            api_version_major: 1,
            api_version_minor: 12,
            server_info: "esphome".into(),
            name: "node".into(),
            keepalive_interval: 30,
        }),
        Message::ConnectRequest(ConnectRequest { password: "pw".into() }),
        Message::ConnectResponse(ConnectResponse { invalid_password: true }),
        Message::DisconnectRequest(DisconnectRequest { reason: 1 }),
        Message::DisconnectResponse,
        Message::PingRequest,
        Message::PingResponse,
        Message::DeviceInfoRequest,
        Message::ListEntitiesRequest,
        Message::ListEntitiesDoneResponse,
        Message::SubscribeStatesRequest,
        Message::ListEntitiesMediaPlayerResponse(ListEntitiesMediaPlayerResponse {
            object_id: "speaker_media_player".into(),
            key: 0xdead_beef,
            name: "Kitchen Speaker".into(),
            unique_id: "esphome-kitchen-speaker".into(),
            supports_pause: true,
            feature_flags: 0x10_003f,
        }),
        Message::MediaPlayerStateResponse(MediaPlayerStateResponse {
            key: 0xdead_beef,
            state: MediaPlayerState::Playing,
            volume: 0.75,
            muted: false,
        }),
        Message::MediaPlayerCommandRequest(MediaPlayerCommandRequest {
            key: 0xdead_beef,
            has_command: true,
            command: MediaPlayerCommand::Pause,
            has_volume: true,
            volume: 0.5,
            has_media_url: true,
            media_url: "http://192.168.1.10:48000/lan/satellite-audio/tok".into(),
            has_announcement: true,
            announcement: true,
        }),
        Message::DeviceInfoResponse(Box::new(DeviceInfoResponse {
            uses_password: true,
            name: "n".into(),
            mac_address: "AA:BB:CC:DD:EE:FF".into(),
            esphome_version: "2026.11.0".into(),
            compilation_time: "Dec  1 2026".into(),
            model: "m".into(),
            has_deep_sleep: true,
            project_name: "p".into(),
            project_version: "1".into(),
            webserver_port: 80,
            manufacturer: "Espressif".into(),
            friendly_name: "Kitchen".into(),
            legacy_voice_assistant_version: 2,
            suggested_area: "Kitchen".into(),
            voice_assistant_feature_flags: 0x1f,
            api_encryption_supported: true,
            api_encryption_provisionable: true,
        })),
        Message::SubscribeVoiceAssistantRequest(SubscribeVoiceAssistantRequest {
            subscribe: true,
            flags: 1,
        }),
        Message::VoiceAssistantRequest(VoiceAssistantRequest {
            start: true,
            conversation_id: "conv".into(),
            flags: 3,
            audio_settings: Some(VoiceAssistantAudioSettings {
                noise_suppression_level: 2,
                auto_gain: 31,
                volume_multiplier: 1.5,
            }),
            wake_word_phrase: "hey there".into(),
            wake_word_id: "hey_there".into(),
        }),
        Message::VoiceAssistantResponse(VoiceAssistantResponse { port: 0, error: true }),
        Message::VoiceAssistantEventResponse(VoiceAssistantEventResponse {
            event_type: VoiceAssistantEvent::SttEnd,
            data: vec![VoiceAssistantEventData {
                name: "text".into(),
                value: "turn on the lights".into(),
            }],
        }),
        Message::VoiceAssistantAudio(VoiceAssistantAudio {
            data: vec![9; MAX_AUDIO_CHUNK],
            end: true,
            data2: vec![1, 2],
        }),
    ]
}

#[test]
fn every_message_round_trips() {
    for message in samples() {
        let bytes = message.encode().expect("encode");
        let back = Message::decode(message.msg_type(), &bytes).expect("decode");
        assert_eq!(back, message);
    }
}

#[test]
fn ids_match_api_proto() {
    assert_eq!(msg_type::HELLO_REQUEST, 1);
    assert_eq!(msg_type::DEVICE_INFO_RESPONSE, 10);
    assert_eq!(msg_type::LIST_ENTITIES_REQUEST, 11);
    assert_eq!(msg_type::LIST_ENTITIES_DONE_RESPONSE, 19);
    assert_eq!(msg_type::LIST_ENTITIES_MEDIA_PLAYER_RESPONSE, 63);
    assert_eq!(msg_type::MEDIA_PLAYER_STATE_RESPONSE, 64);
    assert_eq!(msg_type::MEDIA_PLAYER_COMMAND_REQUEST, 65);
    assert_eq!(msg_type::SUBSCRIBE_VOICE_ASSISTANT_REQUEST, 89);
    assert_eq!(msg_type::VOICE_ASSISTANT_REQUEST, 90);
    assert_eq!(msg_type::VOICE_ASSISTANT_RESPONSE, 91);
    assert_eq!(msg_type::VOICE_ASSISTANT_EVENT_RESPONSE, 92);
    assert_eq!(msg_type::VOICE_ASSISTANT_AUDIO, 106);
    for state in [0u32, 1, 2, 3, 4, 5, 6, 99] {
        assert_eq!(MediaPlayerState::from_u32(state).as_u32(), state);
    }
    for cmd in [0u32, 1, 2, 3, 4, 5, 6, 7, 13, 99] {
        assert_eq!(MediaPlayerCommand::from_u32(cmd).as_u32(), cmd);
    }
    for event in [0u32, 1, 12, 13, 98, 99, 100, 55] {
        assert_eq!(VoiceAssistantEvent::from_u32(event).as_u32(), event);
    }
}

#[test]
fn known_wire_bytes_decode() {
    // HelloResponse{major=1, minor=12, name="ab"} as protoc would encode it.
    let bytes = [0x08, 0x01, 0x10, 0x0c, 0x22, 0x02, b'a', b'b'];
    let Message::HelloResponse(m) = Message::decode(2, &bytes).expect("decode") else {
        panic!("type");
    };
    assert_eq!((m.api_version_major, m.api_version_minor, m.name.as_str()), (1, 12, "ab"));
    // A float field: volume_multiplier = 1.0 (0x3f800000 little-endian).
    let nested = [0x1d, 0x00, 0x00, 0x80, 0x3f];
    let mut request = vec![0x22, nested.len() as u8];
    request.extend_from_slice(&nested);
    let Message::VoiceAssistantRequest(m) = Message::decode(90, &request).expect("decode") else {
        panic!("type");
    };
    assert_eq!(m.audio_settings.expect("settings").volume_multiplier, 1.0);
}

#[test]
fn unknown_fields_of_every_wire_type_are_skipped() {
    let mut bytes = Vec::new();
    // field 50 varint (max-length varint)
    varint(&mut bytes, 50 << 3);
    varint(&mut bytes, u64::MAX);
    // field 51 fixed64
    varint(&mut bytes, (51 << 3) | 1);
    bytes.extend_from_slice(&[0xaa; 8]);
    // field 52 length-delimited
    varint(&mut bytes, (52 << 3) | 2);
    varint(&mut bytes, 3);
    bytes.extend_from_slice(b"xyz");
    // field 53 fixed32
    varint(&mut bytes, (53 << 3) | 5);
    bytes.extend_from_slice(&[0xbb; 4]);
    // field 20 (repeated DeviceInfo sub-message, not decoded here)
    varint(&mut bytes, (20 << 3) | 2);
    varint(&mut bytes, 2);
    bytes.extend_from_slice(&[0x08, 0x01]);
    // the known field
    bytes.extend_from_slice(&[0x12, 0x01, b'n']);
    let Message::DeviceInfoResponse(info) = Message::decode(10, &bytes).expect("decode") else {
        panic!("type");
    };
    assert_eq!(info.name, "n");
    // Empty messages tolerate unknown fields too.
    assert_eq!(Message::decode(7, &bytes).expect("ping"), Message::PingRequest);
}

#[test]
fn truncated_and_overlong_varints_fail() {
    assert_eq!(Message::decode(2, &[0x08]), Err(ProtoError::TruncatedVarint));
    assert_eq!(Message::decode(2, &[0x08, 0x80, 0x80]), Err(ProtoError::TruncatedVarint));
    assert_eq!(Message::decode(2, &[0x80]), Err(ProtoError::TruncatedVarint));
    // Ten bytes whose last carries more than the 64th bit.
    let mut overflow = vec![0x08];
    overflow.extend_from_slice(&[0xff; 9]);
    overflow.push(0x02);
    assert_eq!(Message::decode(2, &overflow), Err(ProtoError::VarintOverflow));
    // Eleven bytes.
    let mut eleven = vec![0x08];
    eleven.extend_from_slice(&[0x80; 10]);
    eleven.push(0x00);
    assert_eq!(Message::decode(2, &eleven), Err(ProtoError::VarintOverflow));
}

#[test]
fn huge_lengths_fail_without_allocating() {
    for len in [u64::from(u32::MAX), 1 << 40, u64::MAX, 100] {
        let mut bytes = vec![0x22];
        varint(&mut bytes, len);
        bytes.extend_from_slice(b"short");
        assert_eq!(Message::decode(2, &bytes), Err(ProtoError::Truncated), "len {len}");
        assert_eq!(Message::decode(7, &bytes), Err(ProtoError::Truncated), "skip len {len}");
    }
    // A fixed64 / fixed32 cut short.
    assert_eq!(Message::decode(7, &[0x09, 1, 2, 3]), Err(ProtoError::Truncated));
    assert_eq!(Message::decode(7, &[0x0d, 1, 2]), Err(ProtoError::Truncated));
}

#[test]
fn size_caps_are_enforced() {
    let mut long = vec![0x22];
    varint(&mut long, (MAX_STRING_LEN + 1) as u64);
    long.extend(std::iter::repeat_n(b'a', MAX_STRING_LEN + 1));
    assert_eq!(Message::decode(2, &long), Err(ProtoError::StringTooLong));

    let mut audio = vec![0x0a];
    varint(&mut audio, (MAX_AUDIO_CHUNK + 1) as u64);
    audio.extend(std::iter::repeat_n(0u8, MAX_AUDIO_CHUNK + 1));
    assert_eq!(Message::decode(106, &audio), Err(ProtoError::BytesTooLong));

    let mut events = vec![0x08, 0x01];
    for _ in 0..=MAX_EVENT_DATA {
        events.extend_from_slice(&[0x12, 0x03, 0x0a, 0x01, b'k']);
    }
    assert_eq!(Message::decode(92, &events), Err(ProtoError::TooManyItems));

    // Encoding enforces the same caps.
    let too_long = Message::HelloRequest(HelloRequest {
        client_info: "a".repeat(MAX_STRING_LEN + 1),
        ..HelloRequest::default()
    });
    assert_eq!(too_long.encode(), Err(ProtoError::StringTooLong));
    let too_much_audio = Message::VoiceAssistantAudio(VoiceAssistantAudio {
        data: vec![0; MAX_AUDIO_CHUNK + 1],
        end: false,
        data2: Vec::new(),
    });
    assert_eq!(too_much_audio.encode(), Err(ProtoError::BytesTooLong));
    let too_many = Message::VoiceAssistantEventResponse(VoiceAssistantEventResponse {
        event_type: VoiceAssistantEvent::RunStart,
        data: vec![VoiceAssistantEventData::default(); MAX_EVENT_DATA + 1],
    });
    assert_eq!(too_many.encode(), Err(ProtoError::TooManyItems));

    // MediaPlayer bounds and wire-type checks.
    let long_url = Message::MediaPlayerCommandRequest(MediaPlayerCommandRequest {
        key: 42,
        has_media_url: true,
        media_url: "a".repeat(MAX_STRING_LEN + 1),
        ..MediaPlayerCommandRequest::default()
    });
    assert_eq!(long_url.encode(), Err(ProtoError::StringTooLong));
    // Field 2 (`key`) in ListEntitiesMediaPlayerResponse must be fixed32 (wire type 5), not varint (0).
    assert_eq!(
        Message::decode(msg_type::LIST_ENTITIES_MEDIA_PLAYER_RESPONSE, &[0x10, 0x2a]),
        Err(ProtoError::WrongWireType(2))
    );
    // Field 1 (`key`) in MediaPlayerStateResponse must be fixed32 (wire type 5), not varint (0).
    assert_eq!(
        Message::decode(msg_type::MEDIA_PLAYER_STATE_RESPONSE, &[0x08, 0x2a]),
        Err(ProtoError::WrongWireType(1))
    );
    // Debug redacts media_url (which may hold a bearer token).
    let cmd = MediaPlayerCommandRequest {
        key: 7,
        has_media_url: true,
        media_url: "http://192.168.1.5:48000/lan/satellite-audio/super-secret-token".into(),
        ..MediaPlayerCommandRequest::default()
    };
    let debug = format!("{cmd:?}");
    assert!(!debug.contains("super-secret-token") && debug.contains("REDACTED"), "{debug}");
}

#[test]
fn malformed_fields_fail() {
    // Field number 0.
    assert_eq!(Message::decode(2, &[0x00, 0x01]), Err(ProtoError::InvalidFieldNumber));
    // Groups and undefined wire types.
    for wire in [3u8, 4, 6, 7] {
        assert_eq!(
            Message::decode(2, &[(1 << 3) | wire, 0]),
            Err(ProtoError::InvalidWireType(wire))
        );
    }
    // A known string field sent as a varint, and a known varint sent as bytes.
    assert_eq!(Message::decode(2, &[0x20, 0x01]), Err(ProtoError::WrongWireType(4)));
    assert_eq!(Message::decode(2, &[0x0a, 0x00]), Err(ProtoError::WrongWireType(1)));
    // uint32 out of range.
    let mut big = vec![0x08];
    varint(&mut big, u64::from(u32::MAX) + 1);
    assert_eq!(Message::decode(2, &big), Err(ProtoError::ValueOutOfRange));
    // Invalid UTF-8.
    assert_eq!(Message::decode(2, &[0x22, 0x02, 0xc3, 0x28]), Err(ProtoError::InvalidUtf8));
    // A float sent as a varint.
    assert_eq!(
        Message::decode(90, &[0x22, 0x02, 0x18, 0x01]),
        Err(ProtoError::WrongWireType(3))
    );
    // Field numbers past 2^29 - 1.
    let mut huge_field = Vec::new();
    varint(&mut huge_field, (1u64 << 29) << 3);
    huge_field.push(0);
    assert_eq!(Message::decode(2, &huge_field), Err(ProtoError::InvalidFieldNumber));
}

#[test]
fn password_and_audio_are_not_printed() {
    let request = Message::ConnectRequest(ConnectRequest { password: "hunter2-secret".into() });
    assert!(!format!("{request:?}").contains("hunter2"));
    let audio = Message::VoiceAssistantAudio(VoiceAssistantAudio {
        data: vec![0xab; 4],
        end: false,
        data2: Vec::new(),
    });
    let text = format!("{audio:?}");
    assert!(!text.contains("171") && text.contains("data_len: 4"), "{text}");
}

/// xorshift64*: deterministic, so a failure reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn fuzz_decoding_never_panics() {
    let types: Vec<u16> = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 19, 20, 63, 64, 65, 89, 90, 91, 92, 106, 999];
    let seeds: Vec<Vec<u8>> = samples()
        .iter()
        .map(|m| m.encode().expect("encode").to_vec())
        .collect();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..30_000 {
        let mut bytes = if rng.below(3) == 0 {
            let len = rng.below(64);
            (0..len).map(|_| rng.next() as u8).collect::<Vec<u8>>()
        } else {
            let mut seed = seeds[rng.below(seeds.len())].clone();
            seed.truncate(seed.len().min(256));
            seed
        };
        for _ in 0..=rng.below(4) {
            if bytes.is_empty() {
                bytes.push(rng.next() as u8);
                continue;
            }
            let at = rng.below(bytes.len());
            match rng.below(4) {
                0 => bytes[at] ^= 1 << rng.below(8),
                1 => bytes[at] = rng.next() as u8,
                2 => bytes.truncate(at),
                _ => bytes.insert(at, rng.next() as u8),
            }
        }
        for kind in &types {
            if let Ok(message) = Message::decode(*kind, &bytes) {
                // Whatever decodes re-encodes within the caps.
                let _ = message.encode();
            }
        }
    }
}
