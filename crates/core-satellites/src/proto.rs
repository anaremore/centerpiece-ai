//! A bounded protobuf (proto3) codec for the ESPHome `api.proto` messages this crate uses.
//!
//! Hand-written instead of generated: about fifteen small messages do not justify `protoc` or a
//! build script, and a hand-written decoder can cap every allocation *before* making it. Field
//! numbers and message ids follow `esphome/components/api/api.proto` (dev branch, checked
//! December 2026):
//!
//! | id  | message                          | direction        |
//! |-----|----------------------------------|------------------|
//! | 1/2 | `HelloRequest` / `HelloResponse` | client / device  |
//! | 3/4 | `ConnectRequest` / `ConnectResponse` (upstream: `AuthenticationRequest/Response`, removed in ESPHome 2026.1) | client / device |
//! | 5/6 | `DisconnectRequest` / `DisconnectResponse` | both |
//! | 7/8 | `PingRequest` / `PingResponse`   | both             |
//! | 9/10| `DeviceInfoRequest` / `DeviceInfoResponse` | client / device |
//! | 11  | `ListEntitiesRequest`            | client           |
//! | 19  | `ListEntitiesDoneResponse`       | device           |
//! | 20  | `SubscribeStatesRequest`         | client           |
//! | 63  | `ListEntitiesMediaPlayerResponse`| device           |
//! | 64  | `MediaPlayerStateResponse`       | device           |
//! | 65  | `MediaPlayerCommandRequest`      | client           |
//! | 89  | `SubscribeVoiceAssistantRequest` | client           |
//! | 90  | `VoiceAssistantRequest`          | device           |
//! | 91  | `VoiceAssistantResponse`         | client           |
//! | 92  | `VoiceAssistantEventResponse`    | client           |
//! | 106 | `VoiceAssistantAudio`            | both             |
//!
//! Decoding rules: unknown fields of every wire type except groups are skipped; a known field
//! with the wrong wire type, a truncated or over-long varint, a field number of 0, a length that
//! runs past the buffer, a string over [`MAX_STRING_LEN`], audio over [`MAX_AUDIO_CHUNK`], more
//! than [`MAX_EVENT_DATA`] event entries, invalid UTF-8 and out-of-range `uint32` values are all
//! errors. Nothing here can panic on input.
//!
//! Audio and spoken text are wiped from memory (review S3): encoding writes into one
//! [`Zeroizing`] buffer sized up front (so it does not reallocate and leave copies), and a
//! [`VoiceAssistantAudio`] wipes its samples when dropped.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

/// Longest string field accepted or sent.
pub const MAX_STRING_LEN: usize = 1024;
/// Largest audio chunk (`VoiceAssistantAudio.data` / `data2`) accepted or sent.
pub const MAX_AUDIO_CHUNK: usize = 32 * 1024;
/// Most `VoiceAssistantEventData` entries in one event.
pub const MAX_EVENT_DATA: usize = 32;
/// Longest varint (64 bits in 7-bit groups).
const MAX_VARINT_LEN: usize = 10;

/// Message type ids.
pub mod msg_type {
    pub const HELLO_REQUEST: u16 = 1;
    pub const HELLO_RESPONSE: u16 = 2;
    pub const CONNECT_REQUEST: u16 = 3;
    pub const CONNECT_RESPONSE: u16 = 4;
    pub const DISCONNECT_REQUEST: u16 = 5;
    pub const DISCONNECT_RESPONSE: u16 = 6;
    pub const PING_REQUEST: u16 = 7;
    pub const PING_RESPONSE: u16 = 8;
    pub const DEVICE_INFO_REQUEST: u16 = 9;
    pub const DEVICE_INFO_RESPONSE: u16 = 10;
    pub const LIST_ENTITIES_REQUEST: u16 = 11;
    pub const LIST_ENTITIES_DONE_RESPONSE: u16 = 19;
    pub const SUBSCRIBE_STATES_REQUEST: u16 = 20;
    pub const LIST_ENTITIES_MEDIA_PLAYER_RESPONSE: u16 = 63;
    pub const MEDIA_PLAYER_STATE_RESPONSE: u16 = 64;
    pub const MEDIA_PLAYER_COMMAND_REQUEST: u16 = 65;
    pub const SUBSCRIBE_VOICE_ASSISTANT_REQUEST: u16 = 89;
    pub const VOICE_ASSISTANT_REQUEST: u16 = 90;
    pub const VOICE_ASSISTANT_RESPONSE: u16 = 91;
    pub const VOICE_ASSISTANT_EVENT_RESPONSE: u16 = 92;
    pub const VOICE_ASSISTANT_AUDIO: u16 = 106;
}

/// `SubscribeVoiceAssistantRequest.flags`: stream audio over the API connection.
pub const VOICE_ASSISTANT_SUBSCRIBE_API_AUDIO: u32 = 1;
/// `VoiceAssistantRequest.flags`: the device wants server-side VAD.
pub const VOICE_ASSISTANT_REQUEST_USE_VAD: u32 = 1;
/// `VoiceAssistantRequest.flags`: the device wants server-side wake word detection.
pub const VOICE_ASSISTANT_REQUEST_USE_WAKE_WORD: u32 = 2;

/// Why a message could not be encoded or decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProtoError {
    #[error("truncated varint")]
    TruncatedVarint,
    #[error("varint longer than 64 bits")]
    VarintOverflow,
    #[error("field runs past the end of the message")]
    Truncated,
    #[error("invalid field number")]
    InvalidFieldNumber,
    #[error("unsupported wire type {0}")]
    InvalidWireType(u8),
    #[error("field {0} has the wrong wire type")]
    WrongWireType(u32),
    #[error("string field longer than the limit")]
    StringTooLong,
    #[error("bytes field longer than the limit")]
    BytesTooLong,
    #[error("string field is not UTF-8")]
    InvalidUtf8,
    #[error("too many repeated entries")]
    TooManyItems,
    #[error("value out of range")]
    ValueOutOfRange,
}

type ProtoResult<T> = Result<T, ProtoError>;

const WIRE_VARINT: u8 = 0;
const WIRE_FIXED64: u8 = 1;
const WIRE_LEN: u8 = 2;
const WIRE_FIXED32: u8 = 5;
/// Largest field number protobuf allows (2^29 - 1).
const MAX_FIELD_NUMBER: u64 = (1 << 29) - 1;

// ---------------------------------------------------------------------------------------------
// Wire reader
// ---------------------------------------------------------------------------------------------

/// One field's value as read off the wire.
enum Value<'a> {
    Varint(u64),
    Fixed32(u32),
    Bytes(&'a [u8]),
    Fixed64,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn done(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn varint(&mut self) -> ProtoResult<u64> {
        let mut value = 0u64;
        for i in 0..MAX_VARINT_LEN {
            let byte = *self.buf.get(self.pos).ok_or(ProtoError::TruncatedVarint)?;
            self.pos += 1;
            // The tenth byte may only carry the 64th bit.
            if i == MAX_VARINT_LEN - 1 && byte > 1 {
                return Err(ProtoError::VarintOverflow);
            }
            value |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(ProtoError::VarintOverflow)
    }

    fn take(&mut self, len: usize) -> ProtoResult<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or(ProtoError::Truncated)?;
        let bytes = self.buf.get(self.pos..end).ok_or(ProtoError::Truncated)?;
        self.pos = end;
        Ok(bytes)
    }

    /// The next field: `(number, value)`. Length-delimited values are only sliced (no copy).
    fn field(&mut self) -> ProtoResult<(u32, Value<'a>)> {
        let key = self.varint()?;
        let number = key >> 3;
        if number == 0 || number > MAX_FIELD_NUMBER {
            return Err(ProtoError::InvalidFieldNumber);
        }
        let number = u32::try_from(number).map_err(|_| ProtoError::InvalidFieldNumber)?;
        let value = match (key & 0x07) as u8 {
            WIRE_VARINT => Value::Varint(self.varint()?),
            WIRE_FIXED64 => {
                self.take(8)?;
                Value::Fixed64
            }
            WIRE_LEN => {
                let len = usize::try_from(self.varint()?).map_err(|_| ProtoError::Truncated)?;
                Value::Bytes(self.take(len)?)
            }
            WIRE_FIXED32 => {
                let bytes = self.take(4)?;
                Value::Fixed32(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            }
            // 3/4 (groups, deprecated and never used by ESPHome), 6/7 (undefined).
            other => return Err(ProtoError::InvalidWireType(other)),
        };
        Ok((number, value))
    }
}

fn as_u32(number: u32, value: &Value<'_>) -> ProtoResult<u32> {
    match value {
        Value::Varint(v) => u32::try_from(*v).map_err(|_| ProtoError::ValueOutOfRange),
        _ => Err(ProtoError::WrongWireType(number)),
    }
}

fn as_bool(number: u32, value: &Value<'_>) -> ProtoResult<bool> {
    match value {
        Value::Varint(v) => Ok(*v != 0),
        _ => Err(ProtoError::WrongWireType(number)),
    }
}

fn as_f32(number: u32, value: &Value<'_>) -> ProtoResult<f32> {
    match value {
        Value::Fixed32(bits) => Ok(f32::from_bits(*bits)),
        _ => Err(ProtoError::WrongWireType(number)),
    }
}

fn as_fixed32(number: u32, value: &Value<'_>) -> ProtoResult<u32> {
    match value {
        Value::Fixed32(bits) => Ok(*bits),
        _ => Err(ProtoError::WrongWireType(number)),
    }
}

fn as_bytes<'a>(number: u32, value: &Value<'a>, max: usize) -> ProtoResult<&'a [u8]> {
    match value {
        Value::Bytes(bytes) if bytes.len() > max => Err(ProtoError::BytesTooLong),
        Value::Bytes(bytes) => Ok(bytes),
        _ => Err(ProtoError::WrongWireType(number)),
    }
}

fn as_string(number: u32, value: &Value<'_>) -> ProtoResult<String> {
    match value {
        Value::Bytes(bytes) if bytes.len() > MAX_STRING_LEN => Err(ProtoError::StringTooLong),
        Value::Bytes(bytes) => std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| ProtoError::InvalidUtf8),
        _ => Err(ProtoError::WrongWireType(number)),
    }
}

/// Calls `on_field` for every field of `buf`. Fields `on_field` ignores are thereby skipped: the
/// reader has already consumed (and bounds-checked) their bytes.
fn for_each_field<'a>(
    buf: &'a [u8],
    mut on_field: impl FnMut(u32, &Value<'a>) -> ProtoResult<()>,
) -> ProtoResult<()> {
    let mut reader = Reader::new(buf);
    while !reader.done() {
        let (number, value) = reader.field()?;
        on_field(number, &value)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Wire writer
// ---------------------------------------------------------------------------------------------

/// The encoder's output, wiped when dropped (it may hold audio or a transcript).
struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    fn with_capacity(capacity: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(capacity)))
    }

    fn varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.0.push((value as u8) | 0x80);
            value >>= 7;
        }
        self.0.push(value as u8);
    }

    fn key(&mut self, number: u32, wire: u8) {
        self.varint((u64::from(number) << 3) | u64::from(wire));
    }

    fn uint32(&mut self, number: u32, value: u32) {
        if value != 0 {
            self.key(number, WIRE_VARINT);
            self.varint(u64::from(value));
        }
    }

    fn bool(&mut self, number: u32, value: bool) {
        if value {
            self.key(number, WIRE_VARINT);
            self.varint(1);
        }
    }

    fn float(&mut self, number: u32, value: f32) {
        if value.to_bits() != 0 {
            self.key(number, WIRE_FIXED32);
            self.0.extend_from_slice(&value.to_bits().to_le_bytes());
        }
    }

    fn fixed32(&mut self, number: u32, value: u32) {
        if value != 0 {
            self.key(number, WIRE_FIXED32);
            self.0.extend_from_slice(&value.to_le_bytes());
        }
    }

    fn len_delimited(&mut self, number: u32, bytes: &[u8]) {
        self.key(number, WIRE_LEN);
        self.varint(bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }

    fn bytes(&mut self, number: u32, bytes: &[u8], max: usize) -> ProtoResult<()> {
        if bytes.len() > max {
            return Err(ProtoError::BytesTooLong);
        }
        if !bytes.is_empty() {
            self.len_delimited(number, bytes);
        }
        Ok(())
    }

    fn string(&mut self, number: u32, text: &str) -> ProtoResult<()> {
        if text.len() > MAX_STRING_LEN {
            return Err(ProtoError::StringTooLong);
        }
        if !text.is_empty() {
            self.len_delimited(number, text.as_bytes());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------------------------

/// `HelloRequest` (1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HelloRequest {
    pub client_info: String,
    pub api_version_major: u32,
    pub api_version_minor: u32,
}

/// `HelloResponse` (2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HelloResponse {
    pub api_version_major: u32,
    pub api_version_minor: u32,
    pub server_info: String,
    pub name: String,
    /// Seconds between the device's keepalive pings when not the default 60.
    pub keepalive_interval: u32,
}

/// `ConnectRequest` (3), upstream `AuthenticationRequest`: the legacy API password. `Debug`
/// redacts it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ConnectRequest {
    pub password: String,
}

impl fmt::Debug for ConnectRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectRequest")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// `ConnectResponse` (4), upstream `AuthenticationResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectResponse {
    pub invalid_password: bool,
}

/// `DisconnectRequest` (5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisconnectRequest {
    /// `DisconnectReason` (0 unspecified, 1 provisioning closed).
    pub reason: u32,
}

/// `DeviceInfoResponse` (10): the fields this crate uses; the rest are skipped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceInfoResponse {
    pub uses_password: bool,
    pub name: String,
    /// For example `AC:BC:32:89:0E:A9`.
    pub mac_address: String,
    pub esphome_version: String,
    pub compilation_time: String,
    pub model: String,
    pub has_deep_sleep: bool,
    pub project_name: String,
    pub project_version: String,
    pub webserver_port: u32,
    pub manufacturer: String,
    pub friendly_name: String,
    pub legacy_voice_assistant_version: u32,
    pub suggested_area: String,
    pub voice_assistant_feature_flags: u32,
    pub api_encryption_supported: bool,
    /// The device accepts the all-zero provisioning PSK. This crate never uses that key.
    pub api_encryption_provisionable: bool,
}

/// `MediaPlayerState` (ESPHome `api.proto`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MediaPlayerState {
    #[default]
    None,
    Idle,
    Playing,
    Paused,
    Announcing,
    Off,
    On,
    /// A value this crate does not know, kept as received.
    Other(u32),
}

impl MediaPlayerState {
    #[must_use]
    pub const fn from_u32(value: u32) -> Self {
        match value {
            0 => Self::None,
            1 => Self::Idle,
            2 => Self::Playing,
            3 => Self::Paused,
            4 => Self::Announcing,
            5 => Self::Off,
            6 => Self::On,
            other => Self::Other(other),
        }
    }

    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Idle => 1,
            Self::Playing => 2,
            Self::Paused => 3,
            Self::Announcing => 4,
            Self::Off => 5,
            Self::On => 6,
            Self::Other(value) => value,
        }
    }

    /// Lowercase status label for API responses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Idle => "idle",
            Self::Playing => "playing",
            Self::Paused => "paused",
            Self::Announcing => "announcing",
            Self::Off => "off",
            Self::On => "on",
            Self::Other(_) => "unknown",
        }
    }
}

/// `MediaPlayerCommand` (ESPHome `api.proto`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MediaPlayerCommand {
    #[default]
    Play,
    Pause,
    Stop,
    Mute,
    Unmute,
    Toggle,
    VolumeUp,
    VolumeDown,
    Enqueue,
    RepeatOne,
    RepeatOff,
    ClearPlaylist,
    TurnOn,
    TurnOff,
    /// A value this crate does not know, kept as received.
    Other(u32),
}

impl MediaPlayerCommand {
    #[must_use]
    pub const fn from_u32(value: u32) -> Self {
        match value {
            0 => Self::Play,
            1 => Self::Pause,
            2 => Self::Stop,
            3 => Self::Mute,
            4 => Self::Unmute,
            5 => Self::Toggle,
            6 => Self::VolumeUp,
            7 => Self::VolumeDown,
            8 => Self::Enqueue,
            9 => Self::RepeatOne,
            10 => Self::RepeatOff,
            11 => Self::ClearPlaylist,
            12 => Self::TurnOn,
            13 => Self::TurnOff,
            other => Self::Other(other),
        }
    }

    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Play => 0,
            Self::Pause => 1,
            Self::Stop => 2,
            Self::Mute => 3,
            Self::Unmute => 4,
            Self::Toggle => 5,
            Self::VolumeUp => 6,
            Self::VolumeDown => 7,
            Self::Enqueue => 8,
            Self::RepeatOne => 9,
            Self::RepeatOff => 10,
            Self::ClearPlaylist => 11,
            Self::TurnOn => 12,
            Self::TurnOff => 13,
            Self::Other(value) => value,
        }
    }
}

/// `ListEntitiesMediaPlayerResponse` (63): entity metadata for an ESPHome `media_player`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListEntitiesMediaPlayerResponse {
    pub object_id: String,
    pub key: u32,
    pub name: String,
    pub unique_id: String,
    pub supports_pause: bool,
    pub feature_flags: u32,
}

/// `MediaPlayerStateResponse` (64): playback state, volume and mute flag of a `media_player`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MediaPlayerStateResponse {
    pub key: u32,
    pub state: MediaPlayerState,
    pub volume: f32,
    pub muted: bool,
}

/// `MediaPlayerCommandRequest` (65): play/pause/stop/volume/URL command to a `media_player`.
/// `Debug` redacts `media_url` because LAN stream URLs carry a 256-bit bearer token.
#[derive(Clone, Default, PartialEq)]
pub struct MediaPlayerCommandRequest {
    pub key: u32,
    pub has_command: bool,
    pub command: MediaPlayerCommand,
    pub has_volume: bool,
    pub volume: f32,
    pub has_media_url: bool,
    pub media_url: String,
    pub has_announcement: bool,
    pub announcement: bool,
}

impl fmt::Debug for MediaPlayerCommandRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaPlayerCommandRequest")
            .field("key", &self.key)
            .field("has_command", &self.has_command)
            .field("command", &self.command)
            .field("has_volume", &self.has_volume)
            .field("volume", &self.volume)
            .field("has_media_url", &self.has_media_url)
            .field(
                "media_url",
                if self.media_url.is_empty() {
                    &""
                } else {
                    &"[REDACTED]"
                },
            )
            .field("has_announcement", &self.has_announcement)
            .field("announcement", &self.announcement)
            .finish()
    }
}

/// `SubscribeVoiceAssistantRequest` (89).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscribeVoiceAssistantRequest {
    pub subscribe: bool,
    pub flags: u32,
}

/// `VoiceAssistantAudioSettings` (nested).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VoiceAssistantAudioSettings {
    pub noise_suppression_level: u32,
    pub auto_gain: u32,
    pub volume_multiplier: f32,
}

/// `VoiceAssistantRequest` (90), sent by the device to start or stop a pipeline run.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VoiceAssistantRequest {
    pub start: bool,
    pub conversation_id: String,
    pub flags: u32,
    pub audio_settings: Option<VoiceAssistantAudioSettings>,
    pub wake_word_phrase: String,
    pub wake_word_id: String,
}

/// `VoiceAssistantResponse` (91): our answer to a [`VoiceAssistantRequest`]. `port` 0 means
/// audio flows over this API connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VoiceAssistantResponse {
    pub port: u32,
    pub error: bool,
}

/// `VoiceAssistantEvent`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum VoiceAssistantEvent {
    #[default]
    Error,
    RunStart,
    RunEnd,
    SttStart,
    SttEnd,
    IntentStart,
    IntentEnd,
    TtsStart,
    TtsEnd,
    WakeWordStart,
    WakeWordEnd,
    SttVadStart,
    SttVadEnd,
    WakeWordRejected,
    TtsStreamStart,
    TtsStreamEnd,
    IntentProgress,
    /// A value this crate does not know, kept as received.
    Other(u32),
}

impl VoiceAssistantEvent {
    #[must_use]
    pub const fn from_u32(value: u32) -> Self {
        match value {
            0 => Self::Error,
            1 => Self::RunStart,
            2 => Self::RunEnd,
            3 => Self::SttStart,
            4 => Self::SttEnd,
            5 => Self::IntentStart,
            6 => Self::IntentEnd,
            7 => Self::TtsStart,
            8 => Self::TtsEnd,
            9 => Self::WakeWordStart,
            10 => Self::WakeWordEnd,
            11 => Self::SttVadStart,
            12 => Self::SttVadEnd,
            13 => Self::WakeWordRejected,
            98 => Self::TtsStreamStart,
            99 => Self::TtsStreamEnd,
            100 => Self::IntentProgress,
            other => Self::Other(other),
        }
    }

    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Error => 0,
            Self::RunStart => 1,
            Self::RunEnd => 2,
            Self::SttStart => 3,
            Self::SttEnd => 4,
            Self::IntentStart => 5,
            Self::IntentEnd => 6,
            Self::TtsStart => 7,
            Self::TtsEnd => 8,
            Self::WakeWordStart => 9,
            Self::WakeWordEnd => 10,
            Self::SttVadStart => 11,
            Self::SttVadEnd => 12,
            Self::WakeWordRejected => 13,
            Self::TtsStreamStart => 98,
            Self::TtsStreamEnd => 99,
            Self::IntentProgress => 100,
            Self::Other(value) => value,
        }
    }
}

/// `VoiceAssistantEventData` (nested).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VoiceAssistantEventData {
    pub name: String,
    pub value: String,
}

/// `VoiceAssistantEventResponse` (92): pipeline progress we report to the device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VoiceAssistantEventResponse {
    pub event_type: VoiceAssistantEvent,
    pub data: Vec<VoiceAssistantEventData>,
}

/// `VoiceAssistantAudio` (106). `Debug` shows lengths, never audio; the samples are wiped when
/// it is dropped (so build it with every field named: `..Default::default()` cannot move out of
/// a type with `Drop`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct VoiceAssistantAudio {
    pub data: Vec<u8>,
    pub end: bool,
    pub data2: Vec<u8>,
}

impl Drop for VoiceAssistantAudio {
    fn drop(&mut self) {
        self.data.zeroize();
        self.data2.zeroize();
    }
}

impl fmt::Debug for VoiceAssistantAudio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VoiceAssistantAudio")
            .field("data_len", &self.data.len())
            .field("end", &self.end)
            .field("data2_len", &self.data2.len())
            .finish()
    }
}

/// One API message.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    HelloRequest(HelloRequest),
    HelloResponse(HelloResponse),
    ConnectRequest(ConnectRequest),
    ConnectResponse(ConnectResponse),
    DisconnectRequest(DisconnectRequest),
    DisconnectResponse,
    PingRequest,
    PingResponse,
    DeviceInfoRequest,
    DeviceInfoResponse(Box<DeviceInfoResponse>),
    ListEntitiesRequest,
    ListEntitiesDoneResponse,
    SubscribeStatesRequest,
    ListEntitiesMediaPlayerResponse(ListEntitiesMediaPlayerResponse),
    MediaPlayerStateResponse(MediaPlayerStateResponse),
    MediaPlayerCommandRequest(MediaPlayerCommandRequest),
    SubscribeVoiceAssistantRequest(SubscribeVoiceAssistantRequest),
    VoiceAssistantRequest(VoiceAssistantRequest),
    VoiceAssistantResponse(VoiceAssistantResponse),
    VoiceAssistantEventResponse(VoiceAssistantEventResponse),
    VoiceAssistantAudio(VoiceAssistantAudio),
    /// A message type this crate does not decode; its payload is dropped unread.
    Unknown { msg_type: u16, payload_len: usize },
}

impl Message {
    /// The message's type id.
    #[must_use]
    pub const fn msg_type(&self) -> u16 {
        use msg_type as t;
        match self {
            Self::HelloRequest(_) => t::HELLO_REQUEST,
            Self::HelloResponse(_) => t::HELLO_RESPONSE,
            Self::ConnectRequest(_) => t::CONNECT_REQUEST,
            Self::ConnectResponse(_) => t::CONNECT_RESPONSE,
            Self::DisconnectRequest(_) => t::DISCONNECT_REQUEST,
            Self::DisconnectResponse => t::DISCONNECT_RESPONSE,
            Self::PingRequest => t::PING_REQUEST,
            Self::PingResponse => t::PING_RESPONSE,
            Self::DeviceInfoRequest => t::DEVICE_INFO_REQUEST,
            Self::DeviceInfoResponse(_) => t::DEVICE_INFO_RESPONSE,
            Self::ListEntitiesRequest => t::LIST_ENTITIES_REQUEST,
            Self::ListEntitiesDoneResponse => t::LIST_ENTITIES_DONE_RESPONSE,
            Self::SubscribeStatesRequest => t::SUBSCRIBE_STATES_REQUEST,
            Self::ListEntitiesMediaPlayerResponse(_) => t::LIST_ENTITIES_MEDIA_PLAYER_RESPONSE,
            Self::MediaPlayerStateResponse(_) => t::MEDIA_PLAYER_STATE_RESPONSE,
            Self::MediaPlayerCommandRequest(_) => t::MEDIA_PLAYER_COMMAND_REQUEST,
            Self::SubscribeVoiceAssistantRequest(_) => t::SUBSCRIBE_VOICE_ASSISTANT_REQUEST,
            Self::VoiceAssistantRequest(_) => t::VOICE_ASSISTANT_REQUEST,
            Self::VoiceAssistantResponse(_) => t::VOICE_ASSISTANT_RESPONSE,
            Self::VoiceAssistantEventResponse(_) => t::VOICE_ASSISTANT_EVENT_RESPONSE,
            Self::VoiceAssistantAudio(_) => t::VOICE_ASSISTANT_AUDIO,
            Self::Unknown { msg_type, .. } => *msg_type,
        }
    }

    /// An upper bound on [`Self::encode`]'s output for the messages that carry audio or text a
    /// person said, so their buffer is allocated once; a small default for the others.
    fn encoded_capacity(&self) -> usize {
        match self {
            Self::VoiceAssistantAudio(m) => m.data.len() + m.data2.len() + 16,
            Self::VoiceAssistantEventResponse(m) => {
                8 + m
                    .data
                    .iter()
                    .map(|e| e.name.len() + e.value.len() + 16)
                    .sum::<usize>()
            }
            Self::MediaPlayerCommandRequest(m) => m.media_url.len() + 48,
            _ => 256,
        }
    }

    /// Encodes the protobuf payload, in a buffer wiped when dropped. [`Message::Unknown`] encodes
    /// as empty.
    pub fn encode(&self) -> ProtoResult<Zeroizing<Vec<u8>>> {
        let mut w = Writer::with_capacity(self.encoded_capacity());
        match self {
            Self::HelloRequest(m) => {
                w.string(1, &m.client_info)?;
                w.uint32(2, m.api_version_major);
                w.uint32(3, m.api_version_minor);
            }
            Self::HelloResponse(m) => {
                w.uint32(1, m.api_version_major);
                w.uint32(2, m.api_version_minor);
                w.string(3, &m.server_info)?;
                w.string(4, &m.name)?;
                w.uint32(5, m.keepalive_interval);
            }
            Self::ConnectRequest(m) => w.string(1, &m.password)?,
            Self::ConnectResponse(m) => w.bool(1, m.invalid_password),
            Self::DisconnectRequest(m) => w.uint32(1, m.reason),
            Self::DisconnectResponse
            | Self::PingRequest
            | Self::PingResponse
            | Self::DeviceInfoRequest
            | Self::ListEntitiesRequest
            | Self::ListEntitiesDoneResponse
            | Self::SubscribeStatesRequest
            | Self::Unknown { .. } => {}
            Self::ListEntitiesMediaPlayerResponse(m) => {
                w.string(1, &m.object_id)?;
                w.fixed32(2, m.key);
                w.string(3, &m.name)?;
                w.string(4, &m.unique_id)?;
                w.bool(8, m.supports_pause);
                w.uint32(11, m.feature_flags);
            }
            Self::MediaPlayerStateResponse(m) => {
                w.fixed32(1, m.key);
                w.uint32(2, m.state.as_u32());
                w.float(3, m.volume);
                w.bool(4, m.muted);
            }
            Self::MediaPlayerCommandRequest(m) => {
                w.fixed32(1, m.key);
                w.bool(2, m.has_command);
                w.uint32(3, m.command.as_u32());
                w.bool(4, m.has_volume);
                w.float(5, m.volume);
                w.bool(6, m.has_media_url);
                w.string(7, &m.media_url)?;
                w.bool(8, m.has_announcement);
                w.bool(9, m.announcement);
            }
            Self::DeviceInfoResponse(m) => {
                w.bool(1, m.uses_password);
                w.string(2, &m.name)?;
                w.string(3, &m.mac_address)?;
                w.string(4, &m.esphome_version)?;
                w.string(5, &m.compilation_time)?;
                w.string(6, &m.model)?;
                w.bool(7, m.has_deep_sleep);
                w.string(8, &m.project_name)?;
                w.string(9, &m.project_version)?;
                w.uint32(10, m.webserver_port);
                w.string(12, &m.manufacturer)?;
                w.string(13, &m.friendly_name)?;
                w.uint32(14, m.legacy_voice_assistant_version);
                w.string(16, &m.suggested_area)?;
                w.uint32(17, m.voice_assistant_feature_flags);
                w.bool(19, m.api_encryption_supported);
                w.bool(26, m.api_encryption_provisionable);
            }
            Self::SubscribeVoiceAssistantRequest(m) => {
                w.bool(1, m.subscribe);
                w.uint32(2, m.flags);
            }
            Self::VoiceAssistantRequest(m) => {
                w.bool(1, m.start);
                w.string(2, &m.conversation_id)?;
                w.uint32(3, m.flags);
                if let Some(settings) = &m.audio_settings {
                    let mut nested = Writer::with_capacity(32);
                    nested.uint32(1, settings.noise_suppression_level);
                    nested.uint32(2, settings.auto_gain);
                    nested.float(3, settings.volume_multiplier);
                    w.len_delimited(4, &nested.0);
                }
                w.string(5, &m.wake_word_phrase)?;
                w.string(6, &m.wake_word_id)?;
            }
            Self::VoiceAssistantResponse(m) => {
                w.uint32(1, m.port);
                w.bool(2, m.error);
            }
            Self::VoiceAssistantEventResponse(m) => {
                if m.data.len() > MAX_EVENT_DATA {
                    return Err(ProtoError::TooManyItems);
                }
                w.uint32(1, m.event_type.as_u32());
                for entry in &m.data {
                    let mut nested =
                        Writer::with_capacity(entry.name.len() + entry.value.len() + 16);
                    nested.string(1, &entry.name)?;
                    nested.string(2, &entry.value)?;
                    w.len_delimited(2, &nested.0);
                }
            }
            Self::VoiceAssistantAudio(m) => {
                w.bytes(1, &m.data, MAX_AUDIO_CHUNK)?;
                w.bool(2, m.end);
                w.bytes(3, &m.data2, MAX_AUDIO_CHUNK)?;
            }
        }
        Ok(w.0)
    }

    /// Decodes a message of type `kind` from its protobuf payload.
    pub fn decode(kind: u16, payload: &[u8]) -> ProtoResult<Self> {
        use msg_type as t;
        Ok(match kind {
            t::HELLO_REQUEST => {
                let mut m = HelloRequest::default();
                for_each_field(payload, |n, v| {
                    match n {
                        1 => m.client_info = as_string(n, v)?,
                        2 => m.api_version_major = as_u32(n, v)?,
                        3 => m.api_version_minor = as_u32(n, v)?,
                        _ => {}
                    }
                    Ok(())
                })?;
                Self::HelloRequest(m)
            }
            t::HELLO_RESPONSE => {
                let mut m = HelloResponse::default();
                for_each_field(payload, |n, v| {
                    match n {
                        1 => m.api_version_major = as_u32(n, v)?,
                        2 => m.api_version_minor = as_u32(n, v)?,
                        3 => m.server_info = as_string(n, v)?,
                        4 => m.name = as_string(n, v)?,
                        5 => m.keepalive_interval = as_u32(n, v)?,
                        _ => {}
                    }
                    Ok(())
                })?;
                Self::HelloResponse(m)
            }
            t::CONNECT_REQUEST => {
                let mut m = ConnectRequest::default();
                for_each_field(payload, |n, v| {
                    if n == 1 {
                        m.password = as_string(n, v)?;
                    }
                    Ok(())
                })?;
                Self::ConnectRequest(m)
            }
            t::CONNECT_RESPONSE => {
                let mut m = ConnectResponse::default();
                for_each_field(payload, |n, v| {
                    if n == 1 {
                        m.invalid_password = as_bool(n, v)?;
                    }
                    Ok(())
                })?;
                Self::ConnectResponse(m)
            }
            t::DISCONNECT_REQUEST => {
                let mut m = DisconnectRequest::default();
                for_each_field(payload, |n, v| {
                    if n == 1 {
                        m.reason = as_u32(n, v)?;
                    }
                    Ok(())
                })?;
                Self::DisconnectRequest(m)
            }
            t::DISCONNECT_RESPONSE => {
                skip_all(payload)?;
                Self::DisconnectResponse
            }
            t::PING_REQUEST => {
                skip_all(payload)?;
                Self::PingRequest
            }
            t::PING_RESPONSE => {
                skip_all(payload)?;
                Self::PingResponse
            }
            t::DEVICE_INFO_REQUEST => {
                skip_all(payload)?;
                Self::DeviceInfoRequest
            }
            t::DEVICE_INFO_RESPONSE => Self::DeviceInfoResponse(Box::new(decode_device_info(payload)?)),
            t::LIST_ENTITIES_REQUEST => {
                skip_all(payload)?;
                Self::ListEntitiesRequest
            }
            t::LIST_ENTITIES_DONE_RESPONSE => {
                skip_all(payload)?;
                Self::ListEntitiesDoneResponse
            }
            t::SUBSCRIBE_STATES_REQUEST => {
                skip_all(payload)?;
                Self::SubscribeStatesRequest
            }
            t::LIST_ENTITIES_MEDIA_PLAYER_RESPONSE => {
                let mut m = ListEntitiesMediaPlayerResponse::default();
                for_each_field(payload, |n, v| {
                    match n {
                        1 => m.object_id = as_string(n, v)?,
                        2 => m.key = as_fixed32(n, v)?,
                        3 => m.name = as_string(n, v)?,
                        4 => m.unique_id = as_string(n, v)?,
                        8 => m.supports_pause = as_bool(n, v)?,
                        11 => m.feature_flags = as_u32(n, v)?,
                        _ => {}
                    }
                    Ok(())
                })?;
                Self::ListEntitiesMediaPlayerResponse(m)
            }
            t::MEDIA_PLAYER_STATE_RESPONSE => {
                let mut m = MediaPlayerStateResponse::default();
                for_each_field(payload, |n, v| {
                    match n {
                        1 => m.key = as_fixed32(n, v)?,
                        2 => m.state = MediaPlayerState::from_u32(as_u32(n, v)?),
                        3 => m.volume = as_f32(n, v)?,
                        4 => m.muted = as_bool(n, v)?,
                        _ => {}
                    }
                    Ok(())
                })?;
                Self::MediaPlayerStateResponse(m)
            }
            t::MEDIA_PLAYER_COMMAND_REQUEST => {
                let mut m = MediaPlayerCommandRequest::default();
                for_each_field(payload, |n, v| {
                    match n {
                        1 => m.key = as_fixed32(n, v)?,
                        2 => m.has_command = as_bool(n, v)?,
                        3 => m.command = MediaPlayerCommand::from_u32(as_u32(n, v)?),
                        4 => m.has_volume = as_bool(n, v)?,
                        5 => m.volume = as_f32(n, v)?,
                        6 => m.has_media_url = as_bool(n, v)?,
                        7 => m.media_url = as_string(n, v)?,
                        8 => m.has_announcement = as_bool(n, v)?,
                        9 => m.announcement = as_bool(n, v)?,
                        _ => {}
                    }
                    Ok(())
                })?;
                Self::MediaPlayerCommandRequest(m)
            }
            t::SUBSCRIBE_VOICE_ASSISTANT_REQUEST => {
                let mut m = SubscribeVoiceAssistantRequest::default();
                for_each_field(payload, |n, v| {
                    match n {
                        1 => m.subscribe = as_bool(n, v)?,
                        2 => m.flags = as_u32(n, v)?,
                        _ => {}
                    }
                    Ok(())
                })?;
                Self::SubscribeVoiceAssistantRequest(m)
            }
            t::VOICE_ASSISTANT_REQUEST => {
                let mut m = VoiceAssistantRequest::default();
                for_each_field(payload, |n, v| {
                    match n {
                        1 => m.start = as_bool(n, v)?,
                        2 => m.conversation_id = as_string(n, v)?,
                        3 => m.flags = as_u32(n, v)?,
                        4 => {
                            let nested = as_bytes(n, v, MAX_STRING_LEN)?;
                            m.audio_settings = Some(decode_audio_settings(nested)?);
                        }
                        5 => m.wake_word_phrase = as_string(n, v)?,
                        6 => m.wake_word_id = as_string(n, v)?,
                        _ => {}
                    }
                    Ok(())
                })?;
                Self::VoiceAssistantRequest(m)
            }
            t::VOICE_ASSISTANT_RESPONSE => {
                let mut m = VoiceAssistantResponse::default();
                for_each_field(payload, |n, v| {
                    match n {
                        1 => m.port = as_u32(n, v)?,
                        2 => m.error = as_bool(n, v)?,
                        _ => {}
                    }
                    Ok(())
                })?;
                Self::VoiceAssistantResponse(m)
            }
            t::VOICE_ASSISTANT_EVENT_RESPONSE => {
                let mut m = VoiceAssistantEventResponse::default();
                for_each_field(payload, |n, v| {
                    match n {
                        1 => m.event_type = VoiceAssistantEvent::from_u32(as_u32(n, v)?),
                        2 => {
                            if m.data.len() >= MAX_EVENT_DATA {
                                return Err(ProtoError::TooManyItems);
                            }
                            // An entry holds two strings plus their keys and lengths.
                            let nested = as_bytes(n, v, 2 * MAX_STRING_LEN + 8)?;
                            m.data.push(decode_event_data(nested)?);
                        }
                        _ => {}
                    }
                    Ok(())
                })?;
                Self::VoiceAssistantEventResponse(m)
            }
            t::VOICE_ASSISTANT_AUDIO => {
                let mut m = VoiceAssistantAudio::default();
                for_each_field(payload, |n, v| {
                    match n {
                        // A repeated field replaces the earlier one, which is wiped first.
                        1 => {
                            let data = as_bytes(n, v, MAX_AUDIO_CHUNK)?.to_vec();
                            m.data.zeroize();
                            m.data = data;
                        }
                        2 => m.end = as_bool(n, v)?,
                        3 => {
                            let data2 = as_bytes(n, v, MAX_AUDIO_CHUNK)?.to_vec();
                            m.data2.zeroize();
                            m.data2 = data2;
                        }
                        _ => {}
                    }
                    Ok(())
                })?;
                Self::VoiceAssistantAudio(m)
            }
            other => Self::Unknown {
                msg_type: other,
                payload_len: payload.len(),
            },
        })
    }
}

/// Validates the framing of a message whose fields are all ignored.
fn skip_all(payload: &[u8]) -> ProtoResult<()> {
    for_each_field(payload, |_, _| Ok(()))
}

fn decode_device_info(payload: &[u8]) -> ProtoResult<DeviceInfoResponse> {
    let mut m = DeviceInfoResponse::default();
    for_each_field(payload, |n, v| {
        match n {
            1 => m.uses_password = as_bool(n, v)?,
            2 => m.name = as_string(n, v)?,
            3 => m.mac_address = as_string(n, v)?,
            4 => m.esphome_version = as_string(n, v)?,
            5 => m.compilation_time = as_string(n, v)?,
            6 => m.model = as_string(n, v)?,
            7 => m.has_deep_sleep = as_bool(n, v)?,
            8 => m.project_name = as_string(n, v)?,
            9 => m.project_version = as_string(n, v)?,
            10 => m.webserver_port = as_u32(n, v)?,
            12 => m.manufacturer = as_string(n, v)?,
            13 => m.friendly_name = as_string(n, v)?,
            14 => m.legacy_voice_assistant_version = as_u32(n, v)?,
            16 => m.suggested_area = as_string(n, v)?,
            17 => m.voice_assistant_feature_flags = as_u32(n, v)?,
            19 => m.api_encryption_supported = as_bool(n, v)?,
            26 => m.api_encryption_provisionable = as_bool(n, v)?,
            _ => {}
        }
        Ok(())
    })?;
    Ok(m)
}

fn decode_audio_settings(payload: &[u8]) -> ProtoResult<VoiceAssistantAudioSettings> {
    let mut m = VoiceAssistantAudioSettings::default();
    for_each_field(payload, |n, v| {
        match n {
            1 => m.noise_suppression_level = as_u32(n, v)?,
            2 => m.auto_gain = as_u32(n, v)?,
            3 => m.volume_multiplier = as_f32(n, v)?,
            _ => {}
        }
        Ok(())
    })?;
    Ok(m)
}

fn decode_event_data(payload: &[u8]) -> ProtoResult<VoiceAssistantEventData> {
    let mut m = VoiceAssistantEventData::default();
    for_each_field(payload, |n, v| {
        match n {
            1 => m.name = as_string(n, v)?,
            2 => m.value = as_string(n, v)?,
            _ => {}
        }
        Ok(())
    })?;
    Ok(m)
}

#[cfg(test)]
pub(crate) mod wire {
    //! Raw writers for adversarial tests.
    pub fn varint(out: &mut Vec<u8>, mut value: u64) {
        while value >= 0x80 {
            out.push((value as u8) | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }
}
