//! API requests from paired devices, carried inside an encrypted [`Session`].
//!
//! Every session message is `kind(1) || request id(4, big-endian) || payload`, with a payload of at
//! most [`MAX_CHUNK_LEN`] bytes:
//!
//! | Kind | Name | Payload |
//! |---|---|---|
//! | 1 | head | JSON: [`RequestHead`] from the device, [`ResponseHead`] from the daemon |
//! | 2 | body | the next raw bytes of the body |
//! | 3 | end | empty: the message is complete |
//! | 4 | reset | empty: the message ends here and is incomplete |
//!
//! A request or response is one head, any number of bodies, and an end. Frames of different requests
//! may be interleaved, so one slow answer does not hold up the others, and an answer is sent while it
//! is being produced, which is how chat streams. Only an end means that a response is complete.
//!
//! The device numbers its requests in increasing order and never uses a number twice. A reset from the
//! device cancels a request; parts of its answer may still arrive. Request bodies are JSON and at most
//! 256 KiB, with two exceptions: a `POST` to [`AUDIO_MEMO_PATH`] carries a voice memo of up to
//! [`MAX_AUDIO_MEMO_BYTES`], typed by [`RequestHead::content_type`] and attributed by
//! [`RequestHead::audio_source`]. At most [`MAX_CONCURRENT_MEMOS`] of those may be open at once.
//! And a `POST` to [`CHAT_PATH`] may carry attached files (Issue #45), up to [`MAX_CHAT_BODY_BYTES`];
//! once such a body passes 256 KiB it needs one of [`MAX_CONCURRENT_LARGE_CHATS`] slots, held
//! until its answer ends. Every request body grows by copying into a fresh buffer and wiping the
//! old one, so no attachment bytes are left behind in freed memory.
//!
//! Being inside a session is what authorises a request: the handshake proved which paired device it is
//! from, and the session stops working when that device is revoked. Loopback checks (`Host`, `Origin`,
//! bearer token) therefore do not apply. What can be requested is limited by [`crate::remote_app`] and
//! [`to_http`] instead.

use std::{
    collections::HashMap,
    future::Future,
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use axum::{
    body::{Body, Bytes, HttpBody},
    http::{header, HeaderValue, Method, Request, StatusCode, Uri},
    response::{IntoResponse, Response},
    Router,
};
use core_e2ee::{Event, RevocationToken, Session};
use futures_util::{
    stream::{SplitSink, SplitStream},
    FutureExt, SinkExt, StreamExt,
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    task::{AbortHandle, JoinSet},
    time::{interval_at, timeout, Instant},
};
use tokio_tungstenite::{tungstenite::Message, WebSocketStream};
use tower::ServiceExt;
use tracing::debug;
use zeroize::Zeroizing;

use crate::{
    audio::AUDIO_SOURCE_HEADER,
    auth::RemoteDevice,
    devices::device_uuid,
    error::ApiError,
    relay::{PING_EVERY, SILENCE_LIMIT},
    AUDIO_MEMO_PATH, AUDIO_TRANSCRIBE_PATH, MAX_AUDIO_MEMO_BYTES, MAX_BODY_BYTES,
    MAX_CHAT_BODY_BYTES,
};

/// Path of the chat route, the one JSON request that may carry attached files (Issue #45).
pub const CHAT_PATH: &str = "/api/v1/chat";
/// Chat requests with a body above 256 KiB (attached files) a device may have open at once.
/// Further ones are answered with 429.
pub const MAX_CONCURRENT_LARGE_CHATS: usize = 2;

/// Largest payload of one message. Leaves ample room in a 64 KiB frame.
pub const MAX_CHUNK_LEN: usize = 48 * 1024;
const PREFIX_LEN: usize = 5;
const _: () = assert!(PREFIX_LEN + MAX_CHUNK_LEN <= core_e2ee::MAX_PLAINTEXT_LEN);

/// Requests a device may have in progress at once. Further ones are answered with 429.
pub const MAX_CONCURRENT_REQUESTS: usize = 16;
/// Voice memo uploads a device may have in progress at once, each buffering up to
/// [`MAX_AUDIO_MEMO_BYTES`]. Further ones are answered with 429.
pub const MAX_CONCURRENT_MEMOS: usize = 2;
const MAX_HEADER_VALUE_LEN: usize = 256;
/// Answers being sent at once, refusals included. A device that exceeds this is disconnected.
const MAX_ANSWERS: usize = 4 * MAX_CONCURRENT_REQUESTS;
/// Messages waiting to be encrypted and sent. Producers wait when it is full.
const QUEUE_LEN: usize = 8;
const MAX_PATH_LEN: usize = 8 * 1024;
const API_PREFIX: &str = "/api/v1/";

/// How long running requests may take to finish after the device has closed its side.
const DRAIN_LIMIT: Duration = Duration::from_secs(5);
/// Longest time one frame may take to leave.
const WRITE_LIMIT: Duration = Duration::from_secs(90);
/// How long to wait for the relay to hang up after our close, so that it is not lost in a reset.
const LINGER: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Head = 1,
    Body = 2,
    End = 3,
    Reset = 4,
}

/// One session message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub kind: Kind,
    pub id: u32,
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    pub fn new(kind: Kind, id: u32, payload: &'a [u8]) -> Self {
        debug_assert!(payload.len() <= MAX_CHUNK_LEN);
        Self { kind, id, payload }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut message = Vec::with_capacity(PREFIX_LEN + self.payload.len());
        message.push(self.kind as u8);
        message.extend(self.id.to_be_bytes());
        message.extend(self.payload);
        message
    }

    /// `None` if the message is not exactly of the specified form.
    pub fn decode(message: &'a [u8]) -> Option<Self> {
        let (prefix, payload) = message.split_first_chunk::<PREFIX_LEN>()?;
        let [kind, id @ ..] = *prefix;
        let kind = match kind {
            1 => Kind::Head,
            2 => Kind::Body,
            3 => Kind::End,
            4 => Kind::Reset,
            _ => return None,
        };
        let max_len = match kind {
            Kind::Head | Kind::Body => MAX_CHUNK_LEN,
            Kind::End | Kind::Reset => 0,
        };
        (payload.len() <= max_len).then_some(Self {
            kind,
            id: u32::from_be_bytes(id),
            payload,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestHead {
    /// `GET`, `POST` or `PUT`.
    pub method: String,
    /// Path below `/api/v1/`, with an optional query.
    pub path: String,
    /// `Content-Type` of a voice memo. Only for `POST` [`AUDIO_MEMO_PATH`]; other bodies are JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// `X-Audio-Source` of a voice memo. Only for `POST` [`AUDIO_MEMO_PATH`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_source: Option<String>,
}

impl RequestHead {
    /// Whether this is an audio upload (`POST` to [`AUDIO_MEMO_PATH`] or [`AUDIO_TRANSCRIBE_PATH`]),
    /// the only requests allowed a large, non-JSON body.
    fn is_memo(&self) -> bool {
        self.method == "POST"
            && (self.path == AUDIO_MEMO_PATH || self.path == AUDIO_TRANSCRIBE_PATH)
    }

    /// Whether this is a chat turn, which may carry attached files (Issue #45).
    fn is_chat(&self) -> bool {
        self.method == "POST" && self.path == CHAT_PATH
    }

    /// Largest body this request may have.
    fn body_limit(&self) -> usize {
        if self.is_memo() {
            MAX_AUDIO_MEMO_BYTES
        } else if self.is_chat() {
            MAX_CHAT_BODY_BYTES
        } else {
            MAX_BODY_BYTES
        }
    }
}

fn header_value(value: &str) -> Result<HeaderValue, ApiError> {
    if value.len() > MAX_HEADER_VALUE_LEN {
        return Err(ApiError::invalid("header value is too long"));
    }
    HeaderValue::from_str(value).map_err(|_| ApiError::invalid("malformed header value"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseHead {
    pub status: u16,
    pub content_type: Option<String>,
}

/// Turns a request into what the API router takes, or refuses it.
///
/// The router matches paths literally. Escapes, dots and empty segments have no use in this API, so
/// they are refused rather than relied on to be interpreted the same way everywhere.
fn to_http(head: &RequestHead, body: Zeroizing<Vec<u8>>) -> Result<Request<Body>, ApiError> {
    let memo = head.is_memo();
    if !memo && (head.content_type.is_some() || head.audio_source.is_some()) {
        return Err(ApiError::invalid(
            "content_type and audio_source are only for voice memos",
        ));
    }
    let method = match head.method.as_str() {
        "GET" => Method::GET,
        "POST" => Method::POST,
        "PUT" => Method::PUT,
        "PATCH" => Method::PATCH,
        "DELETE" => Method::DELETE,
        _ => {
            return Err(ApiError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "Only GET, POST, PUT, PATCH and DELETE are available.",
            ))
        }
    };
    let (path, query) = head.path.split_once('?').unwrap_or((&head.path, ""));
    let path_ok = path.strip_prefix(API_PREFIX).is_some_and(|rest| {
        rest.split('/').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    });
    let query_ok = query.bytes().all(|b| b.is_ascii_graphic() && b != b'#');
    if !path_ok || !query_ok || head.path.len() > MAX_PATH_LEN {
        return Err(ApiError::not_found("endpoint"));
    }
    let uri: Uri = head
        .path
        .parse()
        .map_err(|_| ApiError::not_found("endpoint"))?;
    let has_body = !body.is_empty();
    let content_type = match &head.content_type {
        Some(content_type) => Some(header_value(content_type)?),
        None if has_body && !memo => Some(HeaderValue::from_static("application/json")),
        None => None,
    };
    let audio_source = head.audio_source.as_deref().map(header_value).transpose()?;
    let mut request = Request::new(Body::new(WipedBody(Some(body))));
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    if let Some(content_type) = content_type {
        request
            .headers_mut()
            .insert(header::CONTENT_TYPE, content_type);
    }
    if let Some(audio_source) = audio_source {
        request
            .headers_mut()
            .insert(AUDIO_SOURCE_HEADER, audio_source);
    }
    Ok(request)
}

/// A request body that is wiped if it is dropped unread, as when a request is refused, revoked or
/// cancelled before its handler reads it. Once read, the bytes are handed on whole and without a
/// copy, and the reader is responsible for them (see `audio::take_body`).
struct WipedBody(Option<Zeroizing<Vec<u8>>>);

impl HttpBody for WipedBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        let frame = self
            .0
            .take()
            .filter(|body| !body.is_empty())
            .map(|mut body| {
                Ok(http_body::Frame::data(Bytes::from(std::mem::take(
                    &mut *body,
                ))))
            });
        std::task::Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.0.as_ref().is_none_or(|body| body.is_empty())
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let len = self.0.as_ref().map_or(0, |body| body.len());
        http_body::SizeHint::with_exact(len as u64)
    }
}

/// Why a connection ended without a clean close.
#[derive(Debug, thiserror::Error)]
enum Broken {
    /// The device did not follow the rules above.
    #[error("{0}")]
    Protocol(&'static str),
    #[error(transparent)]
    Session(#[from] core_e2ee::Error),
    #[error("the relay went silent")]
    Silent,
}

struct Incoming {
    head: RequestHead,
    /// Wiped if the request is dropped before it is dispatched.
    body: Zeroizing<Vec<u8>>,
    limit: usize,
    slot: OwnedSemaphorePermit,
    /// Held by voice memo uploads, and by chat turns whose body passed 256 KiB (attached files),
    /// until they are answered.
    memo_slot: Option<OwnedSemaphorePermit>,
}

/// Appends `chunk` to `body`. When the buffer must grow, the bytes move to a new buffer (at least
/// double the size, at most `limit`) and the old one is wiped, so a growing body leaves no copies
/// behind.
fn extend_wiped(body: &mut Zeroizing<Vec<u8>>, chunk: &[u8], limit: usize) {
    let needed = body.len() + chunk.len();
    if needed > body.capacity() {
        let capacity = needed.max(body.capacity().saturating_mul(2)).min(limit.max(needed));
        let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
        grown.extend_from_slice(body);
        // The old buffer is wiped when it is dropped here.
        *body = grown;
    }
    body.extend_from_slice(chunk);
}

enum Progress {
    Receiving(Incoming),
    Answering(AbortHandle),
}

/// Requests of one connection. Dropping it stops those that are still running.
struct Requests {
    api: Router,
    device: RevocationToken,
    out: mpsc::Sender<Vec<u8>>,
    slots: Arc<Semaphore>,
    memo_slots: Arc<Semaphore>,
    large_chat_slots: Arc<Semaphore>,
    answers: JoinSet<()>,
    open: HashMap<u32, Progress>,
    last_id: Option<u32>,
}

impl Requests {
    fn new(api: Router, device: RevocationToken, out: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            api,
            device,
            out,
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
            memo_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MEMOS)),
            large_chat_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_LARGE_CHATS)),
            answers: JoinSet::new(),
            open: HashMap::new(),
            last_id: None,
        }
    }

    /// Never waits, so that resets and the end of the connection are always noticed.
    fn handle(&mut self, message: &[u8]) -> Result<(), Broken> {
        let Frame { kind, id, payload } =
            Frame::decode(message).ok_or(Broken::Protocol("malformed message"))?;
        if kind == Kind::Head {
            return self.begin(id, payload);
        }
        if self.last_id.is_none_or(|last| id > last) {
            return Err(Broken::Protocol("message for a request that never began"));
        }
        // Not open any more: answered early or finished, while the device was still sending.
        let Some(progress) = self.open.remove(&id) else {
            return Ok(());
        };
        match (kind, progress) {
            (Kind::Reset, Progress::Answering(answer)) => answer.abort(),
            (Kind::Reset, Progress::Receiving(_)) => {}
            (_, Progress::Answering(_)) => {
                return Err(Broken::Protocol("message after the end of a request"))
            }
            (Kind::End, Progress::Receiving(request)) => self.dispatch(id, request),
            (_, Progress::Receiving(mut request)) => {
                if request.body.len() + payload.len() > request.limit {
                    let refusal = ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "invalid_request",
                        "The request body is too large.",
                    );
                    self.refuse(id, refusal);
                } else if request.head.is_chat()
                    && request.memo_slot.is_none()
                    && request.body.len() + payload.len() > MAX_BODY_BYTES
                {
                    // Issue #45: a chat turn with attached files takes a large-body slot.
                    match Arc::clone(&self.large_chat_slots).try_acquire_owned() {
                        Ok(large) => {
                            request.memo_slot = Some(large);
                            extend_wiped(&mut request.body, payload, request.limit);
                            self.open.insert(id, Progress::Receiving(request));
                        }
                        Err(_) => self.refuse(
                            id,
                            ApiError::new(
                                StatusCode::TOO_MANY_REQUESTS,
                                "too_many_requests",
                                "Too many messages with attachments at once.",
                            ),
                        ),
                    }
                } else {
                    extend_wiped(&mut request.body, payload, request.limit);
                    self.open.insert(id, Progress::Receiving(request));
                }
            }
        }
        Ok(())
    }

    fn begin(&mut self, id: u32, head: &[u8]) -> Result<(), Broken> {
        if self.last_id.is_some_and(|last| id <= last) {
            return Err(Broken::Protocol("request numbers must increase"));
        }
        self.last_id = Some(id);
        while self.answers.try_join_next().is_some() {}
        self.open.retain(|_, progress| match progress {
            Progress::Receiving(_) => true,
            Progress::Answering(answer) => !answer.is_finished(),
        });
        if self.answers.len() >= MAX_ANSWERS {
            return Err(Broken::Protocol("too many unread answers"));
        }
        let Ok(head) = serde_json::from_slice::<RequestHead>(head) else {
            self.refuse(id, ApiError::invalid("malformed request head"));
            return Ok(());
        };
        let too_many = || {
            ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                "Too many requests at once.",
            )
        };
        let memo_slot = if head.is_memo() {
            let Ok(memo_slot) = Arc::clone(&self.memo_slots).try_acquire_owned() else {
                self.refuse(id, too_many());
                return Ok(());
            };
            Some(memo_slot)
        } else {
            None
        };
        let Ok(slot) = Arc::clone(&self.slots).try_acquire_owned() else {
            self.refuse(id, too_many());
            return Ok(());
        };
        let limit = head.body_limit();
        // A memo's buffer is reserved whole, so growing it never leaves copies of audio behind.
        // `MAX_CONCURRENT_MEMOS` bounds what that reserves.
        let body = if memo_slot.is_some() {
            Vec::with_capacity(limit)
        } else {
            Vec::new()
        };
        let request = Incoming {
            head,
            body: Zeroizing::new(body),
            limit,
            slot,
            memo_slot,
        };
        self.open.insert(id, Progress::Receiving(request));
        Ok(())
    }

    fn dispatch(&mut self, id: u32, request: Incoming) {
        let Incoming {
            head,
            body,
            slot,
            memo_slot,
            ..
        } = request;
        let mut request = match to_http(&head, body) {
            Ok(request) => request,
            Err(refusal) => return self.refuse(id, refusal),
        };
        let (api, device) = (self.api.clone(), self.device.clone());
        let caller = RemoteDevice(device_uuid(&device.device_id()));
        request.extensions_mut().insert(caller);
        let response = async move {
            let _memo_slot = memo_slot;
            // Checked again because this may run a moment after the request was decrypted.
            if device.is_revoked() {
                return StatusCode::FORBIDDEN.into_response();
            }
            match api.oneshot(request).await {
                Ok(response) => response,
                Err(never) => match never {},
            }
        };
        let answer = self.answer(id, Some(slot), response);
        self.open.insert(id, Progress::Answering(answer));
    }

    /// The request counts as over, so whatever the device still sends for it is ignored.
    fn refuse(&mut self, id: u32, refusal: ApiError) {
        self.answer(id, None, std::future::ready(refusal.into_response()));
    }

    fn answer(
        &mut self,
        id: u32,
        slot: Option<OwnedSemaphorePermit>,
        response: impl Future<Output = Response> + Send + 'static,
    ) -> AbortHandle {
        let out = self.out.clone();
        self.answers.spawn(async move {
            let sent = AssertUnwindSafe(send_response(id, response, &out))
                .catch_unwind()
                .await;
            let last = match sent {
                Ok(Ok(())) => Kind::End,
                Ok(Err(())) | Err(_) => Kind::Reset,
            };
            // Before the device learns that it may start another request.
            drop(slot);
            let _ = out.send(Frame::new(last, id, &[]).encode()).await;
        })
    }

    /// Gives running requests a moment to finish.
    async fn drain(&mut self) {
        self.open.clear();
        let finished = async { while self.answers.join_next().await.is_some() {} };
        let _ = timeout(DRAIN_LIMIT, finished).await;
    }
}

/// Sends everything but the final frame. Fails if the response breaks off.
async fn send_response(
    id: u32,
    response: impl Future<Output = Response>,
    out: &mpsc::Sender<Vec<u8>>,
) -> Result<(), ()> {
    let send = |kind, payload: &[u8]| {
        let message = Frame::new(kind, id, payload).encode();
        async { out.send(message).await.map_err(|_| ()) }
    };
    let (parts, body) = response.await.into_parts();
    let head = ResponseHead {
        status: parts.status.as_u16(),
        content_type: parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
    };
    let head = serde_json::to_vec(&head).map_err(|_| ())?;
    send(Kind::Head, &head).await?;
    let mut body = body.into_data_stream();
    while let Some(data) = body.next().await {
        for chunk in data.map_err(|_| ())?.chunks(MAX_CHUNK_LEN) {
            send(Kind::Body, chunk).await?;
        }
    }
    Ok(())
}

/// Serves requests until the device closes, the connection breaks or `stop` resolves.
///
/// The caller must drop this future as soon as the device is revoked. Reading and writing run
/// independently: if one waited for the other, two sides sending at full speed could block each other.
///
/// Generic over the byte stream under the WebSocket, so the relay (TLS client) and the LAN-direct
/// listener (TLS server, Issue #86) serve exactly the same multiplexer.
pub(crate) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    ws: WebSocketStream<S>,
    session: Session,
    api: Router,
    device: RevocationToken,
    now: impl Fn() -> u64,
    stop: impl Future<Output = ()>,
) {
    let (mut sink, mut stream) = ws.split();
    let session = Mutex::new(session);
    let (out, queue) = mpsc::channel(QUEUE_LEN);
    let requests = Requests::new(api, device, out);
    {
        let mut write = std::pin::pin!(write_frames(&mut sink, &session, queue, now));
        let read = async {
            tokio::select! {
                // Drops the requests and with them the last senders, so the writer then closes.
                () = stop => Ok(()),
                ended = read_frames(&mut stream, &session, requests) => ended,
            }
        };
        let written = tokio::select! {
            ended = read => match ended {
                Ok(()) => timeout(DRAIN_LIMIT, write).await.unwrap_or(Err(())),
                Err(reason) => {
                    debug!(%reason, "remote connection dropped");
                    return;
                }
            },
            written = &mut write => written,
        };
        if written.is_err() {
            return;
        }
    }
    let _ = timeout(LINGER, async {
        while let Some(Ok(_)) = stream.next().await {}
    })
    .await;
}

fn lock(session: &Mutex<Session>) -> MutexGuard<'_, Session> {
    session.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Returns `Ok` once the device has closed its side and its requests are done.
async fn read_frames<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut SplitStream<WebSocketStream<S>>,
    session: &Mutex<Session>,
    mut requests: Requests,
) -> Result<(), Broken> {
    loop {
        let received = timeout(SILENCE_LIMIT, stream.next())
            .await
            .map_err(|_| Broken::Silent)?;
        let frame = match received {
            Some(Ok(Message::Binary(frame))) => frame,
            Some(Ok(Message::Text(_))) => return Err(Broken::Protocol("text message")),
            Some(Ok(_)) => continue,
            // The close was not seen yet, so this reports a truncated stream.
            Some(Err(_)) | None => return Ok(lock(session).on_transport_eof()?),
        };
        let event = lock(session).open(&frame)?;
        match event {
            Event::Data(message) => {
                // Decrypted request bodies are user data, such as voice memos.
                let message = Zeroizing::new(message);
                requests.handle(&message)?;
            }
            Event::Close => {
                requests.drain().await;
                return Ok(());
            }
        }
    }
}

/// Encrypts and sends what is queued, then the encrypted close once no sender is left.
async fn write_frames<S: AsyncRead + AsyncWrite + Unpin>(
    sink: &mut SplitSink<WebSocketStream<S>, Message>,
    session: &Mutex<Session>,
    mut queue: mpsc::Receiver<Vec<u8>>,
    now: impl Fn() -> u64,
) -> Result<(), ()> {
    let mut ping = interval_at(Instant::now() + PING_EVERY, PING_EVERY);
    loop {
        let message = tokio::select! {
            message = queue.recv() => message,
            _ = ping.tick() => {
                send(sink, Message::Ping(Vec::new())).await?;
                continue;
            }
        };
        // Sealed in the order of sending, as the peer insists on consecutive sequence numbers.
        let frame = match &message {
            Some(message) => lock(session).seal(message, now()),
            None => lock(session).close(now()),
        };
        send(sink, Message::Binary(frame.map_err(|_| ())?)).await?;
        if message.is_none() {
            return send(sink, Message::Close(None)).await;
        }
    }
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(
    sink: &mut SplitSink<WebSocketStream<S>, Message>,
    message: Message,
) -> Result<(), ()> {
    match timeout(WRITE_LIMIT, sink.send(message)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(method: &str, path: &str) -> Option<StatusCode> {
        let head = RequestHead {
            method: method.to_owned(),
            path: path.to_owned(),
            ..RequestHead::default()
        };
        let refused = to_http(&head, Zeroizing::default()).err()?;
        Some(refused.into_response().status())
    }

    #[test]
    fn wire_format_is_frozen() {
        let frame = Frame::new(Kind::Body, 0x0102_0304, b"xy");
        assert_eq!(frame.encode(), [2, 1, 2, 3, 4, b'x', b'y']);
        assert_eq!(Frame::decode(&frame.encode()), Some(frame));
        assert_eq!(Frame::new(Kind::Head, 0, b"").encode()[0], 1);
        assert_eq!(Frame::new(Kind::End, 0, b"").encode(), [3, 0, 0, 0, 0]);
        assert_eq!(Frame::new(Kind::Reset, 0, b"").encode()[0], 4);
    }

    /// The web app's relay client (`apps/web/src/relay/wire.ts`) is tested against the same file, so
    /// the two cannot drift apart without one of the tests failing.
    #[test]
    fn wire_fixture_matches_the_web_client() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../apps/web/src/relay/fixtures/rpc-wire.json"
        ))
        .unwrap();
        let hex = |value: &serde_json::Value| -> Vec<u8> {
            let text = value.as_str().unwrap();
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        };
        assert_eq!(fixture["max_chunk_len"], MAX_CHUNK_LEN);
        for frame in fixture["frames"].as_array().unwrap() {
            let kind = match frame["kind"].as_str().unwrap() {
                "head" => Kind::Head,
                "body" => Kind::Body,
                "end" => Kind::End,
                "reset" => Kind::Reset,
                other => panic!("{other}"),
            };
            let id = u32::try_from(frame["id"].as_u64().unwrap()).unwrap();
            let payload = hex(&frame["payload"]);
            let encoded = hex(&frame["encoded"]);
            assert_eq!(Frame::new(kind, id, &payload).encode(), encoded);
            assert_eq!(
                Frame::decode(&encoded),
                Some(Frame::new(kind, id, &payload))
            );
        }
        for message in fixture["malformed"].as_array().unwrap() {
            assert_eq!(Frame::decode(&hex(message)), None, "{message}");
        }
        for head in fixture["request_heads"].as_array().unwrap() {
            let parsed: RequestHead = serde_json::from_str(head["json"].as_str().unwrap()).unwrap();
            assert_eq!(parsed.method, head["method"].as_str().unwrap());
            assert_eq!(parsed.path, head["path"].as_str().unwrap());
            assert_eq!(
                parsed.content_type.as_deref(),
                head["content_type"].as_str()
            );
            assert_eq!(
                parsed.audio_source.as_deref(),
                head["audio_source"].as_str()
            );
            assert_eq!(serde_json::to_string(&parsed).unwrap(), head["json"]);
        }
        for head in fixture["response_heads"].as_array().unwrap() {
            let built = ResponseHead {
                status: u16::try_from(head["status"].as_u64().unwrap()).unwrap(),
                content_type: head["content_type"].as_str().map(str::to_owned),
            };
            assert_eq!(serde_json::to_string(&built).unwrap(), head["json"]);
        }
    }

    #[test]
    fn malformed_messages_are_refused() {
        let mut oversized = vec![2, 0, 0, 0, 0];
        oversized.resize(PREFIX_LEN + MAX_CHUNK_LEN, 0);
        assert!(Frame::decode(&oversized).is_some());
        oversized.push(0);
        for message in [
            &[][..],
            &[1, 0, 0, 0],
            &[0, 0, 0, 0, 0],
            &[5, 0, 0, 0, 0],
            &[3, 0, 0, 0, 0, 0],
            &[4, 0, 0, 0, 0, 0],
            &oversized,
        ] {
            assert_eq!(Frame::decode(message), None);
        }
    }

    #[test]
    fn only_memo_uploads_get_a_large_body_and_audio_headers() {
        let memo = RequestHead {
            method: "POST".to_owned(),
            path: AUDIO_MEMO_PATH.to_owned(),
            content_type: Some("audio/wav".to_owned()),
            audio_source: Some("meeting_feed".to_owned()),
        };
        assert_eq!(memo.body_limit(), MAX_AUDIO_MEMO_BYTES);
        let request = to_http(&memo, Zeroizing::new(vec![1, 2])).expect("memo");
        assert_eq!(request.headers()[header::CONTENT_TYPE], "audio/wav");
        assert_eq!(request.headers()[AUDIO_SOURCE_HEADER], "meeting_feed");

        // A memo without a content type is not passed off as JSON.
        let untyped = RequestHead {
            content_type: None,
            ..memo.clone()
        };
        let request = to_http(&untyped, Zeroizing::new(vec![1, 2])).expect("memo");
        assert!(request.headers().get(header::CONTENT_TYPE).is_none());

        // Ephemeral transcription shares the same large-body and audio-header allowlist.
        let transcribe = RequestHead {
            method: "POST".to_owned(),
            path: AUDIO_TRANSCRIBE_PATH.to_owned(),
            content_type: Some("audio/l16; rate=16000; endianness=little-endian".to_owned()),
            audio_source: None,
        };
        assert_eq!(transcribe.body_limit(), MAX_AUDIO_MEMO_BYTES);
        let request = to_http(&transcribe, Zeroizing::new(vec![1, 2])).expect("transcribe");
        assert_eq!(
            request.headers()[header::CONTENT_TYPE],
            "audio/l16; rate=16000; endianness=little-endian"
        );

        for (method, path) in [
            ("POST", "/api/v1/tasks"),
            ("GET", AUDIO_MEMO_PATH),
            ("POST", "/api/v1/audio/memo?x=1"),
            ("GET", AUDIO_TRANSCRIBE_PATH),
            ("POST", "/api/v1/audio/transcribe?x=1"),
        ] {
            let other = RequestHead {
                method: method.to_owned(),
                path: path.to_owned(),
                ..RequestHead::default()
            };
            assert_eq!(other.body_limit(), MAX_BODY_BYTES, "{path}");
            let typed = RequestHead {
                content_type: Some("audio/wav".to_owned()),
                ..other
            };
            let refused = to_http(&typed, Zeroizing::default()).expect_err("not a memo");
            assert_eq!(refused.into_response().status(), StatusCode::BAD_REQUEST);
        }

        let smuggled = RequestHead {
            content_type: Some("audio/wav\r\nx-evil: 1".to_owned()),
            ..memo
        };
        assert!(to_http(&smuggled, Zeroizing::default()).is_err());
    }

    /// Issue #45: only `POST /api/v1/chat` gets the attachment-sized JSON body, and it is still JSON.
    #[test]
    fn only_chat_turns_get_the_attachment_body_limit() {
        let chat = RequestHead {
            method: "POST".to_owned(),
            path: CHAT_PATH.to_owned(),
            ..RequestHead::default()
        };
        assert_eq!(chat.body_limit(), MAX_CHAT_BODY_BYTES);
        assert!(
            MAX_CHAT_BODY_BYTES > core_types::base64_len(core_types::MAX_TOTAL_ATTACHMENT_BYTES)
        );
        assert_eq!(MAX_CHAT_BODY_BYTES, 11_446_956);
        let request = to_http(&chat, Zeroizing::new(b"{}".to_vec())).expect("chat");
        assert_eq!(request.headers()[header::CONTENT_TYPE], "application/json");
        for (method, path) in [
            ("GET", CHAT_PATH),
            ("POST", "/api/v1/chat?x=1"),
            ("POST", "/api/v1/threads"),
        ] {
            let other = RequestHead {
                method: method.to_owned(),
                path: path.to_owned(),
                ..RequestHead::default()
            };
            assert_eq!(other.body_limit(), MAX_BODY_BYTES, "{method} {path}");
        }
        let typed = RequestHead {
            content_type: Some("image/png".to_owned()),
            ..chat
        };
        assert!(
            to_http(&typed, Zeroizing::default()).is_err(),
            "chat bodies are always JSON"
        );
    }

    /// A growing body moves to a new buffer and never grows past what the limit allows.
    #[test]
    fn bodies_grow_into_fresh_buffers() {
        let mut body = Zeroizing::new(Vec::new());
        let limit = 10_000;
        for _ in 0..100 {
            extend_wiped(&mut body, &[7u8; 100], limit);
        }
        assert_eq!(body.len(), limit);
        assert!(body.iter().all(|&b| b == 7));
        assert!(body.capacity() <= limit, "capacity {} > limit", body.capacity());
    }

    #[test]
    fn only_plain_api_paths_and_known_methods_pass() {
        for path in [
            "/api/v1/tasks",
            "/api/v1/tasks?limit=5&status=open",
            "/api/v1/memory?q=a%20b",
            // Issue #68: chat search and the thread list's cursor reach paired devices.
            "/api/v1/threads/search?q=a+b&limit=20&archived=all",
            "/api/v1/threads?limit=50&before=2026-12-07T10%3A00%3A00.000000000Z~0b9c8f0e-0000-4000-8000-000000000000",
            "/api/v1/devices/0b9c8f0e-0000-4000-8000-000000000000/revoke",
        ] {
            assert_eq!(refusal("GET", path), None, "{path}");
        }
        for path in [
            "",
            "/",
            "/index.html",
            "/api/v1",
            "/api/v1/",
            "/api/v2/tasks",
            "/API/v1/tasks",
            "api/v1/tasks",
            "//api/v1/tasks",
            "/api/v1//tasks",
            "/api/v1/tasks/",
            "/api/v1/../v1/tasks",
            "/api/v1/./tasks",
            "/api/v1/%2e%2e/tasks",
            "/api/v1/tasks#x",
            "/api/v1/tasks?a=b#x",
            "/api/v1/tasks?a b",
            "/api/v1/tasks\r\nhost: x",
            "http://localhost/api/v1/tasks",
        ] {
            assert_eq!(refusal("GET", path), Some(StatusCode::NOT_FOUND), "{path}");
        }
        let long = format!("/api/v1/tasks?q={}", "x".repeat(MAX_PATH_LEN));
        assert_eq!(refusal("GET", &long), Some(StatusCode::NOT_FOUND));
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            assert_eq!(refusal(method, "/api/v1/threads/abc"), None, "{method}");
        }
        for method in ["", "get", "CONNECT", "OPTIONS", "HEAD"] {
            assert_eq!(
                refusal(method, "/api/v1/tasks"),
                Some(StatusCode::METHOD_NOT_ALLOWED),
                "{method}"
            );
        }
    }
}
