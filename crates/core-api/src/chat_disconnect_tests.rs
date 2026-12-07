//! Issue #67: a client that hangs up mid-answer (a phone switching from Wi-Fi to 5G, a relay
//! stream that resets) no longer stops the turn: the answer is read to its end and stored, for the
//! client to find when it reconnects. Only the Stop button (`POST /api/v1/threads/:id/cancel`, on
//! this machine and on paired devices) or a delete ends it early, and at once.

use std::{convert::Infallible, sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    routing::post,
    Router,
};
use core_router::{LocalBackendKind, LocalProviderConfig, ModelRouter, RouterConfig};
use core_store::{SqliteStore, StoreKey, ThreadStore};
use core_types::{ChatRole, PrivacyPolicy};
use serde_json::{json, Value};
use tokio::sync::Notify;
use tokio_stream::{wrappers::ReceiverStream, StreamExt};
use tower::ServiceExt;
use uuid::Uuid;

use crate::AppState;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
/// What the model streams at once.
const FIRST: &str = "Hello";
/// What it streams only once released.
const REST: &str = " world";
/// Far below `DRAIN_GRACE`: a turn that ends within it did not wait for the grace to run out.
const PROMPTLY: Duration = Duration::from_secs(5);

/// An OpenAI-compatible local model that streams [`FIRST`] and holds the rest of its answer until
/// the returned switch is released.
async fn gated_model() -> (String, Arc<Notify>) {
    let release = Arc::new(Notify::new());
    let gate = Arc::clone(&release);
    let model = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let gate = Arc::clone(&gate);
            async move {
                let (chunks, body) = tokio::sync::mpsc::channel::<Result<String, Infallible>>(4);
                tokio::spawn(async move {
                    let delta = |text: &str| {
                        format!("data: {}\n\n", json!({ "choices": [{ "delta": { "content": text } }] }))
                    };
                    let _ = chunks.send(Ok(delta(FIRST))).await;
                    gate.notified().await;
                    let _ = chunks.send(Ok(delta(REST))).await;
                    let _ = chunks.send(Ok("data: [DONE]\n\n".to_owned())).await;
                });
                (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(ReceiverStream::new(body)),
                )
                    .into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, model).await });
    (url, release)
}

struct Hub {
    state: AppState,
    store: Arc<SqliteStore>,
    /// This machine's API.
    local: Router,
    /// The API paired devices reach through the relay.
    remote: Router,
    release: Arc<Notify>,
    thread: Uuid,
}

async fn hub() -> Hub {
    let (url, release) = gated_model().await;
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([67; 32])).expect("store"));
    let config = RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: url,
            ..LocalProviderConfig::default()
        },
        ..RouterConfig::default()
    };
    let router = ModelRouter::new(config, PrivacyPolicy::default(), Arc::clone(&store) as _, Arc::clone(&store) as _)
        .expect("router");
    let pairing = crate::PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
    let devices = crate::DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
    let access = crate::AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
    let state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access);
    let local = crate::app(state.clone());
    let remote = crate::remote_app(state.clone());
    let response = local
        .clone()
        .oneshot(request(Method::POST, "/api/v1/threads", &json!({ "title": "t" }), false))
        .await
        .expect("thread");
    let thread: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX).await.expect("body"),
    )
    .expect("json");
    let thread = thread["id"].as_str().expect("id").parse().expect("uuid");
    Hub { state, store, local, remote, release, thread }
}

/// A request from this machine, or from a paired device when `remote` is set.
fn request(method: Method, uri: &str, body: &Value, remote: bool) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    if remote {
        request.extensions_mut().insert(crate::auth::RemoteDevice(Uuid::new_v4()));
    }
    request
}

impl Hub {
    fn api(&self, remote: bool) -> Router {
        if remote { self.remote.clone() } else { self.local.clone() }
    }

    /// Sends a message and reads its stream until the first part of the answer arrived. Returns
    /// the rest of the stream, which the caller may drop to hang up.
    async fn start_turn(&self, remote: bool) -> axum::body::BodyDataStream {
        let body = json!({ "thread_id": self.thread, "message": "Tell me a story", "use_memory": false });
        let response = self
            .api(remote)
            .oneshot(request(Method::POST, "/api/v1/chat", &body, remote))
            .await
            .expect("chat");
        assert_eq!(response.status(), StatusCode::OK);
        let mut stream = response.into_body().into_data_stream();
        let mut seen = String::new();
        tokio::time::timeout(PROMPTLY, async {
            while !seen.contains("event: delta") {
                let bytes = stream.next().await.expect("the stream ended early").expect("bytes");
                seen.push_str(std::str::from_utf8(&bytes).expect("utf-8"));
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no first delta: {seen}"));
        assert!(seen.contains(FIRST), "{seen}");
        stream
    }

    /// `POST /threads/:id/cancel`, and its `cancelled`.
    async fn cancel(&self, remote: bool) -> bool {
        let path = format!("/api/v1/threads/{}/cancel", self.thread);
        let response =
            self.api(remote).oneshot(request(Method::POST, &path, &json!({}), remote)).await.expect("cancel");
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX).await.expect("body"),
        )
        .expect("json");
        body["cancelled"].as_bool().expect("cancelled")
    }

    /// The stored answers of the thread, oldest first.
    async fn answers(&self) -> Vec<String> {
        self.store
            .list_messages(self.thread, None)
            .await
            .expect("messages")
            .into_iter()
            .filter(|message| message.role == ChatRole::Assistant)
            .map(|message| message.content)
            .collect()
    }

    /// Waits up to [`PROMPTLY`] for the thread's turns to end.
    async fn ended(&self) {
        tokio::time::timeout(PROMPTLY, async {
            while self.state.turns.is_running(self.thread) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the turn did not end promptly");
    }
}

/// The phone in the elevator: the client hangs up after the first words. The turn keeps running,
/// and when the model finishes, the whole answer is stored. Fails without the fix: hanging up
/// stopped the turn at once and stored only "Hello".
#[tokio::test]
async fn a_client_that_hangs_up_mid_answer_still_gets_the_whole_answer_stored() {
    for remote in [false, true] {
        let hub = hub().await;
        drop(hub.start_turn(remote).await);
        // Time for the turn to notice the client left.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(hub.state.turns.is_running(hub.thread), "hanging up stopped the turn (remote: {remote})");
        assert!(hub.answers().await.is_empty(), "a cut-off answer was stored (remote: {remote})");

        hub.release.notify_one();
        hub.ended().await;
        assert_eq!(hub.answers().await, [format!("{FIRST}{REST}")], "remote: {remote}");
        assert!(!hub.cancel(remote).await, "nothing is left to stop");
    }
}

/// The Stop button, on this machine and on a paired device, with the client still listening or
/// already gone: the turn ends at once (it neither waits for the model nor for the grace period
/// of a client that left) and keeps what it answered so far.
#[tokio::test]
async fn the_stop_button_ends_a_turn_at_once_and_keeps_what_was_answered() {
    for (remote, hung_up) in [(false, false), (true, false), (false, true), (true, true)] {
        let case = format!("remote: {remote}, hung up: {hung_up}");
        let hub = hub().await;
        let mut stream = Some(hub.start_turn(remote).await);
        if hung_up {
            stream = None;
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(hub.state.turns.is_running(hub.thread), "{case}");
        }
        assert!(hub.cancel(remote).await, "{case}");
        hub.ended().await;
        assert_eq!(hub.answers().await, [FIRST], "{case}");
        if let Some(mut stream) = stream {
            // The stream of a client still listening ends too, with the stored part.
            let rest = tokio::time::timeout(PROMPTLY, async {
                let mut rest = String::new();
                while let Some(bytes) = stream.next().await {
                    rest.push_str(std::str::from_utf8(&bytes.expect("bytes")).expect("utf-8"));
                }
                rest
            })
            .await
            .unwrap_or_else(|_| panic!("the stream did not end ({case})"));
            assert!(rest.contains("event: done"), "{case}: {rest}");
            assert!(!rest.contains(REST), "{case}: {rest}");
        }
        assert!(!hub.cancel(remote).await, "{case}");
    }
}

/// Stopping a thread with no running turn, or an unknown one, changes nothing.
#[tokio::test]
async fn stopping_without_a_running_turn_is_a_no_op() {
    let hub = hub().await;
    for remote in [false, true] {
        assert!(!hub.cancel(remote).await);
        let path = format!("/api/v1/threads/{}/cancel", Uuid::new_v4());
        let response =
            hub.api(remote).oneshot(request(Method::POST, &path, &json!({}), remote)).await.expect("cancel");
        assert_eq!(response.status(), StatusCode::OK);
    }
}

/// A delete after a Stop still ends the turn at once and stores nothing more: the stronger stop
/// wins, and a Stop never weakens a delete.
#[tokio::test]
async fn a_delete_outranks_a_stop() {
    let turns = Arc::new(super::ActiveTurns::default());
    let thread = Uuid::new_v4();
    let guard = super::ActiveTurns::start(&turns, thread);
    let mut stop = guard.cancelled.clone();
    assert_eq!(turns.cancel(thread), 1);
    assert_eq!(*stop.borrow_and_update(), super::TurnStop::Cancelled);
    let waiting = tokio::spawn({
        let turns = Arc::clone(&turns);
        async move { turns.cancel_and_wait(thread, PROMPTLY).await }
    });
    stop.changed().await.expect("raised");
    assert_eq!(*stop.borrow(), super::TurnStop::Deleted);
    assert_eq!(turns.cancel(thread), 1);
    assert_eq!(*stop.borrow(), super::TurnStop::Deleted, "a Stop lowered a delete");
    drop(guard);
    assert_eq!(waiting.await.expect("join"), 1);
}
