//! Issue #16b: loopback speech servers are fingerprinted before they are used, against real mock
//! HTTP servers on ephemeral loopback ports.

use std::time::{Duration, Instant};

use axum::{http::header, response::IntoResponse, routing::get, Json, Router};
use core_api::{detect_voice, VoiceCandidate, VoiceCandidates};
use serde_json::json;
use tokio::net::TcpListener;

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

/// `speaches`: speech-to-text and text-to-speech models on one OpenAI-compatible server.
async fn speaches() -> String {
    serve(
        Router::new()
            .route("/health", get(|| async { "OK" }))
            .route(
                "/v1/models",
                get(|| async {
                    Json(json!({"object": "list", "data": [
                        {"id": "Systran/faster-whisper-small", "object": "model"},
                        {"id": "speaches-ai/Kokoro-82M-v1.0-ONNX", "object": "model"}
                    ]}))
                }),
            ),
    )
    .await
}

/// `Kokoro-FastAPI`: a voice list and TTS models only.
async fn kokoro() -> String {
    serve(
        Router::new()
            .route(
                "/health",
                get(|| async { Json(json!({"status": "healthy"})) }),
            )
            .route(
                "/v1/audio/voices",
                get(|| async { Json(json!({"voices": ["af_heart", "am_adam"]})) }),
            )
            .route(
                "/v1/models",
                get(|| async {
                    Json(json!({"object": "list", "data": [
                        {"id": "tts-1"}, {"id": "kokoro"}
                    ]}))
                }),
            ),
    )
    .await
}

/// `whisper.cpp`'s server: only `/health` answers `{"status":"ok"}`.
async fn whisper_cpp() -> String {
    serve(Router::new().route("/health", get(|| async { Json(json!({"status": "ok"})) }))).await
}

/// Some unrelated web app: `200 OK` with HTML on every path.
async fn html_app() -> String {
    let page = || async {
        (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<!doctype html><html><body>ok</body></html>",
        )
            .into_response()
    };
    serve(Router::new().fallback(page)).await
}

/// `llama-server` on 8080: healthy, but an LLM, not speech.
async fn llama_server() -> String {
    serve(
        Router::new()
            .route("/health", get(|| async { Json(json!({"status": "ok"})) }))
            .route(
                "/props",
                get(|| async { Json(json!({"total_slots": 1, "chat_template": "x"})) }),
            )
            .route(
                "/v1/models",
                get(|| async { Json(json!({"data": [{"id": "qwen2.5-7b-instruct"}]})) }),
            ),
    )
    .await
}

fn candidates(stt: &[(&str, &'static str)], tts: &[(&str, &'static str)]) -> VoiceCandidates {
    let list = |items: &[(&str, &'static str)]| {
        items
            .iter()
            .map(|(url, server)| VoiceCandidate::new(*url, server))
            .collect()
    };
    VoiceCandidates {
        stt: list(stt),
        tts: list(tts),
    }
}

#[tokio::test]
async fn speaches_is_detected_for_both_speech_to_text_and_text_to_speech() {
    let url = speaches().await;
    let found = detect_voice(&candidates(&[(&url, "speaches")], &[(&url, "speaches")])).await;
    let stt = found.stt.expect("stt");
    let tts = found.tts.expect("tts");
    assert_eq!(
        (stt.base_url.as_str(), stt.server),
        (url.as_str(), "speaches")
    );
    assert_eq!(
        (tts.base_url.as_str(), tts.server),
        (url.as_str(), "speaches")
    );
}

#[tokio::test]
async fn kokoro_is_text_to_speech_only_and_whisper_cpp_speech_to_text_only() {
    let kokoro = kokoro().await;
    let whisper = whisper_cpp().await;
    let all = [
        (kokoro.as_str(), "Kokoro-FastAPI"),
        (whisper.as_str(), "whisper.cpp"),
    ];
    let found = detect_voice(&candidates(&all, &all)).await;
    assert_eq!(found.stt.expect("stt").base_url, whisper);
    assert_eq!(found.tts.expect("tts").base_url, kokoro);

    // A healthy `/health` alone never makes text-to-speech: `whisper.cpp` cannot speak.
    let found = detect_voice(&candidates(&[], &[(&whisper, "whisper.cpp")])).await;
    assert_eq!(found.tts, None, "whisper.cpp taken for text-to-speech");
}

/// Any FastAPI or Express app: `{"status":"ok"}` on `/health`, `404` everywhere else.
async fn generic_health_app() -> String {
    serve(Router::new().route("/health", get(|| async { Json(json!({"status": "ok"})) }))).await
}

#[tokio::test]
async fn a_bare_healthy_health_check_is_only_enough_for_whisper_cpp() {
    let app = generic_health_app().await;
    // On the ports of `speaches` and `Kokoro-FastAPI`, a server that lists neither speech models
    // nor voices is someone else's web app.
    let found = detect_voice(&candidates(
        &[(&app, "speaches")],
        &[(&app, "Kokoro-FastAPI"), (&app, "speaches")],
    ))
    .await;
    assert_eq!(found.stt, None, "generic /health taken for speaches");
    assert_eq!(found.tts, None, "generic /health taken for text-to-speech");
}

#[tokio::test]
async fn the_first_answering_candidate_wins() {
    let whisper = whisper_cpp().await;
    let speaches = speaches().await;
    let found = detect_voice(&candidates(
        &[(&speaches, "speaches"), (&whisper, "whisper.cpp")],
        &[],
    ))
    .await;
    assert_eq!(found.stt.expect("stt").base_url, speaches);
    assert_eq!(found.tts, None);
}

#[tokio::test]
async fn an_unrelated_html_page_or_llm_server_is_never_a_speech_server() {
    let html = html_app().await;
    let llama = llama_server().await;
    let all = [(html.as_str(), "speaches"), (llama.as_str(), "whisper.cpp")];
    let found = detect_voice(&candidates(&all, &all)).await;
    assert_eq!(found.stt, None, "false positive speech-to-text");
    assert_eq!(found.tts, None, "false positive text-to-speech");
}

#[tokio::test]
async fn non_loopback_candidates_are_never_probed() {
    let found = detect_voice(&candidates(
        &[
            ("http://192.0.2.1:8000", "speaches"),
            ("https://127.0.0.1:8000", "speaches"),
        ],
        &[("http://user:pw@127.0.0.1:8880", "Kokoro-FastAPI")],
    ))
    .await;
    assert_eq!((found.stt, found.tts), (None, None));
}

#[tokio::test]
async fn nothing_running_finishes_quickly() {
    // Bound then drop: the port is closed, the usual case of nothing running.
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        format!("http://{}", listener.local_addr().expect("addr"))
    };
    // A server that accepts but never answers.
    let silent = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let silent_url = format!("http://{}", silent.local_addr().expect("addr"));
    let started = Instant::now();
    let found = detect_voice(&candidates(
        &[(&closed, "speaches"), (&silent_url, "whisper.cpp")],
        &[(&silent_url, "Kokoro-FastAPI")],
    ))
    .await;
    assert_eq!((found.stt, found.tts), (None, None));
    assert!(
        started.elapsed() < Duration::from_millis(700),
        "took {:?}",
        started.elapsed()
    );
    drop(silent);
}
