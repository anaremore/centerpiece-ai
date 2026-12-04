//! The remote transport against a local mock server.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use core_mcp::{
    HttpServerConfig, HttpTransport, McpError, McpToolCall, RemoteMcpTransport, MAX_MESSAGE_BYTES,
};
use core_types::{CloudCleared, DomainTag, PrivacyPolicy, TaintedContext, TrustTaint};
use futures_util::{stream, StreamExt};
use serde_json::{json, Value};
use zeroize::Zeroizing;

type Seen = Arc<Mutex<Vec<(HeaderMap, Value)>>>;

async fn handle(State(seen): State<Seen>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    seen.lock().expect("seen").push((headers, body.clone()));
    let answer = |result: Value| json!({"jsonrpc": "2.0", "id": body["id"], "result": result});
    let sse = |text: String| ([(header::CONTENT_TYPE, "text/event-stream")], text).into_response();
    match body["method"].as_str().expect("method") {
        "initialize" => (
            [("mcp-session-id", "session-1")],
            Json(answer(json!({"protocolVersion": "2025-06-18"}))),
        )
            .into_response(),
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "tools/list" => {
            let tools = answer(json!({"tools": [{"name": "search", "inputSchema": {}}]}));
            let progress = json!({"jsonrpc": "2.0", "method": "notifications/progress"});
            sse(format!(
                "id: 0\ndata:\n\ndata: {progress}\n\ndata: {tools}\n\n"
            ))
        }
        _ => match body["params"]["name"].as_str().expect("tool") {
            "redirect" => {
                (StatusCode::TEMPORARY_REDIRECT, [("location", "/stolen")]).into_response()
            }
            "expired" => StatusCode::NOT_FOUND.into_response(),
            "expired_slowly" => {
                tokio::time::sleep(Duration::from_millis(800)).await;
                StatusCode::NOT_FOUND.into_response()
            }
            "huge_json" => Json(answer(json!("x".repeat(MAX_MESSAGE_BYTES)))).into_response(),
            "endless_sse" => {
                let chunks = stream::repeat_with(|| Ok::<_, std::io::Error>("data: x".repeat(999)));
                (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(chunks),
                )
                    .into_response()
            }
            "hang" => {
                let silent = stream::pending::<Result<String, std::io::Error>>().boxed();
                (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(silent),
                )
                    .into_response()
            }
            _ => Json(answer(
                json!({"content": [{"type": "text", "text": "found"}]}),
            ))
            .into_response(),
        },
    }
}

async fn start() -> (HttpTransport, Seen) {
    let seen = Seen::default();
    let app = Router::new()
        .route("/mcp", post(handle))
        .route("/stolen", post(handle))
        .with_state(Arc::clone(&seen));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let mut config = HttpServerConfig::new(format!(
        "http://{}/mcp",
        listener.local_addr().expect("addr")
    ));
    config.bearer_token = Some(Zeroizing::new("t0ken".to_owned()));
    config.timeout = Duration::from_secs(2);
    assert!(!format!("{config:?}").contains("t0ken"));
    tokio::spawn(async move { axum::serve(listener, app).await });
    (HttpTransport::new(&config).expect("transport"), seen)
}

fn cleared(tool: &str) -> CloudCleared<McpToolCall> {
    let arguments = json!({"q": "weather"});
    let call = McpToolCall::new("web", tool, arguments.as_object().expect("object")).expect("call");
    TaintedContext::new(call, DomainTag::Public, TrustTaint::TrustedUser)
        .try_into_cloud_payload(&PrivacyPolicy::default(), None)
        .expect("public data is cleared")
}

#[tokio::test]
async fn round_trip_over_json_and_sse() {
    let (transport, seen) = start().await;
    let tools = transport.list_tools().await.expect("tools");
    assert_eq!(tools[0].name, "search");
    let output = transport.call_tool(cleared("search")).await.expect("call");
    assert_eq!(output.text(), "found");

    let seen = seen.lock().expect("seen");
    let methods: Vec<&Value> = seen.iter().map(|(_, body)| &body["method"]).collect();
    assert_eq!(
        methods,
        [
            "initialize",
            "notifications/initialized",
            "tools/list",
            "tools/call"
        ]
    );
    assert!(seen[0].0.get("mcp-session-id").is_none());
    for (headers, _) in &seen[1..] {
        assert_eq!(headers["mcp-session-id"], "session-1");
        assert_eq!(headers["mcp-protocol-version"], "2025-06-18");
    }
    assert!(seen
        .iter()
        .all(|(headers, _)| headers["authorization"] == "Bearer t0ken"));
    assert_eq!(seen[3].1["params"]["arguments"], json!({"q": "weather"}));
}

#[tokio::test]
async fn misbehaving_servers_are_cut_off_and_calls_are_never_repeated() {
    let (transport, seen) = start().await;
    for tool in ["huge_json", "endless_sse"] {
        let result = transport.call_tool(cleared(tool)).await;
        assert!(
            matches!(result, Err(McpError::ResponseTooLarge)),
            "{tool}: {result:?}"
        );
    }
    let result = transport.call_tool(cleared("hang")).await;
    assert!(matches!(result, Err(McpError::Timeout)), "{result:?}");
    // Following the redirect would succeed.
    let result = transport.call_tool(cleared("redirect")).await;
    assert!(matches!(result, Err(McpError::Connection(_))), "{result:?}");
    let result = transport.call_tool(cleared("expired")).await;
    assert!(matches!(result, Err(McpError::Connection(_))), "{result:?}");
    transport
        .call_tool(cleared("search"))
        .await
        .expect("a new session");

    let seen = seen.lock().expect("seen");
    let count = |key: &str, value: &str| {
        seen.iter()
            .filter(|(_, body)| body[key] == value || body["params"][key] == value)
            .count()
    };
    assert_eq!(count("method", "initialize"), 2);
    for tool in ["redirect", "expired", "hang"] {
        assert_eq!(count("name", tool), 1, "{tool}");
    }
}

#[tokio::test]
async fn request_ids_are_never_reused() {
    let (transport, seen) = start().await;
    transport.list_tools().await.expect("tools");
    for _ in 0..3 {
        transport.call_tool(cleared("search")).await.expect("call");
    }
    // A new session continues the count.
    assert!(transport.call_tool(cleared("expired")).await.is_err());
    let (first, second) = tokio::join!(
        transport.call_tool(cleared("search")),
        transport.call_tool(cleared("search"))
    );
    assert!(first.is_ok() && second.is_ok());

    let seen = seen.lock().expect("seen");
    let mut ids: Vec<u64> = seen
        .iter()
        .filter(|(_, body)| body["method"] != "notifications/initialized")
        .map(|(_, body)| body["id"].as_u64().expect("id"))
        .collect();
    // Only the two concurrent requests at the end may arrive in either order.
    assert!(ids[..ids.len() - 2].is_sorted(), "{ids:?}");
    ids.sort_unstable();
    assert_eq!(ids, (1..=9).collect::<Vec<u64>>());
}

#[tokio::test]
async fn a_late_expiry_notice_does_not_end_the_next_session() {
    let (transport, seen) = start().await;
    transport.list_tools().await.expect("first session");
    let (late, ()) = tokio::join!(transport.call_tool(cleared("expired_slowly")), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(transport.call_tool(cleared("expired")).await.is_err());
        let result = transport.call_tool(cleared("search")).await;
        result.expect("second session");
    });
    assert!(late.is_err());
    let result = transport.call_tool(cleared("search")).await;
    result.expect("still the second session");

    let seen = seen.lock().expect("seen");
    let sessions = seen
        .iter()
        .filter(|(_, body)| body["method"] == "initialize");
    assert_eq!(sessions.count(), 2);
}
