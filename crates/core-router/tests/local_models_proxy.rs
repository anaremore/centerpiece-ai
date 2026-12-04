//! Kept in its own binary with a single test, because it changes the process environment.
//!
//! The model list of the local server must never travel through a proxy from the environment.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::{any, get};
use axum::{Json, Router};
use core_router::{list_local_models, local_models_client, LocalBackendKind, LocalProviderConfig};
use serde_json::json;
use tokio::net::TcpListener;

async fn serve(app: Router) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    addr
}

#[tokio::test]
async fn proxy_variables_never_intercept_the_local_model_list() {
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&proxy_hits);
    let proxy = serve(Router::new().fallback(any(move || {
        let hits = Arc::clone(&counted);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            (
                StatusCode::OK,
                Json(json!({"models": [{"name": "proxy-planted:7b"}]})),
            )
        }
    })))
    .await;
    let ollama = serve(Router::new().route(
        "/api/tags",
        get(|| async { Json(json!({"models": [{"name": "qwen3:8b"}]})) }),
    ))
    .await;

    // No other thread reads the environment yet.
    let proxy_url = format!("http://{proxy}");
    for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::set_var(name, &proxy_url);
    }
    std::env::set_var("NO_PROXY", "");
    std::env::set_var("no_proxy", "");

    // Control: an ordinary client does go through the trap, so the test can tell the difference.
    let url = format!("http://{ollama}/api/tags");
    let _ = reqwest::Client::new().get(&url).send().await;
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        1,
        "control must hit the proxy"
    );

    let config = LocalProviderConfig {
        backend: LocalBackendKind::Ollama,
        base_url: format!("http://{ollama}"),
        ..Default::default()
    };
    let listed = list_local_models(&local_models_client().expect("client"), &config)
        .await
        .expect("listed directly");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "qwen3:8b");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);
}
