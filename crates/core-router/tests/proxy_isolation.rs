//! Process-isolated integration test verifying that `HTTP_PROXY` / `ALL_PROXY` environment
//! variables NEVER intercept `ModelRouter`'s local loopback HTTP client (`no_proxy()`).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{any, post};
use axum::Router;
use chrono::Utc;
use core_router::{
    LocalBackendKind, LocalProviderConfig, ModelRouter, RouteRequest, RouteTarget, RouterConfig,
    SelectedBackend,
};
use core_store::{SqliteStore, StoreKey, ThreadStore};
use core_types::{ChatThread, DomainTag, PrivacyPolicy, TrustTaint};
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

#[tokio::test]
async fn http_proxy_env_does_not_intercept_local_loopback_calls() {
    // 1. Spawn a trap proxy server on loopback that counts any intercepted request.
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_clone = proxy_hits.clone();
    let proxy_app = Router::new().fallback(any(move || {
        let hits = proxy_hits_clone.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            (StatusCode::FORBIDDEN, "proxy intercepted local call")
        }
    }));
    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind trap proxy");
    let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
    tokio::spawn(async move {
        axum::serve(proxy_listener, proxy_app)
            .await
            .expect("serve trap proxy");
    });

    // 2. Spawn the real local LLM mock server.
    let local_hits = Arc::new(AtomicUsize::new(0));
    let local_hits_clone = local_hits.clone();
    let sse = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        json!({ "choices": [{ "delta": { "content": "direct loopback ok" } }] })
    );
    let local_app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let hits = local_hits_clone.clone();
            let payload = sse.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    [("content-type", "text/event-stream")],
                    payload,
                )
                    .into_response()
            }
        }),
    );
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local mock");
    let local_addr = local_listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        axum::serve(local_listener, local_app)
            .await
            .expect("serve local mock");
    });

    // 3. Point HTTP_PROXY and ALL_PROXY at the trap proxy BEFORE constructing ModelRouter.
    //    This binary contains only this single test, so mutating env vars is race-free.
    let proxy_url = format!("http://{proxy_addr}");
    std::env::set_var("HTTP_PROXY", &proxy_url);
    std::env::set_var("http_proxy", &proxy_url);
    std::env::set_var("ALL_PROXY", &proxy_url);
    std::env::set_var("NO_PROXY", "");

    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(
        SqliteStore::open(dir.path().join("proxy_test.db"), StoreKey::from_bytes([7; 32]))
            .expect("open store"),
    );
    let thread_id = Uuid::new_v4();
    let now = Utc::now();
    store
        .create_thread(&ChatThread {
            id: thread_id,
            title: "Proxy isolation".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("create thread");

    let config = RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: format!("http://{local_addr}"),
            model: "qwen3.5:9b".to_owned(),
            ..Default::default()
        },
        cloud: None,
        request_timeout_secs: 15,
    };

    let router = ModelRouter::new(
        config,
        PrivacyPolicy::default(),
        store.clone(),
        store.clone(),
    )
    .expect("create router");

    let mut req = RouteRequest::new(
        thread_id,
        "Local health secret",
        [DomainTag::Health],
        TrustTaint::TrustedUser,
    );
    req.target = RouteTarget::ForceLocal;

    let turn = router
        .route_stream(req)
        .await
        .expect("local call bypasses HTTP_PROXY")
        .collect_and_persist()
        .await
        .expect("collect reply");

    assert_eq!(turn.decision.backend, SelectedBackend::Local);
    assert_eq!(turn.content, "direct loopback ok");
    assert_eq!(local_hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);
}
