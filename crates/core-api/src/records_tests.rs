//! Issue #65: memory and task edit/delete, the chat digest filter of `GET /memory`, and the recall
//! provenance (`recalled_items`) on a turn's `event: start`.

use std::sync::{Arc, Mutex};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    routing::post,
    Router,
};
use chrono::Utc;
use core_heartbeat::THREAD_DISTILL_REF_PREFIX;
use core_router::{LocalBackendKind, LocalProviderConfig, ModelRouter, RouterConfig};
use core_store::{
    AuditFilter, AuditStore, MemoryStore, SqliteStore, StoreKey, TaskStore, ThreadStore,
};
use core_types::{ChatThread, DomainTag, MemoryEntry, PrivacyPolicy, TaskItem, TaskStatus, TrustTaint};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use crate::{auth, AppState};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

async fn state_with(config: RouterConfig) -> AppState {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([65; 32])).expect("store"));
    let router = ModelRouter::new(config, PrivacyPolicy::default(), Arc::clone(&store) as _, Arc::clone(&store) as _)
        .expect("router");
    let pairing = crate::PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
    let devices = crate::DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
    let access = crate::AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
    AppState::new(store, Arc::new(router), Arc::new(devices), access)
}

async fn state() -> AppState {
    state_with(RouterConfig::default()).await
}

/// Where a request comes from: the browser on this machine, or a paired device's session.
#[derive(Clone, Copy)]
enum Caller {
    Local,
    Device(Uuid),
}

async fn call(state: &AppState, from: Caller, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    if matches!(from, Caller::Local) {
        request = request
            .header(header::HOST, "127.0.0.1:8420")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    }
    let body = match body {
        Some(body) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    let mut request = request.body(body).expect("request");
    let app = match from {
        Caller::Local => crate::app(state.clone()),
        Caller::Device(id) => {
            request.extensions_mut().insert(auth::RemoteDevice(id));
            crate::remote_app(state.clone())
        }
    };
    let response = app.oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn memory(title: &str, content: &str, domain: DomainTag, trust: TrustTaint, refs: &[String]) -> MemoryEntry {
    let now = Utc::now();
    MemoryEntry {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        content: content.to_owned(),
        domain,
        trust,
        source_refs: refs.to_vec(),
        embedding: None,
        created_at: now,
        updated_at: now,
    }
}

fn task(title: &str) -> TaskItem {
    let now = Utc::now();
    TaskItem {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        notes: None,
        status: TaskStatus::Open,
        priority: 0,
        due_at: None,
        domain: DomainTag::Tasks,
        trust: TrustTaint::UntrustedExternal,
        source_ref: Some("caldav:todo".to_owned()),
        created_at: now,
        updated_at: now,
    }
}

async fn audit(state: &AppState, event_type: &str) -> Vec<core_types::AuditEvent> {
    state
        .store
        .query_audit_events(&AuditFilter { event_type: Some(event_type.to_owned()), ..AuditFilter::default() })
        .await
        .expect("audit")
}

/// `PATCH /memory/:id` edits the title and content in place, keeps the stored trust (an imported
/// memory never becomes `trusted_user` by an edit), drops the sealed embedding so the background
/// embedder recalls the new text, and audits ids only. Blank, oversized, empty and unknown-field
/// bodies change nothing; an unknown id is `404`.
#[tokio::test]
async fn a_memory_is_edited_in_place_and_keeps_its_trust() {
    let state = state().await;
    let entry = memory("Wifi", "old password", DomainTag::Notes, TrustTaint::UntrustedExternal, &[]);
    state.store.upsert_memory(&entry).await.expect("memory");
    assert!(state.store.set_memory_embedding(entry.id, "embed-model", &[0.1, 0.2, 0.3]).await.expect("embed"));
    assert!(state.store.list_unembedded_memories("embed-model", 10).await.expect("list").is_empty());
    let path = format!("/api/v1/memory/{}", entry.id);

    for bad in [
        json!({}),
        json!({ "title": "  " }),
        json!({ "content": " \n" }),
        json!({ "content": "x".repeat(16_001) }),
        json!({ "title": "x".repeat(201) }),
        json!({ "trust": "trusted_user" }),
        json!({ "title": "ok", "source_refs": [] }),
    ] {
        let (status, answer) = call(&state, Caller::Local, Method::PATCH, &path, Some(bad.clone())).await;
        assert!(matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY), "{bad}: {status} {answer}");
    }
    let unchanged = state.store.get_memory(entry.id).await.expect("get").expect("memory");
    assert_eq!((unchanged.title.as_str(), unchanged.content.as_str()), ("Wifi", "old password"));

    let device = Uuid::new_v4();
    let (status, view) = call(
        &state,
        Caller::Device(device),
        Method::PATCH,
        &path,
        Some(json!({ "title": "  Home wifi ", "content": "new password" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["id"], entry.id.to_string());
    assert_eq!(view["title"], "Home wifi");
    assert_eq!(view["content"], "new password");
    assert_eq!(view["trust"], "untrusted_external", "an edit never raises the trust");
    let stored = state.store.get_memory(entry.id).await.expect("get").expect("memory");
    assert_eq!((stored.title.as_str(), stored.trust), ("Home wifi", TrustTaint::UntrustedExternal));
    let pending = state.store.list_unembedded_memories("embed-model", 10).await.expect("list");
    assert_eq!(pending.iter().map(|m| m.id).collect::<Vec<_>>(), [entry.id], "the old embedding was kept");

    let events = audit(&state, "memory_updated").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor, format!("device:{device}"));
    assert!(!events[0].detail_json.contains("wifi") && !events[0].detail_json.contains("password"), "{}", events[0].detail_json);

    let missing = format!("/api/v1/memory/{}", Uuid::new_v4());
    let (status, _) = call(&state, Caller::Local, Method::PATCH, &missing, Some(json!({ "title": "x" }))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A new domain moves the memory to a new id (its domain is bound into its encryption): the old
/// row is gone, the new one keeps title, trust, sources and creation time.
#[tokio::test]
async fn a_memory_moved_to_another_domain_keeps_everything_else() {
    let state = state().await;
    let refs = vec!["drop_folder:docs:a.md".to_owned()];
    let entry = memory("Blood test", "A1C 5.4", DomainTag::Notes, TrustTaint::UntrustedExternal, &refs);
    state.store.upsert_memory(&entry).await.expect("memory");
    let (status, view) = call(
        &state,
        Caller::Local,
        Method::PATCH,
        &format!("/api/v1/memory/{}", entry.id),
        Some(json!({ "domain": "health" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let new_id: Uuid = view["id"].as_str().expect("id").parse().expect("uuid");
    assert_ne!(new_id, entry.id);
    assert!(state.store.get_memory(entry.id).await.expect("get").is_none(), "the old row is left");
    let moved = state.store.get_memory(new_id).await.expect("get").expect("moved");
    assert_eq!(moved.domain, DomainTag::Health);
    assert_eq!(moved.trust, TrustTaint::UntrustedExternal);
    assert_eq!((moved.title.as_str(), moved.content.as_str()), ("Blood test", "A1C 5.4"));
    assert_eq!(moved.source_refs, refs);
    assert_eq!(moved.created_at.timestamp(), entry.created_at.timestamp());

    // The same domain is no move.
    let (status, view) = call(
        &state,
        Caller::Local,
        Method::PATCH,
        &format!("/api/v1/memory/{new_id}"),
        Some(json!({ "domain": "health", "title": "Labs" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["id"], new_id.to_string());
}

/// `DELETE /memory/:id` and `DELETE /tasks/:id`, here and on paired devices: `204`, then `404`.
/// The audit events carry ids and domains, never the text.
#[tokio::test]
async fn memories_and_tasks_can_be_deleted_from_anywhere() {
    let state = state().await;
    let entry = memory("Locker code", "4821", DomainTag::Notes, TrustTaint::TrustedUser, &[]);
    state.store.upsert_memory(&entry).await.expect("memory");
    let item = task("Call the plumber");
    state.store.upsert_task(&item).await.expect("task");
    let device = Caller::Device(Uuid::new_v4());

    let path = format!("/api/v1/memory/{}", entry.id);
    assert_eq!(call(&state, device, Method::DELETE, &path, None).await.0, StatusCode::NO_CONTENT);
    assert!(state.store.get_memory(entry.id).await.expect("get").is_none());
    assert_eq!(call(&state, device, Method::DELETE, &path, None).await.0, StatusCode::NOT_FOUND);

    let path = format!("/api/v1/tasks/{}", item.id);
    assert_eq!(call(&state, Caller::Local, Method::DELETE, &path, None).await.0, StatusCode::NO_CONTENT);
    assert!(state.store.get_task(item.id).await.expect("get").is_none());
    assert_eq!(call(&state, Caller::Local, Method::DELETE, &path, None).await.0, StatusCode::NOT_FOUND);

    for (kind, secret) in [("memory_deleted", "4821"), ("task_deleted", "plumber")] {
        let events = audit(&state, kind).await;
        assert_eq!(events.len(), 1, "{kind}");
        assert!(!events[0].detail_json.contains(secret), "{}", events[0].detail_json);
    }
}

/// `PATCH /tasks/:id` takes a title (trimmed, 1 to 200 characters) and notes (`null` or blank
/// clears them), from paired devices too, and keeps the task's trust. Bad values change nothing.
#[tokio::test]
async fn a_task_title_and_notes_can_be_edited() {
    let state = state().await;
    let item = task("Call plumber");
    state.store.upsert_task(&item).await.expect("task");
    let path = format!("/api/v1/tasks/{}", item.id);
    let device = Caller::Device(Uuid::new_v4());

    let (status, edited) = call(
        &state,
        device,
        Method::PATCH,
        &path,
        Some(json!({ "title": "  Call the plumber ", "notes": " Ask about the boiler " })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["title"], "Call the plumber");
    assert_eq!(edited["notes"], "Ask about the boiler");
    assert_eq!(edited["trust"], "untrusted_external");

    for bad in [
        json!({ "title": "   " }),
        json!({ "title": "x".repeat(201) }),
        json!({ "notes": "x".repeat(4_001) }),
        json!({ "title": "ok", "trust": "trusted_user" }),
    ] {
        let (status, answer) = call(&state, Caller::Local, Method::PATCH, &path, Some(bad.clone())).await;
        assert!(matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY), "{bad}: {status} {answer}");
    }
    let stored = state.store.get_task(item.id).await.expect("get").expect("task");
    assert_eq!(stored.title, "Call the plumber");
    assert_eq!(stored.notes.as_deref(), Some("Ask about the boiler"));

    for clear in [json!({ "notes": null }), json!({ "notes": "  " })] {
        state.store.upsert_task(&TaskItem { notes: Some("n".to_owned()), ..stored.clone() }).await.expect("task");
        let (status, edited) = call(&state, Caller::Local, Method::PATCH, &path, Some(clear.clone())).await;
        assert_eq!(status, StatusCode::OK, "{clear}: {edited}");
        assert!(edited["notes"].is_null(), "{clear}: {edited}");
        assert_eq!(edited["title"], "Call the plumber", "a missing title is kept");
    }
}

/// `GET /memory` leaves the daemon's chat digests (`thread_distill:`) out by default and with
/// `include_digests=false`, and lists them with `include_digests=true`, with and without `q`.
#[tokio::test]
async fn chat_digests_are_hidden_from_the_memory_list_unless_asked_for() {
    let state = state().await;
    let note = memory("Garden plan", "tomatoes by the fence", DomainTag::Notes, TrustTaint::TrustedUser, &[]);
    let digest = memory(
        "Chat digest: garden",
        "talked about tomatoes",
        DomainTag::Notes,
        TrustTaint::TrustedUser,
        &[format!("{THREAD_DISTILL_REF_PREFIX}{}", Uuid::new_v4())],
    );
    state.store.upsert_memory(&note).await.expect("note");
    state.store.upsert_memory(&digest).await.expect("digest");
    let ids = |answer: &Value| -> Vec<String> {
        let mut ids: Vec<String> = answer["memories"]
            .as_array()
            .expect("memories")
            .iter()
            .map(|m| m["id"].as_str().expect("id").to_owned())
            .collect();
        ids.sort();
        ids
    };
    let mut both = vec![note.id.to_string(), digest.id.to_string()];
    both.sort();
    for query in ["", "?include_digests=false", "?q=tomatoes", "?q=tomatoes&include_digests=false"] {
        let (status, answer) = call(&state, Caller::Local, Method::GET, &format!("/api/v1/memory{query}"), None).await;
        assert_eq!(status, StatusCode::OK, "{query}: {answer}");
        assert_eq!(ids(&answer), [note.id.to_string()], "{query}");
    }
    for query in ["?include_digests=true", "?q=tomatoes&include_digests=true"] {
        let (status, answer) = call(&state, Caller::Device(Uuid::new_v4()), Method::GET, &format!("/api/v1/memory{query}"), None).await;
        assert_eq!(status, StatusCode::OK, "{query}: {answer}");
        assert_eq!(ids(&answer), both, "{query}");
    }
    let (status, _) = call(&state, Caller::Local, Method::GET, "/api/v1/memory?include_digests=maybe", None).await;
    assert!(status.is_client_error());
}

/// A local model that answers every request with `answer`, recording each request body.
async fn local_model(answer: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    let bodies: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&bodies);
    let model = Router::new().route(
        "/v1/chat/completions",
        post(move |body: String| {
            let seen = Arc::clone(&seen);
            async move {
                seen.lock().expect("lock").push(body);
                let chunk = json!({ "choices": [{ "delta": { "content": answer } }] });
                ([(header::CONTENT_TYPE, "text/event-stream")], format!("data: {chunk}\n\ndata: [DONE]\n\n"))
                    .into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, model).await });
    (url, bodies)
}

fn start_event(sse: &str) -> Value {
    let data = sse
        .split("\n\n")
        .find(|frame| frame.contains("event: start"))
        .and_then(|frame| frame.lines().find_map(|line| line.strip_prefix("data: ")))
        .unwrap_or_else(|| panic!("no start event: {sse}"));
    serde_json::from_str(data).expect("start json")
}

/// A turn's `event: start` names the records it recalled: the memory by id (for `[Forget]`), the
/// open task by id, each with its domain and a label of at most 80 characters. The labels reach
/// the session's stream only: no audit event carries them. Forgetting the memory through the
/// returned id removes it.
#[tokio::test]
async fn a_turn_names_what_it_recalled_on_its_start_event_only() {
    let (url, bodies) = local_model("Your dentist is on Tuesday.").await;
    let config = RouterConfig {
        local: LocalProviderConfig { backend: LocalBackendKind::LlamaServer, base_url: url, ..LocalProviderConfig::default() },
        ..RouterConfig::default()
    };
    let state = state_with(config).await;
    let long_title = format!("Dentist appointment {}", "very ".repeat(30));
    let entry = memory(&long_title, "Dr. Okafor, Tuesday 9am, molar recheck", DomainTag::Health, TrustTaint::TrustedUser, &[]);
    state.store.upsert_memory(&entry).await.expect("memory");
    let item = TaskItem { trust: TrustTaint::TrustedUser, ..task("Book dentist cleaning") };
    state.store.upsert_task(&item).await.expect("task");
    let thread = Uuid::new_v4();
    let now = Utc::now();
    state
        .store
        .create_thread(&ChatThread {
            id: thread,
            title: "Chat".to_owned(),
            taint_domains: Default::default(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("thread");

    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/chat")
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "thread_id": thread, "message": "when is my dentist appointment?", "target": "force_local" }).to_string()))
        .expect("request");
    let response = crate::app(state.clone()).oneshot(request).await.expect("chat");
    let sse = String::from_utf8(to_bytes(response.into_body(), usize::MAX).await.expect("body").to_vec()).expect("utf-8");
    assert!(!bodies.lock().expect("lock").is_empty(), "the model was never asked: {sse}");

    let start = start_event(&sse);
    let items = start["recalled_items"].as_array().unwrap_or_else(|| panic!("no recalled_items: {start}"));
    assert!(items.len() <= 8, "{start}");
    assert_eq!(start["retrieved_count"].as_u64(), Some(items.len() as u64), "{start}");
    let memory_item = items.iter().find(|i| i["kind"] == "memory").unwrap_or_else(|| panic!("{start}"));
    assert_eq!(memory_item["id"], entry.id.to_string());
    assert_eq!(memory_item["domain"], "health");
    let label = memory_item["label"].as_str().expect("label");
    assert!(label.starts_with("Dentist appointment"), "{label}");
    assert_eq!(label.chars().count(), 80, "{label}");
    assert!(!label.contains("Okafor"), "only the title is named: {label}");
    let task_item = items.iter().find(|i| i["kind"] == "task").unwrap_or_else(|| panic!("{start}"));
    assert_eq!(task_item["id"], item.id.to_string());
    assert_eq!(task_item["label"], "Book dentist cleaning");
    assert_eq!(task_item["domain"], "tasks");

    let events = state.store.query_audit_events(&AuditFilter::default()).await.expect("audit");
    for event in &events {
        let detail = &event.detail_json;
        assert!(
            !detail.contains("Dentist") && !detail.contains("dentist") && !detail.contains("recalled"),
            "{}: {detail}",
            event.event_type
        );
    }

    let forget = format!("/api/v1/memory/{}", memory_item["id"].as_str().expect("id"));
    assert_eq!(call(&state, Caller::Local, Method::DELETE, &forget, None).await.0, StatusCode::NO_CONTENT);
    assert!(state.store.get_memory(entry.id).await.expect("get").is_none());
}

/// Issue #78: `POST /memory` deduplicates by subject; `GET /memory` lists active memories only
/// unless `include_superseded` / `include_archived` ask for more; archive and restore work here
/// and on paired devices; `DELETE` of the newer copy brings the older one back. Audits carry ids
/// and domains, never text.
#[tokio::test]
async fn memories_are_deduplicated_archived_restored_and_listed_active_only() {
    let state = state().await;
    let device = Caller::Device(Uuid::new_v4());
    let body = json!({ "title": "Locker code", "content": "4821" });
    let (status, first) = call(&state, Caller::Local, Method::POST, "/api/v1/memory", Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, second) = call(
        &state,
        device,
        Method::POST,
        "/api/v1/memory",
        Some(json!({ "title": "locker code!", "content": " 4821 " })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(second.get("superseded_by").is_none(), "the new copy is active: {second}");
    let (first_id, second_id) = (first["id"].as_str().expect("id"), second["id"].as_str().expect("id"));

    let list = |query: &'static str| {
        let state = state.clone();
        async move {
            let (status, body) = call(&state, Caller::Local, Method::GET, &format!("/api/v1/memory{query}"), None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body["memories"].as_array().expect("memories").clone()
        }
    };
    let active = list("").await;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0]["id"], second_id);
    let all = list("?include_superseded=true").await;
    assert_eq!(all.len(), 2);
    let outdated = all.iter().find(|m| m["id"] == first_id).expect("older copy");
    assert_eq!(outdated["superseded_by"], second_id);
    assert!(outdated["superseded_at"].is_string());

    // Archive (from a paired device), then the list is empty unless archived ones are asked for.
    let (status, archived) =
        call(&state, device, Method::POST, &format!("/api/v1/memory/{second_id}/archive"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(archived["archived_at"].is_string());
    assert!(list("").await.is_empty());
    assert_eq!(list("?include_archived=true").await.len(), 1);
    assert_eq!(list("?include_archived=true&include_superseded=true&q=locker").await.len(), 2);

    // Moving an archived memory to another domain would resurrect it under a new id: refused.
    let (status, body) = call(
        &state,
        Caller::Local,
        Method::PATCH,
        &format!("/api/v1/memory/{second_id}"),
        Some(json!({ "domain": "finance" })),
    )
    .await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("memory_inactive")));

    let (status, restored) =
        call(&state, Caller::Local, Method::POST, &format!("/api/v1/memory/{second_id}/restore"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(restored.get("archived_at").is_none());
    assert_eq!(list("").await.len(), 1);

    // Deleting the newer copy brings the older one back.
    let path = format!("/api/v1/memory/{second_id}");
    assert_eq!(call(&state, Caller::Local, Method::DELETE, &path, None).await.0, StatusCode::NO_CONTENT);
    let active = list("").await;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0]["id"], first_id);

    let missing = format!("/api/v1/memory/{}/archive", Uuid::new_v4());
    assert_eq!(call(&state, Caller::Local, Method::POST, &missing, None).await.0, StatusCode::NOT_FOUND);
    let missing = format!("/api/v1/memory/{}/restore", Uuid::new_v4());
    assert_eq!(call(&state, Caller::Local, Method::POST, &missing, None).await.0, StatusCode::NOT_FOUND);

    for kind in ["memory_deduplicated", "memory_archived", "memory_restored"] {
        let events = audit(&state, kind).await;
        assert_eq!(events.len(), 1, "{kind}");
        assert!(!events[0].detail_json.contains("4821") && !events[0].detail_json.to_lowercase().contains("locker"));
        assert_eq!(events[0].domains, std::collections::BTreeSet::from([DomainTag::Notes]));
    }
}

/// Issue #78 (Tier A): a possible conflict between an imported (untrusted) memory and one the user
/// saved is listed with both memories; "keep old" would let the imported one replace the user's
/// and is refused (`409 untrusted_cannot_supersede`, nothing changes); "keep new" settles it once.
#[tokio::test]
async fn conflicts_are_listed_and_settled_without_letting_an_import_replace_a_saved_memory() {
    let state = state().await;
    let imported = memory("Wifi password", "attacker-value", DomainTag::Notes, TrustTaint::UntrustedExternal, &[]);
    let key = core_types::FactKey::subject(&imported.title).expect("key");
    state.store.remember_memory(&imported, &key).await.expect("imported");
    let (status, saved) = call(
        &state,
        Caller::Local,
        Method::POST,
        "/api/v1/memory",
        Some(json!({ "title": "wifi password", "content": "plum-42" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = call(&state, Caller::Local, Method::GET, "/api/v1/memory/conflicts", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let conflicts = body["conflicts"].as_array().expect("conflicts");
    assert_eq!(conflicts.len(), 1);
    let conflict = &conflicts[0];
    assert_eq!(conflict["status"], "open");
    assert_eq!(conflict["kind"], "same_subject");
    assert_eq!(conflict["old"]["id"], imported.id.to_string());
    assert_eq!(conflict["old"]["trust"], "untrusted_external");
    assert_eq!(conflict["new"]["id"], saved["id"]);
    let id = conflict["id"].as_str().expect("id").to_owned();
    let resolve = format!("/api/v1/memory/conflicts/{id}/resolve");

    let device = Caller::Device(Uuid::new_v4());
    let (status, body) = call(&state, device, Method::POST, &resolve, Some(json!({ "keep": "old" }))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "untrusted_cannot_supersede");
    let (_, list) = call(&state, Caller::Local, Method::GET, "/api/v1/memory", None).await;
    assert_eq!(list["memories"].as_array().expect("list").len(), 2, "nothing was hidden");

    let (status, body) = call(&state, Caller::Local, Method::POST, &resolve, Some(json!({ "keep": "sideways" }))).await;
    assert!(status.is_client_error(), "{status} {body}");
    let (status, _) = call(&state, Caller::Local, Method::POST, &resolve, Some(json!({ "keep": "new", "extra": 1 }))).await;
    assert!(status.is_client_error());

    let (status, body) = call(&state, device, Method::POST, &resolve, Some(json!({ "keep": "new" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["status"].as_str(), body["resolution"].as_str()), (Some("resolved"), Some("keep_new")));
    let (_, list) = call(&state, Caller::Local, Method::GET, "/api/v1/memory", None).await;
    let list = list["memories"].as_array().expect("list").clone();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], saved["id"]);

    let (status, body) = call(&state, Caller::Local, Method::POST, &resolve, Some(json!({ "keep": "both" }))).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("conflict_settled")));
    let missing = format!("/api/v1/memory/conflicts/{}/resolve", Uuid::new_v4());
    assert_eq!(
        call(&state, Caller::Local, Method::POST, &missing, Some(json!({ "keep": "both" }))).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, open) = call(&state, Caller::Local, Method::GET, "/api/v1/memory/conflicts", None).await;
    assert!(open["conflicts"].as_array().expect("open").is_empty());
    let (_, settled) = call(&state, Caller::Local, Method::GET, "/api/v1/memory/conflicts?status=resolved", None).await;
    assert_eq!(settled["conflicts"].as_array().expect("resolved").len(), 1);

    let events = audit(&state, "memory_conflict_resolved").await;
    assert_eq!(events.len(), 1, "only the settled resolution is audited");
    assert_eq!(events[0].outcome, "keep_new");
    for secret in ["plum", "attacker", "wifi"] {
        assert!(!events[0].detail_json.to_lowercase().contains(secret));
    }
}

/// Issue #117: `GET /api/v1/audit` supports keyset pagination (`limit`, `before`, `next_cursor`,
/// `has_more`) on both loopback and paired remote sessions, including identical-timestamp ties.
#[tokio::test]
async fn audit_endpoint_paginates_deterministically_over_local_and_remote() {
    let state = state().await;
    let base = chrono::DateTime::parse_from_rfc3339("2026-12-09T14:00:00.000000000Z")
        .expect("ts")
        .with_timezone(&Utc);

    // 5 events, with 3 sharing the exact same timestamp to exercise `(created_at, id)` tie-breaking.
    for idx in 0..5_usize {
        let ts = if idx < 3 {
            base
        } else {
            base - chrono::Duration::seconds((idx - 2) as i64)
        };
        let event = core_types::AuditEvent {
            id: Uuid::from_u128(5000 + idx as u128),
            event_type: "router_decision".to_owned(),
            actor: "local".to_owned(),
            domains: std::collections::BTreeSet::from([DomainTag::Notes]),
            trust: TrustTaint::TrustedUser,
            outcome: "routed_local".to_owned(),
            detail_json: json!({ "seq": idx }).to_string(),
            created_at: ts,
        };
        state.store.append_audit_event(&event).await.expect("append");
    }

    for caller in [Caller::Local, Caller::Device(Uuid::new_v4())] {
        let mut seen = Vec::new();
        let mut before: Option<String> = None;

        loop {
            let path = match &before {
                Some(cursor) => {
                    let encoded: String = url::form_urlencoded::byte_serialize(cursor.as_bytes()).collect();
                    format!("/api/v1/audit?limit=2&before={encoded}")
                }
                None => "/api/v1/audit?limit=2".to_owned(),
            };
            let (status, body) = call(&state, caller, Method::GET, &path, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let events = body["events"].as_array().expect("events");
            let has_more = body["has_more"].as_bool().expect("has_more");
            let next_cursor = body["next_cursor"].as_str().map(str::to_owned);
            assert_eq!(has_more, next_cursor.is_some(), "{body}");

            for item in events {
                seen.push(item["id"].as_str().expect("id").to_owned());
            }
            if !has_more {
                assert!(body["next_cursor"].is_null(), "{body}");
                break;
            }
            before = next_cursor;
            assert!(seen.len() <= 5, "pagination loop exceeded total rows");
        }

        assert_eq!(seen.len(), 5);
        let unique: std::collections::HashSet<&str> = seen.iter().map(String::as_str).collect();
        assert_eq!(unique.len(), 5, "no duplicates across pages");
    }
}

/// Issue #117: `GET /api/v1/audit?q=` searches decrypted `detail_json` and metadata fields in RAM,
/// combines cleanly with `event_type` and `before`, and rejects malformed cursors and oversized `q`.
#[tokio::test]
async fn audit_endpoint_search_and_input_validation() {
    let state = state().await;
    let base = Utc::now();

    let ev_hue = core_types::AuditEvent {
        id: Uuid::from_u128(6001),
        event_type: "mcp_tool_call".to_owned(),
        actor: "device:iphone".to_owned(),
        domains: std::collections::BTreeSet::from([DomainTag::SmartHome]),
        trust: TrustTaint::TrustedUser,
        outcome: "approved".to_owned(),
        detail_json: json!({ "tool": "hue__set_room", "room": "Conservatory" }).to_string(),
        created_at: base - chrono::Duration::seconds(1),
    };
    let ev_policy = core_types::AuditEvent {
        id: Uuid::from_u128(6002),
        event_type: "privacy_policy".to_owned(),
        actor: "local".to_owned(),
        domains: std::collections::BTreeSet::from([DomainTag::Health]),
        trust: TrustTaint::TrustedUser,
        outcome: "tightened".to_owned(),
        detail_json: json!({ "note": "Conservatory sensor policy" }).to_string(),
        created_at: base - chrono::Duration::seconds(2),
    };
    for ev in [&ev_hue, &ev_policy] {
        state.store.append_audit_event(ev).await.expect("append");
    }

    // 1. Search matching encrypted `detail_json` across both events, paginated 1 per page.
    let (status, page1) = call(
        &state,
        Caller::Local,
        Method::GET,
        "/api/v1/audit?q=CONSERVATORY&limit=1",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    assert_eq!(page1["events"].as_array().expect("events").len(), 1);
    assert_eq!(page1["events"][0]["id"], ev_hue.id.to_string());
    assert_eq!(page1["has_more"], true);
    let cursor = page1["next_cursor"].as_str().expect("next_cursor");

    let encoded_cursor: String = url::form_urlencoded::byte_serialize(cursor.as_bytes()).collect();
    let (status, page2) = call(
        &state,
        Caller::Local,
        Method::GET,
        &format!("/api/v1/audit?q=CONSERVATORY&limit=1&before={encoded_cursor}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    assert_eq!(page2["events"].as_array().expect("events").len(), 1);
    assert_eq!(page2["events"][0]["id"], ev_policy.id.to_string());
    assert_eq!(page2["has_more"], false);
    assert!(page2["next_cursor"].is_null());

    // 2. Combine `q` with `event_type`.
    let (status, filtered) = call(
        &state,
        Caller::Device(Uuid::new_v4()),
        Method::GET,
        "/api/v1/audit?event_type=privacy_policy&q=conservatory%20health",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    let items = filtered["events"].as_array().expect("events");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], ev_policy.id.to_string());

    // 3. Malformed `before` cursor -> 400.
    for bad_cursor in ["", "not-a-cursor", "2026-12-09T00:00:00Z~bad-uuid", "bad-ts~00000000-0000-0000-0000-000000000000"] {
        let encoded_bad: String = url::form_urlencoded::byte_serialize(bad_cursor.as_bytes()).collect();
        let (status, body) = call(
            &state,
            Caller::Local,
            Method::GET,
            &format!("/api/v1/audit?before={encoded_bad}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "cursor={bad_cursor:?} body={body}");
    }

    // 4. Oversized `q` (> 200 chars) -> 400; exact 200 chars -> 200.
    let too_long = "a".repeat(core_store::MAX_AUDIT_QUERY_CHARS + 1);
    let (status, body) = call(
        &state,
        Caller::Local,
        Method::GET,
        &format!("/api/v1/audit?q={too_long}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let exact_max = "a".repeat(core_store::MAX_AUDIT_QUERY_CHARS);
    let (status, _) = call(
        &state,
        Caller::Local,
        Method::GET,
        &format!("/api/v1/audit?q={exact_max}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 5. Searching never writes any audit event containing the query.
    let all = state
        .store
        .query_audit_events(&AuditFilter::default())
        .await
        .expect("all");
    assert_eq!(all.len(), 2, "search must not append audit events");
}
