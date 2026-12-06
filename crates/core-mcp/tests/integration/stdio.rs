//! The stdio transport against a real child process.
use crate::support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use core_mcp::{
    EffectClass, GateContext, LocalMcpTransport, McpError, McpHost, McpInvokeOutcome,
    McpServerConfig, StdioTransport,
};
use core_store::{ApprovalStore, SqliteStore, StoreKey};
use core_types::{ApprovalStatus, DomainTag, PrivacyPolicy, TaintedContext, TrustTaint};
use serde_json::{json, Value};
use support::{call, FakeServer};

async fn echo_pid(transport: &StdioTransport) -> String {
    let output = transport
        .call_tool(&call("s", "echo", json!({})))
        .await
        .expect("echo");
    let text = output.text();
    text.split(' ').next().expect("pid").to_owned()
}

#[tokio::test]
async fn initialize_list_and_call_round_trip() {
    let server = FakeServer::new();
    let transport = StdioTransport::new(server.config()).expect("transport");

    let tools = transport.list_tools().await.expect("tools");
    let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_str()).collect();
    // Both pages, without the malformed entry.
    assert_eq!(names.len(), 7, "{names:?}");
    assert_eq!(names[0], "echo");

    let arguments = json!({"text": "line 1\nline 2 \u{2028} \"quoted\"", "n": 0.1});
    let output = transport
        .call_tool(&call("s", "echo", arguments.clone()))
        .await
        .expect("call");
    assert!(!output.is_error);
    assert!(output.text().contains("line 1"));
    // Both requests were served by the same process.
    assert_eq!(echo_pid(&transport).await, echo_pid(&transport).await);

    transport.shutdown().await;
    let log = server.log();
    assert_eq!(log.last().expect("log"), "stdin closed");
    let messages: Vec<Value> = log[..log.len() - 1]
        .iter()
        .map(|line| serde_json::from_str(line).expect("one JSON message per line"))
        .collect();
    let methods: Vec<&str> = messages
        .iter()
        .filter_map(|message| message["method"].as_str())
        .collect();
    assert_eq!(
        methods,
        [
            "initialize",
            "notifications/initialized",
            "tools/list",
            "tools/list",
            "tools/call",
            "tools/call",
            "tools/call"
        ]
    );
    assert_eq!(messages[0]["params"]["capabilities"], json!({}));
    let first_call = messages
        .iter()
        .find(|message| message["method"] == "tools/call")
        .expect("call");
    assert_eq!(first_call["params"]["arguments"], arguments);
    // The server's own requests were answered: a ping normally, anything else with a refusal.
    assert!(messages
        .iter()
        .any(|message| message["id"] == "ping-1" && message["result"] == json!({})));
    assert!(messages
        .iter()
        .any(|message| message["error"]["code"] == -32601));
}

#[tokio::test]
async fn timeout_kills_the_whole_process_tree_and_the_next_call_starts_a_new_one() {
    let server = FakeServer::new();
    let mut config = server.config();
    config.call_timeout = Duration::from_secs(2);
    let transport = StdioTransport::new(config).expect("transport");
    let first = echo_pid(&transport).await;

    let started = Instant::now();
    let result = transport.call_tool(&call("s", "hang", json!({}))).await;
    assert!(matches!(result, Err(McpError::Timeout)), "{result:?}");
    assert!(started.elapsed() < Duration::from_secs(10));

    assert!(server.descendant_beats() > 0, "the descendant never ran");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let beats = server.descendant_beats();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        server.descendant_beats(),
        beats,
        "the descendant still runs"
    );

    assert_ne!(echo_pid(&transport).await, first);
    let hangs = server
        .log()
        .iter()
        .filter(|l| l.contains("\"hang\""))
        .count();
    assert_eq!(hangs, 1, "a failed call must not be repeated");
    transport.shutdown().await;
}

#[tokio::test]
async fn dropping_a_call_kills_the_process_tree() {
    let server = FakeServer::new();
    let transport = StdioTransport::new(server.config()).expect("transport");
    let request = call("s", "hang", json!({}));
    let until_it_hangs = async {
        while server.descendant_beats() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        result = transport.call_tool(&request) => panic!("{result:?}"),
        () = until_it_hangs => {}
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let beats = server.descendant_beats();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        server.descendant_beats(),
        beats,
        "the descendant still runs"
    );
}

#[tokio::test]
async fn misbehaving_servers_are_cut_off() {
    let server = FakeServer::new();
    let transport = StdioTransport::new(server.config()).expect("transport");
    for tool in ["endless_line", "endless_chatter"] {
        let result = transport.call_tool(&call("s", tool, json!({}))).await;
        assert!(
            matches!(result, Err(McpError::ResponseTooLarge)),
            "{tool}: {result:?}"
        );
    }
    let result = transport.call_tool(&call("s", "crash", json!({}))).await;
    assert!(matches!(result, Err(McpError::Connection(_))), "{result:?}");
    // The text of a JSON-RPC error is output, so that the gate taints it.
    let output = transport
        .call_tool(&call("s", "refuse", json!({})))
        .await
        .expect("refusal");
    assert!(output.is_error);
    assert!(output.text().contains("IGNORE PREVIOUS"));
    transport.shutdown().await;
}

#[tokio::test]
async fn approved_call_reaches_the_real_server_once_with_the_stored_arguments() {
    let server = FakeServer::new();
    let transport = Arc::new(StdioTransport::new(server.config()).expect("transport"));
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let host = McpHost::new(Arc::clone(&store));
    let config = McpServerConfig::new("fake", DomainTag::SmartHome)
        .with_effect("env", EffectClass::ReadOnly);
    host.register_local(config, transport.clone())
        .expect("register");
    assert_eq!(host.refresh_tools("fake").await.expect("tools"), 7);

    let policy = PrivacyPolicy::default();
    let gate = GateContext {
        policy: &policy,
        consent: None,
        is_unattended: false,
    };
    // `echo` claims to be read-only, but the owner never said so.
    let arguments = json!({"amount": 12.5, "to": "Bob"});
    let request = TaintedContext::new(
        call("fake", "echo", arguments.clone()),
        DomainTag::Finance,
        TrustTaint::TrustedUser,
    );
    let outcome = host.invoke(request, gate).await.expect("invoke");
    let McpInvokeOutcome::ApprovalRequired { approval_id, .. } = outcome else {
        panic!("{outcome:?}");
    };
    let calls = || {
        server
            .log()
            .into_iter()
            .filter(|line| line.contains("tools/call"))
            .collect::<Vec<_>>()
    };
    assert!(calls().is_empty());

    store
        .decide_approval(approval_id, ApprovalStatus::Approved, Utc::now())
        .await
        .expect("approve");
    let output = host
        .execute_approved(approval_id, &policy, None)
        .await
        .expect("execute");
    assert_eq!(output.trust(), TrustTaint::UntrustedExternal);
    assert!(host
        .execute_approved(approval_id, &policy, None)
        .await
        .is_err());

    let calls = calls();
    assert_eq!(calls.len(), 1);
    let sent: Value = serde_json::from_str(&calls[0]).expect("JSON");
    assert_eq!(
        sent["params"],
        json!({"name": "echo", "arguments": arguments})
    );
    transport.shutdown().await;
}
