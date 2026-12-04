use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_connectors::{
    ConnectorError, ImapAuth, ImapConfig, ImapPoller, IngestSink, IngestSourceConfig,
    DEFAULT_IMAPS_PORT,
};
use core_store::{
    RawCaptureFilter, RawCaptureStore, SqliteStore, StoreKey, SyncCursorStore,
};
use core_types::{DomainTag, TrustTaint};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

#[derive(Clone)]
struct MockMessage {
    uid: u32,
    internal_date: String,
    headers: String,
    body: String,
}

#[derive(Clone)]
struct MockImapState {
    uid_validity: u32,
    messages: BTreeMap<u32, MockMessage>,
    commands_received: Vec<String>,
    expected_auth_prefix: String,
    fail_auth_with_challenge: bool,
    oversized_line_on_examine: Option<usize>,
    oversized_literal_len: Option<usize>,
}

impl MockImapState {
    fn new(uid_validity: u32, messages: Vec<MockMessage>) -> Self {
        let map = messages.into_iter().map(|m| (m.uid, m)).collect();
        Self {
            uid_validity,
            messages: map,
            commands_received: Vec::new(),
            expected_auth_prefix: "LOGIN".to_owned(),
            fail_auth_with_challenge: false,
            oversized_line_on_examine: None,
            oversized_literal_len: None,
        }
    }
}

async fn spawn_mock_imap_server(state: Arc<Mutex<MockImapState>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock IMAP listener");
    let port = listener.local_addr().expect("local_addr").port();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);

                if write_half
                    .write_all(b"* OK Mock IMAP4rev1 Service Ready\r\n")
                    .await
                    .is_err()
                {
                    return;
                }

                let mut line = String::new();
                loop {
                    line.clear();
                    let n = match reader.read_line(&mut line).await {
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_owned();
                    let mut parts = trimmed.splitn(2, ' ');
                    let Some(tag) = parts.next() else {
                        break;
                    };
                    let cmd = parts.next().unwrap_or("").to_owned();

                    {
                        let mut guard = state.lock().expect("lock state");
                        guard.commands_received.push(cmd.clone());
                    }

                    let cmd_upper = cmd.to_ascii_uppercase();

                    if cmd_upper.starts_with("LOGIN ") {
                        let expected = state.lock().expect("lock").expected_auth_prefix.clone();
                        let reply = if expected == "LOGIN" {
                            format!("{tag} OK LOGIN completed\r\n")
                        } else {
                            format!("{tag} NO unexpected auth\r\n")
                        };
                        if write_half.write_all(reply.as_bytes()).await.is_err() {
                            break;
                        }
                    } else if cmd_upper.starts_with("AUTHENTICATE XOAUTH2 ") {
                        let fail_challenge = state.lock().expect("lock").fail_auth_with_challenge;
                        if fail_challenge {
                            if write_half
                                .write_all(b"+ eyJzdGF0dXMiOiI0MDEifQ==\r\n")
                                .await
                                .is_err()
                            {
                                break;
                            }
                            let mut ack = String::new();
                            let _ = reader.read_line(&mut ack).await;
                            let reply = format!("{tag} NO AUTHENTICATE failed\r\n");
                            if write_half.write_all(reply.as_bytes()).await.is_err() {
                                break;
                            }
                        } else {
                            let reply = format!("{tag} OK AUTHENTICATE completed\r\n");
                            if write_half.write_all(reply.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    } else if cmd_upper.starts_with("EXAMINE ") {
                        let (uid_validity, exists, uid_next, oversized_line) = {
                            let guard = state.lock().expect("lock");
                            let max_uid = guard.messages.keys().next_back().copied().unwrap_or(0);
                            (
                                guard.uid_validity,
                                guard.messages.len(),
                                max_uid + 1,
                                guard.oversized_line_on_examine,
                            )
                        };
                        if let Some(len) = oversized_line {
                            let huge = format!("* OK {}\r\n", "X".repeat(len));
                            let _ = write_half.write_all(huge.as_bytes()).await;
                            break;
                        }
                        let resp = format!(
                            "* {exists} EXISTS\r\n* OK [UIDVALIDITY {uid_validity}] UIDs valid\r\n* OK [UIDNEXT {uid_next}] Predicted next UID\r\n{tag} OK [READ-ONLY] EXAMINE completed\r\n"
                        );
                        if write_half.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    } else if cmd_upper == "UID SEARCH ALL" {
                        let uids: Vec<String> = {
                            let guard = state.lock().expect("lock");
                            guard.messages.keys().map(u32::to_string).collect()
                        };
                        let resp = if uids.is_empty() {
                            format!("* SEARCH\r\n{tag} OK UID SEARCH completed\r\n")
                        } else {
                            format!("* SEARCH {}\r\n{tag} OK UID SEARCH completed\r\n", uids.join(" "))
                        };
                        if write_half.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    } else if let Some(rest) = cmd_upper.strip_prefix("UID SEARCH UID ") {
                        // Parse `<min>:*` and emulate RFC 3501 quirk (returns highest UID even if < min).
                        let min_uid = rest
                            .split(':')
                            .next()
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(1);
                        let matched: Vec<String> = {
                            let guard = state.lock().expect("lock");
                            let mut list: Vec<u32> = guard
                                .messages
                                .keys()
                                .copied()
                                .filter(|&uid| uid >= min_uid)
                                .collect();
                            if list.is_empty() {
                                if let Some(&highest) = guard.messages.keys().next_back() {
                                    list.push(highest);
                                }
                            }
                            list.into_iter().map(|u| u.to_string()).collect()
                        };
                        let resp = if matched.is_empty() {
                            format!("* SEARCH\r\n{tag} OK UID SEARCH completed\r\n")
                        } else {
                            format!(
                                "* SEARCH {}\r\n{tag} OK UID SEARCH completed\r\n",
                                matched.join(" ")
                            )
                        };
                        if write_half.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    } else if let Some(rest) = cmd_upper.strip_prefix("UID FETCH ") {
                        let uid_spec = rest.split_whitespace().next().unwrap_or("");
                        let requested = parse_uid_set(uid_spec);
                        let (msgs, oversized_lit) = {
                            let guard = state.lock().expect("lock");
                            let list: Vec<(usize, MockMessage)> = requested
                                .into_iter()
                                .enumerate()
                                .filter_map(|(i, uid)| {
                                    guard.messages.get(&uid).cloned().map(|m| (i + 1, m))
                                })
                                .collect();
                            (list, guard.oversized_literal_len)
                        };

                        if let Some(huge_len) = oversized_lit {
                            let resp = format!(
                                "* 1 FETCH (UID 1 INTERNALDATE \"04-Dec-2026 10:00:00 +0000\" BODY[TEXT]<0> {{{huge_len}}}\r\n"
                            );
                            let _ = write_half.write_all(resp.as_bytes()).await;
                            break;
                        }

                        let mut out = Vec::new();
                        for (seq, msg) in msgs {
                            let hdr_bytes = msg.headers.as_bytes();
                            let body_bytes = msg.body.as_bytes();
                            out.extend_from_slice(
                                format!(
                                    "* {seq} FETCH (UID {} INTERNALDATE \"{}\" BODY[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)] {{{}}}\r\n",
                                    msg.uid,
                                    msg.internal_date,
                                    hdr_bytes.len()
                                )
                                .as_bytes(),
                            );
                            out.extend_from_slice(hdr_bytes);
                            out.extend_from_slice(
                                format!(" BODY[TEXT]<0> {{{}}}\r\n", body_bytes.len()).as_bytes(),
                            );
                            out.extend_from_slice(body_bytes);
                            out.extend_from_slice(b")\r\n");
                        }
                        out.extend_from_slice(format!("{tag} OK UID FETCH completed\r\n").as_bytes());
                        if write_half.write_all(&out).await.is_err() {
                            break;
                        }
                    } else if cmd_upper == "LOGOUT" {
                        let resp = format!("* BYE Logging out\r\n{tag} OK LOGOUT completed\r\n");
                        let _ = write_half.write_all(resp.as_bytes()).await;
                        break;
                    } else {
                        let resp = format!("{tag} BAD Unknown command\r\n");
                        if write_half.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });

    port
}

fn parse_uid_set(spec: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        if let Some((start_s, end_s)) = part.split_once(':') {
            if let (Ok(start), Ok(end)) = (start_s.parse::<u32>(), end_s.parse::<u32>()) {
                for uid in start..=end {
                    out.push(uid);
                }
            }
        } else if let Ok(uid) = part.parse::<u32>() {
            out.push(uid);
        }
    }
    out
}

fn make_message(uid: u32, subject: &str, body: &str) -> MockMessage {
    MockMessage {
        uid,
        internal_date: format!("0{}-Dec-2026 10:00:00 +0000", (uid % 9) + 1),
        headers: format!(
            "From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: {subject}\r\nDate: Fri, 04 Dec 2026 10:00:00 +0000\r\nMessage-Id: <msg-{uid}@example.com>\r\n\r\n"
        ),
        body: body.to_owned(),
    }
}

fn test_source(slug: &str) -> IngestSourceConfig {
    IngestSourceConfig {
        slug: slug.to_owned(),
        display_name: "Personal IMAP".to_owned(),
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    }
}

fn in_memory_sink() -> (Arc<SqliteStore>, Arc<IngestSink<SqliteStore>>) {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    (store, sink)
}

#[tokio::test]
async fn imap_initial_and_incremental_uid_sync_uses_examine_and_body_peek() {
    let state = Arc::new(Mutex::new(MockImapState::new(
        1001,
        vec![
            make_message(1, "=?UTF-8?B?V2VsY29tZSDwn5GL?=", "First email body"),
            make_message(2, "Invoice #42", "Second email body"),
            make_message(3, "Project Update", "Third email body"),
        ],
    )));
    let port = spawn_mock_imap_server(Arc::clone(&state)).await;
    let (store, sink) = in_memory_sink();

    let cfg = ImapConfig::new(
        test_source("proton-bridge"),
        "127.0.0.1",
        port,
        "INBOX",
        ImapAuth::Password {
            username: "bob@proton.me".to_owned(),
            password: Zeroizing::new("bridge-secret-pass".to_owned()),
        },
    )
    .expect("valid config")
    .with_allow_insecure_loopback(true);

    let poller = ImapPoller::new(cfg, sink).expect("poller");

    // Poll 1: initial sync fetches all 3 messages via EXAMINE + BODY.PEEK.
    let stats1 = poller.poll().await.expect("first poll");
    assert_eq!(stats1.items_seen, 3);
    assert_eq!(stats1.items_ingested, 3);
    assert_eq!(stats1.items_skipped_duplicate, 0);
    assert!(stats1.errors.is_empty(), "errors: {:?}", stats1.errors);

    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Email),
            limit: Some(20),
            ..Default::default()
        })
        .await
        .expect("query captures");
    assert_eq!(captures.len(), 3);
    assert!(captures
        .iter()
        .all(|c| c.domain == DomainTag::Email && c.trust == TrustTaint::UntrustedExternal));
    assert!(
        captures.iter().any(|c| c.content.contains("Welcome 👋")),
        "expected RFC 2047 UTF-8 Base64 subject to be decoded"
    );

    // Verify cursor persisted UIDVALIDITY=1001 and last_uid=3.
    let cursor_row = store
        .get_sync_cursor("proton-bridge")
        .await
        .expect("get cursor")
        .expect("cursor exists");
    let cursor_json: Value = serde_json::from_str(&cursor_row.cursor).expect("cursor json");
    assert_eq!(cursor_json["kind"], "imap");
    assert_eq!(cursor_json["mailbox"], "INBOX");
    assert_eq!(cursor_json["uid_validity"], 1001);
    assert_eq!(cursor_json["last_uid"], 3);

    // Verify wire hygiene: EXAMINE used (never SELECT), BODY.PEEK used (never non-peek BODY[).
    {
        let cmds = &state.lock().expect("lock").commands_received;
        assert!(cmds.iter().any(|c| c.starts_with("EXAMINE \"INBOX\"")));
        assert!(!cmds
            .iter()
            .any(|c| c.to_ascii_uppercase().starts_with("SELECT ")));
        let fetch_cmd = cmds
            .iter()
            .find(|c| c.starts_with("UID FETCH "))
            .expect("UID FETCH issued");
        assert!(fetch_cmd.contains("BODY.PEEK[HEADER.FIELDS"));
        assert!(fetch_cmd.contains("BODY.PEEK[TEXT]<0.8192>"));
        assert!(!fetch_cmd.contains(" BODY["));
    }

    // Add message UID 4 and run Poll 2 (incremental).
    {
        let mut guard = state.lock().expect("lock");
        guard.commands_received.clear();
        guard
            .messages
            .insert(4, make_message(4, "Fourth Email", "Incremental body"));
    }

    let stats2 = poller.poll().await.expect("second poll");
    assert_eq!(stats2.items_seen, 1);
    assert_eq!(stats2.items_ingested, 1);
    assert_eq!(stats2.items_skipped_duplicate, 0);
    assert!(stats2.errors.is_empty());

    {
        let cmds = &state.lock().expect("lock").commands_received;
        assert!(
            cmds.iter().any(|c| c == "UID SEARCH UID 4:*"),
            "expected incremental UID SEARCH UID 4:*, got: {cmds:?}"
        );
    }

    let cursor_row2 = store
        .get_sync_cursor("proton-bridge")
        .await
        .expect("get cursor")
        .expect("cursor exists");
    let cursor_json2: Value = serde_json::from_str(&cursor_row2.cursor).expect("cursor json");
    assert_eq!(cursor_json2["last_uid"], 4);

    // Poll 3 with no new messages: mock returns `* SEARCH 4` (RFC 3501 quirk) for `UID 5:*`,
    // poller must filter `uid > 4` and ingest 0 items without issuing UID FETCH.
    {
        state.lock().expect("lock").commands_received.clear();
    }
    let stats3 = poller.poll().await.expect("third poll");
    assert_eq!(stats3.items_seen, 0);
    assert_eq!(stats3.items_ingested, 0);
    {
        let cmds = &state.lock().expect("lock").commands_received;
        assert!(cmds.iter().any(|c| c == "UID SEARCH UID 5:*"));
        assert!(!cmds.iter().any(|c| c.starts_with("UID FETCH ")));
    }
}

#[tokio::test]
async fn imap_uidvalidity_rollover_resets_cursor_and_ingests_new_messages() {
    let state = Arc::new(Mutex::new(MockImapState::new(
        100,
        vec![
            make_message(1, "Old 1", "Body 1"),
            make_message(2, "Old 2", "Body 2"),
            make_message(3, "Old 3", "Body 3"),
        ],
    )));
    let port = spawn_mock_imap_server(Arc::clone(&state)).await;
    let (store, sink) = in_memory_sink();

    let cfg = ImapConfig::new(
        test_source("imap-rollover"),
        "127.0.0.1",
        port,
        "INBOX",
        ImapAuth::Password {
            username: "user@example.com".to_owned(),
            password: Zeroizing::new("pass123".to_owned()),
        },
    )
    .expect("cfg")
    .with_allow_insecure_loopback(true);

    let poller = ImapPoller::new(cfg, sink).expect("poller");
    let stats1 = poller.poll().await.expect("poll 1");
    assert_eq!(stats1.items_ingested, 3);

    // Roll over UIDVALIDITY from 100 -> 200 with lower UIDs (1 and 2).
    {
        let mut guard = state.lock().expect("lock");
        guard.uid_validity = 200;
        guard.messages.clear();
        guard
            .messages
            .insert(1, make_message(1, "Post-Rollover 1", "New body 1"));
        guard
            .messages
            .insert(2, make_message(2, "Post-Rollover 2", "New body 2"));
        guard.commands_received.clear();
    }

    let stats2 = poller.poll().await.expect("poll 2 after rollover");
    assert_eq!(stats2.items_seen, 2);
    assert_eq!(stats2.items_ingested, 2);
    assert_eq!(stats2.items_skipped_duplicate, 0);
    assert!(stats2.errors.is_empty());

    {
        let cmds = &state.lock().expect("lock").commands_received;
        assert!(
            cmds.iter().any(|c| c == "UID SEARCH ALL"),
            "expected full UID SEARCH ALL on UIDVALIDITY rollover, got: {cmds:?}"
        );
    }

    let cursor_row = store
        .get_sync_cursor("imap-rollover")
        .await
        .expect("get cursor")
        .expect("cursor exists");
    let cursor_json: Value = serde_json::from_str(&cursor_row.cursor).expect("cursor json");
    assert_eq!(cursor_json["uid_validity"], 200);
    assert_eq!(cursor_json["last_uid"], 2);

    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Email),
            limit: Some(20),
            ..Default::default()
        })
        .await
        .expect("query captures");
    assert_eq!(captures.len(), 5);
}

#[tokio::test]
async fn imap_security_guards_reject_insecure_non_loopback_injection_and_oversized_payloads() {
    let (_store, sink) = in_memory_sink();

    // 1. Non-loopback host with allow_insecure_loopback: true MUST be refused.
    for bad_host in ["imap.gmail.com", "127.0.0.2", "localhost.evil.com", "10.0.0.5"] {
        let cfg = ImapConfig::new(
            test_source("sec-test"),
            bad_host,
            DEFAULT_IMAPS_PORT,
            "INBOX",
            ImapAuth::Password {
                username: "alice@example.com".to_owned(),
                password: Zeroizing::new("secret".to_owned()),
            },
        )
        .expect("base TLS config ok")
        .with_allow_insecure_loopback(true);

        let err = ImapPoller::new(cfg, Arc::clone(&sink)).expect_err("must reject non-loopback");
        assert!(
            matches!(err, ConnectorError::InvalidConfig(_)),
            "expected InvalidConfig for {bad_host}, got {err:?}"
        );
    }

    // 2. CR/LF/NUL in host, username, mailbox, password, and XOAuth2 token MUST be rejected.
    assert!(ImapConfig::new(
        test_source("inj"),
        "imap.gmail.com\r\n",
        DEFAULT_IMAPS_PORT,
        "INBOX",
        ImapAuth::Password {
            username: "u".to_owned(),
            password: Zeroizing::new("p".to_owned()),
        },
    )
    .is_err());

    assert!(ImapConfig::new(
        test_source("inj"),
        "imap.gmail.com",
        DEFAULT_IMAPS_PORT,
        "INBOX\r\nA999 DELETE INBOX",
        ImapAuth::Password {
            username: "u".to_owned(),
            password: Zeroizing::new("p".to_owned()),
        },
    )
    .is_err());

    assert!(ImapConfig::new(
        test_source("inj"),
        "imap.gmail.com",
        DEFAULT_IMAPS_PORT,
        "INBOX",
        ImapAuth::Password {
            username: "alice\nbob".to_owned(),
            password: Zeroizing::new("p".to_owned()),
        },
    )
    .is_err());

    assert!(ImapConfig::new(
        test_source("inj"),
        "imap.gmail.com",
        DEFAULT_IMAPS_PORT,
        "INBOX",
        ImapAuth::Password {
            username: "alice".to_owned(),
            password: Zeroizing::new("pass\0word".to_owned()),
        },
    )
    .is_err());

    assert!(ImapConfig::new(
        test_source("inj"),
        "imap.gmail.com",
        DEFAULT_IMAPS_PORT,
        "INBOX",
        ImapAuth::XOAuth2 {
            username: "alice".to_owned(),
            access_token: Zeroizing::new("tok\r\nINJECT".to_owned()),
        },
    )
    .is_err());

    // 3. Debug redacts secrets on ImapConfig and ImapPoller.
    let secret = "super-secret-imap-credential-xyz";
    let cfg_dbg = ImapConfig::new(
        test_source("redact-test"),
        "imap.fastmail.com",
        DEFAULT_IMAPS_PORT,
        "INBOX",
        ImapAuth::Password {
            username: "alice@fastmail.com".to_owned(),
            password: Zeroizing::new(secret.to_owned()),
        },
    )
    .expect("valid cfg");
    let poller_dbg = ImapPoller::new(cfg_dbg, Arc::clone(&sink)).expect("poller");
    let rendered = format!("{poller_dbg:?}");
    assert!(!rendered.contains(secret));
    assert!(rendered.contains("[REDACTED]"));

    // 4. Plaintext server on loopback is rejected when allow_insecure_loopback is false (TLS enforced).
    let plain_state = Arc::new(Mutex::new(MockImapState::new(1, vec![])));
    let plain_port = spawn_mock_imap_server(plain_state).await;
    let tls_cfg = ImapConfig::new(
        test_source("tls-enforced"),
        "127.0.0.1",
        plain_port,
        "INBOX",
        ImapAuth::Password {
            username: "u".to_owned(),
            password: Zeroizing::new("p".to_owned()),
        },
    )
    .expect("cfg")
    .with_timeout(Duration::from_secs(3));
    let tls_poller = ImapPoller::new(tls_cfg, Arc::clone(&sink)).expect("poller");
    let tls_err = tls_poller
        .poll()
        .await
        .expect_err("TLS handshake against plaintext server must fail");
    assert!(matches!(tls_err, ConnectorError::Imap(_)));

    // 5. Oversized protocol line is bounded cleanly with PayloadTooLarge.
    let mut line_state = MockImapState::new(1, vec![]);
    line_state.oversized_line_on_examine = Some(80 * 1024);
    let line_port = spawn_mock_imap_server(Arc::new(Mutex::new(line_state))).await;
    let line_cfg = ImapConfig::new(
        test_source("oversized-line"),
        "127.0.0.1",
        line_port,
        "INBOX",
        ImapAuth::Password {
            username: "u".to_owned(),
            password: Zeroizing::new("p".to_owned()),
        },
    )
    .expect("cfg")
    .with_allow_insecure_loopback(true);
    let line_poller = ImapPoller::new(line_cfg, Arc::clone(&sink)).expect("poller");
    let line_err = line_poller
        .poll()
        .await
        .expect_err("oversized line must fail");
    assert!(matches!(line_err, ConnectorError::PayloadTooLarge { .. }));

    // 6. Oversized message literal (> max_message_bytes) is rejected before allocating.
    let mut lit_state = MockImapState::new(1, vec![make_message(1, "Huge", "body")]);
    lit_state.oversized_literal_len = Some(2 * 1024 * 1024);
    let lit_port = spawn_mock_imap_server(Arc::new(Mutex::new(lit_state))).await;
    let lit_cfg = ImapConfig::new(
        test_source("oversized-lit"),
        "127.0.0.1",
        lit_port,
        "INBOX",
        ImapAuth::Password {
            username: "u".to_owned(),
            password: Zeroizing::new("p".to_owned()),
        },
    )
    .expect("cfg")
    .with_allow_insecure_loopback(true);
    let lit_poller = ImapPoller::new(lit_cfg, Arc::clone(&sink)).expect("poller");
    let lit_err = lit_poller
        .poll()
        .await
        .expect_err("oversized literal must fail");
    assert!(matches!(lit_err, ConnectorError::PayloadTooLarge { .. }));
}

#[tokio::test]
async fn imap_xoauth2_succeeds_and_handles_auth_challenge_failure() {
    let state = Arc::new(Mutex::new(MockImapState::new(
        500,
        vec![make_message(10, "OAuth Mail", "Hello via XOAUTH2")],
    )));
    state.lock().expect("lock").expected_auth_prefix = "AUTHENTICATE".to_owned();
    let port = spawn_mock_imap_server(Arc::clone(&state)).await;
    let (_store, sink) = in_memory_sink();

    let cfg = ImapConfig::new(
        test_source("gmail-oauth"),
        "127.0.0.1",
        port,
        "INBOX",
        ImapAuth::XOAuth2 {
            username: "alice@gmail.com".to_owned(),
            access_token: Zeroizing::new("ya29.test-token".to_owned()),
        },
    )
    .expect("cfg")
    .with_allow_insecure_loopback(true);

    let poller = ImapPoller::new(cfg.clone(), Arc::clone(&sink)).expect("poller");
    let stats = poller.poll().await.expect("xoauth2 poll");
    assert_eq!(stats.items_ingested, 1);

    // Trigger XOAUTH2 `+ <challenge>` error flow -> ConnectorError::Unauthorized.
    state.lock().expect("lock").fail_auth_with_challenge = true;
    let err = poller
        .poll()
        .await
        .expect_err("failed xoauth2 must return Unauthorized");
    assert!(matches!(err, ConnectorError::Unauthorized));
}
