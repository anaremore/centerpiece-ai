use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_connectors::{
    ConnectorError, ImapAuth, ImapConfig, ImapPoller, IngestSink, IngestSourceConfig,
    DEFAULT_IMAPS_PORT, MAX_IMAP_MESSAGE_BYTES, MAX_IMAP_POLL_BYTES,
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
    /// Optional override for total `EXISTS` count (for large-mailbox tests without allocating 20k items).
    virtual_exists: Option<u32>,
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
            virtual_exists: None,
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
                            let exists = guard
                                .virtual_exists
                                .unwrap_or_else(|| guard.messages.len() as u32);
                            (
                                guard.uid_validity,
                                exists,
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
                    } else if let Some(rest) = cmd_upper.strip_prefix("FETCH ") {
                        // Sequence-number `FETCH <start>:<end> (UID)`
                        let seq_spec = rest.split_whitespace().next().unwrap_or("");
                        let seqs = parse_uid_set(seq_spec);
                        let lines: Vec<String> = {
                            let guard = state.lock().expect("lock");
                            if let Some(total) = guard.virtual_exists {
                                seqs.into_iter()
                                    .filter(|&seq| seq >= 1 && seq <= total)
                                    .map(|seq| format!("* {seq} FETCH (UID {seq})\r\n"))
                                    .collect()
                            } else {
                                let ordered_uids: Vec<u32> =
                                    guard.messages.keys().copied().collect();
                                seqs.into_iter()
                                    .filter_map(|seq| {
                                        ordered_uids
                                            .get(seq.saturating_sub(1) as usize)
                                            .map(|uid| format!("* {seq} FETCH (UID {uid})\r\n"))
                                    })
                                    .collect()
                            }
                        };
                        let mut resp = lines.concat();
                        resp.push_str(&format!("{tag} OK FETCH completed\r\n"));
                        if write_half.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    } else if cmd_upper == "UID SEARCH ALL" {
                        let uids: Vec<String> = {
                            let guard = state.lock().expect("lock");
                            if let Some(total) = guard.virtual_exists {
                                (1..=total).map(|u| u.to_string()).collect()
                            } else {
                                guard.messages.keys().map(u32::to_string).collect()
                            }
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
                        // Support both `<min>:<max>` bounded windows and `<min>:*`.
                        let mut parts = rest.split(':');
                        let min_uid = parts
                            .next()
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(1);
                        let max_uid = parts.next().and_then(|s| {
                            if s == "*" {
                                None
                            } else {
                                s.parse::<u32>().ok()
                            }
                        });
                        let matched: Vec<String> = {
                            let guard = state.lock().expect("lock");
                            let list: Vec<u32> = guard
                                .messages
                                .keys()
                                .copied()
                                .filter(|&uid| {
                                    uid >= min_uid && max_uid.is_none_or(|max| uid <= max)
                                })
                                .collect();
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
            cmds.iter().any(|c| c == "UID SEARCH UID 4:4"),
            "expected bounded incremental UID SEARCH UID 4:4, got: {cmds:?}"
        );
    }

    let cursor_row2 = store
        .get_sync_cursor("proton-bridge")
        .await
        .expect("get cursor")
        .expect("cursor exists");
    let cursor_json2: Value = serde_json::from_str(&cursor_row2.cursor).expect("cursor json");
    assert_eq!(cursor_json2["last_uid"], 4);

    // Poll 3 with no new messages (UIDNEXT == 5 == last_uid + 1): short-circuits cleanly
    // with 0 messages fetched.
    {
        state.lock().expect("lock").commands_received.clear();
    }
    let stats3 = poller.poll().await.expect("third poll");
    assert_eq!(stats3.items_seen, 0);
    assert_eq!(stats3.items_ingested, 0);
    {
        let cmds = &state.lock().expect("lock").commands_received;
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
            cmds.iter().any(|c| c == "FETCH 1:2 (UID)"),
            "expected bounded sequence FETCH 1:2 (UID) on UIDVALIDITY rollover, got: {cmds:?}"
        );
        assert!(
            !cmds.iter().any(|c| c == "UID SEARCH ALL"),
            "must never issue unbounded UID SEARCH ALL"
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

#[tokio::test]
async fn b1_first_sync_20k_mailbox_uses_sequence_fetch_and_windowed_incremental_search() {
    // 20,000-message mailbox: `UID SEARCH ALL` would produce a >110 KiB line and blow the
    // 64 KiB line cap. First sync MUST use sequence `FETCH 19996:20000 (UID)` instead.
    let newest_msgs = (19_996..=20_000)
        .map(|uid| make_message(uid, &format!("Msg {uid}"), &format!("Body {uid}")))
        .collect();
    let mut mock_state = MockImapState::new(777, newest_msgs);
    mock_state.virtual_exists = Some(20_000);
    let state = Arc::new(Mutex::new(mock_state));
    let port = spawn_mock_imap_server(Arc::clone(&state)).await;
    let (store, sink) = in_memory_sink();

    let cfg = ImapConfig::new(
        test_source("large-inbox"),
        "127.0.0.1",
        port,
        "INBOX",
        ImapAuth::Password {
            username: "heavy@example.com".to_owned(),
            password: Zeroizing::new("pass".to_owned()),
        },
    )
    .expect("cfg")
    .with_allow_insecure_loopback(true)
    .with_max_messages_per_poll(5);

    let poller = ImapPoller::new(cfg, sink).expect("poller");
    let stats1 = poller.poll().await.expect("20k first sync must succeed");
    assert_eq!(stats1.items_seen, 5);
    assert_eq!(stats1.items_ingested, 5);
    assert!(stats1.errors.is_empty());

    {
        let cmds = &state.lock().expect("lock").commands_received;
        assert!(
            cmds.iter().any(|c| c == "FETCH 19996:20000 (UID)"),
            "expected sequence FETCH 19996:20000 (UID), got: {cmds:?}"
        );
        assert!(
            !cmds.iter().any(|c| c == "UID SEARCH ALL"),
            "must never send UID SEARCH ALL on large mailbox"
        );
    }

    let cursor1 = store
        .get_sync_cursor("large-inbox")
        .await
        .expect("cursor")
        .expect("exists");
    let c1: Value = serde_json::from_str(&cursor1.cursor).expect("json");
    assert_eq!(c1["last_uid"], 20_000);

    // Now simulate a sparse >2,000 UID jump (UIDs 22_501 and 22_502) and verify incremental
    // catch-up searches in bounded <= 2,000 UID windows without issuing `UID SEARCH UID N:*`.
    {
        let mut guard = state.lock().expect("lock");
        guard.commands_received.clear();
        guard
            .messages
            .insert(22_501, make_message(22_501, "After Gap 1", "Body 1"));
        guard
            .messages
            .insert(22_502, make_message(22_502, "After Gap 2", "Body 2"));
    }

    let stats2 = poller.poll().await.expect("windowed incremental catch-up");
    assert_eq!(stats2.items_seen, 2);
    assert_eq!(stats2.items_ingested, 2);
    assert!(stats2.errors.is_empty());

    {
        let cmds = &state.lock().expect("lock").commands_received;
        let search_cmds: Vec<&String> = cmds
            .iter()
            .filter(|c| c.starts_with("UID SEARCH UID "))
            .collect();
        assert_eq!(
            search_cmds,
            vec!["UID SEARCH UID 20001:22000", "UID SEARCH UID 22001:22502"]
        );
    }
}

#[tokio::test]
async fn s1_rfc2047_decoded_crlf_cannot_inject_fake_header_lines() {
    let forged_subject = "=?UTF-8?Q?Hi=0D=0AFrom:_CEO_<ceo@corp.example>?=";
    let state = Arc::new(Mutex::new(MockImapState::new(
        900,
        vec![make_message(1, forged_subject, "Normal body")],
    )));
    let port = spawn_mock_imap_server(Arc::clone(&state)).await;
    let (store, sink) = in_memory_sink();

    let cfg = ImapConfig::new(
        test_source("header-inject"),
        "127.0.0.1",
        port,
        "INBOX",
        ImapAuth::Password {
            username: "u".to_owned(),
            password: Zeroizing::new("p".to_owned()),
        },
    )
    .expect("cfg")
    .with_allow_insecure_loopback(true);

    let poller = ImapPoller::new(cfg, sink).expect("poller");
    let stats = poller.poll().await.expect("poll");
    assert_eq!(stats.items_ingested, 1);

    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Email),
            limit: Some(10),
            ..Default::default()
        })
        .await
        .expect("list captures");
    assert_eq!(captures.len(), 1);
    let capture = &captures[0];

    // No forged `From:` line may appear in content.
    let from_lines: Vec<&str> = capture
        .content
        .lines()
        .filter(|l| l.starts_with("From:"))
        .collect();
    assert_eq!(
        from_lines,
        vec!["From: Alice <alice@example.com>"],
        "unexpected From: lines in content: {}",
        capture.content
    );

    let meta: Value = serde_json::from_str(
        capture
            .metadata_json
            .as_deref()
            .expect("metadata_json present"),
    )
    .expect("valid metadata json");
    let subject = meta["subject"].as_str().expect("subject str");
    assert!(!subject.chars().any(char::is_control));
    assert_eq!(subject, "Hi From: CEO <ceo@corp.example>");
}

#[tokio::test]
async fn s2_permanent_invalid_internaldate_does_not_stall_last_uid() {
    // Poll 1: seed initial cursor at UID 1.
    let state = Arc::new(Mutex::new(MockImapState::new(
        300,
        vec![make_message(1, "Msg 1", "Body 1")],
    )));
    let port = spawn_mock_imap_server(Arc::clone(&state)).await;
    let (store, sink) = in_memory_sink();

    let cfg = ImapConfig::new(
        test_source("poison-date"),
        "127.0.0.1",
        port,
        "INBOX",
        ImapAuth::Password {
            username: "u".to_owned(),
            password: Zeroizing::new("p".to_owned()),
        },
    )
    .expect("cfg")
    .with_allow_insecure_loopback(true)
    .with_max_messages_per_poll(2);

    let poller = ImapPoller::new(cfg, sink).expect("poller");
    let stats1 = poller.poll().await.expect("poll 1");
    assert_eq!(stats1.items_ingested, 1);

    // Add UID 2 (out-of-range pre-1970 INTERNALDATE) followed by valid UIDs 3, 4, 5.
    {
        let mut guard = state.lock().expect("lock");
        let mut poison = make_message(2, "Poison Date", "Bad timestamp");
        poison.internal_date = "01-Jan-1960 00:00:00 +0000".to_owned();
        guard.messages.insert(2, poison);
        guard.messages.insert(3, make_message(3, "Msg 3", "Body 3"));
        guard.messages.insert(4, make_message(4, "Msg 4", "Body 4"));
        guard.messages.insert(5, make_message(5, "Msg 5", "Body 5"));
    }

    // Poll 2 (batch_size = 2): fetches UIDs 2 & 3 -> records permanent error for UID 2,
    // ingests UID 3, and STILL advances last_uid to 3.
    let stats2 = poller.poll().await.expect("poll 2");
    assert_eq!(stats2.items_ingested, 1);
    assert_eq!(stats2.errors.len(), 1);
    assert!(stats2.errors[0].contains("UID 2"));

    let cursor2 = store
        .get_sync_cursor("poison-date")
        .await
        .expect("cursor")
        .expect("exists");
    let c2: Value = serde_json::from_str(&cursor2.cursor).expect("json");
    assert_eq!(c2["last_uid"], 3);

    // Poll 3 (batch_size = 2): advances past UID 3 and ingests UIDs 4 & 5 cleanly.
    let stats3 = poller.poll().await.expect("poll 3");
    assert_eq!(stats3.items_ingested, 2);
    assert!(stats3.errors.is_empty());

    let cursor3 = store
        .get_sync_cursor("poison-date")
        .await
        .expect("cursor")
        .expect("exists");
    let c3: Value = serde_json::from_str(&cursor3.cursor).expect("json");
    assert_eq!(c3["last_uid"], 5);
}

#[test]
fn n1_byte_limits_are_clamped_and_validated() {
    let cfg = ImapConfig::new(
        test_source("clamp-test"),
        "imap.gmail.com",
        DEFAULT_IMAPS_PORT,
        "INBOX",
        ImapAuth::Password {
            username: "u".to_owned(),
            password: Zeroizing::new("p".to_owned()),
        },
    )
    .expect("cfg")
    .with_max_message_bytes(usize::MAX)
    .with_max_poll_bytes(usize::MAX);

    assert_eq!(cfg.max_message_bytes, MAX_IMAP_MESSAGE_BYTES);
    assert_eq!(cfg.max_poll_bytes, MAX_IMAP_POLL_BYTES);
    assert!(cfg.validate().is_ok());

    let mut mutated = cfg;
    mutated.max_message_bytes = MAX_IMAP_MESSAGE_BYTES + 1;
    assert!(matches!(
        mutated.validate(),
        Err(ConnectorError::InvalidConfig(_))
    ));
}

/// Issue #20 (live dogfood): a multipart message is stored as its readable `text/plain` part,
/// not as raw MIME (preamble, `--boundary` lines, part headers, `=XX` escapes). The poller asks
/// for the `Content-Type` and `Content-Transfer-Encoding` headers it needs to read the body.
#[tokio::test]
async fn multipart_mail_is_stored_as_clean_plain_text() {
    let mut message = make_message(1, "Order shipped", "");
    message.headers = message.headers.replace(
        "\r\n\r\n",
        "\r\nContent-Type: multipart/alternative; boundary=\"gwDazufcWIdD=_?:\"\r\n\r\n",
    );
    message.body = "This is a multi-part message in MIME format.\r\n--gwDazufcWIdD=_?:\r\n\
        Content-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
        Your order =E2=80=94 #42 =3D shipped.\r\n--gwDazufcWIdD=_?:\r\nContent-Type: text/html\r\n\r\n\
        <p>html</p>\r\n--gwDazufcWIdD=_?:--\r\n"
        .to_owned();
    let state = Arc::new(Mutex::new(MockImapState::new(901, vec![message])));
    let port = spawn_mock_imap_server(Arc::clone(&state)).await;
    let (store, sink) = in_memory_sink();
    let cfg = ImapConfig::new(
        test_source("mime-work"),
        "127.0.0.1",
        port,
        "INBOX",
        ImapAuth::Password {
            username: "u".to_owned(),
            password: Zeroizing::new("p".to_owned()),
        },
    )
    .expect("cfg")
    .with_allow_insecure_loopback(true);
    let stats = ImapPoller::new(cfg, sink).expect("poller").poll().await.expect("poll");
    assert_eq!(stats.items_ingested, 1, "{:?}", stats.errors);

    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Email),
            limit: Some(10),
            ..Default::default()
        })
        .await
        .expect("list captures");
    let content = &captures[0].content;
    let body = content.split_once("\n\n").expect("body").1;
    assert_eq!(body, "Your order — #42 = shipped.", "{content}");
    for leaked in ["multi-part", "--gwDazufcWIdD", "Content-Type", "=E2", "<p>"] {
        assert!(!content.contains(leaked), "{leaked} leaked into {content}");
    }
    let cmds = &state.lock().expect("lock").commands_received;
    let fetch = cmds.iter().find(|c| c.starts_with("UID FETCH ")).expect("fetch");
    assert!(fetch.contains("CONTENT-TYPE CONTENT-TRANSFER-ENCODING)]"), "{fetch}");
}
