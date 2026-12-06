//! Issue #10b: passkeys of the local web app, end to end with a software authenticator (P-256,
//! "none" attestation) standing in for Windows Hello or Touch ID.

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

use base64ct::{Base64UrlUnpadded, Encoding};
use core_api::{AccessPolicy, AppState, DeviceService, PairingConfig};
use core_router::{ModelRouter, RouterConfig};
use core_store::{AuditFilter, AuditStore, SqliteStore, StoreKey};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use reqwest::{header, RequestBuilder, StatusCode};
use serde_cbor_2::Value as Cbor;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";

struct Daemon {
    addr: SocketAddr,
    http: reqwest::Client,
    store: Arc<SqliteStore>,
    _dir: TempDir,
}

impl Daemon {
    async fn start() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let key = StoreKey::from_bytes([5; 32]);
        let store = Arc::new(SqliteStore::open(dir.path().join("test.db"), key).expect("store"));
        let router = ModelRouter::new(
            RouterConfig::default(),
            core_types::PrivacyPolicy::default(),
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        let pairing = PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: None,
        };
        let devices = Arc::new(
            DeviceService::load(Arc::clone(&store), pairing)
                .await
                .expect("devices"),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let state = AppState::new(
            Arc::clone(&store),
            Arc::new(router),
            devices,
            AccessPolicy::new(TOKEN, addr).expect("token"),
        );
        tokio::spawn(async move { axum::serve(listener, core_api::app(state)).await });
        Self {
            addr,
            http: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("client"),
            store,
            _dir: dir,
        }
    }

    fn origin(&self) -> String {
        format!("http://localhost:{}", self.addr.port())
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}/api/v1/{path}", self.addr)
    }

    /// With the bootstrap token, as a script on this machine.
    async fn authorized(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let response = self
            .http
            .post(self.url(path))
            .bearer_auth(TOKEN)
            .json(&body)
            .send()
            .await
            .expect("send");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// As the web app on `http://localhost:<port>`, without the token.
    fn page(&self, request: RequestBuilder) -> RequestBuilder {
        request
            .header(header::HOST, format!("localhost:{}", self.addr.port()))
            .header(header::ORIGIN, self.origin())
            .header("sec-fetch-site", "same-origin")
            .header("x-cp-csrf", "1")
    }

    async fn post_from_page(&self, path: &str, body: Value) -> reqwest::Response {
        self.page(self.http.post(self.url(path)))
            .json(&body)
            .send()
            .await
            .expect("send")
    }
}

/// A platform authenticator in software: one key pair, one credential id, a counter.
struct Authenticator {
    key: SigningKey,
    credential_id: Vec<u8>,
    counter: u32,
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

impl Authenticator {
    fn new(seed: u8) -> Self {
        Self {
            key: SigningKey::from_slice(&[seed; 32]).expect("key"),
            credential_id: vec![seed; 16],
            counter: 0,
        }
    }

    fn client_data(kind: &str, options: &Value, origin: &str) -> Vec<u8> {
        let challenge = options["publicKey"]["challenge"]
            .as_str()
            .expect("challenge");
        serde_json::to_vec(&json!({
            "type": kind,
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false,
        }))
        .expect("client data")
    }

    fn auth_data(&mut self, rp_id: &str, attested: Option<Vec<u8>>) -> Vec<u8> {
        // User present, user verified, and attested credential data on registration.
        let flags = if attested.is_some() { 0x45 } else { 0x05 };
        self.auth_data_with(rp_id, flags, attested)
    }

    fn auth_data_with(&mut self, rp_id: &str, flags: u8, attested: Option<Vec<u8>>) -> Vec<u8> {
        self.counter += 1;
        let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&self.counter.to_be_bytes());
        if let Some(attested) = attested {
            data.extend_from_slice(&attested);
        }
        data
    }

    fn create(&mut self, options: &Value, origin: &str) -> Value {
        let rp_id = options["publicKey"]["rp"]["id"]
            .as_str()
            .expect("rp id")
            .to_owned();
        let point = self.key.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        assert_eq!(point.len(), 65);
        let mut cose = BTreeMap::new();
        cose.insert(Cbor::Integer(1), Cbor::Integer(2)); // kty: EC2
        cose.insert(Cbor::Integer(3), Cbor::Integer(-7)); // alg: ES256
        cose.insert(Cbor::Integer(-1), Cbor::Integer(1)); // crv: P-256
        cose.insert(Cbor::Integer(-2), Cbor::Bytes(point[1..33].to_vec()));
        cose.insert(Cbor::Integer(-3), Cbor::Bytes(point[33..].to_vec()));
        let mut attested = vec![0u8; 16]; // AAGUID
        attested.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        attested.extend_from_slice(&self.credential_id);
        attested.extend_from_slice(&serde_cbor_2::to_vec(&Cbor::Map(cose)).expect("cose"));
        let auth_data = self.auth_data(&rp_id, Some(attested));
        let mut object = BTreeMap::new();
        object.insert(Cbor::Text("fmt".into()), Cbor::Text("none".into()));
        object.insert(Cbor::Text("attStmt".into()), Cbor::Map(BTreeMap::new()));
        object.insert(Cbor::Text("authData".into()), Cbor::Bytes(auth_data));
        let client_data = Self::client_data("webauthn.create", options, origin);
        json!({
            "id": b64(&self.credential_id),
            "rawId": b64(&self.credential_id),
            "type": "public-key",
            "response": {
                "attestationObject": b64(&serde_cbor_2::to_vec(&Cbor::Map(object)).expect("cbor")),
                "clientDataJSON": b64(&client_data),
            },
        })
    }

    fn get(&mut self, options: &Value, origin: &str) -> Value {
        let rp_id = options["publicKey"]["rpId"]
            .as_str()
            .expect("rp id")
            .to_owned();
        self.get_with(options, origin, &rp_id, 0x05)
    }

    /// An assertion with the given relying party id (hashed into the data) and flags, properly
    /// signed: whatever the server refuses, it refuses for that, not for the signature.
    fn get_with(&mut self, options: &Value, origin: &str, rp_id: &str, flags: u8) -> Value {
        let auth_data = self.auth_data_with(rp_id, flags, None);
        let client_data = Self::client_data("webauthn.get", options, origin);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let signature: Signature = self.key.sign(&signed);
        json!({
            "id": b64(&self.credential_id),
            "rawId": b64(&self.credential_id),
            "type": "public-key",
            "response": {
                "authenticatorData": b64(&auth_data),
                "clientDataJSON": b64(&client_data),
                "signature": b64(signature.to_der().as_bytes()),
                "userHandle": null,
            },
        })
    }
}

async fn register(
    daemon: &Daemon,
    authenticator: &mut Authenticator,
    label: &str,
) -> (StatusCode, Value) {
    let (status, started) = daemon
        .authorized("auth/passkey/register/start", json!({ "label": label }))
        .await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let credential = authenticator.create(&started["options"], &daemon.origin());
    daemon
        .authorized(
            "auth/passkey/register/finish",
            json!({ "challenge_id": started["challenge_id"], "credential": credential }),
        )
        .await
}

async fn login_start(daemon: &Daemon) -> Value {
    let started = daemon
        .post_from_page("auth/passkey/login/start", json!({}))
        .await;
    assert_eq!(started.status(), StatusCode::OK);
    started.json().await.expect("JSON")
}

#[tokio::test]
async fn a_registered_passkey_signs_the_web_app_in_once_per_challenge() {
    let daemon = Daemon::start().await;
    // Nothing to sign in with yet.
    let none = daemon
        .post_from_page("auth/passkey/login/start", json!({}))
        .await;
    assert_eq!(none.status(), StatusCode::NOT_FOUND);

    let mut hello = Authenticator::new(1);
    let (status, registered) = register(&daemon, &mut hello, "Windows Hello").await;
    assert_eq!(status, StatusCode::OK, "{registered}");
    assert_eq!(registered["label"], "Windows Hello");
    // The same authenticator again: refused (excluded by the ceremony, or by the unique index).
    let (status, _) = register(&daemon, &mut hello, "again").await;
    assert!(
        [StatusCode::UNAUTHORIZED, StatusCode::CONFLICT].contains(&status),
        "{status}"
    );

    // A registration answered for another origin is refused.
    let (_, started) = daemon
        .authorized("auth/passkey/register/start", json!({}))
        .await;
    let mut other = Authenticator::new(2);
    let wrong_origin = other.create(&started["options"], "http://evil.example");
    let (status, _) = daemon
        .authorized(
            "auth/passkey/register/finish",
            json!({ "challenge_id": started["challenge_id"], "credential": wrong_origin }),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Sign in: a session cookie that opens the API without the token.
    let started = login_start(&daemon).await;
    let assertion = hello.get(&started["options"], &daemon.origin());
    let body = json!({ "challenge_id": started["challenge_id"], "credential": assertion });
    let signed_in = daemon
        .post_from_page("auth/passkey/login/finish", body.clone())
        .await;
    assert_eq!(signed_in.status(), StatusCode::OK);
    let cookie = signed_in
        .headers()
        .get(header::SET_COOKIE)
        .expect("cookie")
        .to_str()
        .expect("text")
        .to_owned();
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    let pair = cookie.split(';').next().expect("name=value").to_owned();
    let devices = daemon
        .page(daemon.http.get(daemon.url("devices")))
        .header(header::COOKIE, &pair)
        .send()
        .await
        .expect("send");
    assert_eq!(devices.status(), StatusCode::OK);

    // The same answer again: its challenge is used up.
    let replay = daemon.post_from_page("auth/passkey/login/finish", body).await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    // An answer to an old challenge under a new one: refused.
    let fresh = login_start(&daemon).await;
    let stale = hello.get(&started["options"], &daemon.origin());
    let refused = daemon
        .post_from_page(
            "auth/passkey/login/finish",
            json!({ "challenge_id": fresh["challenge_id"], "credential": stale }),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    // A key that was never registered: refused.
    let fresh = login_start(&daemon).await;
    let mut stranger = Authenticator::new(3);
    let unknown = stranger.get(&fresh["options"], &daemon.origin());
    let refused = daemon
        .post_from_page(
            "auth/passkey/login/finish",
            json!({ "challenge_id": fresh["challenge_id"], "credential": unknown }),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    // From another site, even with a valid answer: refused before it is looked at.
    let fresh = login_start(&daemon).await;
    let valid = hello.get(&fresh["options"], &daemon.origin());
    let cross = daemon
        .http
        .post(daemon.url("auth/passkey/login/finish"))
        .header(header::ORIGIN, "http://evil.example")
        .header("sec-fetch-site", "cross-site")
        .json(&json!({ "challenge_id": fresh["challenge_id"], "credential": valid }))
        .send()
        .await
        .expect("send");
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);

    // A second sign-in works, with the counter moved on.
    let again = login_start(&daemon).await;
    let assertion = hello.get(&again["options"], &daemon.origin());
    let ok = daemon
        .post_from_page(
            "auth/passkey/login/finish",
            json!({ "challenge_id": again["challenge_id"], "credential": assertion }),
        )
        .await;
    assert_eq!(ok.status(), StatusCode::OK);

    // Deleting it ends passkey sign-in.
    let listed = daemon
        .http
        .get(daemon.url("auth/passkeys"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .expect("send")
        .json::<Value>()
        .await
        .expect("JSON");
    assert_eq!(listed["passkeys"].as_array().expect("list").len(), 1);
    assert!(!listed.to_string().contains("credential"), "{listed}");
    let id = listed["passkeys"][0]["id"].as_str().expect("id");
    let deleted = daemon
        .http
        .delete(daemon.url(&format!("auth/passkey/{id}")))
        .bearer_auth(TOKEN)
        .send()
        .await
        .expect("send");
    assert_eq!(deleted.status(), StatusCode::OK);
    let none = daemon
        .post_from_page("auth/passkey/login/start", json!({}))
        .await;
    assert_eq!(none.status(), StatusCode::NOT_FOUND);

    let events = daemon
        .store
        .query_audit_events(&AuditFilter::default())
        .await
        .expect("audit");
    let outcomes: Vec<_> = events
        .iter()
        .filter(|e| e.event_type == "passkey")
        .map(|e| e.outcome.as_str())
        .collect();
    for outcome in ["registered", "login", "login_refused", "deleted"] {
        assert!(outcomes.contains(&outcome), "{outcome}: {outcomes:?}");
    }
}

#[tokio::test]
async fn challenges_are_bounded_and_need_the_token_to_enroll() {
    let daemon = Daemon::start().await;
    // Enrolling needs the token or a session; the web app's headers alone are not enough.
    let anonymous = daemon
        .post_from_page("auth/passkey/register/start", json!({}))
        .await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    // Unknown fields and over-long labels are refused.
    let (status, _) = daemon
        .authorized(
            "auth/passkey/register/start",
            json!({ "label": "x", "rp_id": "evil" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = daemon
        .authorized(
            "auth/passkey/register/start",
            json!({ "label": "x".repeat(200) }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Many starts: only the newest few stay answerable.
    let mut hello = Authenticator::new(4);
    let mut started = Vec::new();
    for _ in 0..(core_api::MAX_PASSKEY_CHALLENGES + 2) {
        let (status, body) = daemon
            .authorized("auth/passkey/register/start", json!({}))
            .await;
        assert_eq!(status, StatusCode::OK);
        started.push(body);
    }
    let oldest = &started[0];
    let credential = hello.create(&oldest["options"], &daemon.origin());
    let (status, _) = daemon
        .authorized(
            "auth/passkey/register/finish",
            json!({ "challenge_id": oldest["challenge_id"], "credential": credential }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the oldest challenge was evicted"
    );
    let newest = started.last().expect("newest");
    let credential = hello.create(&newest["options"], &daemon.origin());
    let (status, body) = daemon
        .authorized(
            "auth/passkey/register/finish",
            json!({ "challenge_id": newest["challenge_id"], "credential": credential }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Review N1: a properly signed assertion is still refused without user verification, for
/// another origin, or for another relying party id; then a correct one signs in.
#[tokio::test]
async fn sign_in_needs_user_verification_this_origin_and_this_rp_id() {
    let daemon = Daemon::start().await;
    let mut hello = Authenticator::new(6);
    let (status, body) = register(&daemon, &mut hello, "Touch ID").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let origin = daemon.origin();
    let other_port = format!("http://localhost:{}", daemon.addr.port().wrapping_add(1));

    type Forge = fn(&mut Authenticator, &Value, &str, &str) -> Value;
    let cases: [(&str, Forge); 5] = [
        ("user present, not verified (UV = 0)", |a, o, origin, _| {
            a.get_with(o, origin, "localhost", 0x01)
        }),
        ("no flags at all", |a, o, origin, _| a.get_with(o, origin, "localhost", 0x00)),
        ("another site's origin", |a, o, _, _| {
            a.get_with(o, "http://evil.example", "localhost", 0x05)
        }),
        ("another localhost port", |a, o, _, other| a.get_with(o, other, "localhost", 0x05)),
        ("another rp id hash", |a, o, origin, _| {
            a.get_with(o, origin, "evil.example", 0x05)
        }),
    ];
    for (case, forge) in cases {
        let started = login_start(&daemon).await;
        let credential = forge(&mut hello, &started["options"], &origin, &other_port);
        let refused = daemon
            .post_from_page(
                "auth/passkey/login/finish",
                json!({ "challenge_id": started["challenge_id"], "credential": credential }),
            )
            .await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED, "{case}");
        assert!(refused.headers().get(header::SET_COOKIE).is_none(), "{case}");
    }

    let started = login_start(&daemon).await;
    let credential = hello.get(&started["options"], &origin);
    let ok = daemon
        .post_from_page(
            "auth/passkey/login/finish",
            json!({ "challenge_id": started["challenge_id"], "credential": credential }),
        )
        .await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert!(ok.headers().get(header::SET_COOKIE).is_some());
}
