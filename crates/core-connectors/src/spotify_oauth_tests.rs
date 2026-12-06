//! Tests of [`super`]: PKCE, pinned endpoints, single-use state, singleflight refresh with
//! rotation, redaction and status mapping. Nothing here reaches Spotify.

use std::sync::atomic::{AtomicUsize, Ordering};

use core_store::{InsightFilter, SqliteStore, StoreKey};

use super::*;

const CLIENT_ID: &str = "0123456789abcdef0123456789abcdef";
const ACCESS: &str = "BQ-access-do-not-leak";
const REFRESH: &str = "AQ-refresh-do-not-leak";

fn client() -> SpotifyClient {
    SpotifyClient::new(CLIENT_ID).expect("client")
}

fn redirect() -> String {
    format!("http://127.0.0.1:8420{SPOTIFY_CALLBACK_PATH}")
}

fn all_scopes() -> BTreeSet<SpotifyScope> {
    SpotifyScope::ALL.into_iter().collect()
}

fn start_state(pending: &SpotifyPendingAuthorizations, now: DateTime<Utc>) -> String {
    let start = pending
        .begin(client(), "spotify", &all_scopes(), &redirect(), now)
        .expect("start");
    Url::parse(&start.authorize_url)
        .expect("url")
        .query_pairs()
        .find(|(k, _)| k == "state")
        .expect("state")
        .1
        .into_owned()
}

#[test]
fn client_id_must_be_a_spotify_client_id_and_is_never_echoed() {
    assert_eq!(client().client_id, CLIENT_ID);
    assert_eq!(
        SpotifyClient::new(&format!(" {} ", CLIENT_ID.to_uppercase()))
            .expect("upper")
            .client_id,
        CLIENT_ID
    );
    for bad in [
        "",
        "0123456789abcdef",
        "0123456789abcdef0123456789abcdeg",
        "0123456789abcdef0123456789abcdef0",
        "<script>alert(1)</script>xxxxxxxxxxxxxx",
        "SECRET-VALUE-0123456789abcdef012",
    ] {
        let err = SpotifyClient::new(bad).expect_err(bad);
        if !bad.is_empty() {
            assert!(!err.to_string().contains(bad), "{err}");
        }
    }
}

#[test]
fn vault_keys_round_trip() {
    assert_eq!(spotify_client_key("home"), "connector:spotify:home:client");
    assert_eq!(spotify_tokens_key("home"), "connector:spotify:home:tokens");
    assert_eq!(
        spotify_of_vault_key("connector:spotify:home:tokens"),
        Some(("home", SpotifyVaultPart::Tokens))
    );
    assert_eq!(
        spotify_of_vault_key("connector:spotify:home:client"),
        Some(("home", SpotifyVaultPart::Client))
    );
    assert_eq!(spotify_of_vault_key("connector:spotify:Bad:client"), None);
    assert_eq!(spotify_of_vault_key("connector:spotify:oauth:client"), None);
    assert_eq!(spotify_of_vault_key("connector:google_oauth:home:client"), None);
    assert!(!valid_spotify_slug("status"));
    assert!(valid_spotify_slug("spotify"));
}

/// Nothing is sent anywhere but `https://accounts.spotify.com` / `https://api.spotify.com`.
#[test]
fn only_the_pinned_spotify_hosts_are_accepted() {
    let ok = |host, raw: &str| require_spotify_url(host, &Url::parse(raw).expect("url")).is_ok();
    assert!(ok(SpotifyHost::Accounts, SPOTIFY_TOKEN_URL));
    assert!(ok(SpotifyHost::Accounts, SPOTIFY_AUTH_URL));
    assert!(ok(SpotifyHost::Api, "https://api.spotify.com/v1/me/player"));
    for (host, raw) in [
        (SpotifyHost::Accounts, "https://evil.example/api/token"),
        (SpotifyHost::Accounts, "http://accounts.spotify.com/api/token"),
        (SpotifyHost::Accounts, "https://accounts.spotify.com.evil.example/api/token"),
        (SpotifyHost::Accounts, "https://accounts.spotify.com:8443/api/token"),
        (SpotifyHost::Accounts, "https://user:pw@accounts.spotify.com/api/token"),
        (SpotifyHost::Accounts, "https://api.spotify.com/api/token"),
        (SpotifyHost::Accounts, "https://127.0.0.1/api/token"),
        (SpotifyHost::Api, "https://accounts.spotify.com/v1/me"),
        (SpotifyHost::Api, "https://api.spotify.com.evil.example/v1/me"),
        (SpotifyHost::Api, "https://api.spotify.com/v1/me#frag"),
    ] {
        assert!(!ok(host, raw), "{raw}");
    }
    assert!(spotify_api_url("/v1/me/player/pause").is_ok());
    for bad in [
        "@evil.example/v1/me",
        "/v2/me",
        "//evil.example/v1/me",
        "/v1/../oauth",
        "/v1/me#x",
        "/v1\\me",
        ".evil.example/v1/me",
    ] {
        assert!(spotify_api_url(bad).is_err(), "{bad}");
    }
}

/// The production API transport refuses a foreign URL before connecting, and says nothing of the
/// token it was handed.
#[tokio::test]
async fn the_https_api_transport_refuses_foreign_urls_before_connecting() {
    let transport = HttpsSpotifyApiTransport::default();
    for raw in [
        "https://evil.example/v1/me",
        "http://api.spotify.com/v1/me",
        "https://accounts.spotify.com/v1/me",
    ] {
        let err = transport
            .send(reqwest::Method::GET, &Url::parse(raw).expect("url"), ACCESS, None)
            .await
            .expect_err(raw);
        assert!(matches!(err, ConnectorError::InvalidConfig(_)), "{raw}: {err}");
        assert!(!format!("{err:?}").contains(ACCESS));
    }
}

/// Issue #37: Spotify answers a `PUT`/`POST` without a length with `411 Length Required`, so every
/// bodyless write (pause, resume, next, previous, volume, shuffle, repeat) carries
/// `Content-Length: 0`. Reads carry none, and a JSON body keeps its own length.
#[test]
fn bodyless_writes_carry_content_length_zero() {
    let client = reqwest::Client::new();
    let url = Url::parse("https://api.spotify.com/v1/me/player/pause").expect("url");
    for method in [reqwest::Method::PUT, reqwest::Method::POST] {
        let request = api_request_builder(&client, method.clone(), &url, ACCESS, None)
            .expect("builder")
            .build()
            .expect("request");
        assert_eq!(
            request.headers().get(CONTENT_LENGTH).map(|v| v.to_str().expect("ascii")),
            Some("0"),
            "{method} without a body must say Content-Length: 0"
        );
        assert_eq!(request.body().and_then(reqwest::Body::as_bytes), Some(&b""[..]), "{method}");
    }
    let get = api_request_builder(&client, reqwest::Method::GET, &url, ACCESS, None)
        .expect("builder")
        .build()
        .expect("request");
    assert!(get.headers().get(CONTENT_LENGTH).is_none());
    assert!(get.body().is_none());
    let body = serde_json::json!({ "uris": ["spotify:track:abc"] });
    let put = api_request_builder(&client, reqwest::Method::PUT, &url, ACCESS, Some(&body))
        .expect("builder")
        .build()
        .expect("request");
    assert_eq!(put.headers()[CONTENT_TYPE], "application/json");
    assert_ne!(put.headers().get(CONTENT_LENGTH).map(|v| v.to_str().expect("ascii")), Some("0"));
    assert_eq!(
        put.body().and_then(reqwest::Body::as_bytes),
        Some(body.to_string().as_bytes())
    );
}

#[test]
fn begin_builds_a_public_s256_url_and_refuses_non_ip_loopback_redirects() {
    let pending = SpotifyPendingAuthorizations::default();
    let now = Utc::now();
    let start = pending
        .begin(client(), "spotify", &all_scopes(), &redirect(), now)
        .expect("start");
    let url = Url::parse(&start.authorize_url).expect("url");
    assert_eq!(url.origin().ascii_serialization(), "https://accounts.spotify.com");
    assert_eq!(url.path(), "/authorize");
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["redirect_uri"], redirect());
    assert_eq!(query["client_id"], CLIENT_ID);
    assert!(!query.contains_key("client_secret"));
    assert_eq!(
        query["scope"],
        "user-read-playback-state user-modify-playback-state user-read-currently-playing user-read-recently-played user-library-modify playlist-read-private playlist-modify-private playlist-modify-public user-library-read"
    );
    assert_eq!(query["state"].len(), 43);
    let taken = pending.take(&query["state"], now).expect("pending");
    assert_eq!(pkce_s256_challenge(&taken.code_verifier), query["code_challenge"]);
    assert_ne!(taken.code_verifier.as_str(), query["code_challenge"]);
    assert_eq!(taken.code_verifier.len(), 43);
    assert!(!url.as_str().contains(taken.code_verifier.as_str()));

    for bad in [
        format!("http://localhost:8420{SPOTIFY_CALLBACK_PATH}"),
        format!("http://LOCALHOST:8420{SPOTIFY_CALLBACK_PATH}"),
        format!("http://192.168.1.2:8420{SPOTIFY_CALLBACK_PATH}"),
        format!("https://127.0.0.1:8420{SPOTIFY_CALLBACK_PATH}"),
        format!("http://127.0.0.1{SPOTIFY_CALLBACK_PATH}"),
        "http://127.0.0.1:8420/api/v1/connectors/google/oauth/callback".to_owned(),
        format!("http://127.0.0.1:8420{SPOTIFY_CALLBACK_PATH}?x=1"),
        "http://evil.example:8420/cb".to_owned(),
    ] {
        assert!(
            pending.begin(client(), "spotify", &all_scopes(), &bad, now).is_err(),
            "{bad}"
        );
    }
    let v6 = format!("http://[::1]:8420{SPOTIFY_CALLBACK_PATH}");
    assert!(pending.begin(client(), "spotify", &all_scopes(), &v6, now).is_ok());
    assert!(pending
        .begin(client(), "spotify", &BTreeSet::new(), &redirect(), now)
        .is_err());
    assert!(pending
        .begin(client(), "oauth", &all_scopes(), &redirect(), now)
        .is_err());
}

#[test]
fn state_is_single_use_and_expires() {
    let pending = SpotifyPendingAuthorizations::default();
    let now = Utc::now();
    let state = start_state(&pending, now);
    assert_eq!(pending.take("not-the-state", now).err(), Some(StateError::Unknown));
    assert_eq!(pending.len(), 1);
    assert!(pending.take(&state, now).is_ok());
    // Replay: burned on first use.
    assert_eq!(pending.take(&state, now).err(), Some(StateError::Unknown));

    let state = start_state(&pending, now);
    let later = now + PENDING_TTL + chrono::Duration::seconds(1);
    assert_eq!(pending.take(&state, later).err(), Some(StateError::Expired));
    assert_eq!(pending.take(&state, now).err(), Some(StateError::Unknown));

    for i in 0..MAX_PENDING_AUTHORIZATIONS + 3 {
        start_state(&pending, now + chrono::Duration::seconds(i as i64));
    }
    assert_eq!(pending.len(), MAX_PENDING_AUTHORIZATIONS);
    pending.forget_slug("spotify");
    assert!(pending.is_empty());
}

#[test]
fn debug_never_prints_tokens_or_the_verifier() {
    let tokens = SpotifyTokens {
        access_token: Zeroizing::new(ACCESS.to_owned()),
        refresh_token: Zeroizing::new(REFRESH.to_owned()),
        expires_at: Utc::now(),
        granted_scopes: all_scopes(),
        status: SpotifyTokenStatus::Active,
    };
    let text = format!("{tokens:?} {tokens:#?}");
    assert!(!text.contains(ACCESS) && !text.contains(REFRESH), "{text}");
    assert!(text.contains("[REDACTED]"));

    let pending = SpotifyPendingAuthorizations::default();
    let now = Utc::now();
    let state = start_state(&pending, now);
    let taken = pending.take(&state, now).expect("pending");
    let text = format!("{taken:?}");
    assert!(!text.contains(taken.code_verifier.as_str()), "{text}");
    assert!(!format!("{:?}", SpotifyError::ReauthRequired).contains(REFRESH));
}

/// Answers like Spotify's token endpoint, counting requests and recording forms.
struct FakeSpotify {
    calls: AtomicUsize,
    delay: Duration,
    reply: StdMutex<(u16, String)>,
    forms: StdMutex<Vec<HashMap<String, String>>>,
}

impl FakeSpotify {
    fn new(status: u16, body: &str) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            delay: Duration::from_millis(50),
            reply: StdMutex::new((status, body.to_owned())),
            forms: StdMutex::default(),
        })
    }

    fn set_reply(&self, status: u16, body: &str) {
        *self.reply.lock().expect("reply") = (status, body.to_owned());
    }

    fn form(&self, i: usize) -> HashMap<String, String> {
        self.forms.lock().expect("forms")[i].clone()
    }
}

#[async_trait]
impl SpotifyOAuthTransport for FakeSpotify {
    async fn post_token_form(&self, form: &[(&str, &str)]) -> Result<SpotifyResponse, ConnectorError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.forms.lock().expect("forms").push(
            form.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        tokio::time::sleep(self.delay).await;
        let (status, body) = self.reply.lock().expect("reply").clone();
        Ok(SpotifyResponse {
            status,
            body: Zeroizing::new(body.into_bytes()),
        })
    }
}

/// A Web API that answers every request with `status` and `body`, recording the token it got.
struct FakeApi {
    reply: StdMutex<(u16, String)>,
    seen: StdMutex<Vec<(String, String)>>,
}

impl FakeApi {
    fn new(status: u16, body: &str) -> Arc<Self> {
        Arc::new(Self {
            reply: StdMutex::new((status, body.to_owned())),
            seen: StdMutex::default(),
        })
    }
}

#[async_trait]
impl SpotifyApiTransport for FakeApi {
    async fn send(
        &self,
        _method: reqwest::Method,
        url: &Url,
        access_token: &str,
        _body: Option<&serde_json::Value>,
    ) -> Result<SpotifyApiResponse, ConnectorError> {
        require_spotify_url(SpotifyHost::Api, url)?;
        self.seen
            .lock()
            .expect("seen")
            .push((url.path().to_owned(), access_token.to_owned()));
        let (status, body) = self.reply.lock().expect("reply").clone();
        Ok(SpotifyApiResponse {
            status,
            body: body.into_bytes(),
        })
    }
}

async fn provider(
    fake: &Arc<FakeSpotify>,
    api: &Arc<FakeApi>,
) -> (Arc<SpotifyTokenProvider>, Arc<SqliteStore>) {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([7; 32])).expect("store"));
    let provider = SpotifyTokenProvider::new(
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
        Arc::clone(fake) as _,
        Arc::clone(api) as _,
    );
    provider.store_client("spotify", &client()).await.expect("client");
    (Arc::new(provider), store)
}

fn tokens(expires_at: DateTime<Utc>) -> SpotifyTokens {
    SpotifyTokens {
        access_token: Zeroizing::new("BQ-old-access".to_owned()),
        refresh_token: Zeroizing::new("AQ-old-refresh".to_owned()),
        expires_at,
        granted_scopes: all_scopes(),
        status: SpotifyTokenStatus::Active,
    }
}

#[tokio::test]
async fn exchange_is_public_pkce_with_the_verifier_and_no_secret() {
    let fake = FakeSpotify::new(
        200,
        &format!(
            r#"{{"access_token":"{ACCESS}","token_type":"Bearer","expires_in":3600,"refresh_token":"{REFRESH}","scope":"user-read-playback-state user-modify-playback-state"}}"#
        ),
    );
    let pending = SpotifyPendingAuthorizations::default();
    let now = Utc::now();
    let state = start_state(&pending, now);
    let taken = pending.take(&state, now).expect("pending");
    let tokens = exchange_code(fake.as_ref(), &taken, "AQ-code", now)
        .await
        .expect("tokens");
    assert_eq!(tokens.access_token.as_str(), ACCESS);
    assert_eq!(tokens.refresh_token.as_str(), REFRESH);
    assert_eq!(
        tokens.granted_scopes,
        BTreeSet::from([
            SpotifyScope::UserReadPlaybackState,
            SpotifyScope::UserModifyPlaybackState
        ])
    );
    let form = fake.form(0);
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code"], "AQ-code");
    assert_eq!(form["code_verifier"], taken.code_verifier.as_str());
    assert_eq!(form["redirect_uri"], taken.redirect_uri);
    assert_eq!(form["client_id"], CLIENT_ID);
    assert!(!form.contains_key("client_secret"));

    // No refresh token: refused rather than stored half-connected.
    fake.set_reply(200, &format!(r#"{{"access_token":"{ACCESS}","expires_in":3600}}"#));
    assert!(exchange_code(fake.as_ref(), &taken, "AQ-code", now).await.is_err());
    // A malformed code never reaches Spotify.
    let before = fake.calls.load(Ordering::SeqCst);
    assert!(exchange_code(fake.as_ref(), &taken, "bad code\n", now).await.is_err());
    assert_eq!(fake.calls.load(Ordering::SeqCst), before);
}

/// Ten callers see an expired token at once: Spotify gets exactly one refresh, and the rotated
/// refresh token is what the vault holds afterwards (and what the next refresh sends).
#[tokio::test]
async fn concurrent_refreshes_share_one_request_and_persist_the_rotated_token() {
    let fake = FakeSpotify::new(
        200,
        r#"{"access_token":"BQ-fresh","expires_in":3600,"refresh_token":"AQ-rotated-1"}"#,
    );
    let api = FakeApi::new(200, "{}");
    let (provider, store) = provider(&fake, &api).await;
    let now = Utc::now();
    provider
        .store_tokens("spotify", &tokens(now + chrono::Duration::seconds(30)))
        .await
        .expect("tokens");
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let provider = Arc::clone(&provider);
        tasks.push(tokio::spawn(async move { provider.access_token("spotify", now).await }));
    }
    for task in tasks {
        assert_eq!(task.await.expect("join").expect("token").as_str(), "BQ-fresh");
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    let form = fake.form(0);
    assert_eq!(form["grant_type"], "refresh_token");
    assert_eq!(form["refresh_token"], "AQ-old-refresh");
    assert_eq!(form["client_id"], CLIENT_ID);
    assert!(!form.contains_key("client_secret"));

    // Persisted in the vault, sealed: the old refresh token is gone.
    let raw = store
        .get_secret(&spotify_tokens_key("spotify"))
        .await
        .expect("get")
        .expect("tokens");
    let stored = SpotifyTokens::from_vault_bytes(&raw).expect("parse");
    assert_eq!(stored.refresh_token.as_str(), "AQ-rotated-1");
    assert_eq!(stored.access_token.as_str(), "BQ-fresh");

    // The next refresh sends the rotated token; a reply without one keeps it.
    fake.set_reply(200, r#"{"access_token":"BQ-fresh-2","expires_in":3600}"#);
    let later = now + chrono::Duration::hours(2);
    assert_eq!(
        provider.access_token("spotify", later).await.expect("token").as_str(),
        "BQ-fresh-2"
    );
    assert_eq!(fake.form(1)["refresh_token"], "AQ-rotated-1");
    let raw = store.get_secret(&spotify_tokens_key("spotify")).await.expect("get").expect("tokens");
    assert_eq!(
        SpotifyTokens::from_vault_bytes(&raw).expect("parse").refresh_token.as_str(),
        "AQ-rotated-1"
    );
}

/// A vault whose writes of `:tokens` fail.
struct FailingTokenWrite(Arc<SqliteStore>);

#[async_trait]
impl SecretVaultStore for FailingTokenWrite {
    async fn put_secret(&self, key: &str, value: &[u8]) -> core_store::StoreResult<()> {
        if key.ends_with(":tokens") {
            return Err(core_store::StoreError::NotFound("injected fault".to_owned()));
        }
        self.0.put_secret(key, value).await
    }
    async fn get_secret(&self, key: &str) -> core_store::StoreResult<Option<Zeroizing<Vec<u8>>>> {
        self.0.get_secret(key).await
    }
    async fn delete_secret(&self, key: &str) -> core_store::StoreResult<bool> {
        self.0.delete_secret(key).await
    }
    async fn list_secret_keys(&self) -> core_store::StoreResult<Vec<String>> {
        self.0.list_secret_keys().await
    }
}

/// If the rotated refresh token cannot be stored, no access token is handed out.
#[tokio::test]
async fn an_unpersisted_rotation_hands_out_nothing() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([6; 32])).expect("store"));
    let fake = FakeSpotify::new(
        200,
        r#"{"access_token":"BQ-fresh","expires_in":3600,"refresh_token":"AQ-rotated"}"#,
    );
    let now = Utc::now();
    store
        .put_secret(&spotify_client_key("spotify"), &client().to_vault_bytes().expect("bytes"))
        .await
        .expect("client");
    store
        .put_secret(
            &spotify_tokens_key("spotify"),
            &tokens(now - chrono::Duration::seconds(1)).to_vault_bytes().expect("bytes"),
        )
        .await
        .expect("tokens");
    let provider = SpotifyTokenProvider::new(
        Arc::new(FailingTokenWrite(Arc::clone(&store))),
        Arc::clone(&store) as _,
        fake as _,
        FakeApi::new(200, "{}") as _,
    );
    assert!(provider.access_token("spotify", now).await.is_err());
}

#[tokio::test]
async fn invalid_grant_marks_reauth_once_and_stops_requests() {
    let fake = FakeSpotify::new(
        400,
        r#"{"error":"invalid_grant","error_description":"Refresh token revoked AQ-old-refresh"}"#,
    );
    let api = FakeApi::new(200, "{}");
    let (provider, store) = provider(&fake, &api).await;
    let now = Utc::now();
    provider
        .store_tokens("spotify", &tokens(now - chrono::Duration::seconds(5)))
        .await
        .expect("tokens");
    let err = provider.access_token("spotify", now).await.expect_err("refused");
    assert!(matches!(err, SpotifyError::ReauthRequired), "{err}");
    assert!(!format!("{err} {err:?}").contains("AQ-old-refresh"));
    for _ in 0..3 {
        assert!(matches!(
            provider.access_token("spotify", now).await,
            Err(SpotifyError::ReauthRequired)
        ));
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    let summary = provider.summary("spotify").await.expect("load").expect("tokens");
    assert_eq!(summary.status, SpotifyTokenStatus::ReauthRequired);
    // Web API calls do not reach Spotify either.
    assert!(provider
        .api_request("spotify", reqwest::Method::PUT, "/v1/me/player/pause", None, now)
        .await
        .is_err());
    assert!(api.seen.lock().expect("seen").is_empty());

    let insights = store
        .list_insights(&InsightFilter::default())
        .await
        .expect("insights");
    assert_eq!(insights.len(), 1);
    assert_eq!(insights[0].fingerprint, "spotify_reauth:spotify");
    assert_eq!(insights[0].domain, DomainTag::Media);
    assert!(!insights[0].body.contains("AQ-old-refresh"));
}

#[tokio::test]
async fn premium_required_is_mapped_and_persisted_without_echoing_the_body() {
    let fake = FakeSpotify::new(200, "{}");
    let api = FakeApi::new(
        403,
        r#"{"error":{"status":403,"message":"Player command failed: Premium required BQ-old-access","reason":"PREMIUM_REQUIRED"}}"#,
    );
    let (provider, _store) = provider(&fake, &api).await;
    let now = Utc::now();
    provider
        .store_tokens("spotify", &tokens(now + chrono::Duration::hours(1)))
        .await
        .expect("tokens");
    let err = provider
        .api_request("spotify", reqwest::Method::PUT, "/v1/me/player/pause", None, now)
        .await
        .expect_err("premium");
    assert!(matches!(err, SpotifyError::PremiumRequired), "{err}");
    assert!(!format!("{err} {err:?}").contains("BQ-old-access"));
    assert_eq!(
        api.seen.lock().expect("seen")[0],
        ("/v1/me/player/pause".to_owned(), "BQ-old-access".to_owned())
    );
    let summary = provider.summary("spotify").await.expect("load").expect("tokens");
    assert_eq!(summary.status, SpotifyTokenStatus::PremiumRequired);
    assert_eq!(summary.status.as_str(), "premium_required");
    // Reading still works for a free account: tokens are still handed out.
    assert!(provider.access_token("spotify", now).await.is_ok());

    // Any other 403 or status is just its number.
    let other = SpotifyApiResponse { status: 403, body: br#"{"error":{"reason":"UNKNOWN"}}"#.to_vec() };
    assert!(matches!(classify_api_response(&other), Err(SpotifyError::Api(403))));
    let rate = SpotifyApiResponse { status: 429, body: b"secret".to_vec() };
    assert!(matches!(classify_api_response(&rate), Err(SpotifyError::Api(429))));
    let ok = SpotifyApiResponse { status: 204, body: Vec::new() };
    assert!(classify_api_response(&ok).is_ok());
    assert!(matches!(
        provider.access_token("nobody", now).await,
        Err(SpotifyError::NotConnected)
    ));
}

#[tokio::test]
async fn forget_wipes_client_and_tokens() {
    let fake = FakeSpotify::new(200, "{}");
    let api = FakeApi::new(200, "{}");
    let (provider, store) = provider(&fake, &api).await;
    provider
        .store_tokens("spotify", &tokens(Utc::now()))
        .await
        .expect("tokens");
    assert!(provider.forget("spotify").await.expect("forget"));
    assert!(store
        .list_secret_keys()
        .await
        .expect("keys")
        .iter()
        .all(|key| !key.starts_with("connector:spotify:")));
    assert!(!provider.forget("spotify").await.expect("forget"));
}
