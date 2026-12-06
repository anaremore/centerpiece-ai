//! A stand-in for the Spotify Web API: answers by method and path, records every request, never
//! reaches the network. And a token provider with a connected account, for tests.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use chrono::{Duration, Utc};
use core_store::SqliteStore;
use url::Url;
use zeroize::Zeroizing;

use crate::error::ConnectorError;
use crate::spotify_oauth::{
    require_spotify_url, SpotifyApiResponse, SpotifyApiTransport, SpotifyClient, SpotifyHost,
    SpotifyOAuthTransport, SpotifyResponse, SpotifyScope, SpotifyTokenProvider,
    SpotifyTokenStatus, SpotifyTokens,
};

/// The access token of [`connected_provider`]'s account.
pub const FAKE_ACCESS_TOKEN: &str = "BQ-fake-access-token";

/// One request the fake received.
#[derive(Debug, Clone, PartialEq)]
pub struct SeenRequest {
    pub method: String,
    /// Path and query, e.g. `/v1/me/player/volume?volume_percent=40`.
    pub path: String,
    pub body: Option<serde_json::Value>,
}

/// Answers `(METHOD, path without query)` with a fixed `(status, body)`; anything else `404`.
#[derive(Default)]
pub struct FakeSpotifyWeb {
    routes: StdMutex<HashMap<(String, String), (u16, String)>>,
    seen: StdMutex<Vec<SeenRequest>>,
}

impl FakeSpotifyWeb {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Sets the answer to `method path` (path without its query).
    pub fn on(&self, method: &str, path: &str, status: u16, body: &str) {
        self.routes
            .lock()
            .expect("routes")
            .insert((method.to_owned(), path.to_owned()), (status, body.to_owned()));
    }

    /// Every request so far.
    #[must_use]
    pub fn seen(&self) -> Vec<SeenRequest> {
        self.seen.lock().expect("seen").clone()
    }

    /// The requests other than `GET`s.
    #[must_use]
    pub fn writes(&self) -> Vec<SeenRequest> {
        self.seen().into_iter().filter(|r| r.method != "GET").collect()
    }
}

#[async_trait]
impl SpotifyApiTransport for FakeSpotifyWeb {
    async fn send(
        &self,
        method: reqwest::Method,
        url: &Url,
        access_token: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<SpotifyApiResponse, ConnectorError> {
        require_spotify_url(SpotifyHost::Api, url)?;
        assert_eq!(access_token, FAKE_ACCESS_TOKEN, "the fake only knows its own token");
        let path = url.path().to_owned();
        let full = match url.query() {
            Some(query) => format!("{path}?{query}"),
            None => path.clone(),
        };
        self.seen.lock().expect("seen").push(SeenRequest {
            method: method.as_str().to_owned(),
            path: full,
            body: body.cloned(),
        });
        let reply = self
            .routes
            .lock()
            .expect("routes")
            .get(&(method.as_str().to_owned(), path))
            .cloned()
            .unwrap_or((404, r#"{"error":{"status":404,"message":"Not found"}}"#.to_owned()));
        Ok(SpotifyApiResponse {
            status: reply.0,
            body: reply.1.into_bytes(),
        })
    }
}

/// A token endpoint that must never be reached (the fake account's token is fresh).
pub struct NoTokenEndpoint;

#[async_trait]
impl SpotifyOAuthTransport for NoTokenEndpoint {
    async fn post_token_form(&self, _form: &[(&str, &str)]) -> Result<SpotifyResponse, ConnectorError> {
        Err(ConnectorError::Http("no token endpoint in this test".to_owned()))
    }
}

/// Stores a fresh, active grant with every scope for `slug`.
pub async fn connect_account(provider: &SpotifyTokenProvider, slug: &str) {
    let _guard = provider.lock(slug).await;
    provider
        .store_client(slug, &SpotifyClient::new(&"a".repeat(32)).expect("client"))
        .await
        .expect("client");
    provider
        .store_tokens(
            slug,
            &SpotifyTokens {
                access_token: Zeroizing::new(FAKE_ACCESS_TOKEN.to_owned()),
                refresh_token: Zeroizing::new("AQ-fake-refresh".to_owned()),
                expires_at: Utc::now() + Duration::hours(1),
                granted_scopes: SpotifyScope::ALL.into_iter().collect::<BTreeSet<_>>(),
                status: SpotifyTokenStatus::Active,
            },
        )
        .await
        .expect("tokens");
}

/// A provider over `store` that sends Web API requests to `web`, with the account `spotify`
/// connected.
pub async fn connected_provider(store: &Arc<SqliteStore>, web: &Arc<FakeSpotifyWeb>) -> Arc<SpotifyTokenProvider> {
    let provider = Arc::new(SpotifyTokenProvider::new(
        Arc::clone(store) as _,
        Arc::clone(store) as _,
        Arc::new(NoTokenEndpoint),
        Arc::clone(web) as _,
    ));
    connect_account(&provider, "spotify").await;
    provider
}
