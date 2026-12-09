//! A fake Google for the Health and Photos tests: no test reaches the network.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use core_store::{SqliteStore, StoreKey};
use url::Url;
use zeroize::Zeroizing;

use crate::error::ConnectorError;
use crate::google_workspace::{GoogleApiResponse, GoogleApiTransport};
use crate::oauth::{
    GoogleEndpoint, GoogleOAuthTransport, GoogleResponse, GoogleScope, GoogleTokenProvider,
    GoogleTokenStatus, GoogleTokens,
};

pub(crate) const ACCOUNT: &str = "acct";
pub(crate) const ACCESS: &str = "ya29.access-do-not-leak";
pub(crate) const REFRESH: &str = "1//refresh-do-not-leak";

pub(crate) type Query = HashMap<String, String>;
type Matcher = Box<dyn Fn(&Query) -> bool + Send + Sync>;

struct Route {
    method: &'static str,
    path: String,
    matcher: Matcher,
    status: u16,
    body: Vec<u8>,
}

/// One request the fake saw.
#[derive(Clone, Debug)]
pub(crate) struct Call {
    pub method: &'static str,
    pub url: Url,
    pub token: String,
    pub body: Option<serde_json::Value>,
}

/// Answers by method, path and query; the most recently added matching route wins.
#[derive(Default)]
pub(crate) struct FakeGoogleApi {
    routes: StdMutex<Vec<Route>>,
    calls: StdMutex<Vec<Call>>,
}

impl FakeGoogleApi {
    pub(crate) fn on(
        &self,
        method: &'static str,
        path: &str,
        matcher: impl Fn(&Query) -> bool + Send + Sync + 'static,
        status: u16,
        body: impl Into<String>,
    ) {
        self.routes.lock().expect("routes").push(Route {
            method,
            path: path.to_owned(),
            matcher: Box::new(matcher),
            status,
            body: body.into().into_bytes(),
        });
    }

    pub(crate) fn on_bytes(
        &self,
        method: &'static str,
        path: &str,
        matcher: impl Fn(&Query) -> bool + Send + Sync + 'static,
        status: u16,
        body: Vec<u8>,
    ) {
        self.routes.lock().expect("routes").push(Route {
            method,
            path: path.to_owned(),
            matcher: Box::new(matcher),
            status,
            body,
        });
    }

    pub(crate) fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("calls").clone()
    }

    pub(crate) fn calls_to(&self, method: &str, path: &str) -> Vec<Query> {
        self.calls()
            .into_iter()
            .filter(|c| c.method == method && c.url.path() == path)
            .map(|c| query(&c.url))
            .collect()
    }

    fn answer(&self, method: &'static str, url: &Url, token: &str, body: Option<serde_json::Value>) -> GoogleApiResponse {
        self.calls.lock().expect("calls").push(Call {
            method,
            url: url.clone(),
            token: token.to_owned(),
            body,
        });
        let q = query(url);
        let routes = self.routes.lock().expect("routes");
        match routes
            .iter()
            .rev()
            .find(|r| r.method == method && r.path == url.path() && (r.matcher)(&q))
        {
            Some(r) => GoogleApiResponse {
                status: r.status,
                body: r.body.clone(),
            },
            None => GoogleApiResponse {
                status: 599,
                body: b"no route".to_vec(),
            },
        }
    }
}

pub(crate) fn query(url: &Url) -> Query {
    url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect()
}

pub(crate) fn any(_: &Query) -> bool {
    true
}

#[async_trait]
impl GoogleApiTransport for FakeGoogleApi {
    async fn get(&self, url: &Url, access_token: &str) -> Result<GoogleApiResponse, ConnectorError> {
        Ok(self.answer("GET", url, access_token, None))
    }

    async fn post_json(
        &self,
        url: &Url,
        access_token: &str,
        body: &serde_json::Value,
    ) -> Result<GoogleApiResponse, ConnectorError> {
        Ok(self.answer("POST", url, access_token, Some(body.clone())))
    }

    async fn delete(&self, url: &Url, access_token: &str) -> Result<GoogleApiResponse, ConnectorError> {
        Ok(self.answer("DELETE", url, access_token, None))
    }

    async fn get_photo_bytes(
        &self,
        url: &Url,
        access_token: &str,
        max_bytes: usize,
    ) -> Result<GoogleApiResponse, ConnectorError> {
        let resp = self.answer("GET_PHOTO", url, access_token, None);
        if resp.body.len() > max_bytes {
            return Err(ConnectorError::PayloadTooLarge {
                size: resp.body.len(),
                max_bytes,
            });
        }
        Ok(resp)
    }
}

/// The OAuth side is never called: tokens are fresh.
pub(crate) struct NoOAuth;

#[async_trait]
impl GoogleOAuthTransport for NoOAuth {
    async fn post_form(
        &self,
        _endpoint: GoogleEndpoint,
        _form: &[(&str, &str)],
    ) -> Result<GoogleResponse, ConnectorError> {
        Err(ConnectorError::Http("no OAuth in tests".to_owned()))
    }
}

/// An in-memory store and a provider holding fresh tokens for [`ACCOUNT`] with `scopes`.
pub(crate) async fn connected(
    scopes: &[GoogleScope],
    status: GoogleTokenStatus,
) -> (Arc<SqliteStore>, Arc<GoogleTokenProvider>) {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([9; 32])).expect("store"));
    let provider = Arc::new(GoogleTokenProvider::new(
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
        Arc::new(NoOAuth),
    ));
    provider
        .store_tokens(
            ACCOUNT,
            &GoogleTokens {
                access_token: Zeroizing::new(ACCESS.to_owned()),
                refresh_token: Zeroizing::new(REFRESH.to_owned()),
                expires_at: Utc::now() + ChronoDuration::hours(1),
                granted_scopes: scopes.iter().copied().collect(),
                status,
            },
        )
        .await
        .expect("tokens");
    (store, provider)
}
