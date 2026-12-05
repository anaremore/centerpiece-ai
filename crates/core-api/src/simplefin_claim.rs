//! `POST /api/v1/connectors/simplefin/claim` (Issue #9e): turns a one-time SimpleFIN Setup Token
//! into an Access URL and keeps that URL in the encrypted vault.
//!
//! A Setup Token is the Base64 of a claim URL. Claiming is one `POST` to it over HTTPS, answered
//! with the Access URL, which holds Basic Auth credentials to the user's bank data. That URL is kept
//! in `Zeroizing` memory, stored only in the `SecretVaultStore`, and never returned to the browser,
//! logged or written to the audit log. The token works only once, so a failed claim is not retried.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use base64ct::{Base64, Encoding};
use core_connectors::netguard::{is_public_host, PublicOnlyResolver};
use core_store::{AuditStore, SecretVaultStore};
use serde::Deserialize;
use serde_json::json;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    auth::Actor,
    connectors::{check_slug_free, vault_simplefin_config, ConnectorKind, LiveSource},
    error::{ApiError, ApiJson},
    records::audit_event,
    to_completion, AppState,
};

/// Longest accepted Setup Token.
const MAX_TOKEN_LEN: usize = 2048;
/// Longest accepted Access URL.
const MAX_ACCESS_URL_LEN: usize = 2048;
const CLAIM_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_SLUG: &str = "simplefin";

/// Vault key of the Access URL of the SimpleFIN source `slug`.
#[must_use]
pub fn simplefin_vault_key(slug: &str) -> String {
    format!("connector:simplefin:{slug}:access_url")
}

/// The slug in a key made by [`simplefin_vault_key`].
#[must_use]
pub fn simplefin_slug_of_vault_key(key: &str) -> Option<&str> {
    key.strip_prefix("connector:simplefin:")?
        .strip_suffix(":access_url")
        .filter(|slug| valid_slug(slug))
}

/// Why a claim failed. Never contains a URL or a token.
#[derive(Debug, thiserror::Error)]
pub enum ClaimError {
    #[error("the claim URL is not usable")]
    BadClaimUrl,
    #[error("SimpleFIN could not be reached")]
    Unreachable,
    #[error("SimpleFIN refused the token; it may have been used already")]
    Refused,
    #[error("SimpleFIN answered with something that is not an Access URL")]
    BadAnswer,
}

/// Performs the one claim request. Swappable so that tests need no HTTPS server.
#[async_trait]
pub trait SimplefinClaimer: Send + Sync {
    async fn claim(&self, claim_url: &Url) -> Result<Zeroizing<String>, ClaimError>;
}

/// The real claim: HTTPS only, no redirects, a 20 s deadline, a bounded answer. The host must be
/// public: `localhost`, loopback, private, link-local and other non-global addresses are refused,
/// as literals in the URL and as the result of resolving its name ([`PublicOnlyResolver`]), so a
/// Setup Token cannot make this machine send requests to itself or its network.
pub struct HttpsSimplefinClaimer;

#[async_trait]
impl SimplefinClaimer for HttpsSimplefinClaimer {
    async fn claim(&self, claim_url: &Url) -> Result<Zeroizing<String>, ClaimError> {
        check_claim_url(claim_url)?;
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(PublicOnlyResolver))
            .connect_timeout(CLAIM_TIMEOUT)
            .timeout(CLAIM_TIMEOUT)
            .build()
            .map_err(|_| ClaimError::Unreachable)?;
        let mut response = client
            .post(claim_url.as_str())
            .header(reqwest::header::CONTENT_LENGTH, "0")
            .send()
            .await
            .map_err(|_| ClaimError::Unreachable)?;
        if response.status() == reqwest::StatusCode::FORBIDDEN {
            return Err(ClaimError::Refused);
        }
        if !response.status().is_success() {
            return Err(ClaimError::BadAnswer);
        }
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| ClaimError::Unreachable)? {
            if body.len() + chunk.len() > MAX_ACCESS_URL_LEN {
                return Err(ClaimError::BadAnswer);
            }
            body.extend_from_slice(&chunk);
        }
        let text = std::str::from_utf8(&body).map_err(|_| ClaimError::BadAnswer)?;
        Ok(Zeroizing::new(text.trim().to_owned()))
    }
}

/// The host is not `localhost` (or a name under it) and not a non-public IP literal.
fn has_public_host(url: &Url) -> bool {
    url.host().is_some_and(|host| is_public_host(&host))
}

/// `https`, with a public host, without credentials or a fragment.
fn check_claim_url(url: &Url) -> Result<(), ClaimError> {
    let ok = url.scheme() == "https"
        && has_public_host(url)
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none();
    if ok {
        Ok(())
    } else {
        Err(ClaimError::BadClaimUrl)
    }
}

/// The Access URL SimpleFIN answered: `https` to a public host. Its credentials are expected.
fn check_access_url(access_url: &str) -> Result<(), ClaimError> {
    if access_url.len() > MAX_ACCESS_URL_LEN {
        return Err(ClaimError::BadAnswer);
    }
    let url = Url::parse(access_url).map_err(|_| ClaimError::BadAnswer)?;
    if url.scheme() == "https" && has_public_host(&url) && url.fragment().is_none() {
        Ok(())
    } else {
        Err(ClaimError::BadAnswer)
    }
}

/// Decodes a Setup Token into its claim URL.
pub fn claim_url_of_token(token: &str) -> Result<Url, ClaimError> {
    let token = token.trim();
    if token.is_empty() || token.len() > MAX_TOKEN_LEN {
        return Err(ClaimError::BadClaimUrl);
    }
    let decoded = Zeroizing::new(
        Base64::decode_vec(token)
            .or_else(|_| base64ct::Base64Unpadded::decode_vec(token))
            .map_err(|_| ClaimError::BadClaimUrl)?,
    );
    let text = std::str::from_utf8(&decoded).map_err(|_| ClaimError::BadClaimUrl)?;
    let url = Url::parse(text.trim()).map_err(|_| ClaimError::BadClaimUrl)?;
    check_claim_url(&url)?;
    Ok(url)
}

pub(crate) fn valid_slug(slug: &str) -> bool {
    (1..=32).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    setup_token: String,
    slug: Option<String>,
    #[serde(default)]
    replace: bool,
}

pub async fn claim(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(request): ApiJson<ClaimRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ClaimRequest {
        setup_token,
        slug,
        replace,
    } = request;
    let setup_token = Zeroizing::new(setup_token);
    let request_slug = slug;
    let slug = request_slug.as_deref().unwrap_or(DEFAULT_SLUG).trim().to_owned();
    if !valid_slug(&slug) {
        return Err(ApiError::invalid(
            "slug must be 1 to 32 lowercase letters, digits, '-' or '_'",
        ));
    }
    // Checked before the one-time token is used up.
    if state.setup.taken_slugs.contains(&slug) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "slug_taken",
            "This SimpleFIN source is configured in config.toml; change it there.",
        ));
    }
    let claim_url = claim_url_of_token(&setup_token)
        .map_err(|_| ApiError::invalid("This is not a SimpleFIN Setup Token."))?;
    let claimer = std::sync::Arc::clone(&state.setup.simplefin);
    to_completion(async move {
        // Ordered with the other connector changes; the checks still come before the one-time
        // token is used up.
        let _ordered = state.connectors.write.lock().await;
        let in_vault = state
            .store
            .get_secret(&simplefin_vault_key(&slug))
            .await?
            .is_some();
        if in_vault && !replace {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "slug_taken",
                "SimpleFIN is already connected. Choose Replace connection to use a new Setup Token.",
            ));
        }
        check_slug_free(&state, ConnectorKind::Simplefin, &slug, true).await?;
        let access_url = claimer.claim(&claim_url).await.map_err(|err| {
            ApiError::new(StatusCode::BAD_GATEWAY, "simplefin_claim_failed", err.to_string())
        })?;
        check_access_url(&access_url).map_err(|err| {
            ApiError::new(StatusCode::BAD_GATEWAY, "simplefin_claim_failed", err.to_string())
        })?;
        // The same checks the poller makes, so that what is stored can be used.
        let config = vault_simplefin_config(&slug, access_url.as_str()).map_err(|_| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "simplefin_claim_failed",
                ClaimError::BadAnswer.to_string(),
            )
        })?;
        state
            .store
            .put_secret(&simplefin_vault_key(&slug), access_url.as_bytes())
            .await?;
        // Polled at once, without a restart (Issue #13a).
        state
            .connectors
            .start(LiveSource::Simplefin(config))
            .map_err(|_| ApiError::internal("a claimed SimpleFIN source could not start"))?;
        let event = audit_event(
            actor,
            "simplefin_claim",
            "stored",
            json!({ "slug": slug }),
        );
        state.store.append_audit_event(&event).await?;
        Ok((
            StatusCode::CREATED,
            Json(json!({ "stored": true, "slug": slug, "applies": "now" })),
        ))
    })
    .await
}

#[cfg(test)]
mod tests {
    use core_connectors::netguard::is_public_ip;

    use super::*;

    fn token(url: &str) -> String {
        Base64::encode_string(url.as_bytes())
    }

    #[test]
    fn only_https_claim_urls_are_accepted() {
        let url = claim_url_of_token(&token("https://bridge.example/simplefin/claim/abc"))
            .expect("claim url");
        assert_eq!(url.host_str(), Some("bridge.example"));
        for bad in [
            token("http://bridge.example/claim"),
            token("http://127.0.0.1:9/claim"),
            token("https://user:pw@bridge.example/claim"),
            token("ftp://bridge.example/claim"),
            token("https://bridge.example/claim#x"),
            token("not a url"),
            "!!!".to_owned(),
            String::new(),
            "A".repeat(MAX_TOKEN_LEN + 4),
        ] {
            assert!(claim_url_of_token(&bad).is_err(), "{bad}");
        }
    }

    /// SF1: a Setup Token cannot point the claim, or the stored Access URL, at this machine or its
    /// network.
    #[test]
    fn claim_and_access_urls_must_be_public() {
        let private = [
            "https://127.0.0.1/claim",
            "https://127.8.9.10/claim",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost/claim",
            "https://LOCALHOST./claim",
            "https://bank.localhost/claim",
            "https://[::1]/claim",
            "https://[::ffff:127.0.0.1]/claim",
            "https://[fd00::1]/claim",
            "https://[fe80::1]/claim",
            "https://10.0.0.5/claim",
            "https://172.16.0.1/claim",
            "https://192.168.1.1/claim",
            "https://100.64.0.1/claim",
            "https://0.0.0.0/claim",
        ];
        for url in private {
            assert!(claim_url_of_token(&token(url)).is_err(), "claim {url}");
            let with_user = url.replacen("https://", "https://u:p@", 1);
            assert!(check_access_url(&with_user).is_err(), "access {with_user}");
        }
        assert!(check_access_url("https://u:p@bridge.example/simplefin").is_ok());
        assert!(check_access_url("https://u:p@93.184.216.34/simplefin").is_ok());
        assert!(check_access_url("http://u:p@bridge.example/simplefin").is_err());
        assert!(is_public_ip("8.8.8.8".parse().expect("ip")));
        assert!(is_public_ip("2606:4700::1111".parse().expect("ip")));
        assert!(!is_public_ip("::".parse().expect("ip")));
    }

    /// Names that resolve only to private addresses are not connected to.
    #[tokio::test]
    async fn the_claim_resolver_drops_non_public_addresses() {
        use reqwest::dns::Resolve;
        let name: reqwest::dns::Name = "localhost".parse().expect("name");
        assert!(PublicOnlyResolver.resolve(name).await.is_err());
        let err = HttpsSimplefinClaimer
            .claim(&Url::parse("https://127.0.0.1:9/claim").expect("url"))
            .await
            .expect_err("refused");
        assert!(matches!(err, ClaimError::BadClaimUrl));
    }

    #[test]
    fn vault_keys_round_trip_only_for_valid_slugs() {
        assert_eq!(
            simplefin_slug_of_vault_key(&simplefin_vault_key("bank-1")),
            Some("bank-1")
        );
        assert_eq!(simplefin_slug_of_vault_key("connector:simplefin:../x:access_url"), None);
        assert_eq!(simplefin_slug_of_vault_key("privacy_policy"), None);
    }

    #[test]
    fn claim_errors_never_carry_secrets() {
        for err in [
            ClaimError::BadClaimUrl,
            ClaimError::Unreachable,
            ClaimError::Refused,
            ClaimError::BadAnswer,
        ] {
            let text = err.to_string();
            assert!(!text.contains("://"), "{text}");
        }
    }
}
