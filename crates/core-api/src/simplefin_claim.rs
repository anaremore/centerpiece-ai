//! `POST /api/v1/connectors/simplefin/claim` (Issue #9e): turns a one-time SimpleFIN Setup Token
//! into an Access URL and keeps that URL in the encrypted vault.
//!
//! A Setup Token is the Base64 of a claim URL. Claiming is one `POST` to it over HTTPS, answered
//! with the Access URL, which holds Basic Auth credentials to the user's bank data. That URL is kept
//! in `Zeroizing` memory, stored only in the `SecretVaultStore`, and never returned to the browser,
//! logged or written to the audit log. The token works only once, so a failed claim is not retried.

use std::time::Duration;

use async_trait::async_trait;
use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use base64ct::{Base64, Encoding};
use core_connectors::{IngestSourceConfig, SimplefinConfig};
use core_store::{AuditStore, SecretVaultStore};
use core_types::{DomainTag, TrustTaint};
use serde::Deserialize;
use serde_json::json;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::{
    auth::Actor,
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

/// The real claim: HTTPS only, no redirects, a 20 s deadline, a bounded answer. A claim URL on
/// loopback bypasses any proxy.
pub struct HttpsSimplefinClaimer;

#[async_trait]
impl SimplefinClaimer for HttpsSimplefinClaimer {
    async fn claim(&self, claim_url: &Url) -> Result<Zeroizing<String>, ClaimError> {
        check_claim_url(claim_url)?;
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CLAIM_TIMEOUT)
            .timeout(CLAIM_TIMEOUT);
        if is_loopback(claim_url) {
            builder = builder.no_proxy();
        }
        let client = builder.build().map_err(|_| ClaimError::Unreachable)?;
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

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// `https`, with a host, without credentials or a fragment.
fn check_claim_url(url: &Url) -> Result<(), ClaimError> {
    let ok = url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none();
    if ok {
        Ok(())
    } else {
        Err(ClaimError::BadClaimUrl)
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

fn valid_slug(slug: &str) -> bool {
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
}

pub async fn claim(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(request): ApiJson<ClaimRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ClaimRequest { setup_token, slug } = request;
    let setup_token = Zeroizing::new(setup_token);
    let request_slug = slug;
    let slug = request_slug.as_deref().unwrap_or(DEFAULT_SLUG).trim().to_owned();
    if !valid_slug(&slug) {
        return Err(ApiError::invalid(
            "slug must be 1 to 32 lowercase letters, digits, '-' or '_'",
        ));
    }
    let claim_url = claim_url_of_token(&setup_token)
        .map_err(|_| ApiError::invalid("This is not a SimpleFIN Setup Token."))?;
    let claimer = std::sync::Arc::clone(&state.setup.simplefin);
    to_completion(async move {
        let access_url = claimer.claim(&claim_url).await.map_err(|err| {
            ApiError::new(StatusCode::BAD_GATEWAY, "simplefin_claim_failed", err.to_string())
        })?;
        if access_url.len() > MAX_ACCESS_URL_LEN || !access_url.starts_with("https://") {
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "simplefin_claim_failed",
                ClaimError::BadAnswer.to_string(),
            ));
        }
        // The same checks a poller makes, so that what is stored can be used.
        let source = IngestSourceConfig {
            slug: slug.clone(),
            display_name: slug.clone(),
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        };
        SimplefinConfig::new(source, access_url.as_str()).map_err(|_| {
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
        let event = audit_event(
            actor,
            "simplefin_claim",
            "stored",
            json!({ "slug": slug }),
        );
        state.store.append_audit_event(&event).await?;
        Ok((
            StatusCode::CREATED,
            Json(json!({ "stored": true, "slug": slug, "applies": "next_start" })),
        ))
    })
    .await
}

#[cfg(test)]
mod tests {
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
