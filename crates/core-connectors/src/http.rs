use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use reqwest::header::HeaderValue;
use reqwest::Response;
use sha2::{Digest, Sha256};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::error::ConnectorError;
use crate::ingest::hex_encode;

/// Default per-request HTTP timeout for open-protocol pollers.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Default TCP/TLS connect timeout for open-protocol pollers.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Hard per-poll cap on parsed items for pull connectors (`caldav`, `simplefin`).
pub const MAX_ITEMS_PER_POLL: usize = 10_000;

/// Maximum number of per-item error notices retained in `IngestStats::errors` per poll.
pub const MAX_POLL_ERRORS: usize = 64;

/// Computes a deterministic SHA-256 hex scope hash binding a sync cursor to its
/// connector kind and endpoint/account identity.
pub(crate) fn cursor_scope_hash(kind: &str, scope: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"core-connectors:cursor-scope:v1:");
    hasher.update((kind.len() as u64).to_be_bytes());
    hasher.update(kind.as_bytes());
    hasher.update((scope.len() as u64).to_be_bytes());
    hasher.update(scope.as_bytes());
    hex_encode(&hasher.finalize())
}

/// Formats a URL showing only `scheme://host[:port]` (redacting path, query, fragment,
/// and userinfo) for safe `Debug` output.
pub(crate) fn redact_url_origin(raw: &str) -> String {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return "[REDACTED]".to_owned();
    };
    let host = parsed.host_str().unwrap_or("[unknown]");
    match parsed.port() {
        Some(port) => format!("{}://{host}:{port}/[REDACTED]", parsed.scheme()),
        None => format!("{}://{host}/[REDACTED]", parsed.scheme()),
    }
}

/// Pushes an error notice into `errors` up to `MAX_POLL_ERRORS`, incrementing `suppressed`
/// once the cap is reached.
pub(crate) fn push_capped_error(errors: &mut Vec<String>, suppressed: &mut usize, msg: String) {
    if errors.len() < MAX_POLL_ERRORS {
        errors.push(msg);
    } else {
        *suppressed += 1;
    }
}

/// Appends a summary notice if any errors were suppressed past `MAX_POLL_ERRORS`.
pub(crate) fn finalize_capped_errors(errors: &mut Vec<String>, suppressed: usize) {
    if suppressed > 0 {
        errors.push(format!(
            "... and {suppressed} additional error(s) suppressed (cap {MAX_POLL_ERRORS})"
        ));
    }
}

/// Returns `true` only for strict loopback hosts (`127.0.0.1`, `[::1]`, `localhost`).
pub(crate) fn is_strict_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => *ip == Ipv4Addr::LOCALHOST,
        Host::Ipv6(ip) => *ip == Ipv6Addr::LOCALHOST,
    }
}

/// Validates a remote connector URL without ever echoing the raw URL or credentials
/// in error messages.
///
/// - Enforces `https://` for remote URLs.
/// - Permits `http://` ONLY for strict loopback (`127.0.0.1`, `[::1]`, `localhost`).
/// - Rejects fragments (`#...`) and, unless `allow_embedded_userinfo` is `true`,
///   rejects embedded `username:password@` userinfo.
pub(crate) fn validate_connector_url(
    raw: &str,
    allow_embedded_userinfo: bool,
) -> Result<(Url, bool), ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::InvalidConfig(
            "connector URL must not be empty".to_owned(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|_| ConnectorError::InvalidConfig("connector URL is malformed".to_owned()))?;

    if parsed.fragment().is_some() {
        return Err(ConnectorError::InvalidConfig(
            "connector URL must not contain a fragment".to_owned(),
        ));
    }

    if !allow_embedded_userinfo && (!parsed.username().is_empty() || parsed.password().is_some()) {
        return Err(ConnectorError::InvalidConfig(
            "connector URL must not contain embedded credentials".to_owned(),
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(ConnectorError::InvalidConfig(
            "connector URL must include a host".to_owned(),
        ));
    };

    let is_loopback = is_strict_loopback_host(&host);
    match parsed.scheme() {
        "https" => Ok((parsed, is_loopback)),
        "http" if is_loopback => Ok((parsed, is_loopback)),
        _ => Err(ConnectorError::InvalidConfig(
            "connector URL must use https:// (http:// is allowed only for loopback 127.0.0.1, [::1], or localhost)".to_owned(),
        )),
    }
}

/// Builds a hardened `reqwest::Client` with:
/// - `Policy::none()` (no redirects that could leak credentials or jump to untrusted hosts),
/// - `.no_proxy()` on loopback endpoints,
/// - bounded connect and per-request timeouts,
/// - brand-neutral `User-Agent` sourced from `core_types::APP_SLUG`.
pub(crate) fn build_http_client(
    is_loopback: bool,
    timeout: Duration,
) -> Result<reqwest::Client, ConnectorError> {
    let connect_timeout = timeout.min(DEFAULT_CONNECT_TIMEOUT);
    let user_agent = format!("{}/0.1", core_types::SLUG);
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(connect_timeout)
        .user_agent(user_agent);
    if is_loopback {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|err| map_reqwest_error("failed to construct HTTP client", err))
}

/// Refuses a URL unless it is `https://` to a public host ([`crate::netguard::is_public_host`]).
/// For sources the web app adds, which must never reach this machine or its network.
pub(crate) fn require_public_https(url: &Url) -> Result<(), ConnectorError> {
    let public = url
        .host()
        .is_some_and(|host| crate::netguard::is_public_host(&host));
    if url.scheme() == "https" && public {
        Ok(())
    } else {
        Err(ConnectorError::InvalidConfig(
            "connector URL must use https:// to a public internet host".to_owned(),
        ))
    }
}

/// Like [`build_http_client`] for a public-only source: `https` only, and every name resolved
/// through [`crate::netguard::PublicOnlyResolver`] and no proxy, so that no connection, redirect or DNS answer
/// can reach a loopback, private, link-local or metadata address.
pub(crate) fn build_public_http_client(timeout: Duration) -> Result<reqwest::Client, ConnectorError> {
    build_public_http_client_with(timeout, std::sync::Arc::new(crate::netguard::PublicOnlyResolver))
}

/// Like [`build_public_http_client`], resolving names through `resolver` instead, which must itself
/// return public addresses only (such as [`crate::netguard::PinnedPublicResolver`]).
pub(crate) fn build_public_http_client_with<R: reqwest::dns::Resolve + 'static>(
    timeout: Duration,
    resolver: std::sync::Arc<R>,
) -> Result<reqwest::Client, ConnectorError> {
    let connect_timeout = timeout.min(DEFAULT_CONNECT_TIMEOUT);
    let user_agent = format!("{}/0.1", core_types::SLUG);
    reqwest::Client::builder()
        .https_only(true)
        // A proxy would resolve the name itself, past the resolver.
        .no_proxy()
        .dns_resolver(resolver)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(connect_timeout)
        .user_agent(user_agent)
        .build()
        .map_err(|err| map_reqwest_error("failed to construct HTTP client", err))
}

/// Converts a `reqwest::Error` into a redacted `ConnectorError` that never leaks URLs
/// or embedded credentials.
pub(crate) fn map_reqwest_error(context: &str, err: reqwest::Error) -> ConnectorError {
    if err.is_timeout() {
        return ConnectorError::Timeout;
    }
    ConnectorError::Http(format!("{context}: {}", err.without_url()))
}

/// Reads an HTTP response body into memory while enforcing a hard byte cap (`max_bytes`).
pub(crate) async fn read_bounded_body(
    mut response: Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ConnectorError> {
    if let Some(content_len) = response.content_length() {
        if content_len > max_bytes as u64 {
            return Err(ConnectorError::PayloadTooLarge {
                size: usize::try_from(content_len).unwrap_or(usize::MAX),
                max_bytes,
            });
        }
    }

    let mut buf = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| map_reqwest_error("failed reading response body", err))?
    {
        let next_len = buf.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(ConnectorError::PayloadTooLarge {
                size: next_len,
                max_bytes,
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Constructs a sensitive `Authorization: Bearer <token>` header value.
pub(crate) fn build_bearer_header(token: &str) -> Result<HeaderValue, ConnectorError> {
    if token.is_empty() {
        return Err(ConnectorError::InvalidConfig(
            "bearer token must not be empty".to_owned(),
        ));
    }
    let raw = Zeroizing::new(format!("Bearer {token}"));
    let mut value = HeaderValue::from_str(&raw).map_err(|_| {
        ConnectorError::InvalidConfig("bearer token contains invalid HTTP header characters".to_owned())
    })?;
    value.set_sensitive(true);
    Ok(value)
}

/// Constructs a sensitive `Authorization: Basic <base64(user:pass)>` header value.
pub(crate) fn build_basic_auth_header(
    username: &str,
    password: &str,
) -> Result<HeaderValue, ConnectorError> {
    if username.contains(':') {
        return Err(ConnectorError::InvalidConfig(
            "Basic Auth username must not contain ':'".to_owned(),
        ));
    }
    let pair = Zeroizing::new(format!("{username}:{password}"));
    let encoded = Zeroizing::new(base64_encode_standard(pair.as_bytes()));
    let header = Zeroizing::new(format!("Basic {}", encoded.as_str()));
    let mut value = HeaderValue::from_str(&header).map_err(|_| {
        ConnectorError::InvalidConfig(
            "Basic Auth credentials produced invalid HTTP header value".to_owned(),
        )
    })?;
    value.set_sensitive(true);
    Ok(value)
}

/// Percent-decodes URL userinfo components (e.g. `%40` -> `@`) into a `Zeroizing<String>`.
pub(crate) fn percent_decode_userinfo(input: &str) -> Result<Zeroizing<String>, ConnectorError> {
    let bytes = input.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ConnectorError::InvalidConfig(
                    "malformed percent-encoding in URL credentials".to_owned(),
                ));
            }
            let hi = decode_hex_nibble(bytes[i + 1])?;
            let lo = decode_hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(std::mem::take(&mut *out)).map_err(|_| {
        ConnectorError::InvalidConfig("URL credentials are not valid UTF-8".to_owned())
    })?;
    Ok(Zeroizing::new(decoded))
}

fn decode_hex_nibble(b: u8) -> Result<u8, ConnectorError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ConnectorError::InvalidConfig(
            "invalid hex digit in percent-encoded URL credentials".to_owned(),
        )),
    }
}

/// Minimal standard RFC 4648 base64 encoder (used for HTTP Basic Auth headers).
pub(crate) fn base64_encode_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_enforces_https_and_strict_loopback() {
        assert!(validate_connector_url("https://calendar.example.com/feed.ics", false).is_ok());
        assert!(validate_connector_url("http://127.0.0.1:8080/feed.ics", false).is_ok());
        assert!(validate_connector_url("http://[::1]:8080/feed.ics", false).is_ok());
        assert!(validate_connector_url("http://localhost:8080/feed.ics", false).is_ok());

        // Non-loopback http:// rejected
        assert!(validate_connector_url("http://example.com/feed.ics", false).is_err());
        assert!(validate_connector_url("http://localhost.evil.com/feed.ics", false).is_err());
        assert!(validate_connector_url("http://127.0.0.2:8080/feed.ics", false).is_err());
        assert!(validate_connector_url("ftp://127.0.0.1/feed.ics", false).is_err());

        // Embedded credentials rejected when disallowed
        assert!(validate_connector_url("https://user:pass@example.com/feed.ics", false).is_err());
        assert!(validate_connector_url("https://user:pass@example.com/feed.ics", true).is_ok());
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(base64_encode_standard(b""), "");
        assert_eq!(base64_encode_standard(b"f"), "Zg==");
        assert_eq!(base64_encode_standard(b"fo"), "Zm8=");
        assert_eq!(base64_encode_standard(b"foo"), "Zm9v");
        assert_eq!(base64_encode_standard(b"Aladdin:open sesame"), "QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
    }
}
