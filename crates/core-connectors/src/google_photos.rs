//! Interactive Google Photos Picker import (Issue #13d).
//!
//! Google removed `photoslibrary.readonly` (whole-library read) in March 2025. The Picker API
//! (`https://photospicker.googleapis.com/v1/`, scope `photospicker.mediaitems.readonly`) lets the
//! user pick items in Google Photos; only those can be read, and only within the session:
//!
//! 1. [`GooglePhotosPickerClient::create_session`] returns a `pickerUri` the web app opens. It is
//!    checked to be `https://photos.google.com/…` or `https://photospicker.google.com/…` first.
//! 2. [`GooglePhotosPickerClient::poll_session`] says whether the user finished picking.
//! 3. [`GooglePhotosPickerClient::list_and_ingest_media_items`] pages through the picked items (at
//!    most [`MAX_PICKED_ITEMS`]), stores their metadata — filename, time, MIME type, camera and
//!    dimensions — as `DomainTag::Vision`, `TrustTaint::UntrustedExternal` memories, and (Issue
//!    #114, ADR-067) fetches a bounded `<= 1 MiB` raster thumbnail (`=w1280-h1280`) while the
//!    short-lived `baseUrl` is live, validating host pinning (`.googleusercontent.com` /
//!    `.ggpht.com`), public-only DNS, zero redirects, magic bytes, and pixel-bomb bounds before
//!    sealing it into `vault_photos`. The short-lived `baseUrl` is never stored, logged or
//!    returned.
//! 4. [`GooglePhotosPickerClient::delete_session`] cleans the session up (best effort).
//!
//! Errors never carry a token, a response body or a URL.

use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_types::{
    validate_raster_image, DomainTag, MemoryEntry, TrustTaint, VaultPhotoRecord, MAX_RASTER_BYTES,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::error::ConnectorError;
use crate::google_workspace::{
    api_url, clean_field, google_access_token, parse_rfc3339, GoogleApiEndpoints, GoogleApiResponse,
    GoogleApiTransport,
};
use crate::http::{finalize_capped_errors, push_capped_error};
use crate::ingest::{compute_dedup_key, deterministic_uuid, IngestItem, IngestRecord, IngestSink, IngestStats, IngestStore};
use crate::netguard::is_public_host;
use crate::oauth::{valid_google_slug, GoogleScope, GoogleTokenProvider, GoogleTokenStatus};

/// Items imported from one picking session, at most.
pub const MAX_PICKED_ITEMS: usize = 200;
/// Maximum accepted thumbnail download size (1 MiB, Issue #114 / ADR-067).
pub const MAX_PHOTO_THUMB_BYTES: usize = MAX_RASTER_BYTES;
const PHOTO_THUMB_SUFFIX: &str = "=w1280-h1280";
/// Allowed Google Photos media host suffixes (subdomains only; bare suffix is refused).
const PHOTO_MEDIA_HOST_SUFFIXES: [&str; 2] = [".googleusercontent.com", ".ggpht.com"];
const MAX_MEDIA_PAGES: usize = 10;
const MEDIA_PAGE_SIZE: &str = "100";
const MAX_SESSION_ID_LEN: usize = 128;
const MAX_FILENAME_BYTES: usize = 255;
const MAX_FIELD_BYTES: usize = 128;
const MAX_PICKER_URI_LEN: usize = 2048;
/// Hosts a `pickerUri` may point to before the web app opens it.
pub const PICKER_URI_HOSTS: [&str; 2] = ["photos.google.com", "photospicker.google.com"];

/// `google:photos:<account>`: the source of picked items.
#[must_use]
pub fn google_photos_source(account: &str) -> String {
    format!("google:photos:{account}")
}

/// A Picker session id is safe to keep and to put in a URL path: `[A-Za-z0-9_-]{1,128}`.
#[must_use]
pub fn valid_picker_session_id(id: &str) -> bool {
    (1..=MAX_SESSION_ID_LEN).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A media item id is 1 to 256 printable, non-space characters other than `:` (it ends the
/// `google:photos:<account>:<id>` reference).
fn valid_media_item_id(id: &str) -> bool {
    (1..=256).contains(&id.len()) && !id.chars().any(|c| c.is_control() || c.is_whitespace() || c == ':')
}

/// Whether `raw` is an `https://` URL on a Google Photos picker host, without user info or port.
#[must_use]
pub fn valid_picker_uri(raw: &str) -> bool {
    // `Url::parse` would quietly trim spaces and drop tabs and newlines: refuse them instead, so
    // the link handed to the web app is exactly the one checked.
    raw.len() <= MAX_PICKER_URI_LEN
        && !raw.chars().any(|c| c.is_control() || c.is_whitespace())
        && Url::parse(raw).is_ok_and(|url| {
            url.scheme() == "https"
                && url.port().is_none()
                && url.username().is_empty()
                && url.password().is_none()
                && url.host_str().is_some_and(|host| PICKER_URI_HOSTS.contains(&host))
        })
}

/// Validates a Google Photos Picker `baseUrl` (Issue #114, ADR-067):
/// - `<= 2048` chars, no control or whitespace characters;
/// - strictly `https://`, default port only (`port().is_none()`), no userinfo, no fragment;
/// - DNS domain host only (no IP literals), public host (`is_public_host`), valid DNS labels;
/// - host MUST end with `.googleusercontent.com` or `.ggpht.com` and have a non-empty subdomain
///   label (never the bare suffix itself).
///
/// Errors never echo `raw`.
pub fn validate_google_photo_url(raw: &str) -> Result<Url, ConnectorError> {
    if raw.is_empty()
        || raw.len() > MAX_PICKER_URI_LEN
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ConnectorError::InvalidConfig(
            "Google Photos media URL is malformed".to_owned(),
        ));
    }
    let url = Url::parse(raw)
        .map_err(|_| ConnectorError::InvalidConfig("Google Photos media URL is malformed".to_owned()))?;
    if url.scheme() != "https"
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(ConnectorError::InvalidConfig(
            "Google Photos media URL must be plain https:// without port or credentials".to_owned(),
        ));
    }
    let Some(host) = url.host() else {
        return Err(ConnectorError::InvalidConfig(
            "Google Photos media URL has no host".to_owned(),
        ));
    };
    if !is_public_host(&host) {
        return Err(ConnectorError::InvalidConfig(
            "Google Photos media host must be public".to_owned(),
        ));
    }
    let Host::Domain(domain) = host else {
        return Err(ConnectorError::InvalidConfig(
            "Google Photos media host must be a Google Photos domain".to_owned(),
        ));
    };
    let lower = domain.to_ascii_lowercase();
    let valid_labels = !lower.ends_with('.')
        && lower.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    let allowed_suffix = PHOTO_MEDIA_HOST_SUFFIXES
        .iter()
        .any(|suffix| lower.len() > suffix.len() && lower.ends_with(suffix));
    if !valid_labels || !allowed_suffix {
        return Err(ConnectorError::InvalidConfig(
            "Google Photos media host is not an allowed Google Photos CDN".to_owned(),
        ));
    }
    Ok(url)
}

/// Validates a live Picker `baseUrl` and appends `=w1280-h1280` if no `=` sizing suffix is
/// already present in the final path segment. Re-validates the resulting URL before returning.
pub fn photo_thumbnail_url(base_url: &str) -> Result<Url, ConnectorError> {
    let mut url = validate_google_photo_url(base_url)?;
    let last_segment = url.path().rsplit('/').next().unwrap_or_default();
    if !last_segment.contains('=') {
        let new_path = format!("{}{PHOTO_THUMB_SUFFIX}", url.path());
        url.set_path(&new_path);
    }
    validate_google_photo_url(url.as_str())
}

/// A picking session as the web app sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PickerSession {
    pub session_id: String,
    /// Checked by [`valid_picker_uri`].
    pub picker_uri: String,
    pub polling_config: PollingConfig,
    pub media_items_set: bool,
}

/// How often and how long to poll, as Google suggests (seconds).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PollingConfig {
    pub poll_interval_secs: Option<u64>,
    pub timeout_in_secs: Option<u64>,
}

// ---------------------------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSession {
    id: String,
    picker_uri: Option<String>,
    polling_config: Option<WirePollingConfig>,
    #[serde(default)]
    media_items_set: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WirePollingConfig {
    poll_interval: Option<String>,
    timeout_in: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MediaItemsPage {
    #[serde(default)]
    media_items: Vec<PickedMediaItem>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PickedMediaItem {
    id: String,
    create_time: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    media_file: Option<MediaFile>,
}

/// Short-lived `baseUrl` is deserialized inside `Zeroizing<String>` solely to fetch the bounded
/// thumbnail during the live import session; it is NEVER persisted, logged, or echoed in errors.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MediaFile {
    #[serde(default, deserialize_with = "deserialize_zeroizing_opt")]
    base_url: Option<Zeroizing<String>>,
    mime_type: Option<String>,
    filename: Option<String>,
    media_file_metadata: Option<MediaFileMetadata>,
}

fn deserialize_zeroizing_opt<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(|opt| opt.map(Zeroizing::new))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MediaFileMetadata {
    width: Option<u32>,
    height: Option<u32>,
    camera_make: Option<String>,
    camera_model: Option<String>,
}

/// `"5s"` or `"1.5s"` as whole seconds, at most a day.
fn duration_secs(raw: Option<&str>) -> Option<u64> {
    let secs: f64 = raw?.trim().strip_suffix('s')?.parse().ok()?;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    (secs.is_finite() && (0.0..=86_400.0).contains(&secs)).then_some(secs.ceil() as u64)
}

/// One line, bounded.
fn one_line(raw: Option<&str>, max: usize) -> String {
    clean_field(raw, max).replace(['\r', '\n', '\t'], " ")
}

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------

/// Google Photos Picker client of one connected account.
pub struct GooglePhotosPickerClient {
    account: String,
    provider: Arc<GoogleTokenProvider>,
    transport: Arc<dyn GoogleApiTransport>,
    base: Url,
}

impl fmt::Debug for GooglePhotosPickerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GooglePhotosPickerClient")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl GooglePhotosPickerClient {
    pub fn new(
        account: &str,
        provider: Arc<GoogleTokenProvider>,
        transport: Arc<dyn GoogleApiTransport>,
        endpoints: &GoogleApiEndpoints,
    ) -> Result<Self, ConnectorError> {
        if !valid_google_slug(account) {
            return Err(ConnectorError::InvalidConfig(
                "Google account name must be 1 to 32 of a-z, 0-9, - and _".to_owned(),
            ));
        }
        Ok(Self {
            account: account.to_owned(),
            provider,
            transport,
            base: endpoints.photos_picker.clone(),
        })
    }

    /// Fails with `ReauthRequired` unless the account is active and granted the Picker scope.
    pub async fn check_access(&self) -> Result<(), ConnectorError> {
        let Some(summary) = self.provider.summary(&self.account).await? else {
            return Err(ConnectorError::ReauthRequired("not_connected"));
        };
        if summary.status != GoogleTokenStatus::Active {
            return Err(ConnectorError::ReauthRequired("reauth_required"));
        }
        if !summary.scopes.contains(&GoogleScope::PhotosPicker) {
            return Err(ConnectorError::ReauthRequired("scope_not_granted"));
        }
        Ok(())
    }

    fn require_session_id(session_id: &str) -> Result<(), ConnectorError> {
        if valid_picker_session_id(session_id) {
            Ok(())
        } else {
            Err(ConnectorError::InvalidConfig("Photos picker session id is not valid".to_owned()))
        }
    }

    /// Maps a response to `T`. Never the body or URL in the error.
    fn parse<T: DeserializeOwned>(response: &GoogleApiResponse, what: &str) -> Result<T, ConnectorError> {
        match response.status {
            200..=299 => serde_json::from_slice(&response.body)
                .map_err(|_| ConnectorError::ParseError(format!("unexpected {what} response from Google"))),
            401 => Err(ConnectorError::Unauthorized),
            404 => Err(ConnectorError::Http(format!("Google Photos {what} was not found"))),
            status => Err(ConnectorError::Http(format!("Google Photos {what} answered HTTP {status}"))),
        }
    }

    async fn get<T: DeserializeOwned>(&self, url: &Url, what: &str) -> Result<T, ConnectorError> {
        let token = google_access_token(&self.provider, &self.account).await?;
        let response = self.transport.get(url, &token).await?;
        drop(token);
        Self::parse(&response, what)
    }

    fn session(wire: WireSession) -> Result<PickerSession, ConnectorError> {
        if !valid_picker_session_id(&wire.id) {
            return Err(ConnectorError::ParseError("unexpected Photos picker session id".to_owned()));
        }
        let picker_uri = wire.picker_uri.unwrap_or_default();
        if !valid_picker_uri(&picker_uri) {
            return Err(ConnectorError::ParseError(
                "Google returned a picker link outside Google Photos".to_owned(),
            ));
        }
        let polling = wire.polling_config.as_ref();
        Ok(PickerSession {
            session_id: wire.id,
            picker_uri,
            polling_config: PollingConfig {
                poll_interval_secs: duration_secs(polling.and_then(|p| p.poll_interval.as_deref())),
                timeout_in_secs: duration_secs(polling.and_then(|p| p.timeout_in.as_deref())),
            },
            media_items_set: wire.media_items_set,
        })
    }

    /// `POST sessions`: a new picking session and the checked link to open.
    pub async fn create_session(&self) -> Result<PickerSession, ConnectorError> {
        self.check_access().await?;
        let url = api_url(&self.base, &["sessions"], &[]);
        let token = google_access_token(&self.provider, &self.account).await?;
        let body = json!({ "pickingConfig": { "maxItemCount": MAX_PICKED_ITEMS.to_string() } });
        let response = self.transport.post_json(&url, &token, &body).await?;
        drop(token);
        let wire: WireSession = Self::parse(&response, "picker session")?;
        Self::session(wire)
    }

    /// `GET sessions/<id>`: whether the user finished picking (`mediaItemsSet`).
    pub async fn poll_session(&self, session_id: &str) -> Result<bool, ConnectorError> {
        Self::require_session_id(session_id)?;
        self.check_access().await?;
        let url = api_url(&self.base, &["sessions", session_id], &[]);
        let wire: WireSession = self.get(&url, "picker session").await?;
        if wire.id != session_id {
            return Err(ConnectorError::ParseError("unexpected Photos picker session".to_owned()));
        }
        Ok(wire.media_items_set)
    }

    /// `GET mediaItems?sessionId=<id>`: stores the metadata of at most [`MAX_PICKED_ITEMS`]
    /// picked items. Items already imported are counted as duplicates.
    pub async fn list_and_ingest_media_items<S: IngestStore>(
        &self,
        session_id: &str,
        sink: &IngestSink<S>,
    ) -> Result<IngestStats, ConnectorError> {
        Self::require_session_id(session_id)?;
        self.check_access().await?;
        let mut stats = IngestStats::default();
        let mut suppressed = 0;
        let mut page_token: Option<String> = None;
        let mut seen = 0usize;
        'pages: for _ in 0..MAX_MEDIA_PAGES {
            let mut query = vec![("sessionId", session_id), ("pageSize", MEDIA_PAGE_SIZE)];
            if let Some(token) = page_token.as_deref() {
                query.push(("pageToken", token));
            }
            let url = api_url(&self.base, &["mediaItems"], &query);
            let page: MediaItemsPage = self.get(&url, "picked items").await?;
            for item in &page.media_items {
                if seen >= MAX_PICKED_ITEMS {
                    break 'pages;
                }
                seen += 1;
                let Some(ingest) = self.item(item) else {
                    continue;
                };
                stats.items_seen += 1;
                match sink.persist_item(ingest).await {
                    Ok(true) => stats.items_ingested += 1,
                    Ok(false) => stats.items_skipped_duplicate += 1,
                    Err(err) => push_capped_error(&mut stats.errors, &mut suppressed, err.to_string()),
                }
                if let Err(reason) = self.ingest_thumbnail(item, sink).await {
                    push_capped_error(&mut stats.errors, &mut suppressed, reason);
                }
            }
            match page.next_page_token.filter(|t| !t.is_empty() && t.len() <= 1024) {
                // At the cap, the next page would only be thrown away.
                Some(token) if seen < MAX_PICKED_ITEMS => page_token = Some(token),
                _ => break,
            }
        }
        finalize_capped_errors(&mut stats.errors, suppressed);
        Ok(stats)
    }

    /// `DELETE sessions/<id>`. Best effort: the caller may ignore a failure.
    pub async fn delete_session(&self, session_id: &str) -> Result<(), ConnectorError> {
        Self::require_session_id(session_id)?;
        let url = api_url(&self.base, &["sessions", session_id], &[]);
        let token = google_access_token(&self.provider, &self.account).await?;
        let response = self.transport.delete(&url, &token).await?;
        drop(token);
        match response.status {
            200..=299 | 404 => Ok(()),
            401 => Err(ConnectorError::Unauthorized),
            status => Err(ConnectorError::Http(format!(
                "Google Photos session cleanup answered HTTP {status}"
            ))),
        }
    }

    /// Downloads, validates (SSRF, size cap, magic bytes, pixel-bomb guard), and encrypts a
    /// picked item's thumbnail into `VaultPhotoStore`. Returns `Ok(())` when stored or when no
    /// `baseUrl` was provided; returns a strictly non-PII error string on refusal/failure so the
    /// caller can skip gracefully without aborting metadata ingestion.
    async fn ingest_thumbnail<S: IngestStore>(
        &self,
        item: &PickedMediaItem,
        sink: &IngestSink<S>,
    ) -> Result<(), String> {
        let Some(file) = item.media_file.as_ref() else {
            return Ok(());
        };
        let Some(base_url) = file.base_url.as_deref() else {
            return Ok(());
        };
        let source = google_photos_source(&self.account);
        let thumb_key = compute_dedup_key(&source, "google_photos_thumb", item.id.as_bytes());
        let photo_id = deterministic_uuid(&thumb_key);
        // Issue #114 (SF-1): skip re-downloading when this thumbnail is already sealed in
        // `vault_photos`, avoiding redundant outbound fetches and preserving `ingested_at`
        // across re-picks so `forget_since` never erases older thumbnails.
        if matches!(sink.store().get_vault_photo_blob(photo_id).await, Ok(Some(_))) {
            return Ok(());
        }
        let sized_url = photo_thumbnail_url(base_url)
            .map_err(|_| "Google Photos thumbnail skipped: invalid media URL".to_owned())?;
        let token = google_access_token(&self.provider, &self.account)
            .await
            .map_err(|_| "Google Photos thumbnail skipped: token unavailable".to_owned())?;
        let response = self
            .transport
            .get_photo_bytes(&sized_url, &token, MAX_PHOTO_THUMB_BYTES)
            .await;
        drop(token);
        let response = match response {
            Ok(resp) => resp,
            Err(ConnectorError::PayloadTooLarge { .. }) => {
                return Err("Google Photos thumbnail skipped: payload exceeded 1 MiB".to_owned());
            }
            Err(ConnectorError::InvalidConfig(_)) => {
                return Err("Google Photos thumbnail skipped: media URL refused".to_owned());
            }
            Err(_) => {
                return Err("Google Photos thumbnail skipped: download failed".to_owned());
            }
        };
        if !(200..=299).contains(&response.status) {
            return Err(format!(
                "Google Photos thumbnail skipped: HTTP {}",
                response.status
            ));
        }
        let bytes = Zeroizing::new(response.body);
        if bytes.is_empty() || bytes.len() > MAX_PHOTO_THUMB_BYTES {
            return Err("Google Photos thumbnail skipped: invalid byte length".to_owned());
        }
        let info = validate_raster_image(&bytes)
            .map_err(|_| "Google Photos thumbnail skipped: invalid raster image".to_owned())?;

        let meta = file.media_file_metadata.as_ref();
        let filename = one_line(file.filename.as_deref(), MAX_FILENAME_BYTES);
        let kind = match item.kind.as_deref() {
            Some("VIDEO") => "Video",
            _ => "Photo",
        };
        let display_filename = if filename.is_empty() {
            format!("Google Photos {kind}")
        } else {
            filename
        };
        let make = one_line(meta.and_then(|m| m.camera_make.as_deref()), MAX_FIELD_BYTES);
        let model = one_line(meta.and_then(|m| m.camera_model.as_deref()), MAX_FIELD_BYTES);
        let camera = [make.as_str(), model.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let created = parse_rfc3339(item.create_time.as_deref());
        let now = Utc::now();
        let byte_len = u32::try_from(bytes.len())
            .map_err(|_| "Google Photos thumbnail skipped: invalid byte length".to_owned())?;

        let record = VaultPhotoRecord {
            id: photo_id,
            source,
            external_id: item.id.clone(),
            filename: display_filename,
            taken_at: created.unwrap_or(now),
            ingested_at: now,
            mime_type: info.format.mime().to_owned(),
            byte_len,
            width: info.width,
            height: info.height,
            camera: (!camera.is_empty()).then_some(camera),
            original_width: meta.and_then(|m| m.width).filter(|&w| w > 0),
            original_height: meta.and_then(|m| m.height).filter(|&h| h > 0),
            trust: TrustTaint::UntrustedExternal,
        };
        sink.store()
            .upsert_vault_photo(&record, &bytes)
            .await
            .map_err(|_| "Google Photos thumbnail skipped: vault write failed".to_owned())?;
        Ok(())
    }

    /// The memory of one picked item; `None` if its id is not usable.
    fn item(&self, item: &PickedMediaItem) -> Option<IngestItem> {
        if !valid_media_item_id(&item.id) {
            return None;
        }
        let file = item.media_file.as_ref();
        let meta = file.and_then(|f| f.media_file_metadata.as_ref());
        let filename = one_line(file.and_then(|f| f.filename.as_deref()), MAX_FILENAME_BYTES);
        let mime = one_line(file.and_then(|f| f.mime_type.as_deref()), MAX_FIELD_BYTES);
        let kind = match item.kind.as_deref() {
            Some("VIDEO") => "Video",
            _ => "Photo",
        };
        let created: Option<DateTime<Utc>> = parse_rfc3339(item.create_time.as_deref());
        let make = one_line(meta.and_then(|m| m.camera_make.as_deref()), MAX_FIELD_BYTES);
        let model = one_line(meta.and_then(|m| m.camera_model.as_deref()), MAX_FIELD_BYTES);
        let camera = [make.as_str(), model.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let size = match (meta.and_then(|m| m.width), meta.and_then(|m| m.height)) {
            (Some(w), Some(h)) if w > 0 && h > 0 => Some(format!("{w}x{h}")),
            _ => None,
        };

        let title = if filename.is_empty() { format!("Google Photos {kind}") } else { filename.clone() };
        let mut content = format!("{kind} from Google Photos: {title}");
        if let Some(created) = created {
            content.push_str(&format!("\nTaken: {}", created.to_rfc3339()));
        }
        for (label, value) in [("Type", mime.as_str()), ("Camera", camera.as_str())] {
            if !value.is_empty() {
                content.push_str(&format!("\n{label}: {value}"));
            }
        }
        if let Some(size) = size {
            content.push_str(&format!("\nSize: {size}"));
        }

        let source = google_photos_source(&self.account);
        let dedup_key = compute_dedup_key(&source, "google_photos_item", item.id.as_bytes());
        let now = Utc::now();
        let entry = MemoryEntry {
            id: deterministic_uuid(&dedup_key),
            title,
            content,
            domain: DomainTag::Vision,
            trust: TrustTaint::UntrustedExternal,
            source_refs: vec![format!("{source}:{}", item.id)],
            embedding: None,
            created_at: created.unwrap_or(now),
            updated_at: now,
        };
        Some(IngestItem::new(dedup_key, IngestRecord::Memory(entry)))
    }
}

#[cfg(test)]
#[path = "google_photos_tests.rs"]
mod tests;
