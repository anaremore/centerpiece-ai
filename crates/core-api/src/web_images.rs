//! Inline web image search (Issue #39a, Tier A): the `web__search_images` tool, the RAM-only
//! [`ImageCache`] behind `GET /api/v1/media/image/:id`, and the optional Brave Search key.
//!
//! The browser never requests a third-party image. A search runs here, on the daemon:
//!
//! 1. The query (only the words the model or user asked for, scrubbed of hard PII) goes to one
//!    pinned search API: Brave Search when the owner saved a key, else Wikimedia Commons, else
//!    Openverse. All three are reached over `https` only, through [`PinnedPublicResolver`].
//! 2. Each thumbnail is downloaded through [`PublicOnlyResolver`] (no loopback, private, link-local,
//!    CGNAT or NAT64 address, checked again at every redirect, at most [`MAX_REDIRECTS`]), at most
//!    [`MAX_IMAGE_BYTES`] and [`FETCH_TIMEOUT`], and kept only if [`validate_raster_image`] accepts
//!    its **magic bytes** as JPEG, PNG or WebP within the pixel limits. `Content-Type` is ignored.
//! 3. The accepted bytes go into the [`ImageCache`] under a random opaque id, and the turn gets a
//!    `web_images` card (`card.v1`) that names only those ids. The web app loads them same-origin
//!    from `GET /api/v1/media/image/:id`, which serves the bytes with the content type of the
//!    format that was validated, `nosniff` and `no-store`.
//!
//! The tool lives on the **remote** MCP server `web` (domain `public`, `ReadOnly`), so every call
//! passes the privacy gate (`TaintedContext` -> `CloudCleared`) first: a turn that carries any
//! `LocalOnly` domain, or a policy that asks before `public` leaves (Strict) without consent, sends
//! nothing.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::{
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use core_connectors::netguard::{is_public_host, PinnedPublicResolver, PublicOnlyResolver};
use core_mcp::{
    EffectClass, GateContext, McpError, McpHost, McpInvokeOutcome, McpResult, McpServerConfig,
    McpToolCall, McpToolOutput, RemoteMcpTransport, ToolDescriptor,
};
use core_router::RouteRequest;
use core_store::{AuditStore, SecretVaultStore, SqliteStore};
use core_types::{
    https_host, is_opaque_id, CloudCleared, DomainPolicy, DomainSyncState, DomainTag,
    HardPiiScrub, HydratedCard, ResponseCard, TaintedContext, TrustTaint, WebImageItem,
    WebLinkItem, APP_NAME, MAX_TURN_CARDS, MAX_WEB_IMAGE_ITEMS,
};
use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson, ApiPath},
    records::audit_event,
    to_completion, AppState,
};

/// The server id: the tool is offered as `web__search_images`.
pub const WEB_SERVER_ID: &str = "web";
/// The tool name.
pub const SEARCH_IMAGES: &str = "search_images";
/// Vault key of the owner's Brave Search API key (encrypted at rest like every vault secret).
pub const BRAVE_VAULT_KEY: &str = "connector:brave_search:api_key";

/// Most images held at once.
pub const MAX_CACHE_ENTRIES: usize = 64;
/// Most bytes held at once.
pub const MAX_CACHE_BYTES: usize = 24 * 1024 * 1024;
/// How long an image is served after it was fetched.
pub const CACHE_TTL: Duration = Duration::from_secs(60 * 60);
/// Largest image downloaded; the download stops at the first byte beyond it.
pub const MAX_IMAGE_BYTES: usize = 1024 * 1024;
/// Largest width or height accepted.
pub const MAX_IMAGE_SIDE: u32 = 4096;
/// Most pixels accepted (4096 x 4096).
pub const MAX_IMAGE_PIXELS: u64 = 16_777_216;
/// Most redirects followed for one image.
pub const MAX_REDIRECTS: usize = 3;
/// Longest a single search or image request may take.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest search API answer read.
const MAX_SEARCH_JSON_BYTES: usize = 2 * 1024 * 1024;
/// Longest query sent, in characters.
const MAX_QUERY_CHARS: usize = 200;
/// Most thumbnails downloaded for one search (at most [`MAX_WEB_IMAGE_ITEMS`] are kept).
const MAX_CANDIDATES: usize = 10;
/// Longest Brave key accepted.
const MAX_BRAVE_KEY_LEN: usize = 256;

/// The search APIs, the only hosts the search client can reach.
const WIKIMEDIA_HOST: &str = "commons.wikimedia.org";
const OPENVERSE_HOST: &str = "api.openverse.org";
const BRAVE_HOST: &str = "api.search.brave.com";
const SEARCH_HOSTS: &[&str] = &[WIKIMEDIA_HOST, OPENVERSE_HOST, BRAVE_HOST];

// ---------------------------------------------------------------------------------------------
// Raster validation
// ---------------------------------------------------------------------------------------------

/// The raster formats the proxy serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Jpeg,
    Png,
    Webp,
}

impl ImageFormat {
    #[must_use]
    pub const fn mime(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Webp => "image/webp",
        }
    }
}

/// What [`validate_raster_image`] read from an accepted image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RasterInfo {
    pub format: ImageFormat,
    pub width: u32,
    pub height: u32,
}

/// Why an image was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImageRejection {
    /// Not JPEG, PNG or WebP by its magic bytes (SVG, HTML, GIF, anything else).
    #[error("not a JPEG, PNG or WebP image")]
    NotRaster,
    /// The header that states the size is missing or cut off.
    #[error("the image header is incomplete")]
    Truncated,
    /// Zero, or more than 4096 on a side, or more than 16 777 216 pixels.
    #[error("the image is {width}x{height}, outside the allowed size")]
    Dimensions { width: u32, height: u32 },
    /// An animated WebP.
    #[error("animated images are not accepted")]
    Animated,
}

/// Accepts only a JPEG, PNG or WebP image, decided by its **magic bytes** alone, whose width and
/// height (read from the PNG `IHDR`, the JPEG `SOFn`, or the WebP `VP8`/`VP8L`/`VP8X` header) are
/// both 1 to [`MAX_IMAGE_SIDE`] with at most [`MAX_IMAGE_PIXELS`] pixels. Nothing is decoded.
pub fn validate_raster_image(bytes: &[u8]) -> Result<RasterInfo, ImageRejection> {
    let (format, width, height) = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        let (w, h) = png_size(bytes).ok_or(ImageRejection::Truncated)?;
        (ImageFormat::Png, w, h)
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        let (w, h) = jpeg_size(bytes).ok_or(ImageRejection::Truncated)?;
        (ImageFormat::Jpeg, w, h)
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        let (w, h) = webp_size(bytes)?;
        (ImageFormat::Webp, w, h)
    } else {
        return Err(ImageRejection::NotRaster);
    };
    let pixels = u64::from(width) * u64::from(height);
    if width == 0
        || height == 0
        || width > MAX_IMAGE_SIDE
        || height > MAX_IMAGE_SIDE
        || pixels > MAX_IMAGE_PIXELS
    {
        return Err(ImageRejection::Dimensions { width, height });
    }
    Ok(RasterInfo {
        format,
        width,
        height,
    })
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn le24(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at + 3)?;
    Some(u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2]) << 16))
}

/// The first chunk of a PNG must be a 13-byte `IHDR`.
fn png_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if be32(bytes, 8)? != 13 || bytes.get(12..16)? != b"IHDR" {
        return None;
    }
    Some((be32(bytes, 16)?, be32(bytes, 20)?))
}

/// Walks the JPEG segments to the first frame header (`SOF0`..`SOF15` without `DHT`, `JPG` and
/// `DAC`). A scan or the end of the image before it means there is no size.
fn jpeg_size(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut at = 2;
    loop {
        if *bytes.get(at)? != 0xFF {
            return None;
        }
        while *bytes.get(at)? == 0xFF {
            at += 1;
        }
        let marker = *bytes.get(at)?;
        at += 1;
        match marker {
            0x01 | 0xD0..=0xD8 => continue,
            0xD9 | 0xDA => return None,
            _ => {}
        }
        let len = usize::from(be16(bytes, at)?);
        if len < 2 {
            return None;
        }
        if (0xC0..=0xCF).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            // Length, precision, height and width: a shorter frame header has no size.
            if len < 7 {
                return None;
            }
            let height = be16(bytes, at + 3)?;
            let width = be16(bytes, at + 5)?;
            return Some((u32::from(width), u32::from(height)));
        }
        at = at.checked_add(len)?;
    }
}

fn webp_size(bytes: &[u8]) -> Result<(u32, u32), ImageRejection> {
    let truncated = ImageRejection::Truncated;
    match bytes.get(12..16).ok_or(truncated)? {
        b"VP8X" => {
            let flags = *bytes.get(20).ok_or(truncated)?;
            if flags & 0x02 != 0 {
                return Err(ImageRejection::Animated);
            }
            let width = le24(bytes, 24).ok_or(truncated)? + 1;
            let height = le24(bytes, 27).ok_or(truncated)? + 1;
            Ok((width, height))
        }
        b"VP8 " => {
            if bytes.get(23..26).ok_or(truncated)? != [0x9D, 0x01, 0x2A] {
                return Err(truncated);
            }
            let width = le16(bytes, 26).ok_or(truncated)? & 0x3FFF;
            let height = le16(bytes, 28).ok_or(truncated)? & 0x3FFF;
            Ok((u32::from(width), u32::from(height)))
        }
        b"VP8L" => {
            if *bytes.get(20).ok_or(truncated)? != 0x2F {
                return Err(truncated);
            }
            let bits = u32::from_le_bytes(
                bytes
                    .get(21..25)
                    .ok_or(truncated)?
                    .try_into()
                    .map_err(|_| truncated)?,
            );
            Ok(((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1))
        }
        _ => Err(ImageRejection::NotRaster),
    }
}

// ---------------------------------------------------------------------------------------------
// The RAM cache
// ---------------------------------------------------------------------------------------------

struct CachedImage {
    bytes: Zeroizing<Vec<u8>>,
    format: ImageFormat,
    /// Wall-clock time of the fetch, for "Forget the last 15 min / 1 h".
    created_at: DateTime<Utc>,
    /// Monotonic time of the fetch, for the TTL.
    fetched: Instant,
    /// The chat thread that showed it, once known, so deleting the thread wipes it.
    thread_id: Option<Uuid>,
    last_used: u64,
}

#[derive(Default)]
struct CacheInner {
    entries: HashMap<String, CachedImage>,
    bytes: usize,
    tick: u64,
    /// Threads deleted within the last [`CACHE_TTL`]: a search still in flight for one of them
    /// cannot leave an image behind (see [`ImageCache::insert`]).
    forgotten: HashMap<Uuid, Instant>,
}

/// At most this many deleted threads are remembered; the oldest is dropped first.
const MAX_FORGOTTEN_THREADS: usize = 1024;

tokio::task_local! {
    /// The chat thread whose turn is running in this task (see [`in_turn_of`]).
    static TURN_THREAD: Uuid;
}

/// Runs `turn` as a turn of `thread_id`: every image cached while it runs, by a tool call or a
/// pre-hydration, belongs to that thread from the moment it is stored, so deleting the thread
/// wipes it even if no card ever showed it.
pub(crate) async fn in_turn_of<F: std::future::Future>(thread_id: Uuid, turn: F) -> F::Output {
    TURN_THREAD.scope(thread_id, turn).await
}

fn turn_thread() -> Option<Uuid> {
    TURN_THREAD.try_with(|thread_id| *thread_id).ok()
}

impl CacheInner {
    fn remove(&mut self, id: &str) {
        if let Some(entry) = self.entries.remove(id) {
            self.bytes -= entry.bytes.len();
            // `entry.bytes` is wiped as it drops.
        }
    }

    fn remove_where(&mut self, doomed: impl Fn(&CachedImage) -> bool) -> usize {
        let ids: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| doomed(entry))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &ids {
            self.remove(id);
        }
        ids.len()
    }
}

/// Validated thumbnails in RAM only, by random opaque id: at most [`MAX_CACHE_ENTRIES`] and
/// [`MAX_CACHE_BYTES`] (the least recently used go first), each for [`CACHE_TTL`]. The bytes are
/// wiped when an entry leaves. Never written to disk.
pub struct ImageCache {
    inner: Mutex<CacheInner>,
    ttl: Duration,
}

impl Default for ImageCache {
    fn default() -> Self {
        Self::with_ttl(CACHE_TTL)
    }
}

impl fmt::Debug for ImageCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageCache")
            .field("entries", &self.len())
            .finish_non_exhaustive()
    }
}

impl ImageCache {
    #[must_use]
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            inner: Mutex::default(),
            ttl,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CacheInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores validated bytes and returns their new id. `None` if they are over
    /// [`MAX_IMAGE_BYTES`] or not a valid raster image (checked again here, so nothing else can
    /// ever be served). Inside [`in_turn_of`] the image belongs to that turn's thread at once,
    /// and is refused if the thread was deleted meanwhile.
    pub fn insert(&self, bytes: Zeroizing<Vec<u8>>) -> Option<(String, RasterInfo)> {
        self.insert_for(bytes, turn_thread())
    }

    fn insert_for(
        &self,
        bytes: Zeroizing<Vec<u8>>,
        thread_id: Option<Uuid>,
    ) -> Option<(String, RasterInfo)> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return None;
        }
        let info = validate_raster_image(&bytes).ok()?;
        let now = Instant::now();
        let mut inner = self.lock();
        let ttl = self.ttl;
        inner.remove_where(|entry| now.duration_since(entry.fetched) >= ttl);
        inner
            .forgotten
            .retain(|_, at| now.duration_since(*at) < ttl);
        if thread_id.is_some_and(|thread_id| inner.forgotten.contains_key(&thread_id)) {
            return None;
        }
        while !inner.entries.is_empty()
            && (inner.entries.len() >= MAX_CACHE_ENTRIES
                || inner.bytes + bytes.len() > MAX_CACHE_BYTES)
        {
            let oldest = inner
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(id, _)| id.clone())?;
            inner.remove(&oldest);
        }
        inner.tick += 1;
        let id = Uuid::new_v4().simple().to_string();
        inner.bytes += bytes.len();
        let last_used = inner.tick;
        inner.entries.insert(
            id.clone(),
            CachedImage {
                bytes,
                format: info.format,
                created_at: Utc::now(),
                fetched: now,
                thread_id,
                last_used,
            },
        );
        Some((id, info))
    }

    /// A copy of the bytes of `id` and their format, unless unknown, malformed or expired.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<(Vec<u8>, ImageFormat)> {
        if !is_opaque_id(id) {
            return None;
        }
        let mut inner = self.lock();
        let expired = inner
            .entries
            .get(id)
            .is_some_and(|entry| entry.fetched.elapsed() >= self.ttl);
        if expired {
            inner.remove(id);
            return None;
        }
        inner.tick += 1;
        let tick = inner.tick;
        let entry = inner.entries.get_mut(id)?;
        entry.last_used = tick;
        Some((entry.bytes.to_vec(), entry.format))
    }

    /// Ties the images `ids` to the chat thread that shows them (the first thread wins). Images
    /// for a thread deleted meanwhile are wiped instead.
    pub fn bind_thread<'a>(&self, ids: impl IntoIterator<Item = &'a str>, thread_id: Uuid) {
        let mut inner = self.lock();
        let deleted = inner.forgotten.contains_key(&thread_id);
        for id in ids {
            if deleted {
                inner.remove(id);
            } else if let Some(entry) = inner.entries.get_mut(id) {
                entry.thread_id.get_or_insert(thread_id);
            }
        }
    }

    /// Wipes every image fetched at or after `since`. Returns how many.
    pub fn forget_since(&self, since: DateTime<Utc>) -> usize {
        self.lock().remove_where(|entry| entry.created_at >= since)
    }

    /// Wipes every image shown in `thread_id`, and refuses any that a search still running for
    /// it would add later (for [`CACHE_TTL`]). Returns how many were wiped.
    pub fn forget_thread(&self, thread_id: Uuid) -> usize {
        let mut inner = self.lock();
        if inner.forgotten.len() >= MAX_FORGOTTEN_THREADS {
            let oldest = inner
                .forgotten
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(id, _)| *id);
            if let Some(oldest) = oldest {
                inner.forgotten.remove(&oldest);
            }
        }
        inner.forgotten.insert(thread_id, Instant::now());
        inner.remove_where(|entry| entry.thread_id == Some(thread_id))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes held now.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.lock().bytes
    }
}

// ---------------------------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------------------------

/// Why a search or download failed. Never carries a URL or response text.
#[derive(Debug, thiserror::Error)]
pub enum WebImageError {
    #[error("the address is not allowed")]
    Refused,
    #[error("the response is larger than allowed")]
    TooLarge,
    #[error("the image was rejected: {0}")]
    Rejected(#[from] ImageRejection),
    #[error("HTTP {0}")]
    Status(u16),
    #[error("the request failed")]
    Network,
    #[error("the response could not be read")]
    Malformed,
}

/// Whether `url` may be fetched: `https`, no user info, and a host that is not `localhost` or a
/// non-public IP literal (names are checked again when they resolve, by [`PublicOnlyResolver`]).
/// IP literals never reach a resolver, so this check is what keeps them out.
pub fn check_fetch_url(url: &Url) -> Result<(), WebImageError> {
    let public = url.host().is_some_and(|host| is_public_host(&host));
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() || !public
    {
        return Err(WebImageError::Refused);
    }
    Ok(())
}

/// Reads `stream` into memory, failing as soon as it would pass `cap` bytes: at most `cap` bytes
/// (plus one chunk in flight) are ever held, however long the stream is.
pub async fn read_capped<S, B, E>(mut stream: S, cap: usize) -> Result<Zeroizing<Vec<u8>>, WebImageError>
where
    S: Stream<Item = Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
{
    let mut out = Zeroizing::new(Vec::new());
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| WebImageError::Network)?;
        let chunk = chunk.as_ref();
        if out.len().saturating_add(chunk.len()) > cap {
            return Err(WebImageError::TooLarge);
        }
        if out.capacity() - out.len() < chunk.len() {
            // Grow into a new buffer and wipe the old one, instead of letting `Vec` free it as is.
            let mut bigger = Zeroizing::new(Vec::with_capacity(
                (out.len() + chunk.len()).max(out.capacity() * 2).min(cap),
            ));
            bigger.extend_from_slice(&out);
            out = bigger;
        }
        out.extend_from_slice(chunk);
    }
    Ok(out)
}

/// How the daemon reaches the search APIs and image hosts. Production uses [`HttpsWebImagesNet`];
/// tests use a fake that counts every request.
#[async_trait]
pub trait WebImagesNet: Send + Sync {
    /// `GET`s a search API answer (JSON). `url` is on one of the pinned search hosts.
    async fn search_json(
        &self,
        url: &Url,
        headers: &[(&'static str, Zeroizing<String>)],
    ) -> Result<Value, WebImageError>;
    /// Downloads one image, at most [`MAX_IMAGE_BYTES`].
    async fn fetch_image(&self, url: &Url) -> Result<Zeroizing<Vec<u8>>, WebImageError>;
}

/// The production network: two `reqwest` clients, `https` only, no proxy, [`FETCH_TIMEOUT`].
pub struct HttpsWebImagesNet {
    /// Reaches only [`SEARCH_HOSTS`]; follows no redirect.
    search: reqwest::Client,
    /// Reaches only public addresses; follows at most [`MAX_REDIRECTS`] redirects, each checked.
    images: reqwest::Client,
}

/// A polite `User-Agent` built from the brand (never a hardcoded product name).
fn user_agent() -> String {
    format!(
        "{APP_NAME}/{} (self-hosted personal assistant; web image search)",
        env!("CARGO_PKG_VERSION")
    )
}

impl HttpsWebImagesNet {
    pub fn new() -> Result<Self, WebImageError> {
        let search = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .dns_resolver(Arc::new(PinnedPublicResolver::new(SEARCH_HOSTS)))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .user_agent(user_agent())
            .build()
            .map_err(|_| WebImageError::Network)?;
        let images = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .dns_resolver(Arc::new(PublicOnlyResolver))
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                // `previous` holds the first URL and every redirect so far.
                if attempt.previous().len() > MAX_REDIRECTS {
                    attempt.error("too many redirects")
                } else if check_fetch_url(attempt.url()).is_err() {
                    attempt.error("redirect target refused")
                } else {
                    attempt.follow()
                }
            }))
            .timeout(FETCH_TIMEOUT)
            .user_agent(user_agent())
            .build()
            .map_err(|_| WebImageError::Network)?;
        Ok(Self { search, images })
    }
}

/// Sends `request` and reads its `200` answer, at most `cap` bytes (refused early when the
/// stated length is larger, aborted at the first byte beyond it otherwise).
pub(crate) async fn get_capped(
    request: reqwest::RequestBuilder,
    cap: usize,
) -> Result<Zeroizing<Vec<u8>>, WebImageError> {
    let response = request.send().await.map_err(|_| WebImageError::Network)?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(WebImageError::Status(response.status().as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|len| len > cap as u64)
    {
        return Err(WebImageError::TooLarge);
    }
    read_capped(Box::pin(response.bytes_stream()), cap).await
}

#[async_trait]
impl WebImagesNet for HttpsWebImagesNet {
    async fn search_json(
        &self,
        url: &Url,
        headers: &[(&'static str, Zeroizing<String>)],
    ) -> Result<Value, WebImageError> {
        let pinned = url
            .host_str()
            .is_some_and(|host| SEARCH_HOSTS.contains(&host));
        if !pinned {
            return Err(WebImageError::Refused);
        }
        check_fetch_url(url)?;
        let mut request = self
            .search
            .get(url.clone())
            .header(reqwest::header::ACCEPT, "application/json");
        for (name, value) in headers {
            // A credential: kept out of `Debug` output and HPACK tables.
            let mut value = reqwest::header::HeaderValue::from_str(value.as_str())
                .map_err(|_| WebImageError::Refused)?;
            value.set_sensitive(true);
            request = request.header(*name, value);
        }
        let body = get_capped(request, MAX_SEARCH_JSON_BYTES).await?;
        serde_json::from_slice(&body).map_err(|_| WebImageError::Malformed)
    }

    async fn fetch_image(&self, url: &Url) -> Result<Zeroizing<Vec<u8>>, WebImageError> {
        check_fetch_url(url)?;
        get_capped(self.images.get(url.clone()), MAX_IMAGE_BYTES).await
    }
}

// ---------------------------------------------------------------------------------------------
// Search backends
// ---------------------------------------------------------------------------------------------

/// A search backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Brave,
    Wikimedia,
    Openverse,
}

impl Provider {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Brave => "brave",
            Self::Wikimedia => "wikimedia",
            Self::Openverse => "openverse",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Brave => "Brave Search",
            Self::Wikimedia => "Wikimedia Commons",
            Self::Openverse => "Openverse",
        }
    }

    fn search_url(self, query: &str) -> Url {
        // Bitmaps only: no SVG, whose thumbnails would be rendered by a third party.
        let bitmaps = format!("{query} filetype:bitmap");
        let parsed = match self {
            Self::Wikimedia => Url::parse_with_params(
                "https://commons.wikimedia.org/w/api.php",
                [
                    ("action", "query"),
                    ("generator", "search"),
                    ("gsrsearch", bitmaps.as_str()),
                    ("gsrnamespace", "6"),
                    ("gsrlimit", "12"),
                    ("prop", "imageinfo"),
                    ("iiprop", "url|size|mime"),
                    ("iiurlwidth", "640"),
                    ("format", "json"),
                    ("formatversion", "2"),
                ],
            ),
            Self::Openverse => Url::parse_with_params(
                "https://api.openverse.org/v1/images/",
                [("q", query), ("page_size", "6")],
            ),
            Self::Brave => Url::parse_with_params(
                "https://api.search.brave.com/res/v1/images/search",
                [("q", query), ("count", "10"), ("safesearch", "strict")],
            ),
        };
        parsed.expect("constant base URLs parse")
    }

    /// "More results" on the provider's own site.
    fn more_link(self, query: &str) -> WebLinkItem {
        let url = match self {
            Self::Wikimedia => Url::parse_with_params(
                "https://commons.wikimedia.org/w/index.php",
                [("search", query), ("title", "Special:MediaSearch"), ("type", "image")],
            ),
            Self::Openverse => {
                Url::parse_with_params("https://openverse.org/search/image", [("q", query)])
            }
            Self::Brave => Url::parse_with_params("https://search.brave.com/images", [("q", query)]),
        }
        .expect("constant base URLs parse");
        WebLinkItem {
            title: format!("More on {}", self.label()),
            host: String::new(),
            url: url.into(),
        }
    }

    /// The candidates of an answer, best first.
    fn candidates(self, answer: &Value) -> Vec<Candidate> {
        let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        let mut out: Vec<Candidate> = match self {
            Self::Wikimedia => {
                let mut pages: Vec<&Value> = answer["query"]["pages"]
                    .as_array()
                    .map(|pages| pages.iter().collect())
                    .unwrap_or_default();
                pages.sort_by_key(|page| page["index"].as_u64().unwrap_or(u64::MAX));
                pages
                    .into_iter()
                    .filter_map(|page| {
                        let info = page["imageinfo"].get(0)?;
                        let title = text(&page["title"]);
                        let title = title.strip_prefix("File:").unwrap_or(&title);
                        let title = title
                            .rsplit_once('.')
                            .map_or(title, |(stem, _)| stem)
                            .replace('_', " ");
                        Candidate::new(
                            &title,
                            info["thumburl"].as_str()?,
                            info["descriptionurl"].as_str()?,
                        )
                    })
                    .collect()
            }
            Self::Openverse => answer["results"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| {
                    Candidate::new(
                        &text(&r["title"]),
                        r["thumbnail"].as_str()?,
                        r["foreign_landing_url"].as_str()?,
                    )
                })
                .collect(),
            Self::Brave => answer["results"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| {
                    Candidate::new(
                        &text(&r["title"]),
                        r["thumbnail"]["src"].as_str()?,
                        r["url"].as_str()?,
                    )
                })
                .collect(),
        };
        out.truncate(MAX_CANDIDATES);
        out
    }
}

/// One search result before its thumbnail was fetched.
struct Candidate {
    title: String,
    image_url: Url,
    source_url: String,
}

impl Candidate {
    /// Only results whose thumbnail may be fetched and whose page is a plain `https://` link.
    fn new(title: &str, image_url: &str, source_url: &str) -> Option<Self> {
        let image_url = Url::parse(image_url).ok()?;
        check_fetch_url(&image_url).ok()?;
        https_host(source_url)?;
        Some(Self {
            title: title.to_owned(),
            image_url,
            source_url: source_url.to_owned(),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------------------------

/// Web image search: the network, the RAM cache, and whether the built-in `web` tools are ours.
/// Issue #97: also the daemon-side web search (`web__search`) of the same server.
pub struct WebImages {
    net: Arc<dyn WebImagesNet>,
    pub(crate) cache: ImageCache,
    pub(crate) search: Arc<crate::web_search::WebSearch>,
    /// The built-in server `web` is registered (not one of `config.toml`). Only its results ever
    /// become a card.
    registered: AtomicBool,
}

impl fmt::Debug for WebImages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebImages")
            .field("cache", &self.cache)
            .field("registered", &self.registered.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl WebImages {
    #[must_use]
    pub fn new(net: Arc<dyn WebImagesNet>) -> Self {
        Self {
            net,
            cache: ImageCache::default(),
            search: Arc::new(crate::web_search::WebSearch::unavailable()),
            registered: AtomicBool::new(false),
        }
    }

    /// The same service with `search` behind `web__search` (Issue #97).
    #[must_use]
    pub fn with_search(mut self, search: Arc<crate::web_search::WebSearch>) -> Self {
        self.search = search;
        self
    }

    /// The image network, to build a sibling service with another search network.
    pub(crate) fn net(&self) -> Arc<dyn WebImagesNet> {
        Arc::clone(&self.net)
    }

    /// The production service. Without a usable TLS client, every search fails (and says so).
    #[must_use]
    pub fn production() -> Self {
        let images = match HttpsWebImagesNet::new() {
            Ok(net) => Self::new(Arc::new(net)),
            Err(err) => {
                tracing::warn!(error = %err, "web image search is unavailable");
                Self::new(Arc::new(Unavailable))
            }
        };
        images.with_search(Arc::new(crate::web_search::WebSearch::production()))
    }

    /// The images held in RAM.
    pub fn cache(&self) -> &ImageCache {
        &self.cache
    }

    pub(crate) fn is_registered(&self) -> bool {
        self.registered.load(Ordering::SeqCst)
    }

    /// Searches for `query` (already scrubbed) and fetches, validates and caches the thumbnails.
    /// Brave first when a key is saved, then Wikimedia Commons, then Openverse: the first that
    /// yields at least one image answers.
    async fn search(&self, store: &SqliteStore, query: &str) -> Result<ResponseCard, String> {
        let brave_key = store
            .get_secret(BRAVE_VAULT_KEY)
            .await
            .map_err(|_| "The saved search settings could not be read.".to_owned())?
            .and_then(|key| match String::from_utf8(key.to_vec()) {
                Ok(key) => Some(Zeroizing::new(key)),
                Err(err) => {
                    // Not a usable key: its bytes are still wiped.
                    drop(Zeroizing::new(err.into_bytes()));
                    None
                }
            });
        let mut providers = Vec::new();
        if brave_key.is_some() {
            providers.push(Provider::Brave);
        }
        providers.extend([Provider::Wikimedia, Provider::Openverse]);
        let mut last = None;
        for provider in providers {
            let headers: Vec<(&'static str, Zeroizing<String>)> = match (provider, &brave_key) {
                (Provider::Brave, Some(key)) => vec![("x-subscription-token", key.clone())],
                _ => Vec::new(),
            };
            let answer = match self
                .net
                .search_json(&provider.search_url(query), &headers)
                .await
            {
                Ok(answer) => answer,
                Err(err) => {
                    tracing::warn!(provider = provider.as_str(), error = %err, "web image search failed");
                    continue;
                }
            };
            let items = self.hydrate(provider.candidates(&answer)).await;
            let card = ResponseCard::WebImages {
                query: query.to_owned(),
                provider: provider.as_str().to_owned(),
                links: vec![provider.more_link(query)],
                items,
            };
            if matches!(&card, ResponseCard::WebImages { items, .. } if !items.is_empty()) {
                return Ok(card);
            }
            last = Some(card);
        }
        last.ok_or_else(|| "No image search service could be reached.".to_owned())
    }

    /// Downloads the candidates' thumbnails at once and keeps, in order, the first
    /// [`MAX_WEB_IMAGE_ITEMS`] that pass [`validate_raster_image`].
    async fn hydrate(&self, candidates: Vec<Candidate>) -> Vec<WebImageItem> {
        let fetched = futures_util::future::join_all(
            candidates
                .iter()
                .map(|candidate| self.net.fetch_image(&candidate.image_url)),
        )
        .await;
        let mut items = Vec::new();
        for (candidate, bytes) in candidates.into_iter().zip(fetched) {
            if items.len() >= MAX_WEB_IMAGE_ITEMS {
                break;
            }
            let bytes = match bytes {
                Ok(bytes) => bytes,
                Err(err) => {
                    tracing::debug!(error = %err, "a web image was not fetched");
                    continue;
                }
            };
            if let Err(rejection) = validate_raster_image(&bytes) {
                tracing::debug!(%rejection, "a web image was rejected");
                continue;
            }
            let Some((id, info)) = self.cache.insert(bytes) else {
                continue;
            };
            items.push(WebImageItem {
                id,
                alt: candidate.title.clone(),
                title: candidate.title,
                source_host: String::new(),
                source_url: candidate.source_url,
                width: info.width,
                height: info.height,
            });
        }
        items
    }
}

/// The network when no TLS client could be built.
struct Unavailable;

#[async_trait]
impl WebImagesNet for Unavailable {
    async fn search_json(
        &self,
        _: &Url,
        _: &[(&'static str, Zeroizing<String>)],
    ) -> Result<Value, WebImageError> {
        Err(WebImageError::Network)
    }

    async fn fetch_image(&self, _: &Url) -> Result<Zeroizing<Vec<u8>>, WebImageError> {
        Err(WebImageError::Network)
    }
}

/// The query as it may leave: hard PII (SSNs, card numbers, API keys, bearer tokens, private keys)
/// removed with their placeholders, control characters dropped, whitespace squeezed, at most
/// [`MAX_QUERY_CHARS`]. `None` if nothing is left to search for.
#[must_use]
pub fn outbound_query(raw: &str) -> Option<String> {
    let mut query = raw.to_owned();
    let redactions = query.scrub_hard_pii();
    for kind in redactions {
        query = query.replace(kind.placeholder(), " ");
    }
    let query: String = query
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MAX_QUERY_CHARS)
        .collect();
    let query = query.trim().to_owned();
    (!query.is_empty()).then_some(query)
}

// ---------------------------------------------------------------------------------------------
// The `web` tool server
// ---------------------------------------------------------------------------------------------

/// Words that make the tool relevant; it is offered only when one of them is in the message.
const REQUIRED_KEYWORDS: &[&str] = &[
    "image", "images", "photo", "photos", "picture", "pictures", "pic", "pics", "show", "look",
    "looks", "diagram", "visual", "see",
];

/// The server: remote (a third party sees the query), `public`, read-only.
///
/// Issue #97: its `search` tool (`web__search`) is never ranked by keywords (its required keyword
/// can never be a request word); `chat::offered_tools` offers it only through
/// [`crate::web_search::web_search_offered`].
#[must_use]
pub fn web_server_config() -> McpServerConfig {
    McpServerConfig::new(WEB_SERVER_ID, DomainTag::Public)
        .with_effect(SEARCH_IMAGES, EffectClass::ReadOnly)
        .with_effect(crate::web_search::SEARCH_WEB, EffectClass::ReadOnly)
        .with_keywords(REQUIRED_KEYWORDS.iter().copied())
        .with_keywords(["search", "web", "like"])
        .with_tool_required_keywords(SEARCH_IMAGES, REQUIRED_KEYWORDS.iter().copied())
        .with_tool_required_keywords(
            crate::web_search::SEARCH_WEB,
            [crate::web_search::NEVER_RANKED],
        )
}

fn descriptors() -> Vec<ToolDescriptor> {
    vec![crate::web_search::descriptor(), ToolDescriptor {
        name: SEARCH_IMAGES.to_owned(),
        description: "Search the public web for images of a general topic (animals, places, objects, \
            art, diagrams) and show them to the user as a card. Only for things in the world, never \
            the user's own photos. The query must not contain personal details."
            .to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "What to find images of, e.g. nudibranchs" }
            },
            "required": ["query"],
            "additionalProperties": false
        }),
    }]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    query: String,
}

fn answer(text: impl Into<String>, is_error: bool) -> McpToolOutput {
    McpToolOutput {
        content: vec![json!({ "type": "text", "text": text.into() })],
        structured_content: None,
        is_error,
    }
}

/// The in-process transport behind `web__search_images` and `web__search` (Issue #97). It is a
/// **remote** transport: it can only be handed a `CloudCleared` call.
pub struct WebImageTools {
    service: Arc<WebImages>,
    store: Arc<SqliteStore>,
}

#[async_trait]
impl RemoteMcpTransport for WebImageTools {
    fn fingerprint(&self) -> String {
        "builtin:web:v2".to_owned()
    }

    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Ok(descriptors())
    }

    async fn call_tool(&self, call: CloudCleared<McpToolCall>) -> McpResult<McpToolOutput> {
        if call.payload().tool_name() == crate::web_search::SEARCH_WEB {
            return Ok(crate::web_search::call(&self.service, &self.store, call).await);
        }
        let call = call.into_inner();
        if call.tool_name() != SEARCH_IMAGES {
            return Err(McpError::UnknownTool);
        }
        let Ok(args) = serde_json::from_str::<SearchArgs>(call.arguments_json()) else {
            return Ok(answer("The arguments of search_images are not valid.", true));
        };
        let Some(query) = outbound_query(&args.query) else {
            return Ok(answer("There is nothing to search for.", true));
        };
        let mut card = match self.service.search(&self.store, &query).await {
            Ok(card) => card,
            Err(text) => return Ok(answer(text, true)),
        };
        // Provider titles are untrusted: cleaned (controls, bidi and zero-width characters out,
        // bounded) before the model reads them.
        card.enforce_bounds();
        let ResponseCard::WebImages { items, provider, .. } = &card else {
            unreachable!("search returns a web_images card");
        };
        let label = match provider.as_str() {
            "brave" => Provider::Brave.label(),
            "openverse" => Provider::Openverse.label(),
            _ => Provider::Wikimedia.label(),
        };
        let mut text = if items.is_empty() {
            format!("No usable images were found for \"{query}\" on {label}.")
        } else {
            format!(
                "{} images of \"{query}\" from {label} are shown to the user as a card above your \
                 answer. Do not write image links or markdown images; describe briefly what they show.",
                items.len()
            )
        };
        for (n, item) in items.iter().enumerate() {
            text.push_str(&format!("\n{}. {} ({})", n + 1, item.title, item.source_host));
        }
        Ok(McpToolOutput {
            content: vec![json!({ "type": "text", "text": text })],
            structured_content: Some(json!({ "card": card })),
            is_error: items.is_empty(),
        })
    }
}

/// Registers the built-in `web` server on `mcp`, unless one with that id exists (one from
/// `config.toml` is left alone). Returns `Ok(true)` only when this call registered it.
pub async fn register_web_tools(
    mcp: &McpHost,
    service: Arc<WebImages>,
    store: Arc<SqliteStore>,
) -> McpResult<bool> {
    if mcp.locality(WEB_SERVER_ID).is_some() {
        tracing::warn!("an MCP server named web is configured; the built-in web image search is not added");
        return Ok(false);
    }
    mcp.register_remote(
        web_server_config(),
        Arc::new(WebImageTools {
            service: Arc::clone(&service),
            store,
        }),
    )?;
    mcp.refresh_tools(WEB_SERVER_ID).await?;
    service.registered.store(true, Ordering::SeqCst);
    Ok(true)
}

/// Adds the built-in web image search to the daemon's MCP host. Called after the servers of
/// `config.toml` are registered, so one of them named `web` wins.
pub async fn start_web_tools(state: &AppState) {
    // Issue #97b: a SearXNG address may never name a port of this app's own services.
    state
        .web_images
        .search
        .set_reserved_ports(Arc::new(crate::web_search::DaemonPorts::of(state)));
    match register_web_tools(&state.mcp, Arc::clone(&state.web_images), Arc::clone(&state.store)).await {
        Ok(true) => tracing::info!("web image search added"),
        Ok(false) => {}
        Err(err) => tracing::warn!(error = %err, "web image search could not be added"),
    }
}

/// The `web_images` card of a turn's finished tool calls, if the built-in `web__search_images`
/// ran and found images: the last successful search is shown. The images of EVERY successful
/// search are tied to `thread_id`, so deleting the thread wipes them all.
pub(crate) fn card_from_results(
    service: &WebImages,
    results: &[(McpToolCall, TaintedContext<McpToolOutput>)],
    thread_id: Uuid,
) -> Option<HydratedCard> {
    if !service.is_registered() {
        return None;
    }
    let cards: Vec<ResponseCard> = results
        .iter()
        .filter(|(call, _)| call.server_id() == WEB_SERVER_ID && call.tool_name() == SEARCH_IMAGES)
        .map(|(_, output)| output.as_local_ref())
        .filter(|output| !output.is_error)
        .filter_map(|output| {
            let card = output.structured_content.as_ref()?.get("card")?.clone();
            let mut card: ResponseCard = serde_json::from_value(card).ok()?;
            card.enforce_bounds();
            let ResponseCard::WebImages { items, .. } = &card else {
                return None;
            };
            service
                .cache
                .bind_thread(items.iter().map(|item| item.id.as_str()), thread_id);
            (!items.is_empty()).then_some(card)
        })
        .collect();
    let card = cards.into_iter().last()?;
    Some(HydratedCard {
        domain: DomainTag::Public,
        trust: TrustTaint::UntrustedExternal,
        sync: DomainSyncState::LiveWeb,
        card,
    })
}

/// `cards` with `web` in place of any earlier card of its kind (`web_images` or, Issue #97,
/// `web_search`), within [`MAX_TURN_CARDS`].
pub(crate) fn with_web_card(cards: &[HydratedCard], web: HydratedCard) -> Vec<HydratedCard> {
    let mut out: Vec<HydratedCard> = cards
        .iter()
        .filter(|card| card.card.kind() != web.card.kind())
        .cloned()
        .collect();
    out.truncate(MAX_TURN_CARDS - 1);
    out.push(web);
    out
}

/// Words of a request for images that say nothing about what to find. Issue #96: also the words
/// of "search the web for …" / "get me …" / "fetch …" / "pull up …" requests.
const REQUEST_WORDS: &[&str] = &[
    "a", "an", "any", "can", "could", "display", "do", "does", "fetch", "find", "for", "get",
    "give", "i", "image", "images", "internet", "like", "look", "looks", "me", "of", "online",
    "photo", "photos", "pic", "pics", "picture", "pictures", "please", "pull", "search",
    "searching", "see", "show", "some", "the", "up", "web", "what", "would", "you",
];
/// Nouns that ask for images.
const IMAGE_NOUNS: &[&str] = &["image", "images", "photo", "photos", "picture", "pictures", "pic", "pics"];
/// Unambiguous verbs that ask to be shown something.
const SHOW_VERBS: &[&str] = &["show", "see", "find", "display", "look"];

/// Whether `tokens` (with an image noun at `noun_at`) is an explicit request to be shown images
/// rather than a technical question or unrelated sentence mentioning `get`/`fetch`/`pull`/`search`
/// (Issue #96 Fix R1, SF-1 / S2).
fn is_explicit_image_request(message: &str, tokens: &[&str], noun_at: usize) -> bool {
    if message.contains('\n')
        || message.contains("()")
        || message.contains("::")
        || message.contains('`')
    {
        return false;
    }
    if let [first, second, ..] = tokens {
        if matches!(
            (*first, *second),
            ("how", "do" | "does" | "to" | "can") | ("why", "do" | "does" | "is" | "are" | "did")
        ) {
            return false;
        }
    }
    let before = &tokens[..noun_at];
    if before.iter().any(|t| SHOW_VERBS.contains(t)) {
        return true;
    }
    // "search [the web/internet/online] for <image>"
    if let Some(search_at) = before.iter().position(|t| *t == "search" || *t == "searching") {
        if before[search_at + 1..].contains(&"for") {
            return true;
        }
    }
    // "pull up <image>"
    if before.windows(2).any(|w| w == ["pull", "up"]) {
        return true;
    }
    // "get me <image>" or leading "[please|can you|could you] fetch <image>"
    let lead_end = match before {
        ["please", ..] => 1,
        ["can" | "could", "you", ..] => 2,
        _ => 0,
    };
    let rest = &before[lead_end..];
    if matches!(rest, ["get", "me", ..] | ["fetch", ..]) {
        return true;
    }
    // Bare noun phrase like "pictures of Japanese joinery".
    tokens.get(noun_at + 1) == Some(&"of")
        && !matches!(tokens.first(), Some(&"i" | &"we" | &"my" | &"our"))
}

/// Issue #39a: what to search for when `message` explicitly asks to see images ("show me photos
/// of nudibranchs", "pictures of Japanese joinery"), else `None`.
///
/// Issue #99 (`ADR-060`): only the fallback for a turn the local intent router (Stage 3) did not
/// answer; its `image_query` ([`RouteRequest::image_query`]) is used first.
#[must_use]
pub fn explicit_image_query(message: &str) -> Option<String> {
    let lower = message.to_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !(c.is_alphanumeric() || c == '\''))
        .filter(|t| !t.is_empty())
        .collect();
    let noun_at = tokens.iter().position(|t| IMAGE_NOUNS.contains(t))?;
    if !is_explicit_image_request(message, &tokens, noun_at) {
        return None;
    }
    let topic: Vec<&str> = tokens
        .into_iter()
        .filter(|t| !REQUEST_WORDS.contains(t))
        .collect();
    outbound_query(&topic.join(" "))
}

/// What to search for before a turn, or `None` when [`prehydrate_for_text_only_cloud`] must not:
/// the built-in tool is registered, a cloud backend exists that cannot use tools
/// (`cloud_takes_tools == Some(false)`), the turn may go to it, its thread is not locked to this
/// device (`locked_local`), the message does not lean on earlier turns (which may hold private
/// data the query would be about), everything it carries is `public`, `public` is
/// `CloudAllowed`, and the message explicitly asks to see images: Stage 3's `image_query`
/// (Issue #99), else the offline word-list fallback ([`explicit_image_query`]).
///
/// Issue #99 review: nothing is searched on a turn that dropped the private topic of the turn
/// before it (`RouteRequest::public_search_blocked`, SF1), and Stage 3's `image_query` counts
/// only when the message itself has a visual word ([`asks_to_see`], SF2): Stage 3 may refine the
/// query, never start an outbound search on its own.
pub(crate) fn prehydration_query(
    registered: bool,
    cloud_takes_tools: Option<bool>,
    public_policy: DomainPolicy,
    locked_local: bool,
    request: &RouteRequest,
) -> Option<String> {
    if !registered
        || cloud_takes_tools != Some(false)
        || request.target == core_router::RouteTarget::ForceLocal
        || public_policy != DomainPolicy::CloudAllowed
        || locked_local
        || request.public_search_blocked
        || core_types::back_reference(&request.user_message) != core_types::BackReference::None
    {
        return None;
    }
    let only_public = request.input_domains.iter().all(|d| *d == DomainTag::Public)
        && request.retrieved_memories.iter().all(|r| r.domain == DomainTag::Public)
        && request
            .verified_cards
            .iter()
            .all(|c| c.domain == DomainTag::Public && c.card.domain() == DomainTag::Public);
    if !only_public {
        return None;
    }
    match request.image_query.as_deref() {
        Some(query) if asks_to_see(&request.user_message) => outbound_query(query),
        Some(_) => None,
        None => explicit_image_query(&request.user_message),
    }
}

/// Issue #99 review (SF2): whether `message` has a visual word of [`REQUIRED_KEYWORDS`] ("show",
/// "photos", "pictures", "see", …), the same words the `web__search_images` tool needs to be
/// offered at all. Deterministic: no model decides it.
pub(crate) fn asks_to_see(message: &str) -> bool {
    message
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .any(|word| REQUIRED_KEYWORDS.iter().any(|k| k.eq_ignore_ascii_case(word)))
}

/// Issue #39a: for a cloud backend that cannot use tools (a text-only subscription CLI), a turn
/// that explicitly asks to see images of a `public` topic gets its `web_images` card before the
/// model answers. Only when the turn is `public` alone (nothing retrieved or carded under another
/// domain), may go to the cloud, and `public` is `CloudAllowed`; the search itself still passes
/// the privacy gate as a `ReadOnly` call of the `web` server.
pub(crate) async fn prehydrate_for_text_only_cloud(
    state: &AppState,
    request: &RouteRequest,
) -> Option<HydratedCard> {
    let service = &state.web_images;
    // Issue #45: a turn with attached files stays local; nothing about it is searched for.
    if !service.is_registered() || request.attachments.is_some() {
        return None;
    }
    let cloud_takes_tools = state.router.cloud_info().map(|cloud| cloud.supports_tools);
    let policy = state.router.policy().await;
    // A thread that cannot be read (or was deleted) is treated as locked.
    let locked_local = match core_store::ThreadStore::get_thread(state.store.as_ref(), request.thread_id).await {
        Ok(Some(thread)) => thread.locked_local,
        _ => true,
    };
    let query = prehydration_query(
        service.is_registered(),
        cloud_takes_tools,
        policy.policy_for(DomainTag::Public),
        locked_local,
        request,
    )?;
    let mut arguments = serde_json::Map::new();
    arguments.insert("query".to_owned(), Value::String(query));
    let call = McpToolCall::new(WEB_SERVER_ID, SEARCH_IMAGES, &arguments).ok()?;
    let mut tainted = TaintedContext::new_multi(
        call.clone(),
        request.input_domains.iter().copied(),
        request.input_trust,
    )
    .with_thread_id(request.thread_id);
    if locked_local {
        // Unreachable through `prehydration_query`; kept so a locked thread can never send.
        tainted = tainted.force_local();
    }
    let gate = GateContext {
        policy: &policy,
        consent: None,
        is_unattended: false,
    };
    match state.mcp.invoke(tainted, gate).await {
        Ok(McpInvokeOutcome::Completed { output }) => {
            card_from_results(service, &[(call, output)], request.thread_id)
        }
        Ok(McpInvokeOutcome::ApprovalRequired { .. }) => None,
        Err(err) => {
            tracing::debug!(error = %err, "no web images before a text-only cloud turn");
            None
        }
    }
}

/// Issue #39a: the turn `request` with its pre-hydrated `web_images` card, if
/// [`prehydrate_for_text_only_cloud`] found one. No tool is offered then: the images are already
/// there, the text-only cloud could not call any tool, and any tool left on the turn would move it
/// to the local model (`cloud_backend_cannot_use_tools`).
///
/// Issue #43: not only the search tool. Tools are picked by word overlap, so "Show me images from
/// the web" also drew `spotify__play` (its description says "from") and the turn stayed local.
/// Pre-hydration only runs when everything the turn carries is `public` and the message explicitly
/// asks to see images, so another tool on it was matched by chance. Nothing about privacy changes:
/// the router still applies the turn's domains, taint and pins. Runs inside the turn's
/// cancellable task.
pub(crate) async fn with_prehydrated_card(state: &AppState, mut request: RouteRequest) -> RouteRequest {
    if let Some(card) = prehydrate_for_text_only_cloud(state, &request).await {
        request.verified_cards = with_web_card(&request.verified_cards, card);
        request.tools.clear();
    }
    request
}

// ---------------------------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------------------------

/// `GET /api/v1/media/image/:id`: a cached image, same-origin, for the web app and paired devices
/// alike. `404` for an unknown, expired or malformed id.
pub async fn serve_image(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<String>,
) -> Result<Response, ApiError> {
    let (bytes, format) = state
        .web_images
        .cache
        .get(&id)
        .ok_or_else(|| ApiError::not_found("image"))?;
    let mut response = (StatusCode::OK, bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(format.mime()));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("inline"),
    );
    Ok(response)
}

/// `GET /api/v1/connectors/brave-search/status` (this machine only): whether a key is saved.
/// Never the key.
pub async fn brave_status(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let configured = state.store.get_secret(BRAVE_VAULT_KEY).await?.is_some();
    Ok(Json(json!({ "configured": configured })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BraveKeyRequest {
    #[serde(with = "crate::connectors::zstr")]
    api_key: Zeroizing<String>,
}

/// `POST /api/v1/connectors/brave-search` (this machine only): saves the owner's Brave Search
/// API key, encrypted in the vault. The key is never echoed or logged.
pub async fn brave_save(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(body): ApiJson<BraveKeyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let key = body.api_key.trim();
    if key.is_empty()
        || key.len() > MAX_BRAVE_KEY_LEN
        || !key.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ApiError::invalid(
            "api_key must be 1 to 256 visible ASCII characters",
        ));
    }
    let key = Zeroizing::new(key.to_owned());
    to_completion(async move {
        state.store.put_secret(BRAVE_VAULT_KEY, key.as_bytes()).await?;
        let event = audit_event(actor, "brave_search_key", "saved", json!({}));
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({ "configured": true })))
    })
    .await
}

/// `DELETE /api/v1/connectors/brave-search` (this machine only): forgets the key. Searches then
/// use Wikimedia Commons and Openverse again.
pub async fn brave_delete(
    State(state): State<AppState>,
    actor: Actor,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let removed = state.store.delete_secret(BRAVE_VAULT_KEY).await?;
        let event = audit_event(actor, "brave_search_key", "deleted", json!({ "removed": removed }));
        state.store.append_audit_event(&event).await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

#[cfg(test)]
#[path = "web_images_tests.rs"]
mod tests;
