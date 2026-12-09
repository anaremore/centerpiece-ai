//! Vault-backed pull connectors (Issue #13a): mailboxes (IMAP) and calendars (`.ics` / CalDAV)
//! added in the web app, without editing `config.toml` and without a restart.
//!
//! A connector's settings and credentials are one JSON value in the encrypted `SecretVaultStore`,
//! under `connector:imap:<slug>` or `connector:caldav:<slug>` (SimpleFIN keeps its own key, see
//! [`crate::simplefin_claim`]). Passwords and `.ics` URLs (which carry capability tokens) live in
//! `Zeroizing` memory, and are never returned by the API, logged, or written to the audit log,
//! whose events carry only `slug`, `kind`, `preset` and the outcome.
//!
//! Every vault connector is *public-only*: `https://` (or implicit-TLS IMAP) to a public internet
//! host, with every name resolved to public addresses only at each connection
//! ([`core_connectors::netguard`]). A loopback bridge such as Proton Mail Bridge stays a
//! `config.toml` feature. A connector is tested before it is saved, through [`ConnectorTester`],
//! which tests replace so that they never reach the internet.
//!
//! [`ConnectorSupervisor`] runs the pollers of vault connectors: adding, replacing or deleting
//! one starts or stops its poller at once and updates the Zone 1 [`OsTopology`] connector domains.
//! It also runs the Google Workspace pollers of connected Google accounts (Issue #13c), one per
//! granted service, keyed by their namespaced cursor slug `google:<account>:<service>`, and the
//! Spotify listening-history poller of each connected Spotify account (Issue #26b), keyed
//! `spotify:<account>`.
//!
//! It runs the pull connectors of `config.toml` too, so that every poller reports the same live
//! sync health (Issue #24): whether it is syncing now, when it last tried and succeeded, and a
//! fixed plain-English reason for its last failure ([`sync_error_message`]), never the error's
//! own text. `POST /connectors/:slug/sync` wakes a poller from its sleep at once, at most once per
//! [`SYNC_NOW_COOLDOWN`].
//!
//! The mutating routes are for the browser on this machine only: none of them is part of the API
//! that paired devices reach through the relay.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use chrono::{DateTime, Utc};
use core_connectors::{
    spotify_cursor_slug, CaldavConfig, CaldavPoller, ConnectorError, GoogleService,
    GoogleWorkspacePoller, SpotifyHistoryPoller,
    GoogleWorkspaceSource, ImapAuth, ImapConfig, ImapPoller, IngestSink, IngestSourceConfig,
    IngestStats, JmapSessionConfig, JmapSessionPoller, SimplefinConfig, SimplefinPoller,
    DEFAULT_IMAPS_PORT,
};
use core_router::ModelRouter;
use core_store::{AuditStore, SecretVaultStore, SqliteStore, StoreResult, SyncCursorStore};
use core_types::{DomainTag, OsTopology, TrustTaint};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    sync::{watch, Notify},
    task::JoinHandle,
    time::timeout,
};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::{
    auth::Actor,
    error::{ApiError, ApiPath},
    records::audit_event,
    simplefin_claim::{simplefin_slug_of_vault_key, simplefin_vault_key, valid_slug},
    to_completion, AppState,
};

/// How often vault connectors are polled, like the `config.toml` defaults.
pub const IMAP_POLL_PERIOD: Duration = Duration::from_secs(300);
pub const CALDAV_POLL_PERIOD: Duration = Duration::from_secs(900);
pub const SIMPLEFIN_POLL_PERIOD: Duration = Duration::from_secs(14_400);
/// How often the Google Workspace pollers run (Issue #13c).
pub const GMAIL_POLL_PERIOD: Duration = Duration::from_secs(300);
pub const GOOGLE_CALENDAR_POLL_PERIOD: Duration = Duration::from_secs(900);
pub const GOOGLE_TASKS_POLL_PERIOD: Duration = Duration::from_secs(900);
pub const GOOGLE_CONTACTS_POLL_PERIOD: Duration = Duration::from_secs(3_600);
/// Google Health (Issue #13d): watch data reaches Google in batches, so hourly is enough.
pub const GOOGLE_HEALTH_POLL_PERIOD: Duration = Duration::from_secs(3_600);
/// Spotify listening history (Issue #26b): 20 plays per poll, more than 10 minutes of music.
pub const SPOTIFY_HISTORY_POLL_PERIOD: Duration = Duration::from_secs(600);
/// Least time between two manual syncs of one connector (Issue #24). More often answers `429`.
pub const SYNC_NOW_COOLDOWN: Duration = Duration::from_secs(15);
/// Longest `last_error` the status API reports.
pub const MAX_SYNC_ERROR_LEN: usize = 160;
/// How long running polls may take to stop at shutdown.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a connection test may take before the request gives up.
const TEST_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_HOST_LEN: usize = 253;
const MAX_USERNAME_LEN: usize = 320;
const MAX_SECRET_LEN: usize = 1024;
const MAX_URL_LEN: usize = 2048;
const MAX_MAILBOX_LEN: usize = 256;

const IMAP_PREFIX: &str = "connector:imap:";
const CALDAV_PREFIX: &str = "connector:caldav:";
/// Philips Hue bridges (Issue #25a): not a poller, see [`crate::hue`].
const HUE_PREFIX: &str = "connector:hue:";

/// Vault key of a paired Hue bridge (Issue #25a).
#[must_use]
pub fn hue_vault_key(slug: &str) -> String {
    format!("{HUE_PREFIX}{slug}")
}

/// The slug of a key made by [`hue_vault_key`], if it is valid.
#[must_use]
pub fn hue_slug_of_vault_key(key: &str) -> Option<&str> {
    key.strip_prefix(HUE_PREFIX).filter(|slug| valid_slug(slug))
}

/// What kind of source a connector is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorKind {
    Imap,
    Caldav,
    Simplefin,
    /// Only from `config.toml`.
    Jmap,
    /// A Google Workspace poller of a connected Google account (Issue #13c). Its account lives
    /// under the Google OAuth vault keys, not under a connector key.
    Google,
    /// The listening-history poller of a connected Spotify account (Issue #26b). Its account
    /// lives under the Spotify OAuth vault keys.
    Spotify,
}

impl ConnectorKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Caldav => "caldav",
            Self::Simplefin => "simplefin",
            Self::Jmap => "jmap",
            Self::Google => "google",
            Self::Spotify => "spotify",
        }
    }

    /// The domain the connector's records are stored under.
    #[must_use]
    pub const fn domain(self) -> DomainTag {
        match self {
            Self::Imap | Self::Jmap | Self::Google => DomainTag::Email,
            Self::Caldav => DomainTag::Calendar,
            Self::Simplefin => DomainTag::Finance,
            Self::Spotify => DomainTag::Media,
        }
    }

    /// The kinds the vault can hold.
    const VAULT: [Self; 3] = [Self::Imap, Self::Caldav, Self::Simplefin];

    fn of_path(raw: &str) -> Option<Self> {
        Self::VAULT.into_iter().find(|kind| kind.as_str() == raw)
    }
}

/// A connector set in `config.toml`, which the web app shows but cannot change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredConnector {
    pub kind: ConnectorKind,
    pub slug: String,
}

/// Vault key of a vault connector.
#[must_use]
pub fn connector_vault_key(kind: ConnectorKind, slug: &str) -> String {
    match kind {
        ConnectorKind::Imap => format!("{IMAP_PREFIX}{slug}"),
        ConnectorKind::Caldav => format!("{CALDAV_PREFIX}{slug}"),
        ConnectorKind::Simplefin | ConnectorKind::Jmap => simplefin_vault_key(slug),
        ConnectorKind::Google => core_connectors::oauth::google_tokens_key(slug),
        ConnectorKind::Spotify => core_connectors::spotify_oauth::spotify_tokens_key(slug),
    }
}

/// The kind and slug of a key made by [`connector_vault_key`]. Hue bridges are not pollers and
/// are never returned ([`hue_slug_of_vault_key`]).
#[must_use]
pub fn connector_of_vault_key(key: &str) -> Option<(ConnectorKind, &str)> {
    if key.starts_with(HUE_PREFIX) {
        return None;
    }
    if let Some(slug) = simplefin_slug_of_vault_key(key) {
        return Some((ConnectorKind::Simplefin, slug));
    }
    let (kind, slug) = if let Some(slug) = key.strip_prefix(IMAP_PREFIX) {
        (ConnectorKind::Imap, slug)
    } else {
        (ConnectorKind::Caldav, key.strip_prefix(CALDAV_PREFIX)?)
    };
    valid_slug(slug).then_some((kind, slug))
}

/// Serde for `Zeroizing<String>`: the value is never held in a plain `String` that outlives it.
pub(crate) mod zstr {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(value: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(d).map(Zeroizing::new)
    }

    pub mod opt {
        use serde::{Deserialize, Deserializer, Serializer};
        use zeroize::Zeroizing;

        #[allow(clippy::ref_option)]
        pub fn serialize<S: Serializer>(
            value: &Option<Zeroizing<String>>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match value {
                Some(value) => s.serialize_some(value.as_str()),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<Zeroizing<String>>, D::Error> {
            Option::<String>::deserialize(d).map(|value| value.map(Zeroizing::new))
        }
    }
}

/// Built-in mail settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImapPreset {
    /// `imap.gmail.com:993` with a Google App Password.
    Gmail,
    /// `imap.mail.me.com:993` with an Apple app-specific password.
    Icloud,
    /// Any public IMAP server over implicit TLS.
    Custom,
}

impl ImapPreset {
    fn server(self) -> Option<(&'static str, u16)> {
        match self {
            Self::Gmail => Some(("imap.gmail.com", DEFAULT_IMAPS_PORT)),
            Self::Icloud => Some(("imap.mail.me.com", DEFAULT_IMAPS_PORT)),
            Self::Custom => None,
        }
    }

    const fn default_slug(self) -> &'static str {
        match self {
            Self::Gmail => "gmail",
            Self::Icloud => "icloud-mail",
            Self::Custom => "mail",
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Gmail => "gmail",
            Self::Icloud => "icloud",
            Self::Custom => "custom",
        }
    }
}

/// Built-in calendar feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaldavPreset {
    /// Google Calendar's "Secret address in iCal format".
    GoogleIcs,
    /// An iCloud public calendar link (`webcal://…` is accepted).
    IcloudIcs,
    Custom,
}

impl CaldavPreset {
    const fn default_slug(self) -> &'static str {
        match self {
            Self::GoogleIcs => "google-calendar",
            Self::IcloudIcs => "icloud-calendar",
            Self::Custom => "calendar",
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::GoogleIcs => "google_ics",
            Self::IcloudIcs => "icloud_ics",
            Self::Custom => "custom",
        }
    }
}

/// Only implicit TLS (`imaps`) is offered for vault mailboxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    Implicit,
}

/// `connector:imap:<slug>` in the vault. Deliberately not `Debug`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredImap {
    pub preset: ImapPreset,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(with = "zstr")]
    pub password: Zeroizing<String>,
    pub mailbox: String,
    pub tls: TlsMode,
}

impl StoredImap {
    /// The poller configuration: public-only, `Email`, `UntrustedExternal`.
    pub fn config(&self, slug: &str) -> Result<ImapConfig, ConnectorError> {
        let auth = ImapAuth::Password {
            username: self.username.clone(),
            password: self.password.clone(),
        };
        ImapConfig::new(
            source(slug, DomainTag::Email),
            &self.host,
            self.port,
            &self.mailbox,
            auth,
        )?
        .with_public_only()
    }
}

/// `connector:caldav:<slug>` in the vault. Deliberately not `Debug`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredCaldav {
    pub preset: CaldavPreset,
    /// The feed URL, often with a secret token in it.
    #[serde(with = "zstr")]
    pub url: Zeroizing<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default, with = "zstr::opt")]
    pub password: Option<Zeroizing<String>>,
}

impl StoredCaldav {
    /// The poller configuration: public-only, `Calendar`, `UntrustedExternal`.
    pub fn config(&self, slug: &str) -> Result<CaldavConfig, ConnectorError> {
        let mut config = CaldavConfig::new(source(slug, DomainTag::Calendar), self.url.as_str())?;
        if let (Some(username), Some(password)) = (&self.username, &self.password) {
            config = config.with_basic_auth(username.as_str(), password.as_str());
        }
        config.with_public_only()
    }
}

/// The SimpleFIN source of an Access URL claimed in the web app: public-only, `Finance`,
/// `UntrustedExternal`. Errors never contain the URL.
pub fn vault_simplefin_config(
    slug: &str,
    access_url: &str,
) -> Result<SimplefinConfig, ConnectorError> {
    SimplefinConfig::new(source(slug, DomainTag::Finance), access_url)?.with_public_only()
}

fn source(slug: &str, domain: DomainTag) -> IngestSourceConfig {
    IngestSourceConfig {
        slug: slug.to_owned(),
        display_name: slug.to_owned(),
        domain,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    }
}

/// A vault connector (or a Google Workspace service), ready to poll.
pub enum LiveSource {
    Imap(ImapConfig),
    Caldav(CaldavConfig),
    Simplefin(SimplefinConfig),
    /// A JMAP mailbox, from `config.toml` only.
    Jmap(JmapSessionConfig),
    /// `key` is the namespaced cursor slug `google:<account>:<service>`.
    Google {
        key: String,
        source: Box<GoogleWorkspaceSource>,
    },
    /// The listening history of a connected Spotify account (Issue #26b). `key` is
    /// `spotify:<account>`, also its sync cursor slug.
    Spotify {
        key: String,
        account: String,
        provider: Arc<core_connectors::SpotifyTokenProvider>,
    },
}

impl LiveSource {
    /// One Google Workspace service of a connected account.
    #[must_use]
    pub fn google(source: GoogleWorkspaceSource) -> Self {
        Self::Google {
            key: source.config.cursor_slug(),
            source: Box::new(source),
        }
    }

    #[must_use]
    pub fn kind(&self) -> ConnectorKind {
        match self {
            Self::Imap(_) => ConnectorKind::Imap,
            Self::Caldav(_) => ConnectorKind::Caldav,
            Self::Simplefin(_) => ConnectorKind::Simplefin,
            Self::Jmap(_) => ConnectorKind::Jmap,
            Self::Google { .. } => ConnectorKind::Google,
            Self::Spotify { .. } => ConnectorKind::Spotify,
        }
    }

    /// The listening history of the Spotify account `account`.
    #[must_use]
    pub fn spotify(account: &str, provider: Arc<core_connectors::SpotifyTokenProvider>) -> Self {
        Self::Spotify {
            key: spotify_cursor_slug(account),
            account: account.to_owned(),
            provider,
        }
    }

    /// The supervisor key: the slug, or `google:<account>:<service>`.
    #[must_use]
    pub fn slug(&self) -> &str {
        match self {
            Self::Imap(config) => &config.source.slug,
            Self::Caldav(config) => &config.source.slug,
            Self::Simplefin(config) => &config.source.slug,
            Self::Jmap(config) => &config.source.slug,
            Self::Google { key, .. } | Self::Spotify { key, .. } => key,
        }
    }

    /// The domain its records are stored under (for the Zone 1 topology).
    #[must_use]
    pub fn domain(&self) -> DomainTag {
        match self {
            Self::Google { source, .. } => source.config.service.domain(),
            other => other.kind().domain(),
        }
    }

    fn period(&self) -> Duration {
        match self {
            Self::Imap(_) => IMAP_POLL_PERIOD,
            Self::Caldav(_) => CALDAV_POLL_PERIOD,
            Self::Simplefin(_) => SIMPLEFIN_POLL_PERIOD,
            Self::Jmap(_) => IMAP_POLL_PERIOD,
            Self::Google { source, .. } => match source.config.service {
                GoogleService::Gmail => GMAIL_POLL_PERIOD,
                GoogleService::Calendar => GOOGLE_CALENDAR_POLL_PERIOD,
                GoogleService::Tasks => GOOGLE_TASKS_POLL_PERIOD,
                GoogleService::Contacts => GOOGLE_CONTACTS_POLL_PERIOD,
                GoogleService::Health => GOOGLE_HEALTH_POLL_PERIOD,
            },
            Self::Spotify { .. } => SPOTIFY_HISTORY_POLL_PERIOD,
        }
    }

    fn validate(&self) -> Result<(), ConnectorError> {
        match self {
            Self::Imap(config) => config.validate(),
            Self::Caldav(config) => config.validate(),
            Self::Simplefin(config) => config.validate(),
            Self::Jmap(config) => config.validate(),
            Self::Google { source, .. } => source.validate(),
            Self::Spotify { account, .. } => check_spotify_account(account),
        }
    }

    fn poller(self, sink: Arc<IngestSink<SqliteStore>>) -> Result<LivePoller, ConnectorError> {
        Ok(match self {
            Self::Imap(config) => LivePoller::Imap(ImapPoller::new(config, sink)?),
            Self::Caldav(config) => LivePoller::Caldav(CaldavPoller::new(config, sink)?),
            Self::Simplefin(config) => LivePoller::Simplefin(SimplefinPoller::new(config, sink)?),
            Self::Jmap(config) => LivePoller::Jmap(JmapSessionPoller::new(config, sink)?),
            Self::Google { source, .. } => LivePoller::Google(Box::new((*source).poller(sink)?)),
            Self::Spotify { account, provider, .. } => {
                check_spotify_account(&account)?;
                LivePoller::Spotify(Box::new(SpotifyHistoryPoller::new(provider, &account, sink)))
            }
        })
    }
}

fn check_spotify_account(account: &str) -> Result<(), ConnectorError> {
    if core_connectors::spotify_oauth::valid_spotify_slug(account) {
        Ok(())
    } else {
        Err(ConnectorError::InvalidConfig("invalid Spotify account name".to_owned()))
    }
}

/// The supervisor key prefix of every Google poller of `account`.
fn google_prefix(account: &str) -> String {
    format!("google:{account}:")
}

/// The vault connectors to run at start, except those whose slug `config.toml` uses or that are
/// no longer valid. Logs slugs and reasons, never secrets.
pub async fn load_vault_connectors(
    store: &SqliteStore,
    taken: &BTreeSet<String>,
) -> StoreResult<Vec<LiveSource>> {
    let mut sources = Vec::new();
    for key in store.list_secret_keys().await? {
        let Some((kind, slug)) = connector_of_vault_key(&key) else {
            continue;
        };
        if taken.contains(slug) {
            warn!(%slug, kind = kind.as_str(), "a vault connector has the slug of one in the configuration; left out");
            continue;
        }
        let Some(value) = store.get_secret(&key).await? else {
            continue;
        };
        match live_source(kind, slug, &value) {
            Ok(source) => {
                info!(%slug, kind = kind.as_str(), "polling the connector added in the web app");
                sources.push(source);
            }
            Err(reason) => {
                warn!(%slug, kind = kind.as_str(), reason, "a vault connector is not usable; left out");
            }
        }
    }
    Ok(sources)
}

fn live_source(kind: ConnectorKind, slug: &str, value: &[u8]) -> Result<LiveSource, &'static str> {
    match kind {
        ConnectorKind::Imap => {
            let stored: StoredImap = serde_json::from_slice(value).map_err(|_| "unreadable")?;
            stored
                .config(slug)
                .map(LiveSource::Imap)
                .map_err(|_| "invalid")
        }
        ConnectorKind::Caldav => {
            let stored: StoredCaldav = serde_json::from_slice(value).map_err(|_| "unreadable")?;
            stored
                .config(slug)
                .map(LiveSource::Caldav)
                .map_err(|_| "invalid")
        }
        ConnectorKind::Simplefin => {
            let url = std::str::from_utf8(value).map_err(|_| "unreadable")?;
            vault_simplefin_config(slug, url)
                .map(LiveSource::Simplefin)
                .map_err(|_| "invalid")
        }
        ConnectorKind::Jmap | ConnectorKind::Google | ConnectorKind::Spotify => Err("not a vault kind"),
    }
}

// ---------------------------------------------------------------------------------------------
// Connection tests
// ---------------------------------------------------------------------------------------------

/// Why a connection test failed. Never contains a host, URL, user name or password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConnectorTestError {
    #[error("could not be reached")]
    Unreachable,
    #[error("refused the sign-in")]
    Unauthorized,
    #[error("answered with something unexpected")]
    BadAnswer,
}

impl From<&ConnectorError> for ConnectorTestError {
    fn from(err: &ConnectorError) -> Self {
        match err {
            ConnectorError::Unauthorized => Self::Unauthorized,
            ConnectorError::ParseError(_) | ConnectorError::PayloadTooLarge { .. } => {
                Self::BadAnswer
            }
            ConnectorError::Http(message) if message.contains("HTTP 4") => Self::BadAnswer,
            _ => Self::Unreachable,
        }
    }
}

/// Tries a connector once before it is saved. Swappable, so that tests never reach the internet.
#[async_trait]
pub trait ConnectorTester: Send + Sync {
    async fn test_imap(&self, config: &ImapConfig) -> Result<(), ConnectorTestError>;
    async fn test_caldav(&self, config: &CaldavConfig) -> Result<(), ConnectorTestError>;
}

/// The real test: signs in and opens the mailbox read-only, or fetches the feed once.
pub struct LiveConnectorTester;

#[async_trait]
impl ConnectorTester for LiveConnectorTester {
    async fn test_imap(&self, config: &ImapConfig) -> Result<(), ConnectorTestError> {
        core_connectors::check_imap_connection(config)
            .await
            .map_err(|err| ConnectorTestError::from(&err))
    }

    async fn test_caldav(&self, config: &CaldavConfig) -> Result<(), ConnectorTestError> {
        core_connectors::check_caldav_connection(config)
            .await
            .map_err(|err| ConnectorTestError::from(&err))
    }
}

// ---------------------------------------------------------------------------------------------
// Live pollers
// ---------------------------------------------------------------------------------------------

enum LivePoller {
    Imap(ImapPoller<SqliteStore>),
    Caldav(CaldavPoller<SqliteStore>),
    Simplefin(SimplefinPoller<SqliteStore>),
    Jmap(JmapSessionPoller<SqliteStore>),
    Google(Box<GoogleWorkspacePoller<SqliteStore>>),
    Spotify(Box<SpotifyHistoryPoller<SqliteStore>>),
}

impl LivePoller {
    async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        match self {
            Self::Imap(poller) => poller.poll().await,
            Self::Caldav(poller) => poller.poll().await,
            Self::Simplefin(poller) => poller.poll().await,
            Self::Jmap(poller) => poller.poll().await,
            Self::Google(poller) => poller.poll().await,
            Self::Spotify(poller) => poller.poll().await,
        }
    }
}

/// Live sync health of one running poller (Issue #24). Metadata only: `last_error` is always one
/// of the fixed messages of [`sync_error_message`], never an error's own text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SyncHealth {
    /// A poll runs now.
    pub syncing: bool,
    pub last_attempt_at: Option<DateTime<Utc>>,
    /// When a poll last finished without an error.
    pub last_success_at: Option<DateTime<Utc>>,
    /// Why the last poll failed; `None` once one succeeds.
    pub last_error: Option<String>,
}

type SharedHealth = Arc<StdMutex<SyncHealth>>;

fn update_health(health: &SharedHealth, change: impl FnOnce(&mut SyncHealth)) {
    change(
        &mut health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
}

/// Why `POST /connectors/:slug/sync` did not wake a poller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncNowError {
    /// No running connector has this slug (nor is it a connected Google account).
    NotFound,
    /// Synced by hand less than [`SYNC_NOW_COOLDOWN`] ago; try again after this long.
    Cooldown(Duration),
}

struct Running {
    kind: ConnectorKind,
    domain: DomainTag,
    /// Dropping or setting it stops the poller.
    cancel: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
    /// Shared with the poller, which updates it around each poll.
    health: SharedHealth,
    /// Wakes the poller from its sleep (`Sync now`).
    wake: Arc<Notify>,
}

#[derive(Default)]
struct Inner {
    /// Where pollers write. `None`: connectors are tracked, but nothing is polled (tests, and the
    /// time before the daemon enables polling).
    sink: Option<Arc<IngestSink<SqliteStore>>>,
    running: BTreeMap<String, Running>,
    /// When each slug (or Google account) was last synced by hand, for the cooldown.
    manual: HashMap<String, Instant>,
    closed: bool,
}

/// Runs the pollers of vault connectors and keeps the Zone 1 topology in step with them.
pub struct ConnectorSupervisor {
    router: Arc<ModelRouter>,
    /// Connector domains of `config.toml` sources and drop folders, which never change while the
    /// daemon runs.
    base_domains: BTreeSet<DomainTag>,
    inner: StdMutex<Inner>,
    /// Orders adds, replacements and deletions, including their connection tests.
    pub(crate) write: tokio::sync::Mutex<()>,
}

impl ConnectorSupervisor {
    /// Takes the connector domains the router's topology has now as the fixed base.
    pub(crate) fn new(router: Arc<ModelRouter>) -> Self {
        let base_domains = router.os_topology().connector_domains;
        Self {
            router,
            base_domains,
            inner: StdMutex::default(),
            write: tokio::sync::Mutex::new(()),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// From now on, connectors are polled and write into `sink`. Connectors started before are
    /// tracked only; start them again to poll them.
    pub fn enable_polling(&self, sink: Arc<IngestSink<SqliteStore>>) {
        self.inner().sink = Some(sink);
    }

    /// Starts polling `source`, replacing a running poller of the same slug. Nothing changes if
    /// the source is not valid.
    pub fn start(&self, source: LiveSource) -> Result<(), ConnectorError> {
        let period = source.period();
        self.start_every(source, period)
    }

    /// [`Self::start`] with its own poll period (`config.toml` sources set theirs).
    pub fn start_every(&self, source: LiveSource, period: Duration) -> Result<(), ConnectorError> {
        let kind = source.kind();
        let domain = source.domain();
        let slug = source.slug().to_owned();
        let mut inner = self.inner();
        if inner.closed {
            return Ok(());
        }
        let health = SharedHealth::default();
        let wake = Arc::new(Notify::new());
        let (cancel, task) = match inner.sink.clone() {
            Some(sink) => {
                let poller = source.poller(sink)?;
                let (cancel, cancelled) = watch::channel(false);
                let task = tokio::spawn(poll_loop(
                    PollLoop {
                        cancel: cancelled,
                        slug: slug.clone(),
                        period,
                        health: Arc::clone(&health),
                        wake: Arc::clone(&wake),
                    },
                    poller,
                ));
                (Some(cancel), Some(task))
            }
            None => {
                source.validate()?;
                (None, None)
            }
        };
        let running = Running {
            kind,
            domain,
            cancel,
            task,
            health,
            wake,
        };
        if let Some(old) = inner.running.insert(slug.clone(), running) {
            stop_running(old);
        }
        self.refresh_topology(&inner);
        debug!(%slug, kind = kind.as_str(), "vault connector started");
        Ok(())
    }

    /// Stops the poller of `slug`, if one runs. Returns whether one did.
    pub fn stop(&self, slug: &str) -> bool {
        let mut inner = self.inner();
        inner.manual.remove(slug);
        let stopped = inner.running.remove(slug).map(stop_running).is_some();
        self.refresh_topology(&inner);
        stopped
    }

    /// Runs exactly the Google pollers in `sources` for `account`: stops the account's pollers
    /// whose service is no longer among them and starts (or restarts) the rest. Updates the
    /// topology once. A source that fails to start is skipped with a warning (slug only).
    pub fn set_google(&self, account: &str, sources: Vec<GoogleWorkspaceSource>) {
        let prefix = google_prefix(account);
        let keep: BTreeSet<String> = sources.iter().map(|s| s.config.cursor_slug()).collect();
        {
            let mut inner = self.inner();
            let stale: Vec<String> = inner
                .running
                .keys()
                .filter(|key| key.starts_with(&prefix) && !keep.contains(*key))
                .cloned()
                .collect();
            for key in stale {
                if let Some(running) = inner.running.remove(&key) {
                    stop_running(running);
                }
            }
            self.refresh_topology(&inner);
        }
        for source in sources {
            let key = source.config.cursor_slug();
            if let Err(err) = self.start(LiveSource::google(source)) {
                warn!(source = %key, reason = poll_error_kind(&err), "a Google poller cannot start");
            }
        }
    }

    /// Stops every Google poller of `account`. Returns the keys that ran.
    pub fn stop_google(&self, account: &str) -> Vec<String> {
        let prefix = google_prefix(account);
        let mut inner = self.inner();
        inner.manual.remove(account);
        let keys: Vec<String> = inner
            .running
            .keys()
            .filter(|key| key.starts_with(&prefix))
            .cloned()
            .collect();
        for key in &keys {
            if let Some(running) = inner.running.remove(key) {
                stop_running(running);
            }
        }
        self.refresh_topology(&inner);
        keys
    }

    /// Slugs and kinds of the connectors that run now.
    #[must_use]
    pub fn running(&self) -> Vec<(ConnectorKind, String)> {
        self.inner()
            .running
            .iter()
            .map(|(slug, running)| (running.kind, slug.clone()))
            .collect()
    }

    /// Slugs of the running connectors that store records under `domain` (for a card's sync
    /// state, Issue #17a). Google pollers are keyed by their sync cursor slug.
    #[must_use]
    pub fn sources_for(&self, domain: DomainTag) -> Vec<String> {
        self.inner()
            .running
            .iter()
            .filter(|(_, running)| running.domain == domain)
            .map(|(slug, _)| slug.clone())
            .collect()
    }

    /// Whether a `config.toml` source or drop folder feeds `domain` (those are not tracked by slug).
    #[must_use]
    pub fn is_base_domain(&self, domain: DomainTag) -> bool {
        self.base_domains.contains(&domain)
    }

    /// Whether `slug` has a poller task that has not ended.
    #[must_use]
    pub fn is_polling(&self, slug: &str) -> bool {
        self.inner()
            .running
            .get(slug)
            .and_then(|running| running.task.as_ref())
            .is_some_and(|task| !task.is_finished())
    }

    /// Live sync health of every running connector, by supervisor key.
    #[must_use]
    pub fn health(&self) -> BTreeMap<String, SyncHealth> {
        self.inner()
            .running
            .iter()
            .map(|(slug, running)| {
                let health = running
                    .health
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                (slug.clone(), health)
            })
            .collect()
    }

    /// Wakes the poller of `slug` from its sleep at once (`Sync now`), or every poller of the
    /// Google account `slug`. A poll in flight is not interrupted: the next one starts right after
    /// it. At most once per [`SYNC_NOW_COOLDOWN`] per slug. Returns how many pollers were woken.
    pub fn sync_now(&self, slug: &str) -> Result<usize, SyncNowError> {
        let mut inner = self.inner();
        let prefix = google_prefix(slug);
        let wakes: Vec<Arc<Notify>> = inner
            .running
            .iter()
            .filter(|(key, _)| key.as_str() == slug || key.starts_with(&prefix))
            .map(|(_, running)| Arc::clone(&running.wake))
            .collect();
        if wakes.is_empty() {
            return Err(SyncNowError::NotFound);
        }
        let now = Instant::now();
        if let Some(last) = inner.manual.get(slug) {
            let since = now.saturating_duration_since(*last);
            if since < SYNC_NOW_COOLDOWN {
                return Err(SyncNowError::Cooldown(SYNC_NOW_COOLDOWN - since));
            }
        }
        inner.manual.insert(slug.to_owned(), now);
        for wake in &wakes {
            // Stores a permit if the poller is mid-poll, so it polls again right after.
            wake.notify_one();
        }
        Ok(wakes.len())
    }

    /// Stops every poller, letting running polls end for a moment. Nothing starts afterwards.
    pub async fn shutdown(&self) {
        let tasks: Vec<JoinHandle<()>> = {
            let mut inner = self.inner();
            inner.closed = true;
            std::mem::take(&mut inner.running)
                .into_values()
                .filter_map(|mut running| {
                    if let Some(cancel) = running.cancel.take() {
                        cancel.send_replace(true);
                    }
                    running.task.take()
                })
                .collect()
        };
        for task in tasks {
            let abort = task.abort_handle();
            if timeout(SHUTDOWN_TIMEOUT, task).await.is_err() {
                warn!("a connector poller did not stop in time");
                abort.abort();
            }
        }
    }

    fn refresh_topology(&self, inner: &Inner) {
        let mut domains = self.base_domains.clone();
        domains.extend(inner.running.values().map(|running| running.domain));
        self.router
            .update_os_topology(|topology: &mut OsTopology| topology.connector_domains = domains);
    }
}

fn stop_running(mut running: Running) {
    if let Some(cancel) = running.cancel.take() {
        cancel.send_replace(true);
    }
    // The task ends at its next await; it is not waited for.
    drop(running.task.take());
}

struct PollLoop {
    cancel: watch::Receiver<bool>,
    slug: String,
    period: Duration,
    health: SharedHealth,
    wake: Arc<Notify>,
}

async fn poll_loop(mut ctx: PollLoop, poller: LivePoller) {
    let slug = ctx.slug.as_str();
    loop {
        update_health(&ctx.health, |health| {
            health.syncing = true;
            health.last_attempt_at = Some(Utc::now());
        });
        let outcome = tokio::select! {
            res = poller.poll() => res,
            _ = ctx.cancel.wait_for(|stop| *stop) => {
                update_health(&ctx.health, |health| health.syncing = false);
                return;
            }
        };
        update_health(&ctx.health, |health| {
            health.syncing = false;
            match &outcome {
                Ok(_) => {
                    health.last_success_at = Some(Utc::now());
                    health.last_error = None;
                }
                Err(err) => health.last_error = Some(sync_error_message(err)),
            }
        });
        match outcome {
            Ok(stats) if stats.items_ingested > 0 => info!(
                source = %slug,
                ingested = stats.items_ingested,
                error_count = stats.errors.len(),
                "pull connector synced"
            ),
            Ok(stats) if !stats.errors.is_empty() => warn!(
                source = %slug,
                error_count = stats.errors.len(),
                "pull connector synced with item errors"
            ),
            Ok(_) => debug!(source = %slug, "pull connector synced"),
            // The account must be reconnected: stop quietly. The token provider already recorded
            // one deduplicated insight; reconnecting starts the pollers again.
            Err(ConnectorError::ReauthRequired(reason)) => {
                info!(source = %slug, reason, "pull connector stopped until the account is reconnected");
                return;
            }
            // Never the error's text: it may hold remote content.
            Err(err) => {
                warn!(source = %slug, reason = poll_error_kind(&err), "pull connector poll failed");
            }
        }
        tokio::select! {
            _ = ctx.cancel.wait_for(|stop| *stop) => return,
            () = tokio::time::sleep(ctx.period) => {}
            // `Sync now` (Issue #24).
            () = ctx.wake.notified() => {
                debug!(source = %slug, "pull connector woken to sync now");
            }
        }
    }
}

/// The 3-digit HTTP status in a connector's `Http` error text ("… returned HTTP 502"), if any.
/// Only the digits are kept, never the text around them.
fn http_status_of(message: &str) -> Option<u16> {
    let at = message.find("HTTP ")? + "HTTP ".len();
    let digits = message.get(at..at + 3)?;
    let code: u16 = digits.parse().ok()?;
    let after = message[at + 3..].chars().next();
    ((100..=599).contains(&code) && !after.is_some_and(|c| c.is_ascii_digit())).then_some(code)
}

/// A plain-English, bounded reason for a failed poll, for `last_error` (Issue #24). Built only
/// from fixed text and, at most, a parsed HTTP status code: never from the error's own text, so it
/// cannot carry a token, password, credentialed URL, email address or remote body.
#[must_use]
pub fn sync_error_message(err: &ConnectorError) -> String {
    const AUTH: &str = "Authentication failed \u{2014} reconnect this account";
    let message = match err {
        ConnectorError::Unauthorized => AUTH.to_owned(),
        ConnectorError::ReauthRequired(_) => {
            "Access expired or was revoked \u{2014} reconnect this account".to_owned()
        }
        ConnectorError::Timeout => "Could not reach provider (network timeout)".to_owned(),
        ConnectorError::PayloadTooLarge { .. } | ConnectorError::FileTooLarge { .. } => {
            "Provider sent more data than allowed \u{2014} skipped".to_owned()
        }
        ConnectorError::ParseError(_) => {
            "Provider sent a response that could not be read".to_owned()
        }
        ConnectorError::Store(_) => "Could not save synced data on this machine".to_owned(),
        ConnectorError::InvalidConfig(_)
        | ConnectorError::UnknownSource(_)
        | ConnectorError::SourceDisabled(_)
        | ConnectorError::SymlinkEscape(_) => "Connector settings are not valid".to_owned(),
        ConnectorError::Http(text) => match http_status_of(text) {
            Some(401 | 403) => AUTH.to_owned(),
            Some(429) => "Rate limited by provider \u{2014} will retry automatically".to_owned(),
            Some(code) => format!("Provider returned HTTP {code}"),
            None if text.contains("refused the token refresh") => AUTH.to_owned(),
            None => "Could not reach provider".to_owned(),
        },
        // A refused sign-in is `Unauthorized`; the rest is connection trouble.
        ConnectorError::Imap(_) => "Could not reach the mail server".to_owned(),
        ConnectorError::Io(_) => "Could not reach provider".to_owned(),
    };
    bounded(message, MAX_SYNC_ERROR_LEN)
}

/// At most `max` bytes, cut at a character boundary.
fn bounded(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// A coarse, content-free name for a poll error, for logs.
#[must_use]
pub fn poll_error_kind(err: &ConnectorError) -> &'static str {
    match err {
        ConnectorError::Unauthorized => "unauthorized",
        ConnectorError::ReauthRequired(_) => "reauth_required",
        ConnectorError::Timeout => "timeout",
        ConnectorError::PayloadTooLarge { .. } | ConnectorError::FileTooLarge { .. } => {
            "payload_too_large"
        }
        ConnectorError::ParseError(_) => "parse",
        ConnectorError::Store(_) => "store",
        ConnectorError::InvalidConfig(_)
        | ConnectorError::UnknownSource(_)
        | ConnectorError::SourceDisabled(_)
        | ConnectorError::SymlinkEscape(_) => "config",
        ConnectorError::Http(msg) if msg.contains("429") => "rate_limited",
        ConnectorError::Http(_) | ConnectorError::Imap(_) | ConnectorError::Io(_) => "transport",
    }
}

// ---------------------------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------------------------

/// A JSON body whose rejection never echoes what was sent (it may hold a password).
pub(crate) fn body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    body.map(|Json(value)| value).map_err(|rejection| {
        ApiError::new(
            rejection.status(),
            "invalid_request",
            "The request body is not a valid connector request.",
        )
    })
}

fn pinned_error() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "managed_by_config",
        "This connector is set in config.toml, which takes precedence. Change it there.",
    )
}

fn text_ok(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

/// Refuses a slug that `config.toml` or another vault connector uses, and the same kind's slug
/// unless `replace`. Sync cursors are keyed by slug alone, so slugs are unique across kinds.
pub(crate) async fn check_slug_free(
    state: &AppState,
    kind: ConnectorKind,
    slug: &str,
    replace: bool,
) -> Result<(), ApiError> {
    if state.setup.taken_slugs.contains(slug) {
        return Err(pinned_error());
    }
    for other in ConnectorKind::VAULT
        .into_iter()
        .filter(|other| *other != kind)
    {
        if state
            .store
            .get_secret(&connector_vault_key(other, slug))
            .await?
            .is_some()
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "slug_taken",
                "Another connection already uses this name. Choose a different one.",
            ));
        }
    }
    let exists = state
        .store
        .get_secret(&connector_vault_key(kind, slug))
        .await?
        .is_some();
    if exists && !replace {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "slug_taken",
            "This is already connected. Choose Replace to use new credentials.",
        ));
    }
    Ok(())
}

pub(crate) fn slug_or(slug: Option<&str>, default: &str) -> Result<String, ApiError> {
    let slug = slug.unwrap_or(default).trim().to_owned();
    if valid_slug(&slug) {
        Ok(slug)
    } else {
        Err(ApiError::invalid(
            "slug must be 1 to 32 lowercase letters, digits, '-' or '_'",
        ))
    }
}

fn test_failed(what: &str, err: ConnectorTestError) -> ApiError {
    let hint = match err {
        ConnectorTestError::Unauthorized => " Check the sign-in details.",
        ConnectorTestError::Unreachable | ConnectorTestError::BadAnswer => "",
    };
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        "connector_test_failed",
        format!("The {what} {err}.{hint} Nothing was saved."),
    )
}

async fn audit(
    state: &AppState,
    actor: Actor,
    outcome: &str,
    kind: ConnectorKind,
    slug: &str,
    preset: &str,
) -> Result<(), ApiError> {
    let event = audit_event(
        actor,
        "connector_vault",
        outcome,
        json!({ "kind": kind.as_str(), "slug": slug, "preset": preset }),
    );
    state.store.append_audit_event(&event).await?;
    Ok(())
}

/// `POST /connectors/imap`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapRequest {
    preset: ImapPreset,
    username: String,
    #[serde(with = "zstr")]
    password: Zeroizing<String>,
    /// Only for `custom`.
    host: Option<String>,
    /// Only for `custom`; 993 if left out.
    port: Option<u16>,
    mailbox: Option<String>,
    slug: Option<String>,
    #[serde(default)]
    replace: bool,
}

/// Tests and stores a mailbox, then polls it at once. `201` with metadata only.
pub async fn add_imap(
    State(state): State<AppState>,
    actor: Actor,
    request: Result<Json<ImapRequest>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let request = body(request)?;
    let preset = request.preset;
    let slug = slug_or(request.slug.as_deref(), preset.default_slug())?;
    let (host, port) = match preset.server() {
        Some(server) => {
            if request.host.is_some() || request.port.is_some() {
                return Err(ApiError::invalid("host and port are set by the preset"));
            }
            (server.0.to_owned(), server.1)
        }
        None => {
            let host = request.host.as_deref().map(str::trim).unwrap_or_default();
            if !text_ok(host, MAX_HOST_LEN) {
                return Err(ApiError::invalid(
                    "host is required for a custom mail server",
                ));
            }
            (host.to_owned(), request.port.unwrap_or(DEFAULT_IMAPS_PORT))
        }
    };
    let username = request.username.trim().to_owned();
    if !text_ok(&username, MAX_USERNAME_LEN) {
        return Err(ApiError::invalid(
            "username must be the account's email address",
        ));
    }
    // App passwords are shown in groups ("abcd efgh ijkl mnop"); they contain no spaces.
    let password = if preset == ImapPreset::Custom {
        request.password
    } else {
        Zeroizing::new(
            request
                .password
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect(),
        )
    };
    if !text_ok(password.as_str(), MAX_SECRET_LEN) {
        return Err(ApiError::invalid("password must not be empty"));
    }
    let mailbox = request
        .mailbox
        .as_deref()
        .map_or("INBOX", str::trim)
        .to_owned();
    if !text_ok(&mailbox, MAX_MAILBOX_LEN) {
        return Err(ApiError::invalid("mailbox is not valid"));
    }
    let stored = StoredImap {
        preset,
        host,
        port,
        username,
        password,
        mailbox,
        tls: TlsMode::Implicit,
    };
    let replace = request.replace;
    to_completion(async move {
        let _ordered = state.connectors.write.lock().await;
        check_slug_free(&state, ConnectorKind::Imap, &slug, replace).await?;
        // Public host over TLS only: refused before anything connects.
        let config = stored.config(&slug).map_err(|_| {
            ApiError::invalid(
                "The mail server must be a public internet host reached over TLS (port 993). \
                 Local bridges are set up in config.toml.",
            )
        })?;
        let tester = Arc::clone(&state.setup.connector_tester);
        let tested = timeout(TEST_TIMEOUT, tester.test_imap(&config))
            .await
            .unwrap_or(Err(ConnectorTestError::Unreachable));
        if let Err(err) = tested {
            audit(
                &state,
                actor,
                "test_failed",
                ConnectorKind::Imap,
                &slug,
                preset.as_str(),
            )
            .await?;
            return Err(test_failed("mail server", err));
        }
        let value = Zeroizing::new(serde_json::to_vec(&stored).map_err(ApiError::internal)?);
        let key = connector_vault_key(ConnectorKind::Imap, &slug);
        let replaced = state.store.get_secret(&key).await?.is_some();
        state.store.put_secret(&key, &value).await?;
        state
            .connectors
            .start(LiveSource::Imap(config))
            .map_err(|_| ApiError::internal("a tested mail connector could not start"))?;
        let outcome = if replaced { "replaced" } else { "stored" };
        audit(
            &state,
            actor,
            outcome,
            ConnectorKind::Imap,
            &slug,
            preset.as_str(),
        )
        .await?;
        info!(%slug, outcome, "mail connector added in the web app");
        Ok((
            StatusCode::CREATED,
            Json(json!({
                "stored": true,
                "kind": "imap",
                "slug": slug,
                "preset": preset,
                "applies": "now",
            })),
        ))
    })
    .await
}

/// `POST /connectors/caldav`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaldavRequest {
    preset: CaldavPreset,
    #[serde(with = "zstr")]
    url: Zeroizing<String>,
    username: Option<String>,
    #[serde(default, with = "zstr::opt")]
    password: Option<Zeroizing<String>>,
    slug: Option<String>,
    #[serde(default)]
    replace: bool,
}

/// `webcal://` (as iCloud and others share feeds) is `https://`.
fn feed_url(raw: &str) -> Zeroizing<String> {
    let trimmed = raw.trim();
    match trimmed.get(..9) {
        Some(scheme) if scheme.eq_ignore_ascii_case("webcal://") => {
            Zeroizing::new(format!("https://{}", &trimmed[9..]))
        }
        _ => Zeroizing::new(trimmed.to_owned()),
    }
}

/// Tests and stores a calendar feed, then polls it at once. `201` with metadata only.
pub async fn add_caldav(
    State(state): State<AppState>,
    actor: Actor,
    request: Result<Json<CaldavRequest>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let request = body(request)?;
    let preset = request.preset;
    let slug = slug_or(request.slug.as_deref(), preset.default_slug())?;
    let url = feed_url(&request.url);
    if url.is_empty() || url.len() > MAX_URL_LEN {
        return Err(ApiError::invalid(
            "url must be the calendar's secret address",
        ));
    }
    let username = request
        .username
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty());
    let password = request.password.filter(|password| !password.is_empty());
    if username.is_some() != password.is_some()
        || username
            .as_deref()
            .is_some_and(|name| !text_ok(name, MAX_USERNAME_LEN))
        || password
            .as_deref()
            .is_some_and(|secret| !text_ok(secret, MAX_SECRET_LEN))
    {
        return Err(ApiError::invalid(
            "give both username and password, or neither",
        ));
    }
    let stored = StoredCaldav {
        preset,
        url,
        username,
        password,
    };
    let replace = request.replace;
    to_completion(async move {
        let _ordered = state.connectors.write.lock().await;
        check_slug_free(&state, ConnectorKind::Caldav, &slug, replace).await?;
        let config = stored.config(&slug).map_err(|_| {
            ApiError::invalid(
                "The calendar address must be an https:// (or webcal://) link to a public \
                 internet host.",
            )
        })?;
        let tester = Arc::clone(&state.setup.connector_tester);
        let tested = timeout(TEST_TIMEOUT, tester.test_caldav(&config))
            .await
            .unwrap_or(Err(ConnectorTestError::Unreachable));
        if let Err(err) = tested {
            audit(
                &state,
                actor,
                "test_failed",
                ConnectorKind::Caldav,
                &slug,
                preset.as_str(),
            )
            .await?;
            return Err(test_failed("calendar address", err));
        }
        let value = Zeroizing::new(serde_json::to_vec(&stored).map_err(ApiError::internal)?);
        let key = connector_vault_key(ConnectorKind::Caldav, &slug);
        let replaced = state.store.get_secret(&key).await?.is_some();
        state.store.put_secret(&key, &value).await?;
        state
            .connectors
            .start(LiveSource::Caldav(config))
            .map_err(|_| ApiError::internal("a tested calendar connector could not start"))?;
        let outcome = if replaced { "replaced" } else { "stored" };
        audit(
            &state,
            actor,
            outcome,
            ConnectorKind::Caldav,
            &slug,
            preset.as_str(),
        )
        .await?;
        info!(%slug, outcome, "calendar connector added in the web app");
        Ok((
            StatusCode::CREATED,
            Json(json!({
                "stored": true,
                "kind": "caldav",
                "slug": slug,
                "preset": preset,
                "applies": "now",
            })),
        ))
    })
    .await
}

/// `DELETE /connectors/:kind/:slug`: stops the poller and wipes the credentials and sync cursor.
/// Records already synced stay. `config.toml` connectors answer `409`.
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath((kind, slug)): ApiPath<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = ConnectorKind::of_path(&kind).ok_or_else(|| ApiError::not_found("connector"))?;
    if !valid_slug(&slug) {
        return Err(ApiError::not_found("connector"));
    }
    if state.setup.taken_slugs.contains(&slug) {
        return Err(pinned_error());
    }
    to_completion(async move {
        let _ordered = state.connectors.write.lock().await;
        let key = connector_vault_key(kind, &slug);
        let preset = stored_preset(&state, kind, &key).await?;
        if !state.store.delete_secret(&key).await? {
            return Err(ApiError::not_found("connector"));
        }
        state.connectors.stop(&slug);
        state.store.delete_sync_cursor(&slug).await?;
        // Issue #115a (`ADR-063`): erase first-class encrypted email / calendar rows AND matching
        // `raw_captures` belonging to the disconnected connector so stale mail/events never linger
        // or get resurrected on restart.
        match kind {
            ConnectorKind::Imap => {
                use core_store::{EmailStore, RawCaptureStore};
                let prefixed = format!("imap:{slug}");
                state.store.delete_emails_by_source(&prefixed).await?;
                state.store.delete_emails_by_source(&slug).await?;
                state.store.delete_raw_captures_by_source(&prefixed).await?;
                state.store.delete_raw_captures_by_source(&slug).await?;
            }
            ConnectorKind::Jmap => {
                use core_store::{EmailStore, RawCaptureStore};
                let prefixed = format!("jmap:{slug}");
                state.store.delete_emails_by_source(&prefixed).await?;
                state.store.delete_emails_by_source(&slug).await?;
                state.store.delete_raw_captures_by_source(&prefixed).await?;
                state.store.delete_raw_captures_by_source(&slug).await?;
            }
            ConnectorKind::Caldav => {
                use core_store::{CalendarEventStore, RawCaptureStore};
                let prefixed = format!("caldav:{slug}");
                state
                    .store
                    .delete_calendar_events_by_source(&prefixed)
                    .await?;
                state.store.delete_calendar_events_by_source(&slug).await?;
                state.store.delete_raw_captures_by_source(&prefixed).await?;
                state.store.delete_raw_captures_by_source(&slug).await?;
            }
            ConnectorKind::Simplefin | ConnectorKind::Google | ConnectorKind::Spotify => {}
        }
        audit(&state, actor, "deleted", kind, &slug, &preset).await?;
        info!(%slug, kind = kind.as_str(), "vault connector disconnected");
        Ok(Json(json!({ "deleted": true, "kind": kind, "slug": slug })))
    })
    .await
}

/// Only the `preset` of a stored connector, for listings and the audit log.
#[derive(Deserialize)]
struct PresetOnly {
    preset: String,
}

async fn stored_preset(state: &AppState, kind: ConnectorKind, key: &str) -> StoreResult<String> {
    if kind == ConnectorKind::Simplefin {
        return Ok("simplefin".to_owned());
    }
    Ok(state
        .store
        .get_secret(key)
        .await?
        .and_then(|value| serde_json::from_slice::<PresetOnly>(&value).ok())
        .map_or_else(|| "unknown".to_owned(), |only| only.preset))
}

/// `POST /connectors/:slug/sync` (Issue #24): wakes the connector's poller (or every poller of the
/// Google account `slug`) at once. `202` when woken, `404` for no running connector, `429` within
/// [`SYNC_NOW_COOLDOWN`] of the last manual sync. For the browser on this machine only.
pub async fn sync_now(
    State(state): State<AppState>,
    ApiPath(slug): ApiPath<String>,
) -> Result<impl IntoResponse, ApiError> {
    if !valid_slug(&slug) {
        return Err(ApiError::not_found("connector"));
    }
    match state.connectors.sync_now(&slug) {
        Ok(pollers) => {
            info!(%slug, pollers, "connector sync requested");
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({ "triggered": true, "slug": slug, "pollers": pollers })),
            ))
        }
        Err(SyncNowError::NotFound) => Err(ApiError::not_found("connector")),
        Err(SyncNowError::Cooldown(wait)) => Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!(
                "This connector was synced moments ago. Try again in {} s.",
                wait.as_secs().max(1)
            ),
        )),
    }
}

/// `POST /connectors/google/sync`: [`sync_now`] for the account named `google` (the default
/// name of the first Google account), whose path the static Google routes would otherwise take.
pub async fn sync_now_google(state: State<AppState>) -> Result<impl IntoResponse, ApiError> {
    sync_now(state, ApiPath("google".to_owned())).await
}

/// `POST /connectors/spotify/sync` (Issue #26b): wakes the history poller of every connected
/// Spotify account at once, with the same cooldown as [`sync_now`].
pub async fn sync_now_spotify(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let keys: Vec<String> = state
        .connectors
        .running()
        .into_iter()
        .filter(|(kind, _)| *kind == ConnectorKind::Spotify)
        .map(|(_, key)| key)
        .collect();
    let mut pollers = 0;
    for key in &keys {
        match state.connectors.sync_now(key) {
            Ok(n) => pollers += n,
            Err(SyncNowError::NotFound) => {}
            Err(SyncNowError::Cooldown(wait)) => {
                return Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    format!(
                        "Spotify was synced moments ago. Try again in {} s.",
                        wait.as_secs().max(1)
                    ),
                ))
            }
        }
    }
    if pollers == 0 {
        return Err(ApiError::not_found("connector"));
    }
    info!(pollers, "Spotify sync requested");
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "triggered": true, "slug": "spotify", "pollers": pollers })),
    ))
}

/// Live sync facts of one connector: its poller's health merged with its sync cursor.
#[derive(Default)]
struct LiveFacts {
    syncing: bool,
    last_attempt_at: Option<DateTime<Utc>>,
    last_synced_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
}

impl LiveFacts {
    fn of(health: Option<&SyncHealth>, cursor: Option<DateTime<Utc>>) -> Self {
        let health = health.cloned().unwrap_or_default();
        Self {
            syncing: health.syncing,
            last_attempt_at: health.last_attempt_at,
            last_synced_at: health.last_success_at.max(cursor),
            last_error: health.last_error,
        }
    }

    /// Several Google services of one account as one: syncing if any is, the latest sync, and
    /// the first failure, named by its service.
    fn merge(&mut self, service: &str, other: Self) {
        self.syncing |= other.syncing;
        self.last_attempt_at = self.last_attempt_at.max(other.last_attempt_at);
        self.last_synced_at = self.last_synced_at.max(other.last_synced_at);
        if self.last_error.is_none() {
            self.last_error = other
                .last_error
                .map(|error| bounded(format!("{service}: {error}"), MAX_SYNC_ERROR_LEN));
        }
    }

    fn write(self, entry: &mut Value) {
        entry["syncing"] = json!(self.syncing);
        entry["last_attempt_at"] = json!(self.last_attempt_at);
        entry["last_synced_at"] = json!(self.last_synced_at);
        entry["last_error"] = json!(self.last_error);
    }
}

/// Display name of a Google service key's last part (`gmail` -> `Gmail`).
fn google_service_label(service: &str) -> &'static str {
    match service {
        "gmail" => "Gmail",
        "calendar" => "Calendar",
        "tasks" => "Tasks",
        "contacts" => "Contacts",
        "health" => "Health",
        _ => "Google",
    }
}

/// Every connector, from `config.toml` and from the vault, plus one entry per Google account
/// with running pollers, as metadata only: kind, slug, origin, preset, whether it is polled now,
/// and its live sync health (`syncing`, `last_attempt_at`, `last_synced_at`, `last_error`; Issue
/// #24). For `GET /connectors/status`.
pub(crate) async fn configured(state: &AppState) -> StoreResult<Vec<Value>> {
    let running: BTreeSet<String> = state
        .connectors
        .running()
        .into_iter()
        .map(|(_, slug)| slug)
        .collect();
    let health = state.connectors.health();
    let cursors: BTreeMap<String, DateTime<Utc>> = state
        .store
        .list_sync_cursor_statuses()
        .await?
        .into_iter()
        .map(|status| (status.source_slug, status.last_synced_at))
        .collect();
    let facts = |slug: &str| LiveFacts::of(health.get(slug), cursors.get(slug).copied());
    let mut out: Vec<Value> = state
        .setup
        .config_connectors
        .iter()
        .map(|connector| {
            let mut entry = json!({
                "kind": connector.kind,
                "slug": connector.slug,
                "origin": "config",
                "preset": Value::Null,
                "running": true,
            });
            facts(&connector.slug).write(&mut entry);
            entry
        })
        .collect();
    for key in state.store.list_secret_keys().await? {
        let Some((kind, slug)) = connector_of_vault_key(&key) else {
            continue;
        };
        if state.setup.taken_slugs.contains(slug) {
            continue;
        }
        let preset = stored_preset(state, kind, &key).await?;
        let mut entry = json!({
            "kind": kind,
            "slug": slug,
            "origin": "vault",
            "preset": preset,
            "running": running.contains(slug),
        });
        facts(slug).write(&mut entry);
        out.push(entry);
    }
    let mut google: BTreeMap<&str, LiveFacts> = BTreeMap::new();
    for key in &running {
        let Some((account, service)) = key
            .strip_prefix("google:")
            .and_then(|rest| rest.split_once(':'))
        else {
            continue;
        };
        google
            .entry(account)
            .or_default()
            .merge(google_service_label(service), facts(key));
    }
    for (account, live) in google {
        let mut entry = json!({
            "kind": ConnectorKind::Google,
            "slug": account,
            "origin": "vault",
            "preset": "google",
            "running": true,
        });
        live.write(&mut entry);
        out.push(entry);
    }
    // Issue #26b: the listening history of each connected Spotify account.
    for key in &running {
        let Some(account) = key.strip_prefix("spotify:") else {
            continue;
        };
        let mut entry = json!({
            "kind": ConnectorKind::Spotify,
            "slug": account,
            "origin": "vault",
            "preset": "spotify",
            "running": true,
        });
        facts(key).write(&mut entry);
        out.push(entry);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_keys_round_trip_only_for_valid_slugs() {
        for kind in ConnectorKind::VAULT {
            let key = connector_vault_key(kind, "home-1");
            assert_eq!(connector_of_vault_key(&key), Some((kind, "home-1")));
        }
        for bad in [
            "connector:imap:",
            "connector:imap:Gmail",
            "connector:caldav:../x",
            "connector:caldav:a:b",
            "vault_settings_v1",
            "connector:jmap:x",
            // Hue bridges (Issue #25a) are never mistaken for pollers.
            "connector:hue:hue",
        ] {
            assert_eq!(connector_of_vault_key(bad), None, "{bad}");
        }
        assert_eq!(hue_slug_of_vault_key(&hue_vault_key("hue")), Some("hue"));
        for bad in ["connector:hue:", "connector:hue:Hue", "connector:hue:../x", "connector:imap:hue"] {
            assert_eq!(hue_slug_of_vault_key(bad), None, "{bad}");
        }
    }

    /// The stored JSON round-trips, and neither the request nor the stored form can be printed.
    #[test]
    fn stored_connectors_round_trip() {
        let stored = StoredImap {
            preset: ImapPreset::Gmail,
            host: "imap.gmail.com".to_owned(),
            port: 993,
            username: "a@example.com".to_owned(),
            password: Zeroizing::new("app-pass".to_owned()),
            mailbox: "INBOX".to_owned(),
            tls: TlsMode::Implicit,
        };
        let json = serde_json::to_vec(&stored).expect("json");
        let back: StoredImap = serde_json::from_slice(&json).expect("back");
        assert_eq!(back.password.as_str(), "app-pass");
        assert!(back.config("gmail").expect("config").public_only);
        let feed = StoredCaldav {
            preset: CaldavPreset::GoogleIcs,
            url: Zeroizing::new(
                "https://calendar.google.com/calendar/ical/x/private-y/basic.ics".to_owned(),
            ),
            username: None,
            password: None,
        };
        let json = serde_json::to_vec(&feed).expect("json");
        let back: StoredCaldav = serde_json::from_slice(&json).expect("back");
        assert!(back.config("cal").expect("config").public_only);
        let only: PresetOnly = serde_json::from_slice(&json).expect("preset");
        assert_eq!(only.preset, "google_ics");
    }

    /// A log sink for one test: everything the loader logs at any level.
    #[derive(Clone, Default)]
    struct Logs(Arc<StdMutex<Vec<u8>>>);

    impl std::io::Write for Logs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("logs").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Review SF3a (#13a): at start, valid vault connectors load; one whose slug is now pinned in
    /// config.toml and one that cannot be read are left out, and nothing secret is logged.
    #[tokio::test]
    async fn startup_loads_valid_vault_connectors_and_skips_the_rest_quietly() {
        use core_store::StoreKey;

        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([6; 32])).expect("store");
        let mail = |user: &str, password: &str| StoredImap {
            preset: ImapPreset::Gmail,
            host: "imap.gmail.com".to_owned(),
            port: 993,
            username: user.to_owned(),
            password: Zeroizing::new(password.to_owned()),
            mailbox: "INBOX".to_owned(),
            tls: TlsMode::Implicit,
        };
        let calendar = StoredCaldav {
            preset: CaldavPreset::GoogleIcs,
            url: Zeroizing::new(
                "https://calendar.google.com/calendar/ical/me/private-CALTOKEN77/basic.ics"
                    .to_owned(),
            ),
            username: None,
            password: None,
        };
        let rows: [(&str, Vec<u8>); 5] = [
            (
                "connector:imap:gmail",
                serde_json::to_vec(&mail("mailuser@example.com", "MAILPASS11")).expect("json"),
            ),
            (
                "connector:caldav:google-calendar",
                serde_json::to_vec(&calendar).expect("json"),
            ),
            (
                "connector:imap:from-config",
                serde_json::to_vec(&mail("pinneduser@example.com", "PINNEDPASS22")).expect("json"),
            ),
            (
                "connector:caldav:broken",
                b"{\"url\": \"https://x.example/private-BROKENTOKEN33.ics\"".to_vec(),
            ),
            ("vault_settings_v1", b"{}".to_vec()),
        ];
        for (key, value) in &rows {
            store.put_secret(key, value).await.expect("put");
        }
        let taken = BTreeSet::from(["from-config".to_owned()]);

        let logs = Logs::default();
        let sink = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        let sources = {
            let _guard = tracing::subscriber::set_default(subscriber);
            load_vault_connectors(&store, &taken).await.expect("load")
        };

        let mut loaded: Vec<(ConnectorKind, &str)> =
            sources.iter().map(|s| (s.kind(), s.slug())).collect();
        loaded.sort_by_key(|(kind, slug)| (kind.as_str(), *slug));
        assert_eq!(
            loaded,
            [
                (ConnectorKind::Caldav, "google-calendar"),
                (ConnectorKind::Imap, "gmail")
            ]
        );
        assert!(sources.iter().all(|source| match source {
            LiveSource::Imap(config) => config.public_only,
            LiveSource::Caldav(config) => config.public_only,
            LiveSource::Simplefin(config) => config.public_only,
            // Never loaded from connector vault keys.
            LiveSource::Jmap(_) => false,
            // Never loaded from connector vault keys.
            LiveSource::Google { .. } | LiveSource::Spotify { .. } => false,
        }));

        let logs = String::from_utf8(logs.0.lock().expect("logs").clone()).expect("utf8");
        assert!(logs.contains("from-config") && logs.contains("broken"), "{logs}");
        assert_eq!(logs.matches("left out").count(), 2, "{logs}");
        for secret in [
            "MAILPASS11",
            "PINNEDPASS22",
            "CALTOKEN77",
            "BROKENTOKEN33",
            "mailuser@example.com",
            "pinneduser@example.com",
            "calendar.google.com",
        ] {
            assert!(!logs.contains(secret), "{secret} logged: {logs}");
        }
    }

    /// Issue #13a: a connector starts polling at once, a replacement takes over its slug, and a
    /// stop or shutdown cancels a poll in flight instead of waiting for it. Zone 1's connector
    /// domains follow, on top of the fixed `config.toml` ones. Uses a loopback feed, so the source
    /// is built without `public_only` (the routes never do that).
    #[tokio::test]
    async fn pollers_start_replace_and_stop_live() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use core_router::RouterConfig;
        use core_store::StoreKey;
        use core_types::PrivacyPolicy;

        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let feed = axum::Router::new().route(
            "/feed.ics",
            axum::routing::get(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    // A poll that hangs: only cancellation ends it.
                    tokio::time::sleep(Duration::from_secs(120)).await;
                    "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/feed.ics", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, feed).await });

        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([5; 32])).expect("store"));
        let router = Arc::new(
            ModelRouter::new(
                RouterConfig::default(),
                PrivacyPolicy::default(),
                Arc::clone(&store) as _,
                Arc::clone(&store) as _,
            )
            .expect("router"),
        );
        router.update_os_topology(|t| t.connector_domains = BTreeSet::from([DomainTag::Notes]));
        let supervisor = ConnectorSupervisor::new(Arc::clone(&router));
        supervisor.enable_polling(Arc::new(IngestSink::new(Arc::clone(&store))));
        let feed = || {
            LiveSource::Caldav(
                CaldavConfig::new(source("cal", DomainTag::Calendar), url.as_str()).expect("cal"),
            )
        };
        let wait_for = |n: usize| {
            let hits = Arc::clone(&hits);
            async move {
                timeout(Duration::from_secs(10), async {
                    while hits.load(Ordering::SeqCst) < n {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("polled");
            }
        };

        supervisor.start(feed()).expect("start");
        wait_for(1).await;
        assert!(supervisor.is_polling("cal"));
        assert_eq!(
            router.os_topology().connector_domains,
            BTreeSet::from([DomainTag::Calendar, DomainTag::Notes])
        );
        // Replacing starts a new poller at once, even while the old poll hangs.
        supervisor.start(feed()).expect("replace");
        wait_for(2).await;
        assert_eq!(supervisor.running().len(), 1);

        assert!(supervisor.stop("cal"));
        assert!(!supervisor.is_polling("cal"));
        assert_eq!(
            router.os_topology().connector_domains,
            BTreeSet::from([DomainTag::Notes])
        );
        assert!(!supervisor.stop("cal"));

        supervisor.start(feed()).expect("again");
        wait_for(3).await;
        timeout(Duration::from_secs(2), supervisor.shutdown())
            .await
            .expect("a hanging poll is cancelled, not waited for");
        assert!(supervisor.running().is_empty());
        // Nothing starts after shutdown.
        supervisor.start(feed()).expect("ignored");
        assert!(supervisor.running().is_empty());
    }

    /// Issue #24: `last_error` is fixed text (plus at most an HTTP status code), bounded, and
    /// never echoes a token, password, credentialed URL, email address or remote body.
    #[test]
    fn sync_errors_are_plain_bounded_and_never_echo_secrets() {
        let secrets = [
            "SECRETTOKEN24",
            "hunter2pass",
            "me@example.com",
            "https://user:pw@bridge.example/simplefin",
            "<html>",
            "ya29.OAUTHTOKEN",
        ];
        let body = "<html><body>me@example.com SECRETTOKEN24 hunter2pass ya29.OAUTHTOKEN</body></html>";
        let cases = [
            (ConnectorError::Unauthorized, "Authentication failed \u{2014} reconnect this account"),
            (
                ConnectorError::ReauthRequired("reauth_required"),
                "Access expired or was revoked \u{2014} reconnect this account",
            ),
            (ConnectorError::Timeout, "Could not reach provider (network timeout)"),
            (
                ConnectorError::Http(format!(
                    "SimpleFIN bridge returned HTTP 502 for https://user:pw@bridge.example/simplefin {body}"
                )),
                "Provider returned HTTP 502",
            ),
            (
                ConnectorError::Http("Google Gmail answered HTTP 429 ya29.OAUTHTOKEN".to_owned()),
                "Rate limited by provider \u{2014} will retry automatically",
            ),
            (
                ConnectorError::Http("CalDAV endpoint returned HTTP 401".to_owned()),
                "Authentication failed \u{2014} reconnect this account",
            ),
            (
                ConnectorError::Http("Google refused the token refresh (invalid_grant)".to_owned()),
                "Authentication failed \u{2014} reconnect this account",
            ),
            (
                ConnectorError::Http(format!(
                    "SimpleFIN GET /accounts failed: error sending request for https://user:pw@bridge.example/simplefin {body}"
                )),
                "Could not reach provider",
            ),
            (
                ConnectorError::Http("returned HTTP 50211 SECRETTOKEN24".to_owned()),
                "Could not reach provider",
            ),
            (
                ConnectorError::Imap(format!("LOGIN failed for me@example.com with hunter2pass {body}")),
                "Could not reach the mail server",
            ),
            (
                ConnectorError::Imap(format!("TCP connect failed: imap.secret-host.example {body}")),
                "Could not reach the mail server",
            ),
            (
                ConnectorError::ParseError(body.to_owned()),
                "Provider sent a response that could not be read",
            ),
            (
                ConnectorError::InvalidConfig(
                    "bad url https://user:pw@bridge.example/simplefin".to_owned(),
                ),
                "Connector settings are not valid",
            ),
        ];
        for (err, expected) in cases {
            let message = sync_error_message(&err);
            assert_eq!(message, expected, "{err:?}");
            assert!(message.len() <= MAX_SYNC_ERROR_LEN);
            for secret in secrets {
                assert!(!message.contains(secret), "{secret} in {message}");
            }
        }
        assert_eq!(http_status_of("x HTTP 404"), Some(404));
        assert_eq!(http_status_of("HTTP 99"), None);
        assert_eq!(http_status_of("HTTP 9999"), None);
        // Bounded at a character boundary.
        let long = bounded("\u{e9}".repeat(200), MAX_SYNC_ERROR_LEN);
        assert!(long.len() <= MAX_SYNC_ERROR_LEN && long.chars().all(|c| c == '\u{e9}'));
    }

    /// A loopback `.ics` feed for live poller tests: counts hits per path and answers `502` on
    /// `/bad/...` paths while `failing` is set.
    struct Feed {
        base: String,
        hits: Arc<StdMutex<BTreeMap<String, usize>>>,
        failing: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Feed {
        async fn start() -> Self {
            use std::sync::atomic::{AtomicBool, Ordering};
            let hits: Arc<StdMutex<BTreeMap<String, usize>>> = Arc::default();
            let failing = Arc::new(AtomicBool::new(true));
            let (counter, fail) = (Arc::clone(&hits), Arc::clone(&failing));
            let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
                let (counter, fail) = (Arc::clone(&counter), Arc::clone(&fail));
                async move {
                    *counter
                        .lock()
                        .expect("hits")
                        .entry(uri.path().to_owned())
                        .or_default() += 1;
                    if uri.path().starts_with("/bad/") && fail.load(Ordering::SeqCst) {
                        return (
                            StatusCode::BAD_GATEWAY,
                            "<html>upstream SECRETTOKEN24 me@example.com</html>",
                        )
                            .into_response();
                    }
                    "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n".into_response()
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let base = format!("http://{}", listener.local_addr().expect("addr"));
            tokio::spawn(async move { axum::serve(listener, app).await });
            Self { base, hits, failing }
        }

        fn source(&self, slug: &str, path: &str) -> LiveSource {
            let url = format!("{}{path}", self.base);
            LiveSource::Caldav(
                CaldavConfig::new(source(slug, DomainTag::Calendar), url.as_str()).expect("cal"),
            )
        }

        fn hits(&self, path: &str) -> usize {
            self.hits.lock().expect("hits").get(path).copied().unwrap_or(0)
        }

        async fn wait_for(&self, path: &str, n: usize, within: Duration) -> bool {
            timeout(within, async {
                while self.hits(path) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok()
        }
    }

    pub(crate) fn polling_supervisor() -> (ConnectorSupervisor, Arc<SqliteStore>) {
        use core_router::RouterConfig;
        use core_store::StoreKey;
        use core_types::PrivacyPolicy;

        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([7; 32])).expect("store"));
        let router = Arc::new(
            ModelRouter::new(
                RouterConfig::default(),
                PrivacyPolicy::default(),
                Arc::clone(&store) as _,
                Arc::clone(&store) as _,
            )
            .expect("router"),
        );
        let supervisor = ConnectorSupervisor::new(router);
        supervisor.enable_polling(Arc::new(IngestSink::new(Arc::clone(&store))));
        (supervisor, store)
    }

    async fn wait_health(
        supervisor: &ConnectorSupervisor,
        slug: &str,
        done: impl Fn(&SyncHealth) -> bool,
    ) -> SyncHealth {
        timeout(Duration::from_secs(10), async {
            loop {
                if let Some(health) = supervisor.health().get(slug).filter(|h| done(h)) {
                    return health.clone();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("health")
    }

    /// Issue #24: `Sync now` wakes a poller sleeping through an hour-long period at once, a
    /// second click within the cooldown is refused, unknown slugs are not found, a failure records
    /// a sanitized `last_error`, and the next success clears it.
    #[tokio::test]
    async fn sync_now_wakes_a_sleeping_poller_and_tracks_health() {
        use std::sync::atomic::Ordering;

        let feed = Feed::start().await;
        let (supervisor, _store) = polling_supervisor();
        let hour = Duration::from_secs(3_600);
        supervisor
            .start_every(feed.source("cal", "/good.ics"), hour)
            .expect("start");
        assert!(feed.wait_for("/good.ics", 1, Duration::from_secs(10)).await);
        let first = wait_health(&supervisor, "cal", |h| h.last_success_at.is_some()).await;
        assert!(!first.syncing && first.last_error.is_none() && first.last_attempt_at.is_some());

        // The poller now sleeps for an hour; `Sync now` wakes it at once.
        let asked = Instant::now();
        assert_eq!(supervisor.sync_now("cal"), Ok(1));
        assert!(
            feed.wait_for("/good.ics", 2, Duration::from_millis(200)).await,
            "not woken within 200 ms"
        );
        let woken = asked.elapsed();
        assert!(woken < Duration::from_millis(200), "{woken:?}");
        let second = wait_health(&supervisor, "cal", |h| {
            h.last_success_at > first.last_success_at && !h.syncing
        })
        .await;
        assert!(second.last_error.is_none());

        // A second click within the cooldown is refused and wakes nothing.
        match supervisor.sync_now("cal") {
            Err(SyncNowError::Cooldown(wait)) => {
                assert!(wait > Duration::ZERO && wait <= SYNC_NOW_COOLDOWN);
            }
            other => panic!("expected the cooldown, got {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(feed.hits("/good.ics"), 2);
        assert_eq!(supervisor.sync_now("nope"), Err(SyncNowError::NotFound));

        // A failing feed (its URL carries a capability token) records a plain reason only.
        let bad = "/bad/private-SECRETTOKEN24/feed.ics";
        supervisor.start_every(feed.source("bad", bad), hour).expect("bad");
        let failed = wait_health(&supervisor, "bad", |h| h.last_error.is_some()).await;
        let error = failed.last_error.clone().expect("error");
        assert_eq!(error, "Provider returned HTTP 502");
        assert!(failed.last_success_at.is_none() && !failed.syncing);
        let status = serde_json::to_string(&supervisor.health()).expect("json");
        for secret in ["SECRETTOKEN24", "me@example.com", "<html>", "127.0.0.1"] {
            assert!(!status.contains(secret), "{secret} in {status}");
        }

        // Fixed upstream: the next manual sync succeeds and clears the error.
        feed.failing.store(false, Ordering::SeqCst);
        assert_eq!(supervisor.sync_now("bad"), Ok(1));
        let fixed = wait_health(&supervisor, "bad", |h| h.last_success_at.is_some()).await;
        assert_eq!(fixed.last_error, None);

        // Stopping forgets the poller; it can no longer be synced.
        assert!(supervisor.stop("cal"));
        assert_eq!(supervisor.sync_now("cal"), Err(SyncNowError::NotFound));
        timeout(Duration::from_secs(2), supervisor.shutdown())
            .await
            .expect("stopped");
    }

    #[test]
    fn webcal_links_become_https() {
        assert_eq!(
            feed_url(" webcal://p01-caldav.icloud.com/published/2/abc ").as_str(),
            "https://p01-caldav.icloud.com/published/2/abc"
        );
        assert_eq!(
            feed_url("https://x.example/a.ics").as_str(),
            "https://x.example/a.ics"
        );
    }

    #[test]
    fn test_errors_never_carry_details() {
        let err = ConnectorTestError::from(&ConnectorError::Imap(
            "TCP connect failed: imap.secret-host.example".to_owned(),
        ));
        assert_eq!(err, ConnectorTestError::Unreachable);
        assert!(!test_failed("mail server", err)
            .into_response()
            .status()
            .is_success());
        assert_eq!(
            ConnectorTestError::from(&ConnectorError::Unauthorized),
            ConnectorTestError::Unauthorized
        );
    }
}
