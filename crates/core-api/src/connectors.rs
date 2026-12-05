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
//! granted service, keyed by their namespaced cursor slug `google:<account>:<service>`.
//!
//! The mutating routes are for the browser on this machine only: none of them is part of the API
//! that paired devices reach through the relay.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use core_connectors::{
    CaldavConfig, CaldavPoller, ConnectorError, GoogleService, GoogleWorkspacePoller,
    GoogleWorkspaceSource, ImapAuth, ImapConfig, ImapPoller, IngestSink, IngestSourceConfig,
    IngestStats, SimplefinConfig, SimplefinPoller, DEFAULT_IMAPS_PORT,
};
use core_router::ModelRouter;
use core_store::{AuditStore, SecretVaultStore, SqliteStore, StoreResult, SyncCursorStore};
use core_types::{DomainTag, OsTopology, TrustTaint};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{sync::watch, task::JoinHandle, time::timeout};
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
        }
    }

    /// The domain the connector's records are stored under.
    #[must_use]
    pub const fn domain(self) -> DomainTag {
        match self {
            Self::Imap | Self::Jmap | Self::Google => DomainTag::Email,
            Self::Caldav => DomainTag::Calendar,
            Self::Simplefin => DomainTag::Finance,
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
    }
}

/// The kind and slug of a key made by [`connector_vault_key`].
#[must_use]
pub fn connector_of_vault_key(key: &str) -> Option<(ConnectorKind, &str)> {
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
mod zstr {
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
    /// `key` is the namespaced cursor slug `google:<account>:<service>`.
    Google {
        key: String,
        source: Box<GoogleWorkspaceSource>,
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
            Self::Google { .. } => ConnectorKind::Google,
        }
    }

    /// The supervisor key: the slug, or `google:<account>:<service>`.
    #[must_use]
    pub fn slug(&self) -> &str {
        match self {
            Self::Imap(config) => &config.source.slug,
            Self::Caldav(config) => &config.source.slug,
            Self::Simplefin(config) => &config.source.slug,
            Self::Google { key, .. } => key,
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
            Self::Google { source, .. } => match source.config.service {
                GoogleService::Gmail => GMAIL_POLL_PERIOD,
                GoogleService::Calendar => GOOGLE_CALENDAR_POLL_PERIOD,
                GoogleService::Tasks => GOOGLE_TASKS_POLL_PERIOD,
                GoogleService::Contacts => GOOGLE_CONTACTS_POLL_PERIOD,
                GoogleService::Health => GOOGLE_HEALTH_POLL_PERIOD,
            },
        }
    }

    fn validate(&self) -> Result<(), ConnectorError> {
        match self {
            Self::Imap(config) => config.validate(),
            Self::Caldav(config) => config.validate(),
            Self::Simplefin(config) => config.validate(),
            Self::Google { source, .. } => source.validate(),
        }
    }

    fn poller(self, sink: Arc<IngestSink<SqliteStore>>) -> Result<LivePoller, ConnectorError> {
        Ok(match self {
            Self::Imap(config) => LivePoller::Imap(ImapPoller::new(config, sink)?),
            Self::Caldav(config) => LivePoller::Caldav(CaldavPoller::new(config, sink)?),
            Self::Simplefin(config) => LivePoller::Simplefin(SimplefinPoller::new(config, sink)?),
            Self::Google { source, .. } => LivePoller::Google(Box::new((*source).poller(sink)?)),
        })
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
        ConnectorKind::Jmap | ConnectorKind::Google => Err("not a vault kind"),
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
    Google(Box<GoogleWorkspacePoller<SqliteStore>>),
}

impl LivePoller {
    async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        match self {
            Self::Imap(poller) => poller.poll().await,
            Self::Caldav(poller) => poller.poll().await,
            Self::Simplefin(poller) => poller.poll().await,
            Self::Google(poller) => poller.poll().await,
        }
    }
}

struct Running {
    kind: ConnectorKind,
    domain: DomainTag,
    /// Dropping or setting it stops the poller.
    cancel: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct Inner {
    /// Where pollers write. `None`: connectors are tracked, but nothing is polled (tests, and the
    /// time before the daemon enables polling).
    sink: Option<Arc<IngestSink<SqliteStore>>>,
    running: BTreeMap<String, Running>,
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
        let kind = source.kind();
        let domain = source.domain();
        let slug = source.slug().to_owned();
        let period = source.period();
        let mut inner = self.inner();
        if inner.closed {
            return Ok(());
        }
        let (cancel, task) = match inner.sink.clone() {
            Some(sink) => {
                let poller = source.poller(sink)?;
                let (cancel, cancelled) = watch::channel(false);
                let task = tokio::spawn(poll_loop(cancelled, slug.clone(), period, poller));
                (Some(cancel), Some(task))
            }
            None => {
                source.validate()?;
                (None, None)
            }
        };
        if let Some(old) = inner
            .running
            .insert(slug.clone(), Running { kind, domain, cancel, task })
        {
            stop_running(old);
        }
        self.refresh_topology(&inner);
        debug!(%slug, kind = kind.as_str(), "vault connector started");
        Ok(())
    }

    /// Stops the poller of `slug`, if one runs. Returns whether one did.
    pub fn stop(&self, slug: &str) -> bool {
        let mut inner = self.inner();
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

async fn poll_loop(
    mut cancel: watch::Receiver<bool>,
    slug: String,
    period: Duration,
    poller: LivePoller,
) {
    loop {
        let outcome = tokio::select! {
            res = poller.poll() => res,
            _ = cancel.wait_for(|stop| *stop) => return,
        };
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
            _ = cancel.wait_for(|stop| *stop) => return,
            () = tokio::time::sleep(period) => {}
        }
    }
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
fn body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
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

fn slug_or(slug: Option<&str>, default: &str) -> Result<String, ApiError> {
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

/// Every connector, from `config.toml` and from the vault, as metadata only: kind, slug, origin,
/// preset and whether it is polled now. For `GET /connectors/status`.
pub(crate) async fn configured(state: &AppState) -> StoreResult<Vec<Value>> {
    let running: BTreeSet<String> = state
        .connectors
        .running()
        .into_iter()
        .map(|(_, slug)| slug)
        .collect();
    let mut out: Vec<Value> = state
        .setup
        .config_connectors
        .iter()
        .map(|connector| {
            json!({
                "kind": connector.kind,
                "slug": connector.slug,
                "origin": "config",
                "preset": Value::Null,
                "running": true,
            })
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
        out.push(json!({
            "kind": kind,
            "slug": slug,
            "origin": "vault",
            "preset": preset,
            "running": running.contains(slug),
        }));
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
        ] {
            assert_eq!(connector_of_vault_key(bad), None, "{bad}");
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
            LiveSource::Google { .. } => false,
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
