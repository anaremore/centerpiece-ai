//! Sources that deliver data and MCP servers, as set up in the configuration file.
//!
//! The file only names other files for tokens and passwords, like the rest of the configuration.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::PathBuf,
    sync::Arc,
};

use anyhow::{bail, ensure, Context};
use core_connectors::{
    CaldavConfig, DropFolderConfig, ImapAuth, ImapConfig, IngestSourceConfig, JmapSessionConfig,
    LocalRepoConfig, SimplefinConfig, SubfolderRule, WebhookPreset, WebhookSourceConfig,
    WebhookTokenHash, WeightUnit, DEFAULT_IMAPS_PORT, DEFAULT_REPO_MAX_FILE_BYTES,
    DEFAULT_REPO_MAX_TOTAL_BYTES,
};
use core_mcp::{
    CloudBackedStdio, EffectClass, HttpServerConfig, HttpTransport, McpHost, McpResult,
    McpServerConfig, McpServerLocality, StdioServerConfig, StdioTransport, ToolRegistry,
};
use core_types::{DomainTag, OsTopology, TrustTaint};
use serde::Deserialize;

use crate::secrets::read_secret;

const MAX_PULL_POLL_SECS: u64 = 86_400;
/// Default rescan period of a `[[daemon.local_repos]]` folder (15 min).
const DEFAULT_LOCAL_REPO_SCAN_SECS: u64 = 900;
/// Largest per-file cap a `[[daemon.local_repos]]` entry may set (8 MiB).
const MAX_LOCAL_REPO_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Largest total cap a `[[daemon.local_repos]]` entry may set (256 MiB).
const MAX_LOCAL_REPO_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

const fn local_repo_scan_secs() -> u64 {
    DEFAULT_LOCAL_REPO_SCAN_SECS
}

const fn local_repo_file_bytes() -> u64 {
    DEFAULT_REPO_MAX_FILE_BYTES
}

const fn local_repo_total_bytes() -> u64 {
    DEFAULT_REPO_MAX_TOTAL_BYTES
}

const fn yes() -> bool {
    true
}

const fn notes() -> DomainTag {
    DomainTag::Notes
}

const fn untrusted() -> TrustTaint {
    TrustTaint::UntrustedExternal
}

const fn default_caldav_poll_secs() -> u64 {
    900
}

const fn default_simplefin_poll_secs() -> u64 {
    14_400
}

const fn default_jmap_poll_secs() -> u64 {
    300
}

const fn default_imap_poll_secs() -> u64 {
    300
}

const fn default_imap_port() -> u16 {
    DEFAULT_IMAPS_PORT
}

fn default_imap_mailbox() -> String {
    "INBOX".to_owned()
}

/// `[[daemon.webhooks]]`: accepts deliveries at `/api/v1/ingest/<slug>`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookSection {
    slug: String,
    preset: WebhookPreset,
    #[serde(default = "notes")]
    domain: DomainTag,
    /// File with the token that the sender presents. Good for this source only.
    token_file: PathBuf,
    #[serde(default = "yes")]
    enabled: bool,
}

/// `[[daemon.drop_folders]]`: reads notes and bank exports from a folder, without changing it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DropFolderSection {
    slug: String,
    path: PathBuf,
    #[serde(default = "notes")]
    domain: DomainTag,
    /// `trusted_user` is for folders that only the user writes to.
    #[serde(default = "untrusted")]
    trust: TrustTaint,
    default_account: Option<String>,
    #[serde(default)]
    subfolders: Vec<SubfolderRule>,
    /// Issue #76: `"kg"` or `"lb"`, the unit of MyFitnessPal weight columns whose header names
    /// none. Without it such weights are reported, never guessed.
    mfp_weight_unit: Option<WeightUnit>,
    #[serde(default = "yes")]
    enabled: bool,
}

/// `[[daemon.local_repos]]` (Issue #76): indexes a local folder or git checkout, strictly
/// read-only, as untrusted memories. There is no `trust` key: such a folder is always
/// `untrusted_external`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRepoSection {
    slug: String,
    /// Absolute path.
    path: PathBuf,
    display_name: Option<String>,
    #[serde(default = "notes")]
    domain: DomainTag,
    #[serde(default = "local_repo_file_bytes")]
    max_file_bytes: u64,
    #[serde(default = "local_repo_total_bytes")]
    max_total_bytes: u64,
    /// Read the branch, HEAD commit and recent reflog of a `.git` directory at the root.
    #[serde(default = "yes")]
    git_summary: bool,
    #[serde(default = "local_repo_scan_secs")]
    scan_secs: u64,
    #[serde(default = "yes")]
    enabled: bool,
}

/// `[[daemon.mcp_servers]]`: either a `program` to run or a `url` to call.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerSection {
    pub(crate) id: String,
    domain: DomainTag,
    /// Absolute path.
    program: Option<PathBuf>,
    #[serde(default)]
    args: Vec<String>,
    /// Environment variables for the program, each with the file that holds its value.
    #[serde(default)]
    env_files: BTreeMap<String, PathBuf>,
    /// The program passes nothing on to a cloud service. Unless this is set, it gets only what may
    /// go to the cloud.
    #[serde(default)]
    pub(crate) keeps_data_local: bool,
    pub(crate) url: Option<String>,
    token_file: Option<PathBuf>,
    /// Tools missing here count as `mutating` and always need approval.
    #[serde(default)]
    pub(crate) tool_effects: BTreeMap<String, EffectClass>,
    #[serde(default)]
    keywords: Vec<String>,
}

impl McpServerSection {
    /// Read-only audit projection for `centerpieced doctor` (Issue #106, ADR-070).
    #[must_use]
    pub fn to_doctor_audit(&self) -> core_api::McpServerAuditInput {
        let locality = if self.url.is_some() || !self.keeps_data_local {
            McpServerLocality::RemoteCloud
        } else {
            McpServerLocality::LocalStdio
        };
        core_api::McpServerAuditInput {
            id: self.id.clone(),
            builtin: core_api::is_builtin_mcp_server(&self.id),
            locality,
            http_url: self.url.clone(),
            configured_effects: self.tool_effects.clone(),
            refuse_unattended_tools: BTreeSet::new(),
            registered_tools: Vec::new(),
        }
    }
}

/// `[[daemon.caldav]]`: polls a CalDAV / `.ics` feed. Private `.ics` URLs carry capability tokens
/// so they are always read from a file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaldavSection {
    slug: String,
    ics_url_file: PathBuf,
    bearer_token_file: Option<PathBuf>,
    #[serde(default = "default_caldav_poll_secs")]
    poll_secs: u64,
    #[serde(default = "yes")]
    enabled: bool,
}

/// `[[daemon.simplefin]]`: polls a SimpleFIN Bridge account feed. Access URLs carry Basic Auth
/// credentials so they are always read from a file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimplefinSection {
    slug: String,
    access_url_file: PathBuf,
    #[serde(default = "default_simplefin_poll_secs")]
    poll_secs: u64,
    #[serde(default = "yes")]
    enabled: bool,
}

/// `[[daemon.jmap]]`: polls a JMAP (`RFC 8620`/`8621`) mail server via session discovery.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JmapSection {
    slug: String,
    session_url: String,
    token_file: PathBuf,
    #[serde(default = "default_jmap_poll_secs")]
    poll_secs: u64,
    #[serde(default = "yes")]
    enabled: bool,
}

/// `[[daemon.imap]]`: polls an IMAP mailbox read-only (`EXAMINE` + `BODY.PEEK`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapSection {
    slug: String,
    host: String,
    #[serde(default = "default_imap_port")]
    port: u16,
    username: String,
    #[serde(default = "default_imap_mailbox")]
    mailbox: String,
    password_file: Option<PathBuf>,
    xoauth2_token_file: Option<PathBuf>,
    #[serde(default)]
    allow_insecure_loopback: bool,
    #[serde(default = "default_imap_poll_secs")]
    poll_secs: u64,
    #[serde(default = "yes")]
    enabled: bool,
}

/// Validated pull-connector config paired with its configured poll interval.
pub struct ScheduledPull<T> {
    pub config: T,
    pub poll_secs: u64,
}

/// The validated settings.
#[derive(Default)]
pub struct Integrations {
    pub webhooks: Vec<WebhookSourceConfig>,
    pub drop_folders: Vec<DropFolderConfig>,
    /// Issue #76: read-only local folders and git checkouts, with their rescan period.
    pub local_repos: Vec<ScheduledPull<LocalRepoConfig>>,
    pub caldav: Vec<ScheduledPull<CaldavConfig>>,
    pub simplefin: Vec<ScheduledPull<SimplefinConfig>>,
    pub jmap: Vec<ScheduledPull<JmapSessionConfig>>,
    pub imap: Vec<ScheduledPull<ImapConfig>>,
    pub mcp_servers: Vec<McpServer>,
    /// Every source slug in the file, which the vault's sources must not reuse.
    pub slugs: BTreeSet<String>,
}

pub struct McpServer {
    config: McpServerConfig,
    transport: Transport,
}

enum Transport {
    Local(Arc<StdioTransport>),
    CloudBacked(Arc<CloudBackedStdio>),
    Http(Arc<HttpTransport>),
}

impl Integrations {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        webhooks: &[WebhookSection],
        drop_folders: &[DropFolderSection],
        local_repos: &[LocalRepoSection],
        caldav_sections: &[CaldavSection],
        simplefin_sections: &[SimplefinSection],
        jmap_sections: &[JmapSection],
        imap_sections: &[ImapSection],
        mcp_servers: &[McpServerSection],
        raw_capture_ttl_hours: u32,
    ) -> anyhow::Result<Self> {
        let mut slugs = BTreeSet::new();
        for slug in webhooks
            .iter()
            .map(|s| &s.slug)
            .chain(drop_folders.iter().map(|s| &s.slug))
            .chain(local_repos.iter().map(|s| &s.slug))
            .chain(caldav_sections.iter().map(|s| &s.slug))
            .chain(simplefin_sections.iter().map(|s| &s.slug))
            .chain(jmap_sections.iter().map(|s| &s.slug))
            .chain(imap_sections.iter().map(|s| &s.slug))
        {
            // `sync_cursors.source_slug` is a PRIMARY KEY and dedup keys scope by `source_slug`.
            ensure!(slugs.insert(slug), "two sources have the slug {slug:?}");
        }
        let mut ids = BTreeSet::new();
        for id in mcp_servers.iter().map(|s| &s.id) {
            // The host would replace the first one, and what was approved for it with it.
            ensure!(ids.insert(id), "two MCP servers have the id {id:?}");
        }
        let slugs = slugs.into_iter().cloned().collect();
        // Finds invalid ids before anything starts.
        let mut registry = ToolRegistry::default();
        Ok(Self {
            slugs,
            webhooks: webhooks
                .iter()
                .map(|section| {
                    webhook(section, raw_capture_ttl_hours)
                        .with_context(|| format!("in webhook {:?}", section.slug))
                })
                .collect::<Result<_, _>>()?,
            drop_folders: drop_folders
                .iter()
                .map(|section| {
                    drop_folder(section)
                        .with_context(|| format!("in drop folder {:?}", section.slug))
                })
                .collect::<Result<_, _>>()?,
            local_repos: local_repos
                .iter()
                .map(|section| {
                    local_repo(section).with_context(|| format!("in local repo {:?}", section.slug))
                })
                .collect::<Result<_, _>>()?,
            caldav: caldav_sections
                .iter()
                .map(|section| {
                    caldav(section).with_context(|| format!("in caldav {:?}", section.slug))
                })
                .collect::<Result<_, _>>()?,
            simplefin: simplefin_sections
                .iter()
                .map(|section| {
                    simplefin(section).with_context(|| format!("in simplefin {:?}", section.slug))
                })
                .collect::<Result<_, _>>()?,
            jmap: jmap_sections
                .iter()
                .map(|section| jmap(section).with_context(|| format!("in jmap {:?}", section.slug)))
                .collect::<Result<_, _>>()?,
            imap: imap_sections
                .iter()
                .map(|section| imap(section).with_context(|| format!("in imap {:?}", section.slug)))
                .collect::<Result<_, _>>()?,
            mcp_servers: mcp_servers
                .iter()
                .map(|section| {
                    mcp_server(section, &mut registry)
                        .with_context(|| format!("in MCP server {:?}", section.id))
                })
                .collect::<Result<_, _>>()?,
        })
    }
}

fn validate_poll_secs(poll_secs: u64) -> anyhow::Result<()> {
    ensure!(
        (1..=MAX_PULL_POLL_SECS).contains(&poll_secs),
        "poll_secs must be 1 to {MAX_PULL_POLL_SECS}"
    );
    Ok(())
}

fn caldav(section: &CaldavSection) -> anyhow::Result<ScheduledPull<CaldavConfig>> {
    validate_poll_secs(section.poll_secs)?;
    let source = IngestSourceConfig {
        slug: section.slug.clone(),
        display_name: section.slug.clone(),
        domain: DomainTag::Calendar,
        trust: TrustTaint::UntrustedExternal,
        enabled: section.enabled,
    };
    let ics_url = read_secret(&section.ics_url_file)?;
    let mut config = CaldavConfig::new(source, ics_url.as_str())?;
    if let Some(token_file) = &section.bearer_token_file {
        let token = read_secret(token_file)?;
        config = config.with_bearer_token(token.as_str());
    }
    config.validate()?;
    Ok(ScheduledPull {
        config,
        poll_secs: section.poll_secs,
    })
}

fn simplefin(section: &SimplefinSection) -> anyhow::Result<ScheduledPull<SimplefinConfig>> {
    validate_poll_secs(section.poll_secs)?;
    let source = IngestSourceConfig {
        slug: section.slug.clone(),
        display_name: section.slug.clone(),
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
        enabled: section.enabled,
    };
    let access_url = read_secret(&section.access_url_file)?;
    let config = SimplefinConfig::new(source, access_url.as_str())?;
    config.validate()?;
    Ok(ScheduledPull {
        config,
        poll_secs: section.poll_secs,
    })
}

fn jmap(section: &JmapSection) -> anyhow::Result<ScheduledPull<JmapSessionConfig>> {
    validate_poll_secs(section.poll_secs)?;
    let source = IngestSourceConfig {
        slug: section.slug.clone(),
        display_name: section.slug.clone(),
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        enabled: section.enabled,
    };
    let token = read_secret(&section.token_file)?;
    let config = JmapSessionConfig::new(source, &section.session_url, token.as_str())?;
    config.validate()?;
    Ok(ScheduledPull {
        config,
        poll_secs: section.poll_secs,
    })
}

fn imap(section: &ImapSection) -> anyhow::Result<ScheduledPull<ImapConfig>> {
    validate_poll_secs(section.poll_secs)?;
    let source = IngestSourceConfig {
        slug: section.slug.clone(),
        display_name: section.slug.clone(),
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        enabled: section.enabled,
    };
    let auth = match (&section.password_file, &section.xoauth2_token_file) {
        (Some(password_file), None) => ImapAuth::Password {
            username: section.username.clone(),
            password: read_secret(password_file)?,
        },
        (None, Some(token_file)) => ImapAuth::XOAuth2 {
            username: section.username.clone(),
            access_token: read_secret(token_file)?,
        },
        (Some(_), Some(_)) => {
            bail!("set either password_file or xoauth2_token_file, not both")
        }
        (None, None) => bail!("set either password_file or xoauth2_token_file"),
    };
    let config = ImapConfig::new(source, &section.host, section.port, &section.mailbox, auth)?
        .with_allow_insecure_loopback(section.allow_insecure_loopback);
    config.validate()?;
    Ok(ScheduledPull {
        config,
        poll_secs: section.poll_secs,
    })
}

fn webhook(section: &WebhookSection, ttl_hours: u32) -> anyhow::Result<WebhookSourceConfig> {
    let source = IngestSourceConfig {
        slug: section.slug.clone(),
        display_name: section.slug.clone(),
        domain: section.domain,
        // Whoever has the token can write anything.
        trust: TrustTaint::UntrustedExternal,
        enabled: section.enabled,
    };
    let token = read_secret(&section.token_file)?;
    let token = WebhookTokenHash::from_plaintext(&token)?;
    Ok(WebhookSourceConfig::new(source, section.preset, token)?
        .with_raw_capture_ttl_hours(ttl_hours))
}

fn drop_folder(section: &DropFolderSection) -> anyhow::Result<DropFolderConfig> {
    ensure!(section.path.is_absolute(), "path must be absolute");
    let source = IngestSourceConfig {
        slug: section.slug.clone(),
        display_name: section.slug.clone(),
        domain: section.domain,
        trust: section.trust,
        enabled: section.enabled,
    };
    let mut config = DropFolderConfig::new(source, &section.path)?;
    for rule in &section.subfolders {
        config = config.with_subfolder_rule(&rule.relative_prefix, rule.domain, rule.trust)?;
    }
    if let Some(account) = &section.default_account {
        config = config.with_default_account(account);
    }
    if let Some(unit) = section.mfp_weight_unit {
        config = config.with_mfp_weight_unit(unit);
    }
    Ok(config)
}

fn local_repo(section: &LocalRepoSection) -> anyhow::Result<ScheduledPull<LocalRepoConfig>> {
    ensure!(section.path.is_absolute(), "path must be absolute");
    ensure!(
        (60..=MAX_PULL_POLL_SECS).contains(&section.scan_secs),
        "scan_secs must be 60 to {MAX_PULL_POLL_SECS}"
    );
    ensure!(
        (1..=MAX_LOCAL_REPO_FILE_BYTES).contains(&section.max_file_bytes),
        "max_file_bytes must be 1 to {MAX_LOCAL_REPO_FILE_BYTES}"
    );
    ensure!(
        (1..=MAX_LOCAL_REPO_TOTAL_BYTES).contains(&section.max_total_bytes),
        "max_total_bytes must be 1 to {MAX_LOCAL_REPO_TOTAL_BYTES}"
    );
    let display_name = section
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(&section.slug);
    let config = LocalRepoConfig::new(&section.slug, display_name, &section.path, section.domain)?
        .with_max_file_bytes(section.max_file_bytes)
        .with_max_total_bytes(section.max_total_bytes)
        .with_git_summary(section.git_summary)
        .with_enabled(section.enabled);
    Ok(ScheduledPull {
        config,
        poll_secs: section.scan_secs,
    })
}

fn mcp_server(
    section: &McpServerSection,
    registry: &mut ToolRegistry,
) -> anyhow::Result<McpServer> {
    let config = McpServerConfig {
        id: section.id.clone(),
        domain: section.domain,
        tool_effects: section.tool_effects.clone(),
        keywords: section.keywords.clone(),
        required_keywords: Vec::new(),
        tool_required_keywords: std::collections::BTreeMap::new(),
        refuse_unattended_tools: std::collections::BTreeSet::new(),
    };
    let transport = match (&section.program, &section.url) {
        (Some(program), None) => {
            ensure!(section.token_file.is_none(), "token_file goes with url");
            let mut stdio = StdioServerConfig::new(program);
            stdio.args = section.args.iter().map(OsString::from).collect();
            for (name, file) in &section.env_files {
                stdio.env.insert(name.clone(), read_secret(file)?);
            }
            let transport = StdioTransport::new(stdio)?;
            if section.keeps_data_local {
                Transport::Local(Arc::new(transport))
            } else {
                Transport::CloudBacked(Arc::new(CloudBackedStdio::new(transport)))
            }
        }
        (None, Some(url)) => {
            ensure!(
                section.args.is_empty() && section.env_files.is_empty(),
                "args and env_files go with program"
            );
            ensure!(
                !section.keeps_data_local,
                "keeps_data_local is for programs on this machine"
            );
            let mut http = HttpServerConfig::new(url);
            http.bearer_token = section.token_file.as_deref().map(read_secret).transpose()?;
            Transport::Http(Arc::new(HttpTransport::new(&http)?))
        }
        _ => bail!("set either program or url"),
    };
    let locality = match transport {
        Transport::Local(_) => McpServerLocality::LocalStdio,
        Transport::CloudBacked(_) | Transport::Http(_) => McpServerLocality::RemoteCloud,
    };
    registry.register_server(config.clone(), locality)?;
    Ok(McpServer { config, transport })
}

impl Integrations {
    /// The pull connectors of the file, by kind and slug, for `/connectors/status`.
    pub fn configured_connectors(&self) -> Vec<core_api::ConfiguredConnector> {
        use core_api::{ConfiguredConnector, ConnectorKind};
        let entry = |kind, slug: &String| ConfiguredConnector {
            kind,
            slug: slug.clone(),
        };
        self.caldav
            .iter()
            .map(|c| entry(ConnectorKind::Caldav, &c.config.source.slug))
            .chain(
                self.simplefin
                    .iter()
                    .map(|c| entry(ConnectorKind::Simplefin, &c.config.source.slug)),
            )
            .chain(
                self.jmap
                    .iter()
                    .map(|c| entry(ConnectorKind::Jmap, &c.config.source.slug)),
            )
            .chain(
                self.imap
                    .iter()
                    .map(|c| entry(ConnectorKind::Imap, &c.config.source.slug)),
            )
            .collect()
    }

    /// Coarse facts for the Zone 1 system prompt (Issue #12d): the domains that active pull
    /// connectors and drop folders feed, and the domains MCP tool servers serve. No names, hosts,
    /// paths or counts.
    pub fn topology(&self) -> OsTopology {
        let mut topology = OsTopology {
            // The daemon always runs the scheduler loop.
            scheduler: true,
            ..OsTopology::default()
        };
        let connectors = &mut topology.connector_domains;
        if !self.caldav.is_empty() {
            connectors.insert(DomainTag::Calendar);
        }
        if !self.simplefin.is_empty() {
            connectors.insert(DomainTag::Finance);
        }
        if !self.jmap.is_empty() || !self.imap.is_empty() {
            connectors.insert(DomainTag::Email);
        }
        connectors.extend(
            self.drop_folders
                .iter()
                .filter(|folder| folder.source.enabled)
                .map(|folder| folder.source.domain),
        );
        connectors.extend(
            self.local_repos
                .iter()
                .filter(|repo| repo.config.source.enabled)
                .map(|repo| repo.config.source.domain),
        );
        topology.mcp_tool_domains = self
            .mcp_servers
            .iter()
            .map(|server| server.config.domain)
            .collect();
        // Issue #112: the daemon always registers the built-in `personal` MCP server (`Tasks`)
        // unless `config.toml` already defines one with that id. Paired `hue` (`SmartHome`) and
        // connected `spotify` (`Media`) update `mcp_tool_domains` live on registration/disconnect.
        if !self
            .mcp_servers
            .iter()
            .any(|server| server.config.id == core_api::PERSONAL_SERVER_ID)
        {
            topology.mcp_tool_domains.insert(DomainTag::Tasks);
        }
        topology
    }
}

impl McpServer {
    pub fn id(&self) -> &str {
        &self.config.id
    }

    pub fn register(&self, host: &McpHost) -> McpResult<()> {
        let config = self.config.clone();
        match &self.transport {
            Transport::Local(transport) => host.register_local(config, Arc::clone(transport) as _),
            Transport::CloudBacked(transport) => {
                host.register_remote(config, Arc::clone(transport) as _)
            }
            Transport::Http(transport) => host.register_remote(config, Arc::clone(transport) as _),
        }
    }

    /// Ends the server's process, if it has one.
    pub async fn shutdown(&self) {
        match &self.transport {
            Transport::Local(transport) => transport.shutdown().await,
            Transport::CloudBacked(transport) => transport.shutdown().await,
            Transport::Http(_) => {}
        }
    }
}
