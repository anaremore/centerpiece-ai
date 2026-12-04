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
    DropFolderConfig, IngestSourceConfig, SubfolderRule, WebhookPreset, WebhookSourceConfig,
    WebhookTokenHash,
};
use core_mcp::{
    CloudBackedStdio, EffectClass, HttpServerConfig, HttpTransport, McpHost, McpResult,
    McpServerConfig, McpServerLocality, StdioServerConfig, StdioTransport, ToolRegistry,
};
use core_types::{DomainTag, TrustTaint};
use serde::Deserialize;

use crate::secrets::read_secret;

const fn yes() -> bool {
    true
}

const fn notes() -> DomainTag {
    DomainTag::Notes
}

const fn untrusted() -> TrustTaint {
    TrustTaint::UntrustedExternal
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
    #[serde(default = "yes")]
    enabled: bool,
}

/// `[[daemon.mcp_servers]]`: either a `program` to run or a `url` to call.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerSection {
    id: String,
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
    keeps_data_local: bool,
    url: Option<String>,
    token_file: Option<PathBuf>,
    /// Tools missing here count as `mutating` and always need approval.
    #[serde(default)]
    tool_effects: BTreeMap<String, EffectClass>,
    #[serde(default)]
    keywords: Vec<String>,
}

/// The validated settings.
#[derive(Default)]
pub struct Integrations {
    pub webhooks: Vec<WebhookSourceConfig>,
    pub drop_folders: Vec<DropFolderConfig>,
    pub mcp_servers: Vec<McpServer>,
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
    pub fn new(
        webhooks: &[WebhookSection],
        drop_folders: &[DropFolderSection],
        mcp_servers: &[McpServerSection],
        raw_capture_ttl_hours: u32,
    ) -> anyhow::Result<Self> {
        let mut slugs = BTreeSet::new();
        for slug in (webhooks.iter().map(|s| &s.slug)).chain(drop_folders.iter().map(|s| &s.slug)) {
            // Records are recognised by slug and content.
            ensure!(slugs.insert(slug), "two sources have the slug {slug:?}");
        }
        let mut ids = BTreeSet::new();
        for id in mcp_servers.iter().map(|s| &s.id) {
            // The host would replace the first one, and what was approved for it with it.
            ensure!(ids.insert(id), "two MCP servers have the id {id:?}");
        }
        // Finds invalid ids before anything starts.
        let mut registry = ToolRegistry::default();
        Ok(Self {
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
    Ok(config)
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
