//! Cloud backends that run the user's already signed-in subscription CLI (ADR-012).
//!
//! `claude`, `codex` and `gemini` are coding agents: by default they read files, run commands and
//! load the user's hooks and MCP servers. Here they are only a transport for text, and the prompt
//! can contain untrusted text. The defenses are layered:
//!
//! 1. `command` — fixed argv with every tool switched off, resolved to a real executable and
//!    never run through a shell, with an allowlisted environment and an empty working directory.
//! 2. `protocol` — the prompt is encoded so the CLIs' own `@file` and `$skill` expansion cannot
//!    fire, and any sign of tool use in the output aborts the turn.
//! 3. `process` — the prompt travels over stdin only, output is bounded, the whole process tree
//!    is killed on timeout, on drop and after every turn, and nothing the CLI prints is copied
//!    into an error.

mod command;
mod failover;
mod process;
mod protocol;

pub use failover::{FailoverCloudDispatcher, MAX_CLI_PROFILES, PAID_FALLBACK_LABEL};

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use core_types::{CloudCleared, DomainTag, EffortSupport};

use crate::cloud::{CloudBackendInfo, CloudDispatcher};
use crate::error::{RouterError, RouterResult};
use crate::prompt::PreparedRequest;
use crate::providers::ProviderStream;

/// Largest encoded prompt handed to a CLI. Checked before anything is spawned.
pub const MAX_CLI_PROMPT_BYTES: usize = 1024 * 1024;
/// Largest reply accepted from a CLI.
pub const MAX_CLI_REPLY_BYTES: usize = 1024 * 1024;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);
/// Node-based CLIs can take several seconds to print a version on a cold start.
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_MODEL_LEN: usize = 128;
const MAX_LABEL_LEN: usize = 64;

/// A supported subscription CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubscriptionCliProvider {
    /// Claude Code (`claude`).
    Claude,
    /// Codex CLI (`codex`).
    Codex,
    /// Gemini CLI (`gemini`).
    Gemini,
}

impl SubscriptionCliProvider {
    /// Executable name looked up on `PATH` when no path is configured.
    #[must_use]
    pub const fn default_executable(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
        }
    }

    /// Model used when none is configured. Codex needs one up front, because the catalog that
    /// switches off its tools describes a single model. This is the default of Codex 0.160.1.
    const fn default_model(self) -> Option<&'static str> {
        match self {
            Self::Codex => Some("gpt-6.1-sol"),
            Self::Claude | Self::Gemini => None,
        }
    }

    /// Variable that the profile directory of [`SubscriptionCliConfig::with_config_dir`] is
    /// passed in: `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or `GEMINI_CLI_HOME`.
    #[must_use]
    pub const fn profile_env_var(self) -> &'static str {
        self.config_dir_env()
    }

    const fn kind(self) -> &'static str {
        match self {
            Self::Claude => "claude_cli",
            Self::Codex => "codex_cli",
            Self::Gemini => "gemini_cli",
        }
    }
}

/// Configuration for a [`SubscriptionCliCloudDispatcher`].
///
/// There is deliberately no way to pass extra CLI arguments or environment variables: either
/// would let configuration undo the lockdown.
#[derive(Debug, Clone)]
pub struct SubscriptionCliConfig {
    provider: SubscriptionCliProvider,
    executable: PathBuf,
    model: Option<String>,
    config_dir: Option<PathBuf>,
    label: Option<String>,
    timeout: Duration,
    probe_timeout: Duration,
}

impl SubscriptionCliConfig {
    #[must_use]
    pub fn new(provider: SubscriptionCliProvider) -> Self {
        Self {
            provider,
            executable: PathBuf::from(provider.default_executable()),
            model: None,
            config_dir: None,
            label: None,
            timeout: DEFAULT_TIMEOUT,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
        }
    }

    /// Runs the CLI with its own sign-in and settings directory, so that a second account of the
    /// same CLI can be used. Passed as [`SubscriptionCliProvider::profile_env_var`]; must be an
    /// absolute path. Nothing else about the environment changes.
    #[must_use]
    pub fn with_config_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.config_dir = Some(dir.into());
        self
    }

    /// Name of this profile in logs and in `check-config`. Never sent to the CLI.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Overrides the executable with a bare name (looked up on `PATH`) or an absolute path.
    #[must_use]
    pub fn with_executable(mut self, executable: impl Into<PathBuf>) -> Self {
        self.executable = executable.into();
        self
    }

    /// Selects a model. When unset, Claude and Gemini use their own default, and Codex uses the
    /// one that was its default when this driver was written.
    #[must_use]
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    fn effective_model(&self) -> Option<&str> {
        self.model.as_deref().or(self.provider.default_model())
    }

    /// Wall-clock limit for a whole turn, including time spent waiting for a slow reader.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Wall-clock limit for [`SubscriptionCliCloudDispatcher::probe_available`].
    #[must_use]
    pub const fn with_probe_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }
}

/// Runs a subscription CLI as a text-only cloud backend.
///
/// Raw strings, `PreparedRequest` and `TaintedContext` are all rejected at compile time:
///
/// ```compile_fail,E0308
/// use core_router::{CloudDispatcher, PreparedRequest, SubscriptionCliCloudDispatcher};
/// use core_types::TaintedContext;
///
/// async fn cannot_send_tainted(
///     cli: &SubscriptionCliCloudDispatcher,
///     tainted: TaintedContext<PreparedRequest>,
/// ) {
///     let _ = cli.dispatch(tainted).await;
/// }
/// ```
///
/// Temperature, max tokens and router-supplied tools have no equivalent in these CLIs. The first
/// two are ignored; a request carrying tools is refused.
#[derive(Debug, Clone)]
pub struct SubscriptionCliCloudDispatcher {
    config: SubscriptionCliConfig,
}

impl SubscriptionCliCloudDispatcher {
    /// Validates the configuration. Does not check that the CLI is installed; see
    /// [`Self::probe_available`].
    pub fn new(config: SubscriptionCliConfig) -> RouterResult<Self> {
        if let Some(model) = &config.model {
            validate_model(model)?;
        }
        validate_executable(&config.executable)?;
        if let Some(dir) = &config.config_dir {
            validate_config_dir(dir)?;
        }
        if let Some(label) = &config.label {
            validate_label(label)?;
        }
        Ok(Self { config })
    }

    /// The configured label, or the CLI's name.
    #[must_use]
    pub fn label(&self) -> &str {
        self.config
            .label
            .as_deref()
            .unwrap_or(self.config.provider.default_executable())
    }

    #[must_use]
    pub const fn provider(&self) -> SubscriptionCliProvider {
        self.config.provider
    }

    /// Checks that the CLI is installed and answers `--version`, and returns that version.
    ///
    /// No user data is involved. Being signed in is not checked, because the CLIs offer no uniform
    /// way to ask without making a model call.
    pub async fn probe_available(&self) -> RouterResult<String> {
        let program = command::resolve(self.config.provider, &self.config.executable)?;
        process::probe_version(
            self.config.provider,
            &program,
            self.config.config_dir.as_deref(),
            self.config.probe_timeout,
        )
        .await
    }
}

#[async_trait]
impl CloudDispatcher for SubscriptionCliCloudDispatcher {
    fn info(&self) -> CloudBackendInfo {
        let provider = self.config.provider;
        CloudBackendInfo {
            provider_kind: provider.kind(),
            model: self.config.effective_model().map_or_else(
                || format!("{}-cli-default", provider.default_executable()),
                str::to_owned,
            ),
            input_cost_per_million_usd: 0.0,
            output_cost_per_million_usd: 0.0,
            supports_tools: false,
        }
    }

    /// Claude (not Haiku) and Codex take levels; Gemini's CLI has no control.
    fn effort_support(&self) -> EffortSupport {
        match self.config.provider {
            SubscriptionCliProvider::Claude
                if crate::effort::claude_model_takes_effort(self.config.effective_model()) =>
            {
                EffortSupport::Levels
            }
            SubscriptionCliProvider::Codex => EffortSupport::Levels,
            SubscriptionCliProvider::Claude | SubscriptionCliProvider::Gemini => EffortSupport::None,
        }
    }

    fn preflight(&self) -> RouterResult<()> {
        command::resolve(self.config.provider, &self.config.executable).map(|_| ())
    }

    /// `--version` only: no prompt, no model call, no tokens.
    async fn probe(&self) -> Option<RouterResult<String>> {
        Some(self.probe_available().await)
    }

    async fn dispatch(
        &self,
        mut cleared: CloudCleared<PreparedRequest>,
    ) -> RouterResult<ProviderStream> {
        // The router has done this already; other callers of this public sink may not have.
        let _ = cleared.scrub_hard_pii();
        let web_search = web_search_allowed(self.config.provider, &cleared);
        let request = cleared.into_inner();
        if !request.tools.is_empty() {
            return Err(RouterError::SubscriptionCli(
                "subscription CLIs are text-only and cannot be given tools".to_owned(),
            ));
        }
        let payload = protocol::encode_prompt(&request)?;
        let program = command::resolve(self.config.provider, &self.config.executable)?;
        process::start_turn(
            self.config.provider,
            &program,
            self.config.effective_model(),
            request.effort,
            web_search,
            self.config.config_dir.as_deref(),
            payload,
            self.config.timeout,
        )
    }
}

/// Issue #96 (`ADR-058`): whether this turn may use the CLI's own server-side web search. The
/// router asks for it only on strictly-`Public` turns; checked here again against the domains the
/// privacy gate cleared, so no other caller of this public sink can turn it on for personal data.
/// Gemini's CLI never gets it.
fn web_search_allowed(
    provider: SubscriptionCliProvider,
    cleared: &CloudCleared<PreparedRequest>,
) -> bool {
    let domains = cleared.domains();
    cleared.payload().allow_web_search
        && provider != SubscriptionCliProvider::Gemini
        && domains.len() == 1
        && domains.contains(&DomainTag::Public)
}

/// Allows only characters that appear in real model ids, starting with a letter or digit, so a
/// model can never be read as a flag.
fn validate_model(model: &str) -> RouterResult<()> {
    let ok = model.len() <= MAX_MODEL_LEN
        && model.starts_with(|c: char| c.is_ascii_alphanumeric())
        && model
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:/@-[]".contains(c));
    if ok {
        Ok(())
    } else {
        Err(RouterError::InvalidCliConfig(
            "model must start with a letter or digit and contain no spaces or special characters"
                .to_owned(),
        ))
    }
}

/// A profile directory is used as given, so it must not depend on the working directory.
fn validate_config_dir(dir: &Path) -> RouterResult<()> {
    let text = dir.to_string_lossy();
    let has_dot_segment = text
        .split(std::path::is_separator)
        .any(|segment| segment == "." || segment == "..");
    if dir.is_absolute() && !has_dot_segment && !text.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(RouterError::InvalidCliConfig(
            "config_dir must be an absolute path without '.' or '..' segments".to_owned(),
        ))
    }
}

/// Labels show up in logs, so they stay short and printable. [`PAID_FALLBACK_LABEL`] is reserved.
fn validate_label(label: &str) -> RouterResult<()> {
    if is_reserved_label(label) {
        return Err(RouterError::InvalidCliConfig(format!(
            "the label {PAID_FALLBACK_LABEL} is reserved for the paid API fallback"
        )));
    }
    let ok = !label.trim().is_empty()
        && label.len() <= MAX_LABEL_LEN
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " ._-@+".contains(c));
    if ok {
        Ok(())
    } else {
        Err(RouterError::InvalidCliConfig(format!(
            "label must be 1 to {MAX_LABEL_LEN} letters, digits, spaces or ._-@+"
        )))
    }
}

/// Whether `label` is (in any case, with any surrounding spaces) the paid fallback's.
pub(crate) fn is_reserved_label(label: &str) -> bool {
    label.trim().eq_ignore_ascii_case(PAID_FALLBACK_LABEL)
}

/// Accepts a plain file name or an absolute path. A relative path would be resolved against
/// whatever directory the process happens to be in.
fn validate_executable(executable: &Path) -> RouterResult<()> {
    let invalid = |reason: &str| Err(RouterError::InvalidCliConfig(reason.to_owned()));

    let text = executable.to_string_lossy();
    if text.is_empty() || text.chars().any(char::is_control) {
        return invalid("executable is empty or contains control characters");
    }
    // Checked on the text, because `Path::components` silently drops most `.` segments.
    let has_dot_segment = text
        .split(std::path::is_separator)
        .any(|segment| segment == "." || segment == "..");
    if has_dot_segment || executable.file_name().is_none() {
        return invalid("executable must name a file and not contain '.' or '..' segments");
    }
    if executable.is_absolute() {
        return Ok(());
    }
    let mut components = executable.components();
    let is_bare_name = matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(name)), None) if name == OsStr::new(text.as_ref())
    );
    if !is_bare_name {
        return invalid("executable must be a bare name or an absolute path");
    }
    if text.starts_with('-') || text.chars().any(char::is_whitespace) {
        return invalid("executable name must not start with '-' or contain whitespace");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLAUDE: SubscriptionCliProvider = SubscriptionCliProvider::Claude;

    #[test]
    fn model_ids_cannot_inject_flags() {
        let build = |model: &str| {
            SubscriptionCliCloudDispatcher::new(
                SubscriptionCliConfig::new(CLAUDE).with_model(model),
            )
        };
        for good in [
            "opus",
            "claude-opus-5-5",
            "opus[1m]",
            "gpt-5.1",
            "models/gemini-2.5-pro",
        ] {
            assert!(build(good).is_ok(), "expected {good:?} to be accepted");
        }
        for bad in [
            "",
            "-",
            "--dangerously-skip-permissions",
            "-opus",
            " --yolo",
            "opus --yolo",
            "opus\t",
            "opus\n--yolo",
            "opus\0",
            "opus\"&calc",
            "\u{2010}opus",
        ] {
            assert!(
                matches!(build(bad), Err(RouterError::InvalidCliConfig(_))),
                "expected {bad:?} to be rejected"
            );
        }
        assert!(build(&"a".repeat(MAX_MODEL_LEN + 1)).is_err());
    }

    #[test]
    fn profile_directories_must_be_absolute_and_labels_printable() {
        let build = |config: SubscriptionCliConfig| SubscriptionCliCloudDispatcher::new(config);
        let absolute = std::env::temp_dir().join("claude-work");
        let ok = build(
            SubscriptionCliConfig::new(CLAUDE)
                .with_config_dir(&absolute)
                .with_label("work"),
        )
        .expect("valid profile");
        assert_eq!(ok.label(), "work");
        assert_eq!(
            build(SubscriptionCliConfig::new(CLAUDE))
                .expect("default")
                .label(),
            "claude"
        );
        for bad in [
            PathBuf::from("relative/dir"),
            absolute.join("..").join("x"),
            PathBuf::from(format!("{}\n", absolute.display())),
        ] {
            assert!(matches!(
                build(SubscriptionCliConfig::new(CLAUDE).with_config_dir(bad)),
                Err(RouterError::InvalidCliConfig(_))
            ));
        }
        let long = "l".repeat(MAX_LABEL_LEN + 1);
        for bad in [
            "",
            "   ",
            "a\nb",
            "x\u{1b}[31m",
            long.as_str(),
            "paid-api",
            "PAID-API",
            " Paid-Api ",
        ] {
            assert!(matches!(
                build(SubscriptionCliConfig::new(CLAUDE).with_label(bad)),
                Err(RouterError::InvalidCliConfig(_))
            ));
        }
    }

    #[test]
    fn executables_must_be_bare_names_or_absolute_paths() {
        let build = |exe: &str| {
            SubscriptionCliCloudDispatcher::new(
                SubscriptionCliConfig::new(CLAUDE).with_executable(exe),
            )
        };
        let absolute = std::env::temp_dir().join("dir with spaces").join("claude");
        assert!(build("claude").is_ok());
        assert!(build(&absolute.to_string_lossy()).is_ok());

        let dir = std::env::temp_dir();
        let root = dir.ancestors().last().expect("root");
        let bad_absolute = [
            dir.join("..").join("claude"),
            dir.join(".").join("claude"),
            dir.join(".."),
            root.to_path_buf(),
        ];
        for bad in bad_absolute {
            assert!(bad.is_absolute());
            assert!(
                matches!(
                    build(&bad.to_string_lossy()),
                    Err(RouterError::InvalidCliConfig(_))
                ),
                "expected {bad:?} to be rejected"
            );
        }

        for bad in [
            "",
            "--version",
            "./claude",
            "../claude",
            "bin/claude",
            "claude --yolo",
            "claude\n",
            "claude\0",
            ".",
            "..",
        ] {
            assert!(
                matches!(build(bad), Err(RouterError::InvalidCliConfig(_))),
                "expected {bad:?} to be rejected"
            );
        }
    }
}
