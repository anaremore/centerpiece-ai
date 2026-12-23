//! Executable resolution, locked-down argv, child environment, and the scratch directory.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fs, io};

use serde_json::json;
use tempfile::TempDir;
use uuid::Uuid;

use core_types::EffectiveEffort;

use super::SubscriptionCliProvider;
use crate::effort::claude_effort_level;
use crate::error::{RouterError, RouterResult};

/// Replaces the CLIs' own coding-agent system prompts where they allow it. Constant on purpose:
/// application instructions travel over stdin with the rest of the prompt.
const BACKEND_SYSTEM_PROMPT: &str = "You are a text-only assistant behind another application. You have no tools and cannot read files. Follow the instructions and conversation supplied in the user message.";

/// Issue #96 (`ADR-058`): the same, for a turn that may search the web, which is then its only
/// tool. Constant too: whether to search is the model's choice, never the prompt's wording.
const WEB_SEARCH_SYSTEM_PROMPT: &str = "You are a text-only assistant behind another application. Your only tool is web search, for public information when the question needs current or outside facts; you cannot read files, fetch pages or run commands. Follow the instructions and conversation supplied in the user message.";

/// The system prompt of a turn, with or without web search.
pub(super) const fn system_prompt(web_search: bool) -> &'static str {
    if web_search {
        WEB_SEARCH_SYSTEM_PROMPT
    } else {
        BACKEND_SYSTEM_PROMPT
    }
}

/// Codex features that expose tools, run commands, or load user extensions. `--disable` rejects
/// names it does not know, so a Codex version this list does not fit fails instead of running
/// with tools on.
const CODEX_DISABLED_FEATURES: &[&str] = &[
    "shell_tool",
    "unified_exec",
    "shell_snapshot",
    "view_image",
    "image_generation",
    "multi_agent",
    "multi_agent_v2",
    "goals",
    "hooks",
    "apps",
    "plugins",
    "remote_plugin",
    "browser_use",
    "browser_use_external",
    "in_app_browser",
    "computer_use",
    "skill_search",
    "tool_suggest",
    "sleep_tool",
    // Stable since Codex 0.160.1 (Issue #96).
    "browser_use_full_cdp_access",
    "unified_exec_tty",
    "code_mode_host",
    "skill_mcp_dependency_install",
    "in_app_local_automation",
];

/// Codex settings that remove instructions picked up from disk.
const CODEX_CONFIG_OVERRIDES: &[&str] = &[
    "project_doc_max_bytes=0",
    "skills.include_instructions=false",
    "skills.bundled.enabled=false",
    "include_environment_context=false",
    "include_permissions_instructions=false",
];

/// Codex's own web search: off, or (Issue #96, `ADR-058`) cached-index search on a turn that
/// allows it (never `"live"`, so Codex cannot open arbitrary attacker-chosen URLs).
const fn codex_web_search(web_search: bool) -> &'static str {
    if web_search {
        "web_search=\"cached\""
    } else {
        "web_search=\"disabled\""
    }
}

/// Issue #96: the reasoning levels a Codex turn may ask for (`model_reasoning_effort`), the same
/// closed set [`effort_arguments`] sends.
const CODEX_REASONING_LEVELS: [(&str, &str); 3] = [
    ("low", "Fast responses with lighter reasoning"),
    ("medium", "Balances speed and reasoning depth"),
    ("high", "Greater reasoning depth for complex problems"),
];

/// Describes the one model a Codex turn may use.
///
/// Codex ships metadata for each model it knows, and that metadata can add tools back regardless
/// of `--disable`: a JavaScript `exec`, `apply_patch` and sub-agents. A catalog passed with
/// `model_catalog_json` replaces the built-in one. Codex exits if it is missing or malformed.
///
/// Issue #96 (`ADR-058`): web search is the only tool it may add back, and only for a turn that
/// allows it (`web_search`).
fn codex_model_catalog(model: &str, web_search: bool) -> String {
    let levels: Vec<serde_json::Value> = CODEX_REASONING_LEVELS
        .iter()
        .map(|(effort, description)| json!({ "effort": effort, "description": description }))
        .collect();
    json!({ "models": [{
        "slug": model,
        "display_name": model,
        "description": null,
        "base_instructions": system_prompt(web_search),
        "visibility": "list",
        "supported_in_api": true,
        "priority": 0,
        "availability_nux": null,
        "upgrade": null,
        // Tools. Anything not listed here is absent, and so off.
        "shell_type": "disabled",
        "apply_patch_tool_type": null,
        "tool_mode": "direct",
        "experimental_supported_tools": [],
        "supports_search_tool": web_search,
        "supports_parallel_tool_calls": false,
        // Leaves the default reasoning level and verbosity to the server. The levels are listed
        // so a turn's `model_reasoning_effort` applies, and summaries are asked for so the
        // model's reasoning can be shown as progress (never stored).
        "default_reasoning_level": null,
        "supported_reasoning_levels": levels,
        "supports_reasoning_summaries": true,
        "default_reasoning_summary": "auto",
        "support_verbosity": false,
        "default_verbosity": null,
        // Only used to trim history, and a turn here is a single message of at most 1 MiB.
        "context_window": 272_000,
        "truncation_policy": { "mode": "bytes", "limit": 10_000 },
    }] })
    .to_string()
}

const GEMINI_DENY_ALL_POLICY: &str =
    "[[rule]]\ntoolName = \"*\"\ndecision = \"deny\"\npriority = 999\n";

const DROP_REMOVE_ATTEMPTS: u32 = 20;
const DROP_REMOVE_INTERVAL: Duration = Duration::from_millis(10);

/// The only variables a CLI inherits: enough to start, and to find its own stored sign-in.
/// Everything else the daemon holds (API keys, database keys, proxies, `NODE_OPTIONS`) stays out.
const INHERITED_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TMPDIR",
    "TMP",
    "TEMP",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "USERPROFILE",
    "USERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
];

impl SubscriptionCliProvider {
    /// Variable that relocates the CLI's sign-in and settings, so that several accounts can be
    /// used side by side. Gemini keeps its state in `.gemini` below the directory it names.
    pub(super) const fn config_dir_env(self) -> &'static str {
        match self {
            Self::Claude => "CLAUDE_CONFIG_DIR",
            Self::Codex => "CODEX_HOME",
            Self::Gemini => "GEMINI_CLI_HOME",
        }
    }

    #[cfg(windows)]
    const fn npm_package(self) -> &'static str {
        match self {
            Self::Claude => "@anthropic-ai/claude-code",
            Self::Codex => "@openai/codex",
            Self::Gemini => "@google/gemini-cli",
        }
    }
}

/// A program that can be started directly, without a shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedProgram {
    pub(super) program: PathBuf,
    /// Script for `program` to run when the CLI is a Node script rather than a native binary.
    pub(super) script: Option<PathBuf>,
}

/// Finds the CLI without relying on the OS search rules, so neither the working directory nor a
/// relative `PATH` entry can supply it.
pub(super) fn resolve(
    provider: SubscriptionCliProvider,
    executable: &Path,
) -> RouterResult<ResolvedProgram> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    resolve_in(provider, executable, &path)
}

fn resolve_in(
    provider: SubscriptionCliProvider,
    executable: &Path,
    path: &OsStr,
) -> RouterResult<ResolvedProgram> {
    let candidates: Vec<PathBuf> = if executable.is_absolute() {
        vec![executable.to_path_buf()]
    } else {
        std::env::split_paths(path)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(executable))
            .collect()
    };
    candidates
        .iter()
        .find_map(|candidate| resolve_candidate(provider, candidate, path))
        .ok_or_else(|| {
            RouterError::SubscriptionCli(format!(
                "the {} CLI was not found, or cannot be started without a shell",
                provider.default_executable()
            ))
        })
}

#[cfg(not(windows))]
fn resolve_candidate(
    _provider: SubscriptionCliProvider,
    candidate: &Path,
    _path: &OsStr,
) -> Option<ResolvedProgram> {
    use std::os::unix::fs::PermissionsExt;

    let meta = fs::metadata(candidate).ok()?;
    (meta.is_file() && meta.permissions().mode() & 0o111 != 0).then(|| ResolvedProgram {
        program: candidate.to_path_buf(),
        script: None,
    })
}

/// Only `.exe` files are started directly. Windows runs `.cmd` and `.bat` files through `cmd.exe`,
/// so for an npm install the `.cmd` file is used only to locate the package, and its script is
/// run with `node.exe`.
#[cfg(windows)]
fn resolve_candidate(
    provider: SubscriptionCliProvider,
    candidate: &Path,
    path: &OsStr,
) -> Option<ResolvedProgram> {
    let has_ext = |file: &Path, ext: &str| {
        file.extension()
            .is_some_and(|found| found.eq_ignore_ascii_case(ext))
    };
    let with_ext = |ext: &str| {
        if has_ext(candidate, ext) {
            return candidate.to_path_buf();
        }
        let mut name = candidate.as_os_str().to_owned();
        name.push(".");
        name.push(ext);
        PathBuf::from(name)
    };

    let exe = with_ext("exe");
    if exe.is_file() {
        return Some(ResolvedProgram {
            program: exe,
            script: None,
        });
    }

    let shim = with_ext("cmd");
    if !shim.is_file() {
        return None;
    }
    let dir = shim.parent()?;
    let entry = npm_entry_point(
        &dir.join("node_modules").join(provider.npm_package()),
        provider.default_executable(),
    )?;
    if has_ext(&entry, "exe") {
        return Some(ResolvedProgram {
            program: entry,
            script: None,
        });
    }
    let node = std::iter::once(dir.to_path_buf())
        .chain(std::env::split_paths(path).filter(|dir| dir.is_absolute()))
        .map(|dir| dir.join("node.exe"))
        .find(|node| node.is_file())?;
    Some(ResolvedProgram {
        program: node,
        script: Some(entry),
    })
}

/// Reads the package's declared `bin` entry, refusing one that points outside the package.
#[cfg(windows)]
fn npm_entry_point(package_dir: &Path, bin_name: &str) -> Option<PathBuf> {
    use std::path::Component;

    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(package_dir.join("package.json")).ok()?).ok()?;
    let bin = manifest.get("bin")?;
    let relative = Path::new(bin.as_str().or_else(|| bin.get(bin_name)?.as_str())?);
    let stays_inside = relative
        .components()
        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir));
    let entry = package_dir.join(relative);
    (stays_inside && entry.is_file()).then_some(entry)
}

/// The reasoning-effort flags for a turn (Issue #12e), from a fixed set of values only.
///
/// - Claude: `--effort low|medium|high`, never for Haiku, and `off`/`low` omitted for Opus or
///   account-default (`None`) models (measured empty-reply bug on Opus `--effort low`).
/// - Codex: `-c model_reasoning_effort="low|medium|high"`, `off` clamped to `low`.
/// - Gemini: nothing; its CLI has no such control.
pub(super) fn effort_arguments(
    provider: SubscriptionCliProvider,
    model: Option<&str>,
    effort: Option<EffectiveEffort>,
) -> Vec<String> {
    let Some(effort) = effort else {
        return Vec::new();
    };
    let level = effort.as_level();
    match provider {
        SubscriptionCliProvider::Claude => match claude_effort_level(model, effort) {
            Some(claude_level) => vec!["--effort".to_owned(), claude_level.to_owned()],
            None => Vec::new(),
        },
        SubscriptionCliProvider::Codex => {
            // A quoted TOML string, which is what `-c` expects.
            vec!["-c".to_owned(), format!("model_reasoning_effort=\"{level}\"")]
        }
        SubscriptionCliProvider::Gemini => Vec::new(),
    }
}

/// Builds the full argv. Nothing here depends on the prompt; `model` has been validated and
/// `effort` comes from a closed set.
///
/// Issue #96 (`ADR-058`): `web_search` adds the CLI's own server-side web search, and nothing
/// else, on a turn the router and the dispatcher both allowed it for. Every other lockdown flag
/// stays. Gemini never gets it.
pub(super) fn arguments(
    provider: SubscriptionCliProvider,
    model: Option<&str>,
    effort: Option<EffectiveEffort>,
    web_search: bool,
    scratch: &Scratch,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    let mut push = |items: &[&str]| args.extend(items.iter().map(OsString::from));
    match provider {
        SubscriptionCliProvider::Claude => {
            if web_search {
                // The one built-in tool, pre-approved; anything that would still ask for
                // permission is denied, because nobody is there to answer.
                push(&["-p", "--tools", super::protocol::CLAUDE_WEB_SEARCH_TOOL]);
                push(&["--allowedTools", super::protocol::CLAUDE_WEB_SEARCH_TOOL]);
                push(&["--permission-prompts", "none", "--strict-mcp-config"]);
            } else {
                push(&["-p", "--tools", "", "--strict-mcp-config"]);
            }
            // Skips user hooks, CLAUDE.md and plugins, and confines file access to the empty cwd.
            push(&["--setting-sources", "", "--restricted"]);
            push(&["--disable-slash-commands", "--no-session-persistence"]);
            push(&["--output-format", "stream-json", "--verbose"]);
            push(&["--include-partial-messages"]);
            push(&["--system-prompt", system_prompt(web_search)]);
        }
        SubscriptionCliProvider::Codex => {
            push(&["exec", "--json", "--sandbox", "read-only"]);
            push(&["--skip-git-repo-check", "--ephemeral"]);
            push(&["--ignore-user-config", "--ignore-rules"]);
            for feature in CODEX_DISABLED_FEATURES {
                push(&["--disable", feature]);
            }
            push(&["-c", codex_web_search(web_search)]);
            for setting in CODEX_CONFIG_OVERRIDES {
                push(&["-c", setting]);
            }
            // A JSON string is also a valid TOML string, which is what `-c` expects.
            let catalog = json!(scratch.codex_catalog().to_string_lossy());
            push(&["-c", &format!("model_catalog_json={catalog}")]);
        }
        SubscriptionCliProvider::Gemini => {
            push(&["--output-format", "stream-json"]);
            push(&["--approval-mode", "default"]);
            push(&["--extensions", "none"]);
            push(&["--allowed-mcp-server-names", "none"]);
            // Gemini refuses to run headless in a folder it has not seen. This one is empty.
            push(&["--skip-trust"]);
        }
    }
    if let Some(model) = model {
        push(&["--model", model]);
    }
    let effort_args = effort_arguments(provider, model, effort);
    let effort_refs: Vec<&str> = effort_args.iter().map(String::as_str).collect();
    push(&effort_refs);
    match provider {
        SubscriptionCliProvider::Claude => {}
        SubscriptionCliProvider::Codex => push(&["-"]),
        SubscriptionCliProvider::Gemini => {
            args.push("--admin-policy".into());
            args.push(scratch.gemini_policy().into());
        }
    }
    args
}

/// Builds the complete child environment from the parent's.
///
/// With `config_dir`, the profile directory is that one, whatever the parent's environment says.
/// Without it, a relocation the user made in the daemon's environment is passed on.
pub(super) fn environment(
    provider: SubscriptionCliProvider,
    parent: impl IntoIterator<Item = (OsString, OsString)>,
    config_dir: Option<&Path>,
    scratch: &Scratch,
) -> Vec<(OsString, OsString)> {
    let inherit_profile = config_dir.is_none().then_some(provider.config_dir_env());
    let allowed = |name: &OsStr| {
        INHERITED_ENV
            .iter()
            .copied()
            .chain(inherit_profile)
            .any(|allowed| {
                if cfg!(windows) {
                    name.eq_ignore_ascii_case(allowed)
                } else {
                    name == allowed
                }
            })
    };
    let mut env: Vec<(OsString, OsString)> = parent
        .into_iter()
        .filter(|(name, _)| allowed(name))
        .collect();

    let mut set = |name: &str, value: OsString| env.push((name.into(), value));
    set("NO_COLOR", "1".into());
    if let Some(dir) = config_dir {
        set(provider.config_dir_env(), dir.into());
    }
    match provider {
        SubscriptionCliProvider::Claude => {
            // `claude` expands `@path` in a prompt even with every tool disabled.
            set("CLAUDE_CODE_DISABLE_ATTACHMENTS", "1".into());
            set("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1".into());
        }
        SubscriptionCliProvider::Codex => {}
        SubscriptionCliProvider::Gemini => {
            set("GEMINI_SYSTEM_MD", scratch.gemini_system_prompt().into());
            // These override the user's settings, which may log prompts and replies.
            set("GEMINI_TELEMETRY_ENABLED", "false".into());
            set("GEMINI_TELEMETRY_LOG_PROMPTS", "false".into());
        }
    }
    env
}

/// A private temporary directory holding the empty working directory for one CLI run.
pub(super) struct Scratch {
    root: TempDir,
    /// Random name of the working directory. Gemini files its transcripts under this name.
    work_name: String,
    /// Gemini's state directory, where this run may leave a transcript.
    gemini_state: Option<PathBuf>,
}

impl Scratch {
    pub(super) fn create(
        provider: SubscriptionCliProvider,
        model: Option<&str>,
        config_dir: Option<&Path>,
        web_search: bool,
    ) -> io::Result<Self> {
        let is_gemini = provider == SubscriptionCliProvider::Gemini;
        let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        // The same order Gemini uses to find its home: the profile, a relocation, the user's home.
        let gemini_home = config_dir.map(Path::to_path_buf).or_else(|| {
            [provider.config_dir_env(), home]
                .into_iter()
                .filter_map(std::env::var_os)
                .find(|value| !value.is_empty())
                .map(PathBuf::from)
        });
        let scratch = Self {
            root: tempfile::Builder::new().prefix("cli-").tempdir()?,
            work_name: Uuid::new_v4().simple().to_string(),
            gemini_state: gemini_home
                .filter(|_| is_gemini)
                .map(|home| home.join(".gemini")),
        };
        fs::create_dir(scratch.work_dir())?;
        // These files go next to the working directory, which stays empty.
        match provider {
            SubscriptionCliProvider::Claude => {}
            SubscriptionCliProvider::Codex => {
                if let Some(model) = model {
                    fs::write(scratch.codex_catalog(), codex_model_catalog(model, web_search))?;
                }
            }
            SubscriptionCliProvider::Gemini => {
                fs::write(scratch.gemini_policy(), GEMINI_DENY_ALL_POLICY)?;
                fs::write(scratch.gemini_system_prompt(), BACKEND_SYSTEM_PROMPT)?;
                // Gemini loads the first `.env` it finds in or above the working directory, and
                // then in the home directory. It could set an API key or redirect the prompt to
                // another server. An empty one here ends the search.
                fs::write(scratch.root.path().join(".env"), "")?;
            }
        }
        Ok(scratch)
    }

    pub(super) fn work_dir(&self) -> PathBuf {
        self.root.path().join(&self.work_name)
    }

    fn codex_catalog(&self) -> PathBuf {
        self.root.path().join("models.json")
    }

    fn gemini_policy(&self) -> PathBuf {
        self.root.path().join("deny-all.toml")
    }

    fn gemini_system_prompt(&self) -> PathBuf {
        self.root.path().join("system.md")
    }

    /// Removes everything the run left on disk. Returns `false` if something is still in use.
    pub(super) fn try_remove(&self) -> bool {
        let gone = |path: &Path| match fs::remove_dir_all(path) {
            Ok(()) => true,
            Err(err) => err.kind() == io::ErrorKind::NotFound,
        };
        let mut all_gone = gone(self.root.path());
        // Gemini has no flag to keep a session off disk: it writes the full prompt in plain text
        // to `~/.gemini/tmp/<cwd name>`. The name is our own random one, so nothing else matches.
        if let Some(state) = &self.gemini_state {
            for parent in ["tmp", "history"] {
                all_gone &= gone(&state.join(parent).join(&self.work_name));
            }
        }
        all_gone
    }
}

/// Normally there is nothing left to do here. When the runtime is shut down in the middle of a
/// turn, the CLI has only just been killed, and Windows keeps its directory in use for a moment.
impl Drop for Scratch {
    fn drop(&mut self) {
        for _ in 0..DROP_REMOVE_ATTEMPTS {
            if self.try_remove() {
                return;
            }
            std::thread::sleep(DROP_REMOVE_INTERVAL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [SubscriptionCliProvider; 3] = [
        SubscriptionCliProvider::Claude,
        SubscriptionCliProvider::Codex,
        SubscriptionCliProvider::Gemini,
    ];

    fn args_for(provider: SubscriptionCliProvider, model: Option<&str>) -> Vec<String> {
        args_with(provider, model, None)
    }

    fn args_with(
        provider: SubscriptionCliProvider,
        model: Option<&str>,
        effort: Option<EffectiveEffort>,
    ) -> Vec<String> {
        let scratch = Scratch::create(provider, model, None, false).expect("scratch");
        arguments(provider, model, effort, false, &scratch)
            .into_iter()
            .map(|arg| arg.into_string().expect("utf-8 argument"))
            .collect()
    }

    fn has_pair(args: &[String], flag: &str, value: &str) -> bool {
        args.windows(2).any(|pair| pair == [flag, value])
    }

    fn has_all(args: &[String], flags: &[&str]) -> bool {
        flags.iter().all(|flag| args.iter().any(|arg| arg == flag))
    }

    #[test]
    fn every_provider_runs_headless_with_tools_off() {
        let claude = args_for(SubscriptionCliProvider::Claude, Some("opus"));
        assert_eq!(claude[0], "-p");
        assert!(has_pair(&claude, "--tools", ""));
        assert!(has_pair(&claude, "--setting-sources", ""));
        assert!(has_pair(&claude, "--model", "opus"));
        assert!(has_all(
            &claude,
            &[
                "--strict-mcp-config",
                "--restricted",
                "--no-session-persistence",
                "--disable-slash-commands",
            ]
        ));

        let codex = args_for(SubscriptionCliProvider::Codex, Some("gpt-5.1"));
        assert_eq!(codex[0], "exec");
        assert_eq!(codex.last().map(String::as_str), Some("-"));
        assert!(has_pair(&codex, "--sandbox", "read-only"));
        assert!(has_pair(&codex, "--model", "gpt-5.1"));
        // `--sandbox read-only` still lets shell commands read any file, so the shell must go too.
        for feature in [
            "shell_tool",
            "unified_exec",
            "view_image",
            "hooks",
            "multi_agent",
            "multi_agent_v2",
        ] {
            assert!(has_pair(&codex, "--disable", feature), "missing {feature}");
        }
        assert!(has_all(
            &codex,
            &[
                "--skip-git-repo-check",
                "--ephemeral",
                "--ignore-user-config"
            ]
        ));

        let gemini = args_for(SubscriptionCliProvider::Gemini, Some("gemini-2.5-pro"));
        assert!(has_pair(&gemini, "--approval-mode", "default"));
        assert!(has_pair(&gemini, "--extensions", "none"));
        assert!(has_pair(&gemini, "--allowed-mcp-server-names", "none"));
        assert!(has_pair(&gemini, "--model", "gemini-2.5-pro"));
        assert!(has_all(&gemini, &["--admin-policy"]));

        for provider in ALL {
            let args = args_for(provider, None);
            assert!(!args.iter().any(|arg| arg == "--model"
                || arg.contains("yolo")
                || arg.contains("dangerously")));
        }
    }

    /// Issue #12e: every provider x model x effort keeps the whole lockdown, and the effort flag
    /// appears exactly where it belongs, with a value from the closed set.
    #[test]
    fn effort_matrix_keeps_every_lockdown_flag() {
        use EffectiveEffort::{High, Low, Medium, Off};
        let efforts = [None, Some(Off), Some(Low), Some(Medium), Some(High)];
        let models = [None, Some("opus"), Some("claude-haiku-4-5"), Some("gpt-5.5")];
        for provider in ALL {
            for model in models {
                // One scratch directory, so the paths in both argvs are the same.
                let scratch = Scratch::create(provider, model, None, false).expect("scratch");
                let argv = |effort| -> Vec<String> {
                    arguments(provider, model, effort, false, &scratch)
                        .into_iter()
                        .map(|arg| arg.into_string().expect("utf-8 argument"))
                        .collect()
                };
                let baseline = argv(None);
                for effort in efforts {
                    let args = argv(effort);
                    // Nothing the lockdown sets is lost or reordered: the effort flags are extra.
                    let without: Vec<&String> = args
                        .iter()
                        .enumerate()
                        .filter(|(i, arg)| {
                            !(arg.as_str() == "--effort"
                                || args.get(i.wrapping_sub(1)).is_some_and(|prev| prev == "--effort")
                                || arg.starts_with("model_reasoning_effort=")
                                || (arg.as_str() == "-c"
                                    && args
                                        .get(i + 1)
                                        .is_some_and(|n| n.starts_with("model_reasoning_effort="))))
                        })
                        .map(|(_, arg)| arg)
                        .collect();
                    assert_eq!(
                        without,
                        baseline.iter().collect::<Vec<_>>(),
                        "{provider:?} {model:?} {effort:?}"
                    );
                    let level = effort.map(EffectiveEffort::as_level);
                    let claude_effort = args
                        .windows(2)
                        .find(|pair| pair[0] == "--effort")
                        .map(|pair| pair[1].clone());
                    let codex_effort = args
                        .iter()
                        .find_map(|arg| arg.strip_prefix("model_reasoning_effort="))
                        .map(str::to_owned);
                    match provider {
                        SubscriptionCliProvider::Claude => {
                            let want = match (model, effort) {
                                (Some(m), _) if m.contains("haiku") => None,
                                (None, Some(EffectiveEffort::Off | EffectiveEffort::Low)) => None,
                                (Some(m), Some(EffectiveEffort::Off | EffectiveEffort::Low))
                                    if m.contains("opus") =>
                                {
                                    None
                                }
                                _ => level.map(str::to_owned),
                            };
                            assert_eq!(claude_effort, want, "{model:?} {effort:?}");
                            assert!(codex_effort.is_none());
                            assert!(has_pair(&args, "--tools", ""));
                            assert!(has_pair(&args, "--setting-sources", ""));
                            assert!(has_all(&args, &["--strict-mcp-config", "--restricted"]));
                        }
                        SubscriptionCliProvider::Codex => {
                            assert_eq!(codex_effort, level.map(|l| format!("\"{l}\"")));
                            assert!(claude_effort.is_none());
                            assert_eq!(args.last().map(String::as_str), Some("-"));
                            assert!(has_pair(&args, "--disable", "shell_tool"));
                            assert!(has_pair(&args, "--sandbox", "read-only"));
                        }
                        SubscriptionCliProvider::Gemini => {
                            assert!(claude_effort.is_none() && codex_effort.is_none());
                            assert!(has_pair(&args, "--extensions", "none"));
                        }
                    }
                    // Only levels every CLI knows: `off` is never sent as such.
                    for sent in [claude_effort, codex_effort].into_iter().flatten() {
                        let bare = sent.trim_matches('"');
                        assert!(["low", "medium", "high"].contains(&bare), "{sent}");
                    }
                }
            }
        }
    }

    #[test]
    fn codex_gets_a_catalog_without_tools_for_exactly_its_model() {
        let codex = SubscriptionCliProvider::Codex;
        let scratch = Scratch::create(codex, Some("gpt-5.5"), None, false).expect("scratch");
        let path = scratch.codex_catalog();
        assert_eq!(path.parent(), scratch.work_dir().parent());

        // The flag has to survive Codex's TOML parser, backslashes included.
        let args = arguments(codex, Some("gpt-5.5"), None, false, &scratch);
        let value = args
            .iter()
            .filter_map(|arg| arg.to_str()?.strip_prefix("model_catalog_json="))
            .next()
            .expect("catalog flag");
        let value: String = serde_json::from_str(value).expect("quoted path");
        assert_eq!(Path::new(&value), path);

        let catalog: serde_json::Value =
            serde_json::from_slice(&fs::read(path).expect("catalog")).expect("catalog JSON");
        let models = catalog["models"].as_array().expect("models");
        assert_eq!(models.len(), 1);
        let model = models[0].as_object().expect("model");
        assert_eq!(model["slug"], "gpt-5.5");
        assert_eq!(model["shell_type"], "disabled");
        assert_eq!(model["apply_patch_tool_type"], json!(null));
        assert_eq!(model["tool_mode"], "direct");
        assert_eq!(model["experimental_supported_tools"], json!([]));
        assert_eq!(model["supports_search_tool"], false);
        assert!(!model.contains_key("multi_agent_version"));
        // Issue #96: the reasoning levels `effort_arguments` can send, and summaries.
        let levels: Vec<&str> = model["supported_reasoning_levels"]
            .as_array()
            .expect("levels")
            .iter()
            .map(|level| level["effort"].as_str().expect("effort"))
            .collect();
        assert_eq!(levels, ["low", "medium", "high"]);
        assert_eq!(model["supports_reasoning_summaries"], true);
        assert_eq!(model["base_instructions"], BACKEND_SYSTEM_PROMPT);
        // Web search stays off on such a turn.
        assert!(has_pair(&stringify(&args), "-c", "web_search=\"disabled\""));
    }

    fn stringify(args: &[OsString]) -> Vec<String> {
        args.iter()
            .map(|arg| arg.to_str().expect("utf-8 argument").to_owned())
            .collect()
    }

    /// Issue #96 (`ADR-058`): a web search turn adds the CLI's own web search and nothing else.
    /// Every lockdown flag stays, Claude gets `WebSearch` alone (pre-approved, nobody to answer a
    /// prompt), Codex `web_search="cached"`, and Gemini nothing at all.
    #[test]
    fn web_search_adds_only_web_search_and_keeps_every_lockdown_flag() {
        for provider in ALL {
            let scratch = Scratch::create(provider, Some("m"), None, true).expect("scratch");
            let off = stringify(&arguments(provider, Some("m"), None, false, &scratch));
            let on = stringify(&arguments(provider, Some("m"), None, true, &scratch));
            for arg in &on {
                for banned in ["WebFetch", "Bash", "dangerously", "yolo", "bypass"] {
                    assert!(!arg.contains(banned), "{provider:?}: {arg}");
                }
            }
            assert!(!has_pair(&on, "--tools", "default"));
            match provider {
                SubscriptionCliProvider::Claude => {
                    assert!(has_pair(&off, "--tools", ""));
                    assert!(!off.iter().any(|arg| arg.contains("WebSearch")));
                    assert!(has_pair(&off, "--system-prompt", BACKEND_SYSTEM_PROMPT));
                    assert!(has_pair(&on, "--tools", "WebSearch"));
                    assert!(has_pair(&on, "--allowedTools", "WebSearch"));
                    assert!(has_pair(&on, "--permission-prompts", "none"));
                    assert!(!has_pair(&on, "--tools", ""));
                    assert!(has_pair(&on, "--setting-sources", ""));
                    assert!(has_pair(&on, "--system-prompt", WEB_SEARCH_SYSTEM_PROMPT));
                    assert!(has_all(
                        &on,
                        &[
                            "--strict-mcp-config",
                            "--restricted",
                            "--no-session-persistence",
                            "--disable-slash-commands",
                        ]
                    ));
                    assert_eq!(on[0], "-p");
                }
                SubscriptionCliProvider::Codex => {
                    assert!(has_pair(&off, "-c", "web_search=\"disabled\""));
                    assert!(has_pair(&on, "-c", "web_search=\"cached\""));
                    assert!(!has_pair(&on, "-c", "web_search=\"disabled\""));
                    assert!(!has_pair(&on, "-c", "web_search=\"live\""));
                    // Apart from the one setting, the same argv.
                    let swap = |args: &[String]| -> Vec<String> {
                        args.iter()
                            .filter(|arg| !arg.starts_with("web_search="))
                            .cloned()
                            .collect()
                    };
                    assert_eq!(swap(&on), swap(&off));
                    for feature in CODEX_DISABLED_FEATURES {
                        assert!(has_pair(&on, "--disable", feature), "{feature}");
                    }
                }
                SubscriptionCliProvider::Gemini => assert_eq!(on, off),
            }
        }

        let catalog = |web_search| -> serde_json::Value {
            serde_json::from_str(&codex_model_catalog("m", web_search)).expect("catalog")
        };
        let on = &catalog(true)["models"][0];
        assert_eq!(on["supports_search_tool"], true);
        assert_eq!(on["base_instructions"], WEB_SEARCH_SYSTEM_PROMPT);
        // Web search adds no other tool.
        assert_eq!(on["shell_type"], "disabled");
        assert_eq!(on["apply_patch_tool_type"], json!(null));
        assert_eq!(on["experimental_supported_tools"], json!([]));
        let off = &catalog(false)["models"][0];
        assert_eq!(off["supports_search_tool"], false);
    }

    /// Issue #96: the five features Codex 0.160.1 made stable that could add tools back are
    /// switched off.
    #[test]
    fn codex_0_160_1_features_are_disabled() {
        let args = args_for(SubscriptionCliProvider::Codex, Some("gpt-5.5"));
        for feature in [
            "browser_use_full_cdp_access",
            "unified_exec_tty",
            "code_mode_host",
            "skill_mcp_dependency_install",
            "in_app_local_automation",
        ] {
            assert!(has_pair(&args, "--disable", feature), "missing {feature}");
        }
    }

    #[test]
    fn gemini_finds_an_empty_env_file_before_anyone_elses() {
        let scratch =
            Scratch::create(SubscriptionCliProvider::Gemini, None, None, false).expect("scratch");
        let guard = scratch.work_dir().parent().expect("root").join(".env");
        assert_eq!(fs::read(guard).expect("guard file"), b"");
        assert_eq!(
            fs::read_dir(scratch.work_dir()).expect("work dir").count(),
            0
        );
    }

    #[test]
    fn environment_is_an_allowlist() {
        let parent = [
            ("PATH", "/bin"),
            ("HOME", "/home/u"),
            ("CODEX_HOME", "/codex"),
            ("CLAUDE_CONFIG_DIR", "/claude"),
            ("GEMINI_CLI_HOME", "/gemini"),
            ("OPENAI_API_KEY", "leak"),
            ("ANTHROPIC_API_KEY", "leak"),
            ("ANTHROPIC_BASE_URL", "leak"),
            ("GH_TOKEN", "leak"),
            ("DATABASE_URL", "leak"),
            ("NODE_OPTIONS", "--require=leak"),
            ("GEMINI_TELEMETRY_ENABLED", "leak"),
            ("SOMETHING_UNRECOGNIZED", "leak"),
        ]
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));

        for provider in ALL {
            let scratch = Scratch::create(provider, None, None, false).expect("scratch");
            let env = environment(provider, parent.clone(), None, &scratch);
            assert!(!env
                .iter()
                .any(|(_, value)| value.to_string_lossy().contains("leak")));

            let has = |name: &str| env.iter().any(|(found, _)| found == name);
            let is_claude = provider == SubscriptionCliProvider::Claude;
            assert!(has("PATH") && has("HOME"));
            assert_eq!(
                has("CODEX_HOME"),
                provider == SubscriptionCliProvider::Codex
            );
            assert_eq!(has("CLAUDE_CONFIG_DIR"), is_claude);
            assert_eq!(
                has("GEMINI_CLI_HOME"),
                provider == SubscriptionCliProvider::Gemini
            );
            assert_eq!(has("CLAUDE_CODE_DISABLE_ATTACHMENTS"), is_claude);
            for name in ["GEMINI_TELEMETRY_ENABLED", "GEMINI_TELEMETRY_LOG_PROMPTS"] {
                let is_off = env.iter().any(|(n, value)| n == name && value == "false");
                assert_eq!(
                    is_off,
                    provider == SubscriptionCliProvider::Gemini,
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn a_profile_directory_replaces_any_inherited_one() {
        let profile = std::env::temp_dir().join("profile-b");
        for (provider, name) in [
            (SubscriptionCliProvider::Claude, "CLAUDE_CONFIG_DIR"),
            (SubscriptionCliProvider::Codex, "CODEX_HOME"),
            (SubscriptionCliProvider::Gemini, "GEMINI_CLI_HOME"),
        ] {
            let parent = [("PATH", "/bin"), (name, "/inherited-profile")]
                .map(|(name, value)| (OsString::from(name), OsString::from(value)));
            let scratch = Scratch::create(provider, None, Some(&profile), false).expect("scratch");
            let env = environment(provider, parent, Some(&profile), &scratch);
            let values: Vec<&OsString> = env
                .iter()
                .filter(|(found, _)| found == name)
                .map(|(_, value)| value)
                .collect();
            assert_eq!(values, [profile.as_os_str()], "{provider:?}");
            if provider == SubscriptionCliProvider::Gemini {
                assert_eq!(scratch.gemini_state, Some(profile.join(".gemini")));
            }
        }
    }

    #[test]
    fn working_directory_is_empty_and_everything_is_removed() {
        for provider in ALL {
            let scratch = Scratch::create(provider, Some("m"), None, false).expect("scratch");
            let work = scratch.work_dir();
            assert_eq!(fs::read_dir(&work).expect("read work dir").count(), 0);
            drop(scratch);
            assert!(!work.parent().expect("scratch root").exists());
        }
    }

    #[test]
    fn gemini_transcripts_of_this_run_only_are_removed() {
        let state = TempDir::new().expect("gemini state dir");
        let mut scratch =
            Scratch::create(SubscriptionCliProvider::Gemini, None, None, false).expect("scratch");
        scratch.gemini_state = Some(state.path().to_path_buf());

        let ours = state.path().join("tmp").join(&scratch.work_name);
        let theirs = state.path().join("tmp").join("my-project");
        for dir in [&ours, &theirs] {
            fs::create_dir_all(dir.join("chats")).expect("mkdir");
            fs::write(dir.join("chats").join("session.jsonl"), "prompt").expect("write");
        }
        assert!(scratch.try_remove());
        assert!(!ours.exists());
        assert!(theirs.join("chats").join("session.jsonl").exists());
    }

    #[test]
    fn relative_path_entries_never_supply_the_executable() {
        // Unit tests run in the package root, so `src/../<name>` style lookups would succeed here
        // if relative PATH entries were honored.
        let dir = tempfile::Builder::new()
            .prefix("relative-path-")
            .tempdir_in(".")
            .expect("tempdir in cwd");
        let name = if cfg!(windows) {
            "claude.exe"
        } else {
            "claude"
        };
        let file = dir.path().join(name);
        fs::write(&file, "").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let absolute = std::path::absolute(dir.path()).expect("absolute path");
        let relative = Path::new(dir.path().file_name().expect("dir name"));

        let lookup = |entry: &Path| {
            resolve_in(
                SubscriptionCliProvider::Claude,
                Path::new("claude"),
                entry.as_os_str(),
            )
        };
        assert!(lookup(&absolute).is_ok());
        assert!(lookup(relative).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn batch_files_are_never_executed_but_npm_installs_resolve_to_node() {
        let dir = TempDir::new().expect("tempdir");
        for shim in ["codex.cmd", "codex.bat"] {
            fs::write(dir.path().join(shim), "@echo off\r\n").expect("write shim");
        }
        let resolve = |name: &str| {
            resolve_in(
                SubscriptionCliProvider::Codex,
                &dir.path().join(name),
                OsStr::new(""),
            )
        };

        // A lone batch file would need cmd.exe, so it is refused however it is spelled.
        for name in ["codex", "codex.cmd", "codex.CMD", "codex.bat", "codex.bat."] {
            assert!(resolve(name).is_err(), "{name} must not resolve");
        }

        let package = dir.path().join("node_modules").join("@openai/codex");
        fs::create_dir_all(package.join("bin")).expect("mkdir");
        fs::write(package.join("bin/codex.js"), "").expect("write script");
        fs::write(dir.path().join("node.exe"), "").expect("write node");
        fs::write(dir.path().join("outside.js"), "").expect("write outside");

        let manifest = package.join("package.json");
        fs::write(&manifest, r#"{"bin":{"codex":"bin/codex.js"}}"#).expect("write manifest");
        let resolved = resolve("codex").expect("npm install resolves");
        assert_eq!(resolved.program, dir.path().join("node.exe"));
        assert_eq!(resolved.script, Some(package.join("bin/codex.js")));

        fs::write(&manifest, r#"{"bin":{"codex":"../../../outside.js"}}"#).expect("write manifest");
        assert!(resolve("codex").is_err());
    }
}
