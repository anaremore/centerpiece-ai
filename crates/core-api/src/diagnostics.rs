//! Read-only security self-audit and privacy diagnostics engine (Issue #106, ADR-070).
//!
//! Shared between the `doctor [--json]` CLI subcommand and the loopback-only HTTP endpoint
//! `GET /api/v1/diagnostics/doctor`.
//!
//! Security & privacy invariants:
//! - **Strictly read-only:** never creates, migrates, or modifies the vault database, key files,
//!   config files, or network state.
//! - **Zero PII:** never emits raw filesystem paths (which contain usernames/home directories),
//!   secrets, API keys, OAuth tokens, URL userinfo/query/fragments, memory content, or raw OS
//!   command output. Emits only stable check IDs, statuses, sanitized labels, and remediation hints.
//! - **Loopback-only HTTP:** `GET /api/v1/diagnostics/doctor` is mounted only on local `app()` and
//!   explicitly rejects paired/remote `Actor::Device(_)` callers with `403 this_machine_only`.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use chrono::{SecondsFormat, Utc};
use core_mcp::{EffectClass, McpServerLocality, McpServerSnapshot};
use core_router::{
    validate_local_endpoint, validate_local_model_tag, LocalBackendKind, MAX_LOCAL_MODELS_BODY_BYTES,
};
use core_store::VaultEncryptionAudit;
use core_types::{DomainPolicy, DomainTag, PrivacyPolicy, DAEMON_NAME};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::{Host, Url};

use crate::{
    auth::Actor,
    error::ApiError,
    hue_tools::HUE_SERVER_ID,
    mail_calendar_tools::{CALENDAR_SERVER_ID, EMAIL_SERVER_ID},
    os_tools::PERSONAL_SERVER_ID,
    records::STRICT_LATCH_KEY,
    schedule_tools::SCHEDULES_SERVER_ID,
    spotify_tools::SPOTIFY_SERVER_ID,
    tabular::DATA_SERVER_ID,
    weather::WEATHER_SERVER_ID,
    web_images::WEB_SERVER_ID,
    AppState,
};

/// Maximum time spent probing the local LLM loopback server during a doctor check (`<= 1.5s`).
pub const OLLAMA_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

/// Built-in MCP server IDs registered in-process by the daemon.
const BUILTIN_MCP_SERVERS: &[&str] = &[
    PERSONAL_SERVER_ID,
    HUE_SERVER_ID,
    SPOTIFY_SERVER_ID,
    WEB_SERVER_ID,
    WEATHER_SERVER_ID,
    SCHEDULES_SERVER_ID,
    EMAIL_SERVER_ID,
    CALENDAR_SERVER_ID,
    DATA_SERVER_ID,
];

/// Built-in high-risk external-comms write tools that must stay `Mutating` and `refuse_unattended`.
const HIGH_RISK_BUILTIN_WRITE_TOOLS: &[(&str, &str)] = &[
    (EMAIL_SERVER_ID, "send_email"),
    (EMAIL_SERVER_ID, "reply_email"),
    (CALENDAR_SERVER_ID, "create_event"),
    (CALENDAR_SERVER_ID, "update_event"),
    (CALENDAR_SERVER_ID, "delete_event"),
];

/// Tool-name segments that strongly indicate mutating / write / execution semantics on an
/// external (untrusted) MCP server.
const WRITE_TOOL_SEGMENTS: &[&str] = &[
    "write",
    "delete",
    "remove",
    "rm",
    "drop",
    "send",
    "exec",
    "execute",
    "shell",
    "run",
    "post",
    "put",
    "patch",
    "create",
    "update",
    "modify",
    "edit",
    "set",
    "transfer",
    "pay",
    "purchase",
    "chmod",
    "chown",
    "kill",
    "destroy",
    "truncate",
    "publish",
    "deploy",
];

/// Outcome of a single check or overall doctor report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

impl DoctorStatus {
    /// Stable CLI exit code for the overall report status (`0` pass, `1` warn, `2` fail).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Warn => 1,
            Self::Fail => 2,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }

    #[must_use]
    pub const fn badge_upper(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// One structured check entry in [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub id: String,
    pub title: String,
    pub status: DoctorStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Counts and worst-case overall status for a [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorSummary {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub overall: DoctorStatus,
}

impl DoctorSummary {
    #[must_use]
    pub fn from_checks(checks: &[DoctorCheck]) -> Self {
        let mut pass = 0;
        let mut warn = 0;
        let mut fail = 0;
        let mut overall = DoctorStatus::Pass;
        for check in checks {
            match check.status {
                DoctorStatus::Pass => pass += 1,
                DoctorStatus::Warn => warn += 1,
                DoctorStatus::Fail => fail += 1,
            }
            if check.status > overall {
                overall = check.status;
            }
        }
        Self {
            pass,
            warn,
            fail,
            overall,
        }
    }
}

/// Complete, zero-PII security and privacy self-audit report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// RFC 3339 UTC timestamp when the audit ran.
    pub checked_at: String,
    pub summary: DoctorSummary,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    #[must_use]
    pub fn build(checks: Vec<DoctorCheck>) -> Self {
        let summary = DoctorSummary::from_checks(&checks);
        Self {
            checked_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            summary,
            checks,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Runtime context carried by `AppState` for `GET /api/v1/diagnostics/doctor`
// ---------------------------------------------------------------------------------------------

/// Static/startup metadata supplied by the daemon to `AppState` so the loopback-only HTTP doctor
/// endpoint can inspect vault ACLs, transport posture, and configured external MCP HTTP endpoints
/// without mutating anything.
#[derive(Debug, Clone)]
pub struct DoctorContext {
    pub data_dir: Option<PathBuf>,
    pub database_path: Option<PathBuf>,
    pub master_key_file: Option<PathBuf>,
    pub master_key_in_keyring: bool,
    pub recovery_kit_file: Option<PathBuf>,
    pub bootstrap_token_file: Option<PathBuf>,
    pub bind_addr: String,
    pub http_tls_enabled: bool,
    pub lan_enabled: bool,
    pub lan_port: Option<u16>,
    pub extra_local_models: Vec<String>,
    /// External MCP servers configured with an HTTP URL (`server_id -> raw_url`).
    pub mcp_http_endpoints: BTreeMap<String, String>,
    pub paid_api_fallback: bool,
    /// Whether to perform the short (`<= 1.5s`) loopback HTTP probe against the local LLM server.
    pub probe_ollama: bool,
}

impl Default for DoctorContext {
    fn default() -> Self {
        Self {
            data_dir: None,
            database_path: None,
            master_key_file: None,
            master_key_in_keyring: false,
            recovery_kit_file: None,
            bootstrap_token_file: None,
            bind_addr: "127.0.0.1:8420".to_owned(),
            http_tls_enabled: false,
            lan_enabled: false,
            lan_port: None,
            extra_local_models: Vec::new(),
            mcp_http_endpoints: BTreeMap::new(),
            paid_api_fallback: false,
            probe_ollama: true,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Structured inputs to the shared read-only doctor engine
// ---------------------------------------------------------------------------------------------

/// Target filesystem locations for Check 1 (`vault_acl`). Never emitted verbatim in output.
#[derive(Debug, Clone, Default)]
pub struct AclAuditInput {
    pub data_dir: Option<PathBuf>,
    pub database_path: Option<PathBuf>,
    pub master_key_file: Option<PathBuf>,
    pub master_key_in_keyring: bool,
    pub recovery_kit_file: Option<PathBuf>,
    pub bootstrap_token_file: Option<PathBuf>,
}

/// Observed state of the vault database for Check 2 (`vault_encryption`).
#[derive(Debug, Clone)]
pub enum VaultEncryptionState {
    /// Vault database has not been created yet (fresh install before first `serve`).
    NotInitialized,
    /// Vault database exists on disk, but the master key could not be loaded.
    MissingMasterKey,
    /// Opening, decrypting, or verifying the vault failed.
    OpenOrIntegrityFailed,
    /// Vault opened read-only and was audited.
    Audited(VaultEncryptionAudit),
}

/// Inputs for Check 3 (`ollama_isolation`).
#[derive(Debug, Clone)]
pub struct OllamaAuditInput {
    pub backend: LocalBackendKind,
    pub base_url: String,
    pub allow_non_loopback: bool,
    pub model: String,
    pub extra_local_models: Vec<String>,
    pub probe_reachable: bool,
    pub probe_timeout: Duration,
}

/// One MCP server entry for Check 4 (`mcp_posture`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerAuditInput {
    pub id: String,
    pub builtin: bool,
    pub locality: McpServerLocality,
    pub http_url: Option<String>,
    pub configured_effects: BTreeMap<String, EffectClass>,
    pub refuse_unattended_tools: BTreeSet<String>,
    pub registered_tools: Vec<(String, EffectClass, bool)>,
}

impl McpServerAuditInput {
    #[must_use]
    pub fn from_snapshot(
        snapshot: McpServerSnapshot,
        http_url: Option<String>,
    ) -> Self {
        let builtin = is_builtin_mcp_server(&snapshot.id);
        Self {
            id: snapshot.id,
            builtin,
            locality: snapshot.locality,
            http_url,
            configured_effects: snapshot.configured_effects,
            refuse_unattended_tools: snapshot.refuse_unattended_tools,
            registered_tools: snapshot.registered_tools,
        }
    }
}

/// Inputs for Check 5 (`transport_security`).
#[derive(Debug, Clone)]
pub struct TransportAuditInput {
    pub bind_addr: String,
    pub http_tls_enabled: bool,
    pub lan_enabled: bool,
    pub lan_port: Option<u16>,
    pub lan_tls_pin_present: bool,
    pub relay_url: Option<String>,
}

/// Inputs for Check 6 (`privacy_mode`).
#[derive(Debug, Clone)]
pub struct PrivacyAuditInput {
    pub policy: PrivacyPolicy,
    pub cloud_configured: bool,
    pub paid_api_fallback: bool,
    pub strict_latch_active: bool,
}

/// Complete set of inputs for all 6 doctor checks.
#[derive(Debug, Clone)]
pub struct DoctorInput {
    pub acl: AclAuditInput,
    pub encryption: VaultEncryptionState,
    pub ollama: OllamaAuditInput,
    pub mcp_servers: Vec<McpServerAuditInput>,
    pub transport: TransportAuditInput,
    pub privacy: PrivacyAuditInput,
}

/// Runs all 6 read-only security and privacy checks and returns a zero-PII [`DoctorReport`].
pub async fn run_doctor(input: &DoctorInput) -> DoctorReport {
    let acl_input = input.acl.clone();
    let acl_check = match tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || check_vault_acl(&acl_input)),
    )
    .await
    {
        Ok(Ok(check)) => check,
        Ok(Err(_)) => DoctorCheck {
            id: "vault_acl".to_owned(),
            title: "Vault & Key File Permissions".to_owned(),
            status: DoctorStatus::Warn,
            summary: "Filesystem ACL inspection failed to complete.".to_owned(),
            remediation: Some(format!(
                "Run `{DAEMON_NAME} doctor` locally to inspect <data_dir> and key file permissions."
            )),
        },
        Err(_) => DoctorCheck {
            id: "vault_acl".to_owned(),
            title: "Vault & Key File Permissions".to_owned(),
            status: DoctorStatus::Warn,
            summary: "Filesystem ACL inspection timed out (>3s).".to_owned(),
            remediation: Some(
                "Verify <data_dir> is on a local disk with owner-only permissions and re-run diagnostics."
                    .to_owned(),
            ),
        },
    };
    let checks = vec![
        acl_check,
        check_vault_encryption(&input.encryption),
        check_ollama_isolation(&input.ollama).await,
        check_mcp_posture(&input.mcp_servers),
        check_transport_security(&input.transport),
        check_privacy_mode(&input.privacy),
    ];
    DoctorReport::build(checks)
}

// ---------------------------------------------------------------------------------------------
// Sanitization helpers (Zero-PII boundary)
// ---------------------------------------------------------------------------------------------

/// Returns `scheme://host[:port]` ONLY for strict loopback hosts; for any non-loopback host,
/// returns `scheme://<remote-host>` so personal domains/IPs never leak into shareable reports.
/// Strips all userinfo, path, query, and fragment, and never echoes raw malformed URLs.
#[must_use]
pub fn sanitize_endpoint_label(raw: &str) -> String {
    let trimmed = raw.trim();
    let Ok(parsed) = Url::parse(trimmed) else {
        return "<invalid-url>".to_owned();
    };
    let scheme = parsed.scheme();
    if !scheme
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return "<invalid-url>".to_owned();
    }
    let Some(host_parsed) = parsed.host() else {
        return "<invalid-url>".to_owned();
    };
    if !is_strict_loopback_host(&host_parsed) {
        return format!("{scheme}://<remote-host>");
    }
    let Some(host) = parsed.host_str() else {
        return "<invalid-url>".to_owned();
    };
    match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

fn is_strict_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => *ip == Ipv4Addr::LOCALHOST,
        Host::Ipv6(ip) => *ip == Ipv6Addr::LOCALHOST,
    }
}

#[must_use]
pub fn is_builtin_mcp_server(server_id: &str) -> bool {
    BUILTIN_MCP_SERVERS.contains(&server_id)
}

fn sanitize_identifier(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        "<redacted>".to_owned()
    } else {
        trimmed.to_owned()
    }
}

// ---------------------------------------------------------------------------------------------
// Check 1: vault_acl
// ---------------------------------------------------------------------------------------------

/// Pure Unix permission mode classifier (testable on all platforms).
///
/// - Any world permission bit (`mode & 0o007 != 0`) -> `Fail`
/// - Any group permission bit (`mode & 0o070 != 0`) -> `Warn`
/// - Owner-only (`mode & 0o077 == 0`) -> `Pass`
#[must_use]
pub const fn evaluate_unix_mode(mode: u32) -> DoctorStatus {
    if (mode & 0o007) != 0 {
        DoctorStatus::Fail
    } else if (mode & 0o070) != 0 {
        DoctorStatus::Warn
    } else {
        DoctorStatus::Pass
    }
}

/// Result of parsing `icacls` stdout for broad principals (pure, cross-platform testable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsAclFinding {
    pub status: DoctorStatus,
    /// Canonical broad principal names found (e.g., `"Everyone"`, `"BUILTIN\\Users"`).
    /// Never contains usernames, domains, or file paths.
    pub principals: Vec<&'static str>,
}

/// Collects lowercase principal tokens identifying the current Windows user from process
/// environment variables (`USERNAME`, `USERDOMAIN`, `COMPUTERNAME`). Never echoed into output.
#[cfg_attr(not(windows), allow(dead_code))]
fn current_windows_user_tokens() -> Vec<String> {
    let mut tokens = Vec::new();
    let Some(username) = std::env::var("USERNAME")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    else {
        return tokens;
    };
    if let Ok(domain) = std::env::var("USERDOMAIN") {
        let domain = domain.trim().to_ascii_lowercase();
        if !domain.is_empty() {
            tokens.push(format!("{domain}\\{username}"));
        }
    }
    if let Ok(computer) = std::env::var("COMPUTERNAME") {
        let computer = computer.trim().to_ascii_lowercase();
        if !computer.is_empty() {
            let pair = format!("{computer}\\{username}");
            if !tokens.contains(&pair) {
                tokens.push(pair);
            }
        }
    }
    tokens.push(username);
    tokens
}

fn ends_with_principal_token(before_colon_lower: &str, token: &str) -> bool {
    if !before_colon_lower.ends_with(token) {
        return false;
    }
    let idx = before_colon_lower.len() - token.len();
    idx == 0
        || before_colon_lower
            .as_bytes()
            .get(idx - 1)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'*')
}

/// Evaluates `icacls` output using a fail-closed owner/system allowlist without emitting any
/// paths, usernames, domains, or raw SIDs.
///
/// Allowed non-DENY principals:
/// - `NT AUTHORITY\SYSTEM` (`S-1-5-18`)
/// - `BUILTIN\Administrators` (`S-1-5-32-544`)
/// - `CREATOR OWNER` (`S-1-3-0`)
/// - `NT AUTHORITY\SELF` (`S-1-5-10`)
/// - Current user (matched from `current_user_tokens`, never echoed)
///
/// Any other non-DENY ACE granting read/write permissions is flagged:
/// - `Everyone` with any read/write/modify/full permission -> `Fail`
/// - `BUILTIN\Users`, `Authenticated Users`, or any other principal with write/modify/full (or any
///   read on a secret file) -> `Fail`
/// - `BUILTIN\Users`, `Authenticated Users`, or any other principal with read-only on non-secret
///   targets -> `Warn`
#[must_use]
pub fn evaluate_icacls_output(stdout: &str, is_secret_file: bool) -> WindowsAclFinding {
    let owner_tokens = current_windows_user_tokens();
    evaluate_icacls_output_with_owner(stdout, is_secret_file, &owner_tokens)
}

/// Pure, deterministic variant of [`evaluate_icacls_output`] taking explicit lowercase current-user
/// tokens (e.g. `["workstation\\alice", "alice"]`) for cross-platform unit testing.
#[must_use]
pub fn evaluate_icacls_output_with_owner(
    stdout: &str,
    is_secret_file: bool,
    current_user_tokens: &[String],
) -> WindowsAclFinding {
    let mut worst = DoctorStatus::Pass;
    let mut principals: BTreeSet<&'static str> = BTreeSet::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        // Skip summary line like "Successfully processed 1 files; Failed processing 0 files".
        if lower.starts_with("successfully processed") {
            continue;
        }
        // Each ACE has the shape `[<path> ]<PRINCIPAL>:(PERM)(PERM)...`.
        // Splitting at `:(` avoids confusing a Windows drive prefix (`C:\...`) with the ACE colon.
        let Some(colon_idx) = trimmed.find(":(") else {
            continue;
        };
        let before_colon_lower = lower[..colon_idx].trim_end();
        let perms_part = &trimmed[colon_idx + 1..];

        let tokens = parse_icacls_perm_tokens(perms_part);
        if tokens.is_empty() || tokens.iter().any(|t| t == "DENY" || t == "N") {
            continue;
        }
        let has_write_or_full = tokens.iter().any(|t| {
            matches!(
                t.as_str(),
                "F" | "M" | "W" | "D" | "DC" | "WD" | "AD" | "WA" | "WEA" | "GW" | "GA" | "WDAC"
                    | "WO"
            )
        });
        let has_read = tokens
            .iter()
            .any(|t| matches!(t.as_str(), "R" | "RX" | "GR" | "GE" | "RD" | "REA" | "RA"));

        if !has_write_or_full && !has_read {
            continue;
        }

        // Check known broad principals first (explicit canonical label, zero PII).
        let broad_match = [
            ("everyone", "Everyone", true),
            ("s-1-1-0", "Everyone", true),
            ("builtin\\users", "BUILTIN\\Users", false),
            ("s-1-5-32-545", "BUILTIN\\Users", false),
            ("nt authority\\authenticated users", "Authenticated Users", false),
            ("authenticated users", "Authenticated Users", false),
            ("s-1-5-11", "Authenticated Users", false),
        ]
        .into_iter()
        .find_map(|(needle, canonical, is_everyone)| {
            ends_with_principal_token(before_colon_lower, needle).then_some((canonical, is_everyone))
        });

        let (canonical, is_everyone) = if let Some(matched) = broad_match {
            matched
        } else {
            // Allowlist check: SYSTEM, Administrators, CREATOR OWNER, SELF, or the current user.
            let is_allowed_builtin = [
                "nt authority\\system",
                "system",
                "s-1-5-18",
                "builtin\\administrators",
                "administrators",
                "s-1-5-32-544",
                "creator owner",
                "s-1-3-0",
                "nt authority\\self",
                "s-1-5-10",
            ]
            .into_iter()
            .any(|allowed| ends_with_principal_token(before_colon_lower, allowed));

            let is_current_user = current_user_tokens.iter().any(|tok| {
                let tok_lower = tok.trim().to_ascii_lowercase();
                !tok_lower.is_empty() && ends_with_principal_token(before_colon_lower, &tok_lower)
            });

            if is_allowed_builtin || is_current_user {
                continue;
            }
            ("other principal(s)", false)
        };

        principals.insert(canonical);
        let entry_status = if is_everyone || has_write_or_full || is_secret_file {
            DoctorStatus::Fail
        } else {
            DoctorStatus::Warn
        };
        if entry_status > worst {
            worst = entry_status;
        }
    }

    WindowsAclFinding {
        status: worst,
        principals: principals.into_iter().collect(),
    }
}

fn parse_icacls_perm_tokens(perms_part: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut rest = perms_part;
    while let Some(open) = rest.find('(') {
        let after = &rest[open + 1..];
        let Some(close) = after.find(')') else {
            break;
        };
        let inside = &after[..close];
        for piece in inside.split(',') {
            let tok = piece.trim().to_ascii_uppercase();
            if !tok.is_empty() {
                tokens.push(tok);
            }
        }
        rest = &after[close + 1..];
    }
    tokens
}

#[derive(Debug, Clone)]
struct AclTarget<'a> {
    path: &'a Path,
    label: &'static str,
    #[cfg_attr(not(unix), allow(dead_code))]
    is_dir: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    is_secret_file: bool,
}

#[cfg(unix)]
fn inspect_target_acl(target: &AclTarget<'_>) -> (DoctorStatus, Option<String>) {
    use std::os::unix::fs::PermissionsExt as _;

    let Ok(meta) = std::fs::metadata(target.path) else {
        return (
            DoctorStatus::Warn,
            Some(format!("could not read metadata for {}", target.label)),
        );
    };
    let mode = meta.permissions().mode() & 0o777;
    let status = evaluate_unix_mode(mode);
    match status {
        DoctorStatus::Pass => (DoctorStatus::Pass, None),
        DoctorStatus::Warn => (
            DoctorStatus::Warn,
            Some(format!(
                "{} is group-accessible (mode {:04o}; expected {})",
                target.label,
                mode,
                if target.is_dir { "0700" } else { "0600" }
            )),
        ),
        DoctorStatus::Fail => (
            DoctorStatus::Fail,
            Some(format!(
                "{} is world-accessible (mode {:04o}; expected {})",
                target.label,
                mode,
                if target.is_dir { "0700" } else { "0600" }
            )),
        ),
    }
}

#[cfg(windows)]
fn resolve_icacls_path() -> PathBuf {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let candidate = PathBuf::from(root).join("System32").join("icacls.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("icacls.exe")
}

#[cfg(windows)]
fn inspect_target_acl(target: &AclTarget<'_>) -> (DoctorStatus, Option<String>) {
    // Invoke `%SystemRoot%\System32\icacls.exe` directly without a shell and without unsafe code.
    let icacls_bin = resolve_icacls_path();
    let output = std::process::Command::new(icacls_bin)
        .arg(target.path)
        .output();
    let Ok(output) = output else {
        return (
            DoctorStatus::Warn,
            Some(format!(
                "could not run Windows ACL inspection (icacls) on {}",
                target.label
            )),
        );
    };
    if !output.status.success() {
        return (
            DoctorStatus::Warn,
            Some(format!(
                "Windows ACL inspection (icacls) returned a non-zero exit status for {}",
                target.label
            )),
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let finding = evaluate_icacls_output(&stdout, target.is_secret_file);
    match finding.status {
        DoctorStatus::Pass => (DoctorStatus::Pass, None),
        status => (
            status,
            Some(format!(
                "{} grants broad ACL access to {}",
                target.label,
                finding.principals.join(", ")
            )),
        ),
    }
}

#[cfg(not(any(unix, windows)))]
fn inspect_target_acl(target: &AclTarget<'_>) -> (DoctorStatus, Option<String>) {
    (
        DoctorStatus::Warn,
        Some(format!(
            "filesystem ACL inspection is not supported on this platform for {}",
            target.label
        )),
    )
}

/// Check 1: Vault & Key File Permissions (`vault_acl`).
#[must_use]
pub fn check_vault_acl(input: &AclAuditInput) -> DoctorCheck {
    const ID: &str = "vault_acl";
    const TITLE: &str = "Vault & Key File Permissions";

    let Some(data_dir) = input.data_dir.as_deref() else {
        return DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Warn,
            summary: "Data directory path is unavailable in this runtime context; filesystem ACLs were not inspected.".to_owned(),
            remediation: Some(format!(
                "Run `{DAEMON_NAME} doctor` on the host to inspect <data_dir> and key file permissions."
            )),
        };
    };

    if !data_dir.exists() {
        return DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Warn,
            summary: "<data_dir> does not exist yet; vault permissions cannot be verified before first start.".to_owned(),
            remediation: Some(format!(
                "Start `{DAEMON_NAME} serve` once to initialize <data_dir>, then re-run doctor."
            )),
        };
    }

    let mut targets: Vec<AclTarget<'_>> = vec![AclTarget {
        path: data_dir,
        label: "<data_dir>",
        is_dir: true,
        is_secret_file: false,
    }];
    if let Some(db) = input.database_path.as_deref().filter(|p| p.exists()) {
        targets.push(AclTarget {
            path: db,
            label: "<data_dir>/vault.db",
            is_dir: false,
            is_secret_file: true,
        });
    }
    if let Some(key_file) = input.master_key_file.as_deref().filter(|p| p.exists()) {
        targets.push(AclTarget {
            path: key_file,
            label: "<config_dir>/master.key",
            is_dir: false,
            is_secret_file: true,
        });
    }
    if let Some(kit) = input.recovery_kit_file.as_deref().filter(|p| p.exists()) {
        targets.push(AclTarget {
            path: kit,
            label: "<data_dir>/recovery_kit.enc",
            is_dir: false,
            is_secret_file: true,
        });
    }
    if let Some(tok) = input.bootstrap_token_file.as_deref().filter(|p| p.exists()) {
        targets.push(AclTarget {
            path: tok,
            label: "<data_dir>/bootstrap.token",
            is_dir: false,
            is_secret_file: true,
        });
    }

    let mut worst = DoctorStatus::Pass;
    let mut issues = Vec::new();
    let mut checked_labels = Vec::new();
    for target in &targets {
        checked_labels.push(target.label);
        let (status, issue) = inspect_target_acl(target);
        if status > worst {
            worst = status;
        }
        if let Some(msg) = issue {
            issues.push(msg);
        }
    }

    if worst == DoctorStatus::Pass {
        let keyring_note = if input.master_key_in_keyring
            && input
                .master_key_file
                .as_deref()
                .is_none_or(|p| !p.exists())
        {
            "; master key is stored in the OS credential store"
        } else {
            ""
        };
        DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Pass,
            summary: format!(
                "Owner-only permissions verified on {}{keyring_note}.",
                checked_labels.join(", ")
            ),
            remediation: None,
        }
    } else {
        let remediation = if cfg!(windows) {
            "Restrict <data_dir> and key files to your user account only (remove Everyone, BUILTIN\\Users, and Authenticated Users ACL entries via icacls /inheritance:r)."
        } else {
            "Restrict permissions with `chmod 700 <data_dir>` and `chmod 600` on vault.db, master.key, recovery_kit.enc, and bootstrap.token."
        };
        DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: worst,
            summary: issues.join("; "),
            remediation: Some(remediation.to_owned()),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Check 2: vault_encryption
// ---------------------------------------------------------------------------------------------

/// Check 2: Database Encryption & `VaultCipher` Posture (`vault_encryption`).
#[must_use]
pub fn check_vault_encryption(state: &VaultEncryptionState) -> DoctorCheck {
    const ID: &str = "vault_encryption";
    const TITLE: &str = "Database Encryption & VaultCipher Posture";

    match state {
        VaultEncryptionState::NotInitialized => DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Warn,
            summary: "Vault database <data_dir>/vault.db has not been initialized yet.".to_owned(),
            remediation: Some(format!(
                "Start `{DAEMON_NAME} serve` once to create and encrypt <data_dir>/vault.db."
            )),
        },
        VaultEncryptionState::MissingMasterKey => DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Fail,
            summary: "Vault database <data_dir>/vault.db exists, but no master key was found in the OS credential store or <config_dir>/master.key.".to_owned(),
            remediation: Some(format!(
                "Restore your master key or run `{DAEMON_NAME} recover` with <data_dir>/recovery_kit.enc."
            )),
        },
        VaultEncryptionState::OpenOrIntegrityFailed => DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Fail,
            summary: "Vault database failed read-only decryption or SQLite integrity verification.".to_owned(),
            remediation: Some(format!(
                "Verify the configured master key matches <data_dir>/vault.db, or restore from a known-good backup / `{DAEMON_NAME} recover`."
            )),
        },
        VaultEncryptionState::Audited(audit) => {
            if !audit.vault_cipher_active {
                return DoctorCheck {
                    id: ID.to_owned(),
                    title: TITLE.to_owned(),
                    status: DoctorStatus::Fail,
                    summary: "VaultCipher AEAD encryption is disabled or uninitialized.".to_owned(),
                    remediation: Some(
                        "Ensure the vault is opened with a valid 256-bit master key and VaultCipher AEAD enabled.".to_owned(),
                    ),
                };
            }
            if !audit.integrity_ok {
                return DoctorCheck {
                    id: ID.to_owned(),
                    title: TITLE.to_owned(),
                    status: DoctorStatus::Fail,
                    summary: "Vault database PRAGMA quick_check failed.".to_owned(),
                    remediation: Some(
                        "Stop the daemon, back up <data_dir>/vault.db, and restore from a healthy backup.".to_owned(),
                    ),
                };
            }
            if audit.legacy_plaintext_rows {
                return DoctorCheck {
                    id: ID.to_owned(),
                    title: TITLE.to_owned(),
                    status: DoctorStatus::Warn,
                    summary: "Legacy plaintext or unsealed rows were detected in encrypted vault columns (missing CPV2 AEAD header).".to_owned(),
                    remediation: Some(
                        "Re-seal or migrate legacy vault rows so all sensitive columns use VaultCipher XChaCha20-Poly1305 AEAD.".to_owned(),
                    ),
                };
            }
            if audit.sqlcipher_compiled && audit.plaintext_header_detected {
                return DoctorCheck {
                    id: ID.to_owned(),
                    title: TITLE.to_owned(),
                    status: DoctorStatus::Warn,
                    summary: "SQLCipher is compiled in, but <data_dir>/vault.db has an unencrypted SQLite file header (legacy unsealed page state).".to_owned(),
                    remediation: Some(
                        "Re-export or migrate <data_dir>/vault.db into a SQLCipher-encrypted database file.".to_owned(),
                    ),
                };
            }
            if let Some(version) = &audit.cipher_version {
                let ver = sanitize_identifier(version);
                DoctorCheck {
                    id: ID.to_owned(),
                    title: TITLE.to_owned(),
                    status: DoctorStatus::Pass,
                    summary: format!(
                        "Full-file SQLCipher ({ver}) page encryption and VaultCipher AEAD (XChaCha20-Poly1305) are active; integrity check passed."
                    ),
                    remediation: None,
                }
            } else {
                DoctorCheck {
                    id: ID.to_owned(),
                    title: TITLE.to_owned(),
                    status: DoctorStatus::Pass,
                    summary: "Column-level VaultCipher AEAD (XChaCha20-Poly1305) is active and integrity check passed (full-file SQLCipher not compiled in this build).".to_owned(),
                    remediation: None,
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Check 3: ollama_isolation
// ---------------------------------------------------------------------------------------------

/// Check 3: Local LLM Loopback & Remote-Tag Isolation (`ollama_isolation`).
pub async fn check_ollama_isolation(input: &OllamaAuditInput) -> DoctorCheck {
    const ID: &str = "ollama_isolation";
    const TITLE: &str = "Local LLM Loopback & Remote-Tag Isolation";

    let endpoint_label = sanitize_endpoint_label(&input.base_url);

    // 1. Strict loopback check (`allow_non_loopback = false` ALWAYS for isolation audit).
    if input.allow_non_loopback || validate_local_endpoint(&input.base_url, false).is_err() {
        return DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Fail,
            summary: format!(
                "Local LLM endpoint ({endpoint_label}) is not strictly loopback (localhost, 127.0.0.1, or [::1])."
            ),
            remediation: Some(
                "Point local_llm_base_url to a loopback address (for example http://127.0.0.1:11434) and disable non-loopback local overrides.".to_owned(),
            ),
        };
    }

    // 2. Check primary + extra local model tags for cloud/remote suffixes or invalid syntax.
    let mut configured_models: Vec<&str> = vec![input.model.as_str()];
    for extra in &input.extra_local_models {
        if !extra.trim().is_empty() {
            configured_models.push(extra.as_str());
        }
    }

    for model in &configured_models {
        if validate_local_model_tag(model).is_err() || has_remote_proxy_tag(model) {
            return DoctorCheck {
                id: ID.to_owned(),
                title: TITLE.to_owned(),
                status: DoctorStatus::Fail,
                summary: "A configured local model uses a cloud/remote tag or invalid identifier, which risks routing private data off-device.".to_owned(),
                remediation: Some(
                    "Set local_llm_model (and any local embedding or intent-router model) to an on-device model tag without :cloud, -cloud, or remote-proxy suffixes.".to_owned(),
                ),
            };
        }
    }

    // 3. Optional bounded loopback probe (`<= 1.5s`, no proxy, no redirects).
    if !input.probe_reachable {
        return DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Pass,
            summary: format!(
                "Local LLM endpoint ({endpoint_label}) is strictly loopback and configured model tag(s) are local."
            ),
            remediation: None,
        };
    }

    let timeout = input.probe_timeout.min(OLLAMA_PROBE_TIMEOUT);
    match probe_local_server(input.backend, &input.base_url, timeout, &configured_models).await {
        LocalProbeOutcome::ReachableLocal => DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Pass,
            summary: format!(
                "Local LLM endpoint ({endpoint_label}) is strictly loopback, reachable, and verified free of remote-proxied model tags."
            ),
            remediation: None,
        },
        LocalProbeOutcome::RemoteProxyDetected => DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Fail,
            summary: format!(
                "Local LLM endpoint ({endpoint_label}) reports a configured local model backed by a remote Ollama proxy (remote_host/remote_model)."
            ),
            remediation: Some(
                "Pull and select an on-device local model instead of an Ollama cloud/remote-proxied model.".to_owned(),
            ),
        },
        LocalProbeOutcome::Unreachable => DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Warn,
            summary: format!(
                "Local LLM endpoint ({endpoint_label}) is strictly loopback and model tags are local, but the local server is currently unreachable."
            ),
            remediation: Some(
                "Start your local inference server on loopback to confirm on-device models are installed.".to_owned(),
            ),
        },
    }
}

fn has_remote_proxy_tag(model: &str) -> bool {
    model
        .trim()
        .split(|c: char| matches!(c, ':' | '-' | '_' | '/') || c.is_whitespace())
        .any(|seg| seg.eq_ignore_ascii_case("cloud") || seg.eq_ignore_ascii_case("remote"))
}

enum LocalProbeOutcome {
    ReachableLocal,
    RemoteProxyDetected,
    Unreachable,
}

async fn probe_local_server(
    backend: LocalBackendKind,
    base_url: &str,
    timeout: Duration,
    configured_models: &[&str],
) -> LocalProbeOutcome {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .build()
    else {
        return LocalProbeOutcome::Unreachable;
    };

    let trimmed = base_url.trim().trim_end_matches('/');
    let probe_url = match backend {
        LocalBackendKind::Ollama => {
            let root = trimmed.strip_suffix("/v1").unwrap_or(trimmed);
            format!("{root}/api/tags")
        }
        LocalBackendKind::LlamaServer => {
            if trimmed.ends_with("/v1") {
                format!("{trimmed}/models")
            } else {
                format!("{trimmed}/v1/models")
            }
        }
    };

    let Ok(mut response) = client.get(&probe_url).send().await else {
        return LocalProbeOutcome::Unreachable;
    };
    if !response.status().is_success() {
        return LocalProbeOutcome::Unreachable;
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_LOCAL_MODELS_BODY_BYTES as u64)
    {
        return LocalProbeOutcome::Unreachable;
    }
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        if body.len() + chunk.len() > MAX_LOCAL_MODELS_BODY_BYTES {
            return LocalProbeOutcome::Unreachable;
        }
        body.extend_from_slice(&chunk);
    }
    let Ok(parsed) = serde_json::from_slice::<Value>(&body) else {
        return LocalProbeOutcome::Unreachable;
    };

    if backend == LocalBackendKind::Ollama {
        if let Some(models) = parsed.get("models").and_then(Value::as_array) {
            let remote_names: BTreeSet<String> = models
                .iter()
                .filter(|entry| {
                    ["remote_host", "remote_model"]
                        .iter()
                        .any(|key| entry.get(*key).is_some_and(|v| !v.is_null()))
                })
                .flat_map(|entry| {
                    ["name", "model", "id"]
                        .into_iter()
                        .filter_map(|key| entry.get(key).and_then(Value::as_str))
                        .map(normalize_ollama_tag)
                })
                .collect();

            for wanted in configured_models {
                if remote_names.contains(&normalize_ollama_tag(wanted)) {
                    return LocalProbeOutcome::RemoteProxyDetected;
                }
            }
        }
    }

    LocalProbeOutcome::ReachableLocal
}

fn normalize_ollama_tag(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.contains(':') {
        trimmed.to_ascii_lowercase()
    } else {
        format!("{}:latest", trimmed.to_ascii_lowercase())
    }
}

// ---------------------------------------------------------------------------------------------
// Check 4: mcp_posture
// ---------------------------------------------------------------------------------------------

/// Check 4: MCP Server Integrity & Write-Approval Gates (`mcp_posture`).
#[must_use]
pub fn check_mcp_posture(servers: &[McpServerAuditInput]) -> DoctorCheck {
    const ID: &str = "mcp_posture";
    const TITLE: &str = "MCP Server Integrity & Write-Approval Gates";

    let mut worst = DoctorStatus::Pass;
    let mut findings: Vec<String> = Vec::new();
    let mut external_count = 0usize;

    for server in servers {
        let safe_id = sanitize_identifier(&server.id);

        // 1. Check built-in high-risk external-comms tools keep Mutating + refuse_unattended.
        if server.builtin {
            for &(builtin_server, tool_name) in HIGH_RISK_BUILTIN_WRITE_TOOLS {
                if server.id != builtin_server {
                    continue;
                }
                if let Some((_, effect, refuse_unattended)) = server
                    .registered_tools
                    .iter()
                    .find(|(name, _, _)| name == tool_name)
                {
                    if *effect != EffectClass::Mutating || !*refuse_unattended {
                        worst = DoctorStatus::Fail;
                        findings.push(format!(
                            "built-in high-risk tool {safe_id}__{tool_name} does not enforce mutating approval and refuse_unattended"
                        ));
                    }
                }
            }
            continue;
        }

        external_count += 1;

        // 2. Check remote HTTP MCP transport uses https:// (except strict loopback) with no userinfo.
        if let Some(raw_url) = &server.http_url {
            match check_mcp_http_url(raw_url) {
                Ok(()) => {}
                Err(reason) => {
                    worst = DoctorStatus::Fail;
                    let endpoint = sanitize_endpoint_label(raw_url);
                    findings.push(format!(
                        "external MCP server `{safe_id}` ({endpoint}): {reason}"
                    ));
                }
            }
        }

        // 3. Check locality vs effect class invariants and approval-gate bypasses.
        let mut all_tools: BTreeMap<&str, (EffectClass, bool)> = BTreeMap::new();
        for (name, effect) in &server.configured_effects {
            let refuse = server.refuse_unattended_tools.contains(name);
            all_tools.insert(name.as_str(), (*effect, refuse));
        }
        for (name, effect, refuse) in &server.registered_tools {
            all_tools.insert(name.as_str(), (*effect, *refuse));
        }

        let mut unapproved_low_risk = 0usize;
        for (tool_name, (effect, _refuse_unattended)) in all_tools {
            if server.locality == McpServerLocality::RemoteCloud
                && effect == EffectClass::LowRiskLocal
            {
                worst = DoctorStatus::Fail;
                findings.push(format!(
                    "remote MCP server `{safe_id}` configures a low_risk_local tool"
                ));
                continue;
            }
            if effect != EffectClass::Mutating && looks_like_write_tool(tool_name) {
                worst = DoctorStatus::Fail;
                let safe_tool = sanitize_identifier(tool_name);
                findings.push(format!(
                    "external MCP server `{safe_id}` bypasses write-approval gate on `{safe_tool}` (marked {})",
                    effect.as_str()
                ));
            } else if matches!(effect, EffectClass::LowRisk | EffectClass::LowRiskLocal) {
                unapproved_low_risk += 1;
            }
        }

        if unapproved_low_risk > 0 {
            if DoctorStatus::Warn > worst {
                worst = DoctorStatus::Warn;
            }
            findings.push(format!(
                "external MCP server `{safe_id}` marks {unapproved_low_risk} tool(s) as low-risk (runs without interactive approval)"
            ));
        }
    }

    if worst == DoctorStatus::Pass {
        let summary = if external_count == 0 {
            "MCP write-approval gates are intact (0 external MCP servers configured; built-in high-risk write tools require approval and refuse unattended runs).".to_owned()
        } else {
            format!(
                "MCP write-approval gates and HTTPS transport rules are intact across {external_count} external server(s)."
            )
        };
        DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Pass,
            summary,
            remediation: None,
        }
    } else {
        DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: worst,
            summary: findings.join("; "),
            remediation: Some(
                "Use https:// for non-loopback HTTP MCP servers and keep write/mutating external tools on the default `mutating` approval gate.".to_owned(),
            ),
        }
    }
}

fn check_mcp_http_url(raw: &str) -> Result<(), &'static str> {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return Err("HTTP MCP URL is malformed");
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("HTTP MCP URL must not contain embedded credentials");
    }
    let Some(host) = parsed.host() else {
        return Err("HTTP MCP URL has no host");
    };
    let loopback = is_strict_loopback_host(&host);
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        "http" => Err("remote HTTP MCP server uses plaintext http:// instead of https://"),
        _ => Err("HTTP MCP server must use https://"),
    }
}

fn looks_like_write_tool(tool_name: &str) -> bool {
    // Split on separators and camelCase boundaries so `deleteFile` and `send_email` both match.
    let mut segment = String::new();
    let mut prev_lower = false;
    for ch in tool_name.chars() {
        if matches!(ch, '_' | '-' | '.' | ':' | '/' | ' ') {
            if WRITE_TOOL_SEGMENTS.contains(&segment.as_str()) {
                return true;
            }
            segment.clear();
            prev_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower && !segment.is_empty() {
            if WRITE_TOOL_SEGMENTS.contains(&segment.as_str()) {
                return true;
            }
            segment.clear();
        }
        prev_lower = ch.is_ascii_lowercase();
        segment.push(ch.to_ascii_lowercase());
    }
    WRITE_TOOL_SEGMENTS.contains(&segment.as_str())
}

// ---------------------------------------------------------------------------------------------
// Check 5: transport_security
// ---------------------------------------------------------------------------------------------

/// Check 5: LAN Bind, TLS Cert Pin & Relay `wss://` Posture (`transport_security`).
#[must_use]
pub fn check_transport_security(input: &TransportAuditInput) -> DoctorCheck {
    const ID: &str = "transport_security";
    const TITLE: &str = "Transport, LAN TLS Pin & Relay Posture";

    let mut worst = DoctorStatus::Pass;
    let mut notes: Vec<String> = Vec::new();
    let mut remediations: Vec<&'static str> = Vec::new();

    // 1. Relay URL check (`wss://` required for any non-loopback relay).
    let relay_summary = match input
        .relay_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => "no remote relay configured".to_owned(),
        Some(raw_relay) => {
            let endpoint = sanitize_endpoint_label(raw_relay);
            match Url::parse(raw_relay) {
                Err(_) => {
                    worst = DoctorStatus::Fail;
                    notes.push("configured relay_url is malformed".to_owned());
                    remediations.push("Set relay_url to a valid wss:// URL.");
                    "invalid relay URL".to_owned()
                }
                Ok(parsed) => {
                    if !parsed.username().is_empty() || parsed.password().is_some() {
                        worst = DoctorStatus::Fail;
                        notes.push(format!(
                            "relay_url ({endpoint}) contains embedded userinfo credentials"
                        ));
                        remediations.push("Remove credentials from relay_url and use wss://.");
                        "relay URL with credentials".to_owned()
                    } else {
                        let loopback = parsed.host().is_some_and(|h| is_strict_loopback_host(&h));
                        match parsed.scheme() {
                            "wss" => format!("relay uses wss:// ({endpoint})"),
                            "ws" if loopback => format!("local loopback relay ({endpoint})"),
                            "ws" | "http" | "https" => {
                                worst = DoctorStatus::Fail;
                                notes.push(format!(
                                    "non-loopback relay_url ({endpoint}) uses insecure {}:// instead of wss://",
                                    parsed.scheme()
                                ));
                                remediations
                                    .push("Configure relay_url with wss:// for TLS-protected E2EE transport.");
                                "insecure relay".to_owned()
                            }
                            _ => {
                                worst = DoctorStatus::Fail;
                                notes.push(format!(
                                    "relay_url ({endpoint}) uses unsupported scheme"
                                ));
                                remediations.push("Configure relay_url with wss://.");
                                "unsupported relay scheme".to_owned()
                            }
                        }
                    }
                }
            }
        }
    };

    // 2. HTTP bind address check.
    let bind_summary = match input.bind_addr.trim().parse::<SocketAddr>() {
        Err(_) => {
            worst = DoctorStatus::Fail;
            notes.push("configured bind_addr is not a valid IP:PORT socket address".to_owned());
            remediations.push("Set bind_addr to a loopback address such as 127.0.0.1:8420.");
            "invalid bind address".to_owned()
        }
        Ok(addr) if addr.ip().is_loopback() => "HTTP API bound to loopback".to_owned(),
        Ok(_) if input.http_tls_enabled => "HTTP API bound to non-loopback with TLS".to_owned(),
        Ok(_) => {
            if DoctorStatus::Warn > worst {
                worst = DoctorStatus::Warn;
            }
            notes.push(
                "HTTP API is bound to a non-loopback interface without TLS enabled".to_owned(),
            );
            remediations.push(
                "Bind the HTTP API to 127.0.0.1 or [::1]; use LAN-direct TLS or a wss:// E2EE relay for remote devices.",
            );
            "non-loopback HTTP bind without TLS".to_owned()
        }
    };

    // 3. LAN-direct TLS cert pin check.
    let lan_summary = if !input.lan_enabled {
        "LAN-direct off".to_owned()
    } else if input.lan_tls_pin_present {
        match input.lan_port {
            Some(port) => format!("LAN-direct TLS cert pin active (port {port})"),
            None => "LAN-direct TLS cert pin active".to_owned(),
        }
    } else {
        if DoctorStatus::Warn > worst {
            worst = DoctorStatus::Warn;
        }
        notes.push(
            "LAN-direct is enabled, but no pinned LAN TLS certificate exists in the vault yet"
                .to_owned(),
        );
        remediations.push(
            "Start the daemon once with LAN-direct enabled to generate and pin its ECDSA P-256 certificate.",
        );
        "LAN-direct TLS pin missing".to_owned()
    };

    if worst == DoctorStatus::Pass {
        DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Pass,
            summary: format!("{bind_summary}; {lan_summary}; {relay_summary}."),
            remediation: None,
        }
    } else {
        remediations.dedup();
        DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: worst,
            summary: notes.join("; "),
            remediation: Some(remediations.join(" ")),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Check 6: privacy_mode
// ---------------------------------------------------------------------------------------------

const CORE_PRIVATE_DOMAINS: &[DomainTag] = &[
    DomainTag::Audio,
    DomainTag::Health,
    DomainTag::Finance,
    DomainTag::Vision,
];

/// Check 6: Privacy Routing & Local-First Guardrails (`privacy_mode`).
#[must_use]
pub fn check_privacy_mode(input: &PrivacyAuditInput) -> DoctorCheck {
    const ID: &str = "privacy_mode";
    const TITLE: &str = "Privacy Routing & Local-First Guardrails";

    let policy = &input.policy;
    let mut warnings: Vec<String> = Vec::new();

    // Check core sensitive domains remain LocalOnly.
    let exposed_sensitive: Vec<&str> = CORE_PRIVATE_DOMAINS
        .iter()
        .copied()
        .filter(|domain| policy.policy_for(*domain) != DomainPolicy::LocalOnly)
        .map(DomainTag::as_str)
        .collect();
    if !exposed_sensitive.is_empty() {
        warnings.push(format!(
            "sensitive domain(s) [{}] are not set to local_only",
            exposed_sensitive.join(", ")
        ));
    }

    if policy.background_allow_cloud {
        warnings.push(
            "background_allow_cloud is enabled (unattended jobs may send data to cloud models)"
                .to_owned(),
        );
    }

    if !policy.monthly_cloud_budget_usd.is_finite() || policy.monthly_cloud_budget_usd < 0.0 {
        warnings.push("monthly_cloud_budget_usd is invalid".to_owned());
    }

    let mut local_only_count = 0usize;
    let mut ask_count = 0usize;
    let mut cloud_allowed_count = 0usize;
    for domain in DomainTag::ALL {
        match policy.policy_for(domain) {
            DomainPolicy::LocalOnly => local_only_count += 1,
            DomainPolicy::AskBeforeCloud => ask_count += 1,
            DomainPolicy::CloudAllowed => cloud_allowed_count += 1,
        }
    }

    let all_personal_local = DomainTag::ALL
        .iter()
        .copied()
        .filter(|d| *d != DomainTag::Public)
        .all(|d| policy.policy_for(d) == DomainPolicy::LocalOnly);
    let is_strict_local = all_personal_local
        && !policy.background_allow_cloud
        && !policy.allow_cloud_web_search
        && policy.policy_for(DomainTag::Public) != DomainPolicy::CloudAllowed;

    if !warnings.is_empty() {
        return DoctorCheck {
            id: ID.to_owned(),
            title: TITLE.to_owned(),
            status: DoctorStatus::Warn,
            summary: format!(
                "TaintedContext/LocalOnly enforcement is active, but privacy policy has warnings: {}.",
                warnings.join("; ")
            ),
            remediation: Some(
                "Keep audio, health, finance, and vision set to local_only and disable background_allow_cloud in Settings → Privacy.".to_owned(),
            ),
        };
    }

    let cloud_note = if !input.cloud_configured {
        "no cloud provider configured (all turns stay local)"
    } else if input.paid_api_fallback {
        "cloud provider configured with opt-in paid API fallback"
    } else {
        "cloud provider configured"
    };
    let latch_note = if input.strict_latch_active {
        " (strict-local latch active)"
    } else {
        ""
    };

    let summary = if is_strict_local {
        format!(
            "Strict Local mode active{latch_note}; all personal domains stay local-only, TaintedContext/CloudCleared guardrails active ({cloud_note})."
        )
    } else {
        format!(
            "Hybrid mode active ({local_only_count} local-only, {ask_count} ask-before-cloud, {cloud_allowed_count} cloud-allowed); sensitive domains stay local-only and TaintedContext/CloudCleared guardrails are active ({cloud_note})."
        )
    };

    DoctorCheck {
        id: ID.to_owned(),
        title: TITLE.to_owned(),
        status: DoctorStatus::Pass,
        summary,
        remediation: None,
    }
}

// ---------------------------------------------------------------------------------------------
// Live `AppState` runner & loopback-only HTTP handler (`GET /api/v1/diagnostics/doctor`)
// ---------------------------------------------------------------------------------------------

pub(crate) fn this_machine_only(actor: Actor) -> Result<(), ApiError> {
    match actor {
        Actor::Device(_) => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this_machine_only",
            "Security diagnostics are available on this machine only.",
        )),
        Actor::LocalUser | Actor::ConfigFile => Ok(()),
    }
}

/// Builds a read-only [`DoctorReport`] from the running daemon's live [`AppState`].
pub async fn run_doctor_for_state(state: &AppState) -> DoctorReport {
    let ctx = &state.doctor_context;

    let encryption = match state
        .store
        .audit_encryption(ctx.database_path.clone())
        .await
    {
        Ok(audit) => VaultEncryptionState::Audited(audit),
        Err(_) => VaultEncryptionState::OpenOrIntegrityFailed,
    };

    let local = state.router.local_config();
    let policy = state.router.policy().await;
    let cloud_configured = state.router.cloud_info().is_some();

    // Read-only check of strict-local latch key without mutating the store.
    let strict_latch_active = core_store::SecretVaultStore::get_secret(&*state.store, STRICT_LATCH_KEY)
        .await
        .ok()
        .flatten()
        .is_some();

    let lan_info = state.lan.info();
    let lan_enabled = ctx.lan_enabled || lan_info.is_some();
    let lan_port = lan_info.as_ref().map(|info| info.port).or(ctx.lan_port);
    let lan_tls_pin_present = if lan_info.is_some() {
        true
    } else {
        core_store::SecretVaultStore::get_secret(&*state.store, crate::lan::TLS_SECRET)
            .await
            .ok()
            .flatten()
            .is_some()
    };

    let mut mcp_servers: Vec<McpServerAuditInput> = state
        .mcp
        .server_snapshots()
        .into_iter()
        .map(|snap| {
            let http_url = ctx.mcp_http_endpoints.get(&snap.id).cloned();
            McpServerAuditInput::from_snapshot(snap, http_url)
        })
        .collect();

    // Include any HTTP MCP servers recorded in `DoctorContext` that haven't finished registering.
    let seen_ids: BTreeSet<String> = mcp_servers.iter().map(|s| s.id.clone()).collect();
    for (id, url) in &ctx.mcp_http_endpoints {
        if !seen_ids.contains(id) {
            mcp_servers.push(McpServerAuditInput {
                id: id.clone(),
                builtin: is_builtin_mcp_server(id),
                locality: McpServerLocality::RemoteCloud,
                http_url: Some(url.clone()),
                configured_effects: BTreeMap::new(),
                refuse_unattended_tools: BTreeSet::new(),
                registered_tools: Vec::new(),
            });
        }
    }

    let input = DoctorInput {
        acl: AclAuditInput {
            data_dir: ctx.data_dir.clone(),
            database_path: ctx.database_path.clone(),
            master_key_file: ctx.master_key_file.clone(),
            master_key_in_keyring: ctx.master_key_in_keyring,
            recovery_kit_file: ctx.recovery_kit_file.clone(),
            bootstrap_token_file: ctx.bootstrap_token_file.clone(),
        },
        encryption,
        ollama: OllamaAuditInput {
            backend: local.backend,
            base_url: local.base_url,
            allow_non_loopback: local.allow_non_loopback,
            model: local.model,
            extra_local_models: ctx.extra_local_models.clone(),
            probe_reachable: ctx.probe_ollama,
            probe_timeout: OLLAMA_PROBE_TIMEOUT,
        },
        mcp_servers,
        transport: TransportAuditInput {
            bind_addr: ctx.bind_addr.clone(),
            http_tls_enabled: ctx.http_tls_enabled,
            lan_enabled,
            lan_port,
            lan_tls_pin_present,
            relay_url: state.devices.relay_url(),
        },
        privacy: PrivacyAuditInput {
            policy,
            cloud_configured,
            paid_api_fallback: ctx.paid_api_fallback,
            strict_latch_active,
        },
    };

    run_doctor(&input).await
}

/// `GET /api/v1/diagnostics/doctor` — authenticated, loopback-only security self-audit.
pub async fn doctor(
    State(state): State<AppState>,
    actor: Actor,
) -> Result<impl IntoResponse, ApiError> {
    this_machine_only(actor)?;
    let report = run_doctor_for_state(&state).await;
    Ok(Json(report))
}
