//! Issue #63a (`ADR-040`): the optional, user-configured `quota_probe_cmd`.
//!
//! Subscription CLIs offer no documented way to ask how much of a plan is left. This daemon never
//! reads their credential files or calls their undocumented endpoints to find out. An owner who
//! wants live "% left" numbers can instead point `[daemon] quota_probe_cmd` at a local command of
//! their own; it prints JSON such as
//!
//! ```json
//! [{ "profile_label": "work", "session_pct_left": 62, "session_resets_at": "2026-12-07T18:00:00Z",
//!    "weekly_pct_left": 80, "weekly_resets_at": "2026-12-10T00:00:00Z" }]
//! ```
//!
//! Bounds: off unless configured (nothing is ever spawned otherwise); an absolute program path
//! and fixed arguments, never a shell; an allowlisted environment (none of this daemon's own
//! secrets); no stdin; stderr discarded; at most [`MAX_QUOTA_PROBE_BYTES`] of output within
//! [`QUOTA_PROBE_TIMEOUT`] (killed otherwise); one run at a time and its result kept in RAM for
//! [`QUOTA_PROBE_CACHE`]. Any failure — spawn, timeout, exit status, size, JSON — is silent and
//! yields nothing. Only entries for configured profile labels, with in-range numbers and plausible
//! times, are ever shown; no text of the output is.

use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

/// Most bytes of output read. More fails the probe.
pub const MAX_QUOTA_PROBE_BYTES: usize = 16 * 1024;
/// How long the command may run.
pub const QUOTA_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a result (or a failure) is kept before the command runs again.
pub const QUOTA_PROBE_CACHE: Duration = Duration::from_secs(60);
/// Most entries read from the output.
pub const MAX_QUOTA_ENTRIES: usize = 16;
/// Most arguments (program included) and characters per argument.
pub const MAX_QUOTA_PROBE_ARGS: usize = 16;
pub const MAX_QUOTA_PROBE_ARG_CHARS: usize = 1024;

/// What the command may see of this daemon's environment: enough to find programs, the user's
/// own directories and a temp dir. Never a token or key of this daemon.
const ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "PATHEXT",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemRoot",
    "SYSTEMROOT",
    "windir",
    "ComSpec",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
];

/// A validated `quota_probe_cmd`: an absolute program path and its fixed arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaProbeCommand {
    program: PathBuf,
    args: Vec<String>,
}

impl QuotaProbeCommand {
    /// `argv[0]` must be an absolute path without `.` or `..` segments; at most
    /// [`MAX_QUOTA_PROBE_ARGS`] entries of at most [`MAX_QUOTA_PROBE_ARG_CHARS`] characters, none
    /// with control characters.
    pub fn new(argv: &[String]) -> Result<Self, String> {
        let Some((program, args)) = argv.split_first() else {
            return Err("quota_probe_cmd must name a program".to_owned());
        };
        if argv.len() > MAX_QUOTA_PROBE_ARGS {
            return Err(format!(
                "quota_probe_cmd takes at most {MAX_QUOTA_PROBE_ARGS} entries"
            ));
        }
        if argv.iter().any(|arg| {
            arg.chars().count() > MAX_QUOTA_PROBE_ARG_CHARS || arg.chars().any(char::is_control)
        }) {
            return Err(format!(
                "quota_probe_cmd entries must be at most {MAX_QUOTA_PROBE_ARG_CHARS} characters \
                 without control characters"
            ));
        }
        let path = Path::new(program);
        let dotted = path
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
            || program
                .split(['/', '\\'])
                .any(|segment| segment == "." || segment == "..");
        if !path.is_absolute() || dotted || path.file_name().is_none() {
            return Err(
                "quota_probe_cmd must start with an absolute program path without '.' or '..'"
                    .to_owned(),
            );
        }
        Ok(Self {
            program: path.to_path_buf(),
            args: args.to_vec(),
        })
    }
}

/// One profile's plan usage as the owner's command reported it. Numbers and times only.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExternalQuota {
    pub profile_label: String,
    pub session_pct_left: Option<f64>,
    pub session_resets_at: Option<DateTime<Utc>>,
    pub weekly_pct_left: Option<f64>,
    pub weekly_resets_at: Option<DateTime<Utc>>,
}

/// Where the raw output comes from: the command, or a test double.
#[async_trait]
pub(crate) trait QuotaSource: Send + Sync {
    /// The output, or `None` on any failure.
    async fn fetch(&self) -> Option<Vec<u8>>;
}

#[async_trait]
impl QuotaSource for QuotaProbeCommand {
    async fn fetch(&self) -> Option<Vec<u8>> {
        run_bounded(self).await
    }
}

/// Runs `command` within the bounds of this module. `None` on any failure.
async fn run_bounded(command: &QuotaProbeCommand) -> Option<Vec<u8>> {
    let mut cmd = tokio::process::Command::new(&command.program);
    cmd.args(&command.args)
        .env_clear()
        .envs(
            ENV_ALLOWLIST
                .iter()
                .filter_map(|name| std::env::var_os(name).map(|value| (*name, value))),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW: no console flashes up on the owner's desktop.
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let outcome = tokio::time::timeout(QUOTA_PROBE_TIMEOUT, async {
        let mut out = Vec::new();
        (&mut stdout)
            .take(MAX_QUOTA_PROBE_BYTES as u64 + 1)
            .read_to_end(&mut out)
            .await
            .ok()?;
        if out.len() > MAX_QUOTA_PROBE_BYTES {
            return None;
        }
        let status = child.wait().await.ok()?;
        status.success().then_some(out)
    })
    .await;
    match outcome {
        Ok(Some(out)) => Some(out),
        Ok(None) | Err(_) => {
            drop(stdout);
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
            None
        }
    }
}

#[derive(Deserialize)]
struct RawQuota {
    profile_label: Option<serde_json::Value>,
    session_pct_left: Option<serde_json::Value>,
    session_resets_at: Option<serde_json::Value>,
    weekly_pct_left: Option<serde_json::Value>,
    weekly_resets_at: Option<serde_json::Value>,
}

/// The entries of `output`, cleaned: a label must be a valid profile label, a percentage a finite
/// number in `0..=100`, a reset an RFC 3339 time within a day back and 31 days ahead. An entry
/// with nothing valid but its label is dropped; output that is not a JSON array gives nothing.
pub(crate) fn parse_quotas(output: &[u8], now: DateTime<Utc>) -> Vec<ExternalQuota> {
    let Ok(raw) = serde_json::from_slice::<Vec<RawQuota>>(output) else {
        return Vec::new();
    };
    let pct = |value: Option<serde_json::Value>| {
        value
            .and_then(|v| v.as_f64())
            .filter(|p| p.is_finite() && (0.0..=100.0).contains(p))
    };
    let at = |value: Option<serde_json::Value>| {
        value
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .filter(|text| text.len() <= 40)
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .map(|time| time.with_timezone(&Utc))
            .filter(|time| {
                *time >= now - chrono::Duration::days(1) && *time <= now + chrono::Duration::days(31)
            })
    };
    raw.into_iter()
        .take(MAX_QUOTA_ENTRIES)
        .filter_map(|entry| {
            let label = entry.profile_label.as_ref()?.as_str()?;
            let label = core_store::sanitize_profile_label(label);
            if label == core_store::UNKNOWN_USAGE_LABEL {
                return None;
            }
            let quota = ExternalQuota {
                profile_label: label,
                session_pct_left: pct(entry.session_pct_left),
                session_resets_at: at(entry.session_resets_at),
                weekly_pct_left: pct(entry.weekly_pct_left),
                weekly_resets_at: at(entry.weekly_resets_at),
            };
            let any = quota.session_pct_left.is_some()
                || quota.session_resets_at.is_some()
                || quota.weekly_pct_left.is_some()
                || quota.weekly_resets_at.is_some();
            any.then_some(quota)
        })
        .collect()
}

/// The configured probe, with its single-flight RAM cache.
pub struct QuotaProbe {
    source: Arc<dyn QuotaSource>,
    cache: tokio::sync::Mutex<Option<(Instant, Vec<ExternalQuota>)>>,
}

impl QuotaProbe {
    #[must_use]
    pub fn new(command: QuotaProbeCommand) -> Self {
        Self::with_source(Arc::new(command))
    }

    pub(crate) fn with_source(source: Arc<dyn QuotaSource>) -> Self {
        Self {
            source,
            cache: tokio::sync::Mutex::new(None),
        }
    }

    /// The entries for the labels in `known` (the configured cloud profiles). Runs the command
    /// at most once per [`QUOTA_PROBE_CACHE`], even when asked concurrently; a failure is cached
    /// too, as nothing.
    pub async fn quotas(&self, known: &[String]) -> Vec<ExternalQuota> {
        let mut cache = self.cache.lock().await;
        let fresh = cache
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() < QUOTA_PROBE_CACHE);
        if !fresh {
            // Stamp the cache timestamp BEFORE awaiting `fetch()` so a caller that aborts the
            // HTTP request mid-probe cannot bypass the 60s cache to repeatedly spawn the command.
            let prev = cache.as_ref().map(|(_, q)| q.clone()).unwrap_or_default();
            *cache = Some((Instant::now(), prev));
            let parsed = match self.source.fetch().await {
                Some(output) => parse_quotas(&output, Utc::now()),
                None => Vec::new(),
            };
            *cache = Some((Instant::now(), parsed));
        }
        cache
            .as_ref()
            .map(|(_, quotas)| {
                quotas
                    .iter()
                    .filter(|quota| known.contains(&quota.profile_label))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct Counting(AtomicUsize, Option<&'static str>);

    #[async_trait]
    impl QuotaSource for Counting {
        async fn fetch(&self) -> Option<Vec<u8>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            self.1.map(|text| text.as_bytes().to_vec())
        }
    }

    #[test]
    fn the_command_must_be_an_absolute_program_without_a_shell_line() {
        let ok = if cfg!(windows) {
            vec!["C:\\Tools\\quota.exe".to_owned(), "--json".to_owned()]
        } else {
            vec!["/usr/local/bin/quota".to_owned(), "--json".to_owned()]
        };
        assert!(QuotaProbeCommand::new(&ok).is_ok());
        for bad in [
            vec![],
            vec!["quota".to_owned()],
            vec!["./quota".to_owned()],
            vec!["/usr/../bin/quota".to_owned()],
            vec!["C:\\Tools\\..\\quota.exe".to_owned()],
            vec![ok[0].clone(), "a\nb".to_owned()],
            vec![ok[0].clone(); MAX_QUOTA_PROBE_ARGS + 1],
        ] {
            assert!(QuotaProbeCommand::new(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_clean_numbers_times_and_labels_survive() {
        let now = DateTime::parse_from_rfc3339("2026-12-07T12:00:00Z")
            .expect("now")
            .with_timezone(&Utc);
        let output = serde_json::json!([
            { "profile_label": "work", "session_pct_left": 62.5, "session_resets_at": "2026-12-07T17:00:00Z",
              "weekly_pct_left": 80, "weekly_resets_at": "2026-12-10T00:00:00Z", "token": "sk-secret" },
            { "profile_label": "C:\\Users\\me\\.claude", "session_pct_left": 10 },
            { "profile_label": "home", "session_pct_left": 140, "weekly_pct_left": -3,
              "weekly_resets_at": "2099-01-01T00:00:00Z" },
            { "profile_label": "spare", "session_pct_left": "50" },
            { "profile_label": 7, "session_pct_left": 50 },
            "not an object"
        ])
        .to_string();
        assert!(parse_quotas(output.as_bytes(), now).is_empty(), "one bad entry fails the array");

        let output = serde_json::json!([
            { "profile_label": "work", "session_pct_left": 62.5, "session_resets_at": "2026-12-07T17:00:00Z",
              "weekly_pct_left": 80, "weekly_resets_at": "2026-12-10T00:00:00Z", "token": "sk-secret" },
            { "profile_label": "C:\\Users\\me\\.claude", "session_pct_left": 10 },
            { "profile_label": "home", "session_pct_left": 140, "weekly_pct_left": -3,
              "weekly_resets_at": "2099-01-01T00:00:00Z" },
            { "profile_label": "spare", "session_pct_left": "50" },
            { "profile_label": 7, "session_pct_left": 50 }
        ])
        .to_string();
        let parsed = parse_quotas(output.as_bytes(), now);
        assert_eq!(parsed.len(), 1, "{parsed:?}");
        assert_eq!(parsed[0].profile_label, "work");
        assert_eq!(parsed[0].session_pct_left, Some(62.5));
        assert_eq!(parsed[0].weekly_pct_left, Some(80.0));
        assert!(parsed[0].weekly_resets_at.is_some());
        assert!(!serde_json::to_string(&parsed).expect("json").contains("sk-secret"));
        assert!(parse_quotas(b"{\"work\": 1}", now).is_empty());
        assert!(parse_quotas(b"not json", now).is_empty());
    }

    #[tokio::test]
    async fn the_probe_runs_once_per_minute_and_shows_configured_labels_only() {
        let source = Arc::new(Counting(
            AtomicUsize::new(0),
            Some(r#"[{"profile_label":"work","session_pct_left":40},{"profile_label":"stranger","session_pct_left":1}]"#),
        ));
        let probe = Arc::new(QuotaProbe::with_source(Arc::clone(&source) as _));
        let known = vec!["work".to_owned(), "home".to_owned()];
        let runs: Vec<_> = (0..8)
            .map(|_| {
                let probe = Arc::clone(&probe);
                let known = known.clone();
                tokio::spawn(async move { probe.quotas(&known).await })
            })
            .collect();
        for run in runs {
            let quotas = run.await.expect("join");
            assert_eq!(quotas.len(), 1);
            assert_eq!(quotas[0].profile_label, "work");
        }
        assert_eq!(source.0.load(Ordering::SeqCst), 1, "single flight, then cached");

        // A failure is cached as nothing, too.
        let failing = Arc::new(Counting(AtomicUsize::new(0), None));
        let probe = QuotaProbe::with_source(Arc::clone(&failing) as _);
        assert!(probe.quotas(&known).await.is_empty());
        assert!(probe.quotas(&known).await.is_empty());
        assert_eq!(failing.0.load(Ordering::SeqCst), 1);
    }

    fn shell(script: &str) -> QuotaProbeCommand {
        if cfg!(windows) {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
            QuotaProbeCommand::new(&[
                format!("{root}\\System32\\cmd.exe"),
                "/D".to_owned(),
                "/C".to_owned(),
                script.to_owned(),
            ])
            .expect("cmd")
        } else {
            QuotaProbeCommand::new(&["/bin/sh".to_owned(), "-c".to_owned(), script.to_owned()])
                .expect("sh")
        }
    }

    /// The real runner: output is read, an over-long or failing or slow command gives nothing,
    /// and the slow one is stopped at the deadline.
    #[tokio::test]
    async fn the_command_runs_bounded_and_fails_closed() {
        // From a file: `cmd.exe` would print the `\"` that Windows argument quoting adds.
        let dir = tempfile::tempdir().expect("dir");
        let json = dir.path().join("quota.json");
        std::fs::write(&json, r#"[{"profile_label":"work","weekly_pct_left":75}]"#).expect("json");
        let print = if cfg!(windows) {
            format!("type {}", json.display())
        } else {
            format!("cat '{}'", json.display())
        };
        let out = shell(&print).fetch().await.expect("output");
        let parsed = parse_quotas(&out, Utc::now());
        assert_eq!(parsed.len(), 1, "{}", String::from_utf8_lossy(&out));
        assert_eq!(parsed[0].weekly_pct_left, Some(75.0));

        assert_eq!(shell("exit 3").fetch().await, None, "a failing exit status");

        let flood = if cfg!(windows) {
            "for /L %i in (1,1,3000) do @echo 0123456789"
        } else {
            "i=0; while [ $i -lt 3000 ]; do echo 0123456789; i=$((i+1)); done"
        };
        assert_eq!(shell(flood).fetch().await, None, "more than 16 KiB");

        let slow = if cfg!(windows) {
            "ping -n 8 127.0.0.1 >NUL & echo []"
        } else {
            "sleep 8; echo []"
        };
        let started = Instant::now();
        assert_eq!(shell(slow).fetch().await, None, "past the deadline");
        assert!(
            started.elapsed() < QUOTA_PROBE_TIMEOUT + Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    /// The environment is cleared down to the allowlist: a variable this test process has
    /// (`cargo test` sets `CARGO_MANIFEST_DIR`) but the allowlist lacks never reaches the command,
    /// just as the daemon's own token and key variables never do.
    #[tokio::test]
    async fn the_command_sees_only_the_allowlisted_environment() {
        let Ok(dir) = std::env::var("CARGO_MANIFEST_DIR") else {
            return;
        };
        let script = if cfg!(windows) { "set" } else { "env" };
        let out = shell(script).fetch().await.expect("environment");
        let out = String::from_utf8_lossy(&out);
        assert!(!out.contains("CARGO_MANIFEST_DIR"), "{out}");
        // `sh` itself exports the working directory as `PWD`; nothing else may name it.
        let named = out
            .lines()
            .any(|line| !line.starts_with("PWD=") && line.contains(&dir));
        assert!(!named, "{out}");
    }

    /// Review Blocker 2: cancelling a `quotas()` future mid-probe must still stamp the 60s cache
    /// so a paired device cannot rapidly abort `GET /api/v1/usage` to DoS-spawn `quota_probe_cmd`.
    #[tokio::test]
    async fn cancelling_a_probe_mid_flight_still_arms_the_cache_window() {
        struct SlowSource(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl QuotaSource for SlowSource {
            async fn fetch(&self) -> Option<Vec<u8>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(5)).await;
                Some(br#"[{"profile_label":"work","session_pct_left":50}]"#.to_vec())
            }
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let probe = QuotaProbe::with_source(Arc::new(SlowSource(Arc::clone(&calls))));
        let known = vec!["work".to_owned()];
        let _ = tokio::time::timeout(Duration::from_millis(20), probe.quotas(&known)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let second = probe.quotas(&known).await;
        assert!(second.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
