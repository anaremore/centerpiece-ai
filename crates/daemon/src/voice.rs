//! The managed local voice sidecar process (Issue #35a, ADR-024).
//!
//! [`VoiceSidecarSupervisor`] runs `<daemon> voice-serve --voice-dir <dir> --bind 127.0.0.1:0
//! --stop-on-stdin-close` as a child:
//!
//! - with a cleared environment plus a short OS allowlist ([`INHERITED_ENV`]), so no token, key or
//!   `<PREFIX>_*` setting of the daemon reaches it;
//! - on Windows in a Job Object that kills it when the daemon goes away, without a console window
//!   (`CREATE_NO_WINDOW`); on Unix as the leader of its own process group, killed on drop;
//! - holding its standard input, so that it also stops by itself when the daemon dies;
//! - ready once it prints `READY http://127.0.0.1:<port>` (a loopback URL, checked) within
//!   [`READY_TIMEOUT`];
//! - stopped by closing standard input, then killed if it is not gone after [`GRACEFUL_STOP`]. A
//!   stop also cancels a start or restart in progress: the half-started child is killed at once;
//! - after a crash, its URL is dropped at once, then it is restarted at most three times, after
//!   1 s, 5 s and 15 s, then given up.
//!
//! One task per run ("session") owns the child; the supervisor only signals it and waits for it.

use std::{
    ffi::OsString,
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use async_trait::async_trait;
use core_api::{ManagedVoiceControl, VoiceReadyCallback};
use process_wrap::tokio::{ChildWrapper, CommandWrap};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::ChildStdin,
    sync::{oneshot, watch},
    task::JoinHandle,
};
use tracing::{info, warn};

/// How long the sidecar may take to load its models and print `READY`.
pub const READY_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a stop waits for the sidecar to exit after its standard input closes.
pub const GRACEFUL_STOP: Duration = Duration::from_millis(1500);
/// Delays before the restarts after a crash; one restart per entry.
pub const RESTART_BACKOFF: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(15),
];
const MAX_READY_LINE: usize = 256;

/// The only environment variables the sidecar gets from the daemon: what the OS and its runtime
/// libraries need to start and find a temporary folder. Never the daemon's own settings.
#[cfg(windows)]
pub const INHERITED_ENV: &[&str] = &[
    "SystemRoot",
    "SystemDrive",
    "windir",
    "PATH",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "ProgramData",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
];
/// The only environment variables the sidecar gets from the daemon: what the OS and its runtime
/// libraries need to start and find a temporary folder. Never the daemon's own settings.
#[cfg(not(windows))]
pub const INHERITED_ENV: &[&str] = &["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"];

/// The program and arguments of the sidecar. The daemon's own executable in production.
#[derive(Debug, Clone)]
pub struct SidecarCommand {
    pub program: PathBuf,
    pub args: Vec<OsString>,
}

impl SidecarCommand {
    /// `<this executable> voice-serve --voice-dir <voice_dir> --bind 127.0.0.1:0 --stop-on-stdin-close`.
    pub fn voice_serve(voice_dir: &std::path::Path) -> std::io::Result<Self> {
        Ok(Self {
            program: std::env::current_exe()?,
            args: vec![
                "voice-serve".into(),
                "--voice-dir".into(),
                voice_dir.as_os_str().to_owned(),
                "--bind".into(),
                "127.0.0.1:0".into(),
                "--stop-on-stdin-close".into(),
            ],
        })
    }
}

/// One running sidecar.
struct Spawned {
    child: Box<dyn ChildWrapper>,
    stdin: Option<ChildStdin>,
    url: String,
}

/// The wrapped command: a cleared environment, no console window and a kill-on-close Job Object on
/// Windows, its own process group on Unix, killed on drop everywhere.
fn wrapped(command: &SidecarCommand) -> CommandWrap {
    let mut cmd = tokio::process::Command::new(&command.program);
    cmd.args(&command.args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for name in INHERITED_ENV {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    let mut wrap = CommandWrap::from(cmd);
    #[cfg(windows)]
    {
        use process_wrap::tokio::{CreationFlags, JobObject, KillOnDrop};
        // `JobObject` adds its `CREATE_SUSPENDED` to these flags, in either order.
        wrap.wrap(CreationFlags(
            windows::Win32::System::Threading::CREATE_NO_WINDOW.0,
        ));
        wrap.wrap(JobObject);
        wrap.wrap(KillOnDrop);
    }
    #[cfg(unix)]
    {
        use process_wrap::tokio::{KillOnDrop, ProcessGroup};
        wrap.wrap(ProcessGroup::leader());
        wrap.wrap(KillOnDrop);
    }
    wrap
}

/// `READY http://127.0.0.1:<port>` → the base URL, if it is plain `http` on a loopback address
/// with a port and nothing else.
pub fn parse_ready_line(line: &str) -> Option<String> {
    let url = line.trim().strip_prefix(core_voice::READY_PREFIX)?.trim();
    let parsed = url::Url::parse(url).ok()?;
    let loopback = match parsed.host()? {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(_) => false,
    };
    (parsed.scheme() == "http"
        && loopback
        && parsed.port().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && matches!(parsed.path(), "" | "/")
        && parsed.query().is_none()
        && parsed.fragment().is_none())
    .then(|| url.trim_end_matches('/').to_owned())
}

/// Resolves once a stop is asked for, or the supervisor is gone.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

enum SpawnError {
    /// A stop was asked for; the half-started child is killed and gone.
    Stopped,
    Failed(String),
}

/// Starts the child and waits for its `READY` line, or for a stop, which kills it at once.
async fn spawn_once(
    plan: &Plan,
    stop: &mut watch::Receiver<bool>,
    on_pid: impl FnOnce(Option<u32>),
) -> Result<Spawned, SpawnError> {
    let mut child = wrapped(&plan.command)
        .spawn()
        .map_err(|err| SpawnError::Failed(format!("cannot start the voice sidecar: {err}")))?;
    on_pid(child.id());
    let stdin = child.stdin().take();
    let Some(stdout) = child.stdout().take() else {
        let _ = Box::into_pin(child.kill()).await;
        return Err(SpawnError::Failed(
            "the voice sidecar has no standard output".to_owned(),
        ));
    };
    let mut lines = BufReader::new(stdout).lines();
    let ready = tokio::select! {
        ready = tokio::time::timeout(plan.ready_timeout, async {
            while let Ok(Some(line)) = lines.next_line().await {
                if line.len() <= MAX_READY_LINE {
                    if let Some(url) = parse_ready_line(&line) {
                        return Some(url);
                    }
                }
            }
            None
        }) => ready,
        () = stopped(stop) => {
            let _ = Box::into_pin(child.kill()).await;
            return Err(SpawnError::Stopped);
        }
    };
    match ready {
        Ok(Some(url)) => {
            // Keep reading so that the pipe never fills; nothing is printed after `READY`.
            tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
            Ok(Spawned { child, stdin, url })
        }
        Ok(None) => {
            let status = child.wait().await.ok();
            Err(SpawnError::Failed(format!(
                "the voice sidecar exited before it was ready ({status:?})"
            )))
        }
        Err(_) => {
            let _ = Box::into_pin(child.kill()).await;
            Err(SpawnError::Failed(
                "the voice sidecar was not ready in time".to_owned(),
            ))
        }
    }
}

/// Closes standard input, waits up to `grace`, then kills.
async fn stop_child(mut spawned: Spawned, grace: Duration) {
    drop(spawned.stdin.take());
    let exited = tokio::time::timeout(grace, spawned.child.wait()).await;
    if exited.is_err() {
        warn!("the voice sidecar did not stop in time; killing it");
        let _ = Box::into_pin(spawned.child.kill()).await;
    }
}

/// How a session (re)starts and stops the child.
struct Plan {
    command: SidecarCommand,
    ready_timeout: Duration,
    grace: Duration,
    backoff: Vec<Duration>,
}

/// The current run of the sidecar, from its start until it is stopped or given up.
struct Session {
    id: u64,
    /// While the child is ready; `None` while it starts or restarts.
    url: Option<String>,
    #[cfg_attr(not(test), allow(dead_code))]
    pid: Option<u32>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct Shared {
    next_id: u64,
    session: Option<Session>,
}

type SharedState = Arc<StdMutex<Shared>>;

fn lock(shared: &SharedState) -> std::sync::MutexGuard<'_, Shared> {
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Runs `update` on the session `id` if it is still the current one.
fn with_session(shared: &SharedState, id: u64, update: impl FnOnce(&mut Session)) -> bool {
    let mut shared = lock(shared);
    match shared.session.as_mut().filter(|session| session.id == id) {
        Some(session) => {
            update(session);
            true
        }
        None => false,
    }
}

/// Removes the session `id` if it is still the current one.
fn end_session(shared: &SharedState, id: u64) -> bool {
    let mut shared = lock(shared);
    if shared
        .session
        .as_ref()
        .is_some_and(|session| session.id == id)
    {
        shared.session = None;
        true
    } else {
        false
    }
}

/// Owns the child for one session: starts it, restarts it after a crash, stops it when asked.
async fn run_session(
    plan: Arc<Plan>,
    shared: SharedState,
    id: u64,
    mut stop: watch::Receiver<bool>,
    first: oneshot::Sender<Result<String, String>>,
    on_ready: VoiceReadyCallback,
) {
    let mut first = Some(first);
    let mut restarts = 0_usize;
    loop {
        let set_pid = |pid| {
            with_session(&shared, id, |session| session.pid = pid);
        };
        match spawn_once(&plan, &mut stop, set_pid).await {
            Ok(mut spawned) => {
                let url = spawned.url.clone();
                if !with_session(&shared, id, |session| session.url = Some(url.clone())) {
                    stop_child(spawned, plan.grace).await;
                    return;
                }
                if restarts > 0 {
                    info!(restart = restarts, "the voice sidecar is running again");
                }
                on_ready(Some(url.clone()));
                if let Some(first) = first.take() {
                    let _ = first.send(Ok(url));
                }
                tokio::select! {
                    status = spawned.child.wait() => {
                        warn!(?status, "the voice sidecar exited");
                        // Nothing listens on its port any more: drop it before any backoff.
                        if with_session(&shared, id, |session| {
                            session.url = None;
                            session.pid = None;
                        }) {
                            on_ready(None);
                        }
                    }
                    () = stopped(&mut stop) => {
                        stop_child(spawned, plan.grace).await;
                        end_session(&shared, id);
                        return;
                    }
                }
            }
            Err(SpawnError::Stopped) => {
                end_session(&shared, id);
                if let Some(first) = first.take() {
                    let _ = first.send(Err("the voice sidecar was stopped".to_owned()));
                }
                return;
            }
            Err(SpawnError::Failed(err)) => {
                if let Some(first) = first.take() {
                    // The first start is not retried: the caller sees why.
                    end_session(&shared, id);
                    let _ = first.send(Err(err));
                    return;
                }
                warn!(%err, "restarting the voice sidecar failed");
            }
        }
        let Some(delay) = plan.backoff.get(restarts).copied() else {
            warn!("the voice sidecar keeps crashing; giving up until it is started again");
            end_session(&shared, id);
            return;
        };
        restarts += 1;
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = stopped(&mut stop) => {
                end_session(&shared, id);
                return;
            }
        }
    }
}

/// Starts, supervises and stops the voice sidecar.
pub struct VoiceSidecarSupervisor {
    plan: Arc<Plan>,
    shared: SharedState,
}

impl VoiceSidecarSupervisor {
    #[must_use]
    pub fn new(command: SidecarCommand) -> Self {
        Self {
            plan: Arc::new(Plan {
                command,
                ready_timeout: READY_TIMEOUT,
                grace: GRACEFUL_STOP,
                backoff: RESTART_BACKOFF.to_vec(),
            }),
            shared: SharedState::default(),
        }
    }

    /// Other timings, for tests.
    #[cfg(test)]
    #[must_use]
    pub fn with_timings(self, ready: Duration, grace: Duration, backoff: Vec<Duration>) -> Self {
        Self {
            plan: Arc::new(Plan {
                command: self.plan.command.clone(),
                ready_timeout: ready,
                grace,
                backoff,
            }),
            shared: self.shared,
        }
    }

    #[cfg(test)]
    fn running_pid(&self) -> Option<u32> {
        lock(&self.shared)
            .session
            .as_ref()
            .and_then(|session| session.pid)
    }

    #[cfg(test)]
    fn has_session(&self) -> bool {
        lock(&self.shared).session.is_some()
    }
}

#[async_trait]
impl ManagedVoiceControl for VoiceSidecarSupervisor {
    async fn start(&self, on_ready: VoiceReadyCallback) -> Result<String, String> {
        let (first_tx, first_rx) = oneshot::channel();
        {
            let mut shared = lock(&self.shared);
            if let Some(session) = &shared.session {
                return session
                    .url
                    .clone()
                    .ok_or_else(|| "the voice sidecar is already starting".to_owned());
            }
            shared.next_id += 1;
            let id = shared.next_id;
            let (stop_tx, stop_rx) = watch::channel(false);
            let task = tokio::spawn(run_session(
                Arc::clone(&self.plan),
                Arc::clone(&self.shared),
                id,
                stop_rx,
                first_tx,
                on_ready,
            ));
            shared.session = Some(Session {
                id,
                url: None,
                pid: None,
                stop: stop_tx,
                task: Some(task),
            });
        }
        let url = first_rx
            .await
            .unwrap_or_else(|_| Err("the voice sidecar was stopped".to_owned()))?;
        info!(endpoint = %url, "the managed local voice is running");
        Ok(url)
    }

    /// Never waits for a start in progress: it cancels it.
    async fn stop(&self) {
        let session = lock(&self.shared).session.take();
        if let Some(mut session) = session {
            let _ = session.stop.send(true);
            if let Some(task) = session.task.take() {
                let _ = task.await;
            }
            info!("the managed local voice is stopped");
        }
    }

    fn running_url(&self) -> Option<String> {
        lock(&self.shared)
            .session
            .as_ref()
            .and_then(|session| session.url.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// Issue #87b: dropping the wrapped sidecar without an explicit kill, which is all that happens
    /// when the daemon crashes, must still kill what it started. `cmd /c ping` makes `ping` a
    /// grandchild that holds our end of stdout open until it is gone. process-wrap 9.1.1 never set
    /// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so `ping` outlived the dropped job for its full minute.
    #[cfg(windows)]
    #[tokio::test]
    async fn dropping_the_wrapped_sidecar_kills_its_grandchildren() {
        use tokio::io::AsyncReadExt;

        let command = SidecarCommand {
            program: "cmd".into(),
            args: vec![
                "/d".into(),
                "/c".into(),
                "ping -n 60 127.0.0.1".into(),
            ],
        };
        let mut child = wrapped(&command).spawn().expect("spawn");
        let mut stdout = child.stdout().take().expect("stdout");
        // `ping` has started inside the job once it prints.
        let mut first = [0u8; 64];
        let read = tokio::time::timeout(Duration::from_secs(10), stdout.read(&mut first))
            .await
            .expect("ping did not start")
            .expect("read");
        assert!(read > 0);

        drop(child);
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stdout.read_to_end(&mut rest))
            .await
            .expect("the grandchild outlived the dropped job")
            .expect("read");
    }

    /// A stand-in sidecar: prints `READY <url>`, then waits for its standard input to close
    /// (`exit_after_ready`: exits at once, like a crash).
    fn mock(url: &str, exit_after_ready: bool) -> SidecarCommand {
        if cfg!(windows) {
            let wait = if exit_after_ready {
                "exit 3"
            } else {
                "$null = [Console]::In.ReadToEnd()"
            };
            SidecarCommand {
                program: "powershell".into(),
                args: vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    format!(
                        "[Console]::Out.WriteLine('READY {url}'); [Console]::Out.Flush(); {wait}"
                    )
                    .into(),
                ],
            }
        } else {
            let wait = if exit_after_ready {
                "exit 3"
            } else {
                "cat >/dev/null"
            };
            SidecarCommand {
                program: "sh".into(),
                args: vec!["-c".into(), format!("echo 'READY {url}'; {wait}").into()],
            }
        }
    }

    /// A stand-in that ignores its standard input closing, like a hung sidecar.
    fn stubborn(url: &str) -> SidecarCommand {
        if cfg!(windows) {
            SidecarCommand {
                program: "powershell".into(),
                args: vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    format!("[Console]::Out.WriteLine('READY {url}'); [Console]::Out.Flush(); Start-Sleep -Seconds 120").into(),
                ],
            }
        } else {
            SidecarCommand {
                program: "sh".into(),
                args: vec![
                    "-c".into(),
                    format!("echo 'READY {url}'; exec sleep 120").into(),
                ],
            }
        }
    }

    fn alive(pid: u32) -> bool {
        if cfg!(windows) {
            let out = std::process::Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
                .output()
                .expect("tasklist");
            String::from_utf8_lossy(&out.stdout).contains(&format!("\"{pid}\""))
        } else {
            std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .status()
                .is_ok_and(|status| status.success())
        }
    }

    async fn gone(pid: u32) -> bool {
        for _ in 0..100 {
            if !alive(pid) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    fn counting() -> (VoiceReadyCallback, Arc<StdMutex<Vec<Option<String>>>>) {
        let seen = Arc::new(StdMutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        (Arc::new(move |url| log.lock().unwrap().push(url)), seen)
    }

    #[test]
    fn only_a_loopback_ready_line_counts() {
        assert_eq!(
            parse_ready_line("READY http://127.0.0.1:41234\n").as_deref(),
            Some("http://127.0.0.1:41234")
        );
        assert_eq!(
            parse_ready_line("READY http://[::1]:8000").as_deref(),
            Some("http://[::1]:8000")
        );
        for bad in [
            "READY http://192.168.1.4:8000",
            "READY http://0.0.0.0:8000",
            "READY https://127.0.0.1:8000",
            "READY http://localhost:8000",
            "READY http://127.0.0.1",
            "READY http://127.0.0.1:8000/v1",
            "READY http://user@127.0.0.1:8000",
            "READY http://evil.example:80",
            "ready http://127.0.0.1:8000",
            "http://127.0.0.1:8000",
        ] {
            assert_eq!(parse_ready_line(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn the_sidecar_reports_ready_and_stops_when_its_stdin_closes() {
        let supervisor = VoiceSidecarSupervisor::new(mock("http://127.0.0.1:45678", false))
            .with_timings(Duration::from_secs(30), Duration::from_secs(10), vec![]);
        let (on_ready, seen) = counting();
        let url = supervisor
            .start(Arc::clone(&on_ready))
            .await
            .expect("ready");
        assert_eq!(url, "http://127.0.0.1:45678");
        assert_eq!(
            supervisor.running_url().as_deref(),
            Some("http://127.0.0.1:45678")
        );
        // A second start reuses the running one.
        assert_eq!(supervisor.start(on_ready).await.unwrap(), url);
        // The grace is 10 s: a stop well within it proves the child exited on its own when its
        // standard input closed, without being killed.
        let started = std::time::Instant::now();
        supervisor.stop().await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(supervisor.running_url().is_none());
        assert_eq!(seen.lock().unwrap().clone(), vec![Some(url)]);
    }

    #[tokio::test]
    async fn a_non_loopback_ready_line_or_no_ready_line_is_refused() {
        let supervisor = VoiceSidecarSupervisor::new(mock("http://10.0.0.3:8000", false))
            .with_timings(Duration::from_secs(3), Duration::from_millis(200), vec![]);
        let (on_ready, seen) = counting();
        assert!(supervisor.start(on_ready).await.is_err());
        assert!(supervisor.running_url().is_none());
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_sidecar_that_ignores_its_stdin_is_killed_after_the_grace() {
        let supervisor = VoiceSidecarSupervisor::new(stubborn("http://127.0.0.1:45680"))
            .with_timings(Duration::from_secs(30), Duration::from_millis(300), vec![]);
        let (on_ready, _) = counting();
        supervisor.start(on_ready).await.expect("ready");
        let pid = supervisor.running_pid().expect("pid");
        assert!(alive(pid));
        let started = std::time::Instant::now();
        supervisor.stop().await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert!(gone(pid).await, "the sidecar {pid} still runs after stop");
    }

    /// The daemon exiting without a clean stop (a crash, or its runtime torn down) takes the
    /// sidecar with it: the Job Object / process group is killed when the child handle drops.
    #[test]
    fn the_sidecar_dies_with_the_daemon() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let supervisor = VoiceSidecarSupervisor::new(stubborn("http://127.0.0.1:45681"))
            .with_timings(Duration::from_secs(30), Duration::from_secs(30), vec![]);
        let (on_ready, _) = counting();
        runtime.block_on(supervisor.start(on_ready)).expect("ready");
        let pid = supervisor.running_pid().expect("pid");
        assert!(alive(pid));
        // No `stop()`: the monitor task, and with it the child, is dropped with the runtime, the
        // way `run()` tears the daemon down.
        runtime.shutdown_timeout(Duration::from_secs(1));
        let check = tokio::runtime::Runtime::new().unwrap();
        assert!(
            check.block_on(gone(pid)),
            "the sidecar {pid} outlived the daemon"
        );
    }

    /// `CREATE_NO_WINDOW`: the child has no console window of its own, even when the daemon has
    /// one (it would inherit it) or has none (Windows would open a new one).
    #[cfg(windows)]
    #[tokio::test]
    async fn the_sidecar_has_no_console_window() {
        let script = "Add-Type -Namespace W -Name C -MemberDefinition '[DllImport(\"kernel32.dll\")] public static extern System.IntPtr GetConsoleWindow();';                       $port = if ([W.C]::GetConsoleWindow() -eq [System.IntPtr]::Zero) { 45682 } else { 45683 };                       [Console]::Out.WriteLine(\"READY http://127.0.0.1:$port\"); [Console]::Out.Flush();                       $null = [Console]::In.ReadToEnd()";
        let supervisor = VoiceSidecarSupervisor::new(SidecarCommand {
            program: "powershell".into(),
            args: vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                script.into(),
            ],
        })
        .with_timings(Duration::from_secs(60), Duration::from_secs(5), vec![]);
        let (on_ready, _) = counting();
        let url = supervisor.start(on_ready).await.expect("ready");
        supervisor.stop().await;
        assert_eq!(
            url, "http://127.0.0.1:45682",
            "the sidecar has a console window"
        );
    }

    #[tokio::test]
    async fn a_crashing_sidecar_is_restarted_with_backoff_then_given_up() {
        let supervisor = VoiceSidecarSupervisor::new(mock("http://127.0.0.1:45679", true))
            .with_timings(
                Duration::from_secs(30),
                Duration::from_millis(200),
                vec![Duration::from_millis(10); 3],
            );
        let readies = Arc::new(AtomicUsize::new(0));
        let gave_up = Arc::new(AtomicUsize::new(0));
        let (r, g) = (Arc::clone(&readies), Arc::clone(&gave_up));
        let on_ready: VoiceReadyCallback = Arc::new(move |url| {
            if url.is_some() {
                r.fetch_add(1, Ordering::SeqCst);
            } else {
                g.fetch_add(1, Ordering::SeqCst);
            }
        });
        supervisor.start(on_ready).await.expect("first start");
        for _ in 0..600 {
            if !supervisor.has_session() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // The first start and exactly three restarts, each crash reported, then it gives up.
        assert!(!supervisor.has_session(), "never gave up");
        assert_eq!(readies.load(Ordering::SeqCst), 4);
        assert_eq!(gave_up.load(Ordering::SeqCst), 4);
        assert!(supervisor.running_url().is_none());
    }

    /// A crash drops the dead URL at once, long before the restart: nothing may be sent to a port
    /// that another program could now own.
    #[tokio::test]
    async fn a_crash_drops_the_url_before_the_backoff() {
        let supervisor = VoiceSidecarSupervisor::new(mock("http://127.0.0.1:45684", true))
            .with_timings(
                Duration::from_secs(30),
                Duration::from_millis(200),
                vec![Duration::from_secs(20)],
            );
        let (on_ready, seen) = counting();
        let url = supervisor.start(on_ready).await.expect("ready");
        let crashed = std::time::Instant::now();
        loop {
            if seen.lock().unwrap().len() == 2 {
                break;
            }
            assert!(
                crashed.elapsed() < Duration::from_secs(10),
                "the crash was not reported before the restart"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(seen.lock().unwrap().clone(), vec![Some(url), None]);
        assert!(supervisor.running_url().is_none());
        assert!(supervisor.has_session(), "still waiting to restart");
        // A stop during the backoff ends it at once.
        let stopping = std::time::Instant::now();
        supervisor.stop().await;
        assert!(stopping.elapsed() < Duration::from_secs(1));
        assert!(!supervisor.has_session());
    }

    /// A stop never waits for a slow start: the half-started child is killed at once, and the
    /// start returns an error, both well within 2 s.
    #[tokio::test]
    async fn a_stop_cancels_a_start_in_progress() {
        let silent = if cfg!(windows) {
            SidecarCommand {
                program: "powershell".into(),
                args: vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    "Start-Sleep -Seconds 120".into(),
                ],
            }
        } else {
            SidecarCommand {
                program: "sh".into(),
                args: vec!["-c".into(), "exec sleep 120".into()],
            }
        };
        let supervisor = Arc::new(VoiceSidecarSupervisor::new(silent).with_timings(
            Duration::from_secs(100),
            Duration::from_secs(10),
            vec![Duration::from_millis(10); 3],
        ));
        let (on_ready, seen) = counting();
        let starting = {
            let supervisor = Arc::clone(&supervisor);
            tokio::spawn(async move { supervisor.start(on_ready).await })
        };
        let pid = loop {
            if let Some(pid) = supervisor.running_pid() {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        let stopping = std::time::Instant::now();
        supervisor.stop().await;
        let started = tokio::time::timeout(Duration::from_secs(2), starting)
            .await
            .expect("the start did not end")
            .unwrap();
        assert!(
            stopping.elapsed() < Duration::from_secs(2),
            "{:?}",
            stopping.elapsed()
        );
        assert!(started.is_err());
        assert!(!alive(pid), "the half-started sidecar {pid} still runs");
        assert!(seen.lock().unwrap().is_empty());
        assert!(!supervisor.has_session());
    }

    /// The sidecar gets only the OS allowlist: none of the daemon's tokens, keys or settings.
    #[tokio::test]
    async fn the_sidecar_gets_none_of_the_daemons_secrets() {
        let token = core_types::env_var_name("BOOTSTRAP_TOKEN");
        let key = core_types::env_var_name("CLOUD_API_KEY");
        let prefix = core_types::env_var_name("");
        // The tests run in their own process; these names are not used by any other test.
        std::env::set_var(&token, "secret-token");
        std::env::set_var(&key, "secret-key");
        std::env::set_var("API_KEY", "secret-api-key");
        // Port 45690: no secret and `PATH` present (so the check itself works); 45691 otherwise.
        let command = if cfg!(windows) {
            SidecarCommand {
                program: "powershell".into(),
                args: vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    format!(
                        "$leak = @(Get-ChildItem env: | Where-Object {{ $_.Name -like '{prefix}*' -or $_.Name -eq 'API_KEY' }}).Count; \
                         $port = if ($leak -eq 0 -and $env:PATH) {{ 45690 }} else {{ 45691 }}; \
                         [Console]::Out.WriteLine(\"READY http://127.0.0.1:$port\"); [Console]::Out.Flush(); \
                         $null = [Console]::In.ReadToEnd()"
                    )
                    .into(),
                ],
            }
        } else {
            SidecarCommand {
                program: "sh".into(),
                args: vec![
                    "-c".into(),
                    format!(
                        "if env | grep -q -e '^{prefix}' -e '^API_KEY=' || [ -z \"$PATH\" ]; \
                         then p=45691; else p=45690; fi; echo \"READY http://127.0.0.1:$p\"; cat >/dev/null"
                    )
                    .into(),
                ],
            }
        };
        let supervisor = VoiceSidecarSupervisor::new(command).with_timings(
            Duration::from_secs(60),
            Duration::from_secs(5),
            vec![],
        );
        let (on_ready, _) = counting();
        let url = supervisor.start(on_ready).await;
        supervisor.stop().await;
        for name in [&token, &key, "API_KEY"] {
            std::env::remove_var(name);
        }
        assert_eq!(
            url.expect("ready"),
            "http://127.0.0.1:45690",
            "the daemon's environment reached the sidecar"
        );
    }
}
