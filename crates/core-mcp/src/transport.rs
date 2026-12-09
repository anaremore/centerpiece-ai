//! Transport traits, and the client for MCP servers that run as a child process (stdio).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use core_types::{CloudCleared, DomainTag, TaintedContext, ENV_PREFIX};
#[cfg(windows)]
use process_wrap::tokio::{CreationFlags, JobObject};
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::call::{McpToolCall, McpToolOutput};
use crate::error::{McpError, McpResult};
use crate::protocol::{
    call_tool, encode, encode_request, initialize_params, initialized_notification, interpret,
    list_tools, negotiated_version, Incoming, Reply, Rpc, MAX_EXCHANGE_BYTES, MAX_MESSAGE_BYTES,
};
use crate::registry::ToolDescriptor;

const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a server gets to exit by itself after its stdin was closed.
const EXIT_GRACE: Duration = Duration::from_secs(2);
/// How long a killed process gets to be reaped.
const REAP_LIMIT: Duration = Duration::from_secs(5);

/// The only variables a server inherits. Everything else, including the daemon's own secrets,
/// has to be configured for that server explicitly.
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
    "USERPROFILE",
    "USERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
];

/// Additional privacy taint observed by an in-process local transport while producing a tool
/// output (for example, searching past conversations across multiple domains).
///
/// Monotonic only: [`crate::McpHost`] merges `domains` and `force_local_only` on top of the
/// server's configured domain, `TrustTaint::UntrustedExternal`, and the input call's taint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalOutputTaint {
    pub domains: BTreeSet<DomainTag>,
    pub force_local_only: bool,
}

/// A server that keeps data on this device or the home network.
#[async_trait]
pub trait LocalMcpTransport: Send + Sync {
    /// Identifies the server behind this transport. Must be the same after a restart, different
    /// for another server, and must not reveal secrets. Approvals are bound to it.
    fn fingerprint(&self) -> String;
    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>>;
    /// Sends the call at most once. After an error it is unknown whether the server acted on it.
    async fn call_tool(&self, call: &McpToolCall) -> McpResult<McpToolOutput>;

    /// [`Self::call_tool`], with where the call came from: its trust, domains and whether a
    /// person was waiting. The gate calls [`Self::call_tool_tainted_with_output`], which defaults
    /// to this method. An in-process server that stores what it is given overrides it to keep
    /// that provenance (a call proposed by untrusted content and then approved is still untrusted
    /// content); every other server can ignore it.
    async fn call_tool_tainted(
        &self,
        call: &TaintedContext<McpToolCall>,
    ) -> McpResult<McpToolOutput> {
        self.call_tool(call.as_local_ref()).await
    }

    /// Like [`Self::call_tool_tainted`], also returning any extra [`LocalOutputTaint`] observed
    /// while executing the call (for example, matched thread domains and a `force_local_only`
    /// lock). Strictly monotonic: the host still merges `target.domain`, `UntrustedExternal`,
    /// and the input call's taint on top.
    async fn call_tool_tainted_with_output(
        &self,
        call: &TaintedContext<McpToolCall>,
    ) -> McpResult<(McpToolOutput, LocalOutputTaint)> {
        let output = self.call_tool_tainted(call).await?;
        Ok((output, LocalOutputTaint::default()))
    }

    /// Optional pre-queue canonicalization hook for mutating calls (Issue #115b B-R2-2).
    ///
    /// Called by [`crate::McpHost::queue`] before storing `PendingApproval.arguments_json` and
    /// before computing `human_diff`. In-process servers can resolve natural references (such as
    /// `{from, subject}` or `{event_title, date}`) into immutable target UUIDs (`email_id` /
    /// `event_id`) so the queued approval is immune to TOCTOU target swaps or newly arriving
    /// items during the approval window. Returning `Ok(None)` keeps the original call unchanged.
    ///
    /// The returned [`McpToolCall`] must keep the same `server_id` and `tool_name`.
    async fn prepare_for_approval(
        &self,
        _call: &TaintedContext<McpToolCall>,
    ) -> McpResult<Option<McpToolCall>> {
        Ok(None)
    }

    /// Optional custom human-readable approval preview for a mutating call (Issue #115b).
    ///
    /// Receives the full `TaintedContext<McpToolCall>` (including taint domains and trust) so
    /// in-process servers can render structured previews and attach untrusted/cross-domain
    /// warnings. Returning `Ok(None)` falls back to [`McpToolCall::human_diff`]. The host always
    /// passes any returned text through [`crate::reveal_invisible`] and re-verifies it on
    /// [`crate::McpHost::execute_approved`].
    async fn format_human_diff(
        &self,
        _call: &TaintedContext<McpToolCall>,
    ) -> McpResult<Option<String>> {
        Ok(None)
    }
}

/// A server that passes data on to a third party.
///
/// **Compile-time privacy gate:** a call can only be sent as `CloudCleared<McpToolCall>`, which
/// only `TaintedContext::try_into_cloud_payload` can create.
///
/// ```
/// use core_mcp::{McpToolCall, RemoteMcpTransport};
/// use core_types::CloudCleared;
///
/// async fn send(remote: &dyn RemoteMcpTransport, call: CloudCleared<McpToolCall>) {
///     let _ = remote.call_tool(call).await;
/// }
/// ```
///
/// The same code with an uncleared call does not compile:
///
/// ```compile_fail,E0308
/// use core_mcp::{McpToolCall, RemoteMcpTransport};
/// use core_types::TaintedContext;
///
/// async fn send(remote: &dyn RemoteMcpTransport, call: TaintedContext<McpToolCall>) {
///     let _ = remote.call_tool(call).await;
/// }
/// ```
///
/// Neither does it with a bare one:
///
/// ```compile_fail,E0308
/// use core_mcp::{McpToolCall, RemoteMcpTransport};
///
/// async fn send(remote: &dyn RemoteMcpTransport, call: McpToolCall) {
///     let _ = remote.call_tool(call).await;
/// }
/// ```
#[async_trait]
pub trait RemoteMcpTransport: Send + Sync {
    /// Identifies the server behind this transport, like [`LocalMcpTransport::fingerprint`].
    fn fingerprint(&self) -> String;
    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>>;
    /// Sends the call at most once. After an error it is unknown whether the server acted on it.
    async fn call_tool(&self, call: CloudCleared<McpToolCall>) -> McpResult<McpToolOutput>;
}

/// How to start a local MCP server process.
#[derive(Clone)]
pub struct StdioServerConfig {
    /// Absolute path of a real executable. Scripts need their interpreter here.
    pub program: PathBuf,
    /// Passed as they are. No shell is involved.
    pub args: Vec<OsString>,
    /// Extra variables, such as the server's own access token.
    pub env: BTreeMap<String, Zeroizing<String>>,
    /// Defaults to the directory of `program`.
    pub working_dir: Option<PathBuf>,
    /// Limit for starting the process and the MCP handshake.
    pub startup_timeout: Duration,
    /// Limit for each request after that.
    pub call_timeout: Duration,
}

impl StdioServerConfig {
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            working_dir: None,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            call_timeout: DEFAULT_CALL_TIMEOUT,
        }
    }
}

impl fmt::Debug for StdioServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Arguments and values of variables may contain access tokens.
        f.debug_struct("StdioServerConfig")
            .field("program", &self.program)
            .field("args", &self.args.len())
            .field("env", &self.env.keys())
            .field("working_dir", &self.working_dir)
            .field("startup_timeout", &self.startup_timeout)
            .field("call_timeout", &self.call_timeout)
            .finish()
    }
}

/// MCP client for one child process.
///
/// The process starts with the first request and is kept for later ones. Requests run one at a
/// time. After a timeout, a protocol violation or a dropped request the whole process tree is
/// killed, and the next request starts a new one. A request is never sent twice.
pub struct StdioTransport {
    config: StdioServerConfig,
    /// Taken out while a request runs, so that a dropped request also drops the process.
    session: Mutex<Option<Session>>,
}

impl StdioTransport {
    pub fn new(config: StdioServerConfig) -> McpResult<Self> {
        validate(&config)?;
        Ok(Self {
            config,
            session: Mutex::new(None),
        })
    }

    /// Closes the server's stdin, and kills what is still running shortly after.
    pub async fn shutdown(&self) {
        let session = self.session.lock().await.take();
        if let Some(session) = session {
            session.shut_down().await;
        }
    }

    async fn start(&self) -> McpResult<Session> {
        let mut session = Session::spawn(&self.config)?;
        match timeout(self.config.startup_timeout, session.initialize()).await {
            Ok(Ok(())) => Ok(session),
            Ok(Err(err)) => {
                session.tree.kill_and_reap().await;
                Err(err)
            }
            Err(_) => {
                session.tree.kill_and_reap().await;
                Err(McpError::Timeout)
            }
        }
    }
}

#[async_trait]
impl Rpc for StdioTransport {
    async fn request(&self, method: &'static str, params: Box<RawValue>) -> McpResult<Reply> {
        let mut slot = self.session.lock().await;
        let running = slot
            .take()
            .and_then(|mut session| session.is_running().then_some(session));
        let mut session = match running {
            Some(session) => session,
            None => self.start().await?,
        };
        let outcome = timeout(self.config.call_timeout, session.request(method, &params))
            .await
            .unwrap_or(Err(McpError::Timeout));
        if outcome.is_ok() {
            *slot = Some(session);
        } else {
            session.tree.kill_and_reap().await;
        }
        outcome
    }
}

#[async_trait]
impl LocalMcpTransport for StdioTransport {
    /// Covers the whole command, including variables: they may say which account or host to use.
    fn fingerprint(&self) -> String {
        let config = &self.config;
        let dir = config.working_dir.as_ref().map(|dir| dir.as_os_str());
        let env = config
            .env
            .iter()
            .flat_map(|(name, value)| [name.as_bytes(), value.as_bytes()]);
        digest(
            [
                config.program.as_os_str().as_encoded_bytes(),
                dir.unwrap_or_default().as_encoded_bytes(),
                &config.args.len().to_le_bytes(),
            ]
            .into_iter()
            .chain(config.args.iter().map(|arg| arg.as_encoded_bytes()))
            .chain(env),
        )
    }

    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        list_tools(self).await
    }

    async fn call_tool(&self, call: &McpToolCall) -> McpResult<McpToolOutput> {
        call_tool(self, call).await
    }
}

/// A server that runs as a local process but forwards what it gets to a cloud service, as most
/// SaaS connectors do. Gated like any other remote server:
///
/// ```
/// use core_mcp::{CloudBackedStdio, McpToolCall, RemoteMcpTransport};
/// use core_types::CloudCleared;
///
/// async fn send(server: &CloudBackedStdio, call: CloudCleared<McpToolCall>) {
///     let _ = RemoteMcpTransport::call_tool(server, call).await;
/// }
/// ```
///
/// It cannot be used like a local server:
///
/// ```compile_fail,E0277
/// use core_mcp::{CloudBackedStdio, LocalMcpTransport, McpToolCall};
///
/// async fn send(server: &CloudBackedStdio, call: &McpToolCall) {
///     let _ = LocalMcpTransport::call_tool(server, call).await;
/// }
/// ```
///
/// The local transport inside is out of reach, too:
///
/// ```compile_fail,E0616
/// use core_mcp::{CloudBackedStdio, LocalMcpTransport, McpToolCall};
///
/// async fn send(server: &CloudBackedStdio, call: &McpToolCall) {
///     let _ = LocalMcpTransport::call_tool(&server.0, call).await;
/// }
/// ```
pub struct CloudBackedStdio(StdioTransport);

impl CloudBackedStdio {
    #[must_use]
    pub const fn new(transport: StdioTransport) -> Self {
        Self(transport)
    }

    /// See [`StdioTransport::shutdown`].
    pub async fn shutdown(&self) {
        self.0.shutdown().await;
    }
}

#[async_trait]
impl RemoteMcpTransport for CloudBackedStdio {
    fn fingerprint(&self) -> String {
        self.0.fingerprint()
    }

    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        list_tools(&self.0).await
    }

    async fn call_tool(&self, call: CloudCleared<McpToolCall>) -> McpResult<McpToolOutput> {
        call_tool(&self.0, call.payload()).await
    }
}

/// Hash over `parts`. Each is preceded by its length, so that moving bytes from one to the next
/// changes the result.
pub(crate) fn digest<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    format!("{:x}", hasher.finalize())
}

fn validate(config: &StdioServerConfig) -> McpResult<()> {
    let bad = |what: &str| Err(McpError::InvalidConfig(what.to_owned()));
    if !config.program.is_absolute() {
        return bad("the server program must be an absolute path");
    }
    // `Command` would run `.cmd` and `.bat` files, such as `npx.cmd`, through `cmd.exe`.
    if cfg!(windows)
        && !config
            .program
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return bad("the server program must be an .exe file");
    }
    if config
        .working_dir
        .as_ref()
        .is_some_and(|dir| !dir.is_absolute())
    {
        return bad("the working directory must be an absolute path");
    }
    let own_prefix = format!("{ENV_PREFIX}_");
    for name in config.env.keys() {
        if name.is_empty() || name.contains(['=', '\0']) {
            return bad("invalid environment variable name");
        }
        if name.to_ascii_uppercase().starts_with(&own_prefix) {
            return bad("the daemon's own variables cannot be passed to a server");
        }
    }
    Ok(())
}

fn inherited_env(
    parent: impl IntoIterator<Item = (OsString, OsString)>,
) -> impl Iterator<Item = (OsString, OsString)> {
    let allowed = |name: &OsStr| {
        INHERITED_ENV.iter().any(|allowed| {
            if cfg!(windows) {
                name.eq_ignore_ascii_case(allowed)
            } else {
                name == *allowed
            }
        })
    };
    parent.into_iter().filter(move |(name, _)| allowed(name))
}

/// A server process and everything it started. Killing only the first process is not enough:
/// servers installed through npm or uv run behind a launcher.
struct ProcessTree {
    child: Box<dyn ChildWrapper>,
    /// Killed and reaped. The OS may reuse the process group id from then on.
    gone: bool,
}

impl ProcessTree {
    /// Waits for the first process only. Waiting for the wrapper could block on descendants.
    async fn wait_leader(&mut self) -> bool {
        self.child.inner_mut().wait().await.is_ok()
    }

    async fn kill_and_reap(&mut self) {
        // An error means that nothing is left to kill.
        let _ = self.child.start_kill();
        self.gone = timeout(REAP_LIMIT, self.wait_leader())
            .await
            .unwrap_or(false);
    }
}

impl Drop for ProcessTree {
    fn drop(&mut self) {
        if !self.gone {
            let _ = self.child.start_kill();
        }
    }
}

/// `CREATE_NO_WINDOW`: stops Windows from flashing a console window when the daemon has none.
/// Passed through `CreationFlags`, which `JobObject` combines with its own `CREATE_SUSPENDED`.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The command, wrapped so that killing or dropping it kills everything it started: on Windows a
/// Job Object that kills its processes when closed, without a console window; on Unix its own
/// process group.
fn wrap_tree(command: Command) -> CommandWrap {
    let mut command = CommandWrap::from(command);
    command.wrap(KillOnDrop);
    #[cfg(unix)]
    command.wrap(ProcessGroup::leader());
    #[cfg(windows)]
    command.wrap(CreationFlags(CREATE_NO_WINDOW)).wrap(JobObject);
    command
}

struct Session {
    tree: ProcessTree,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Session {
    fn spawn(config: &StdioServerConfig) -> McpResult<Self> {
        let mut command = Command::new(&config.program);
        command
            .args(&config.args)
            .env_clear()
            .envs(inherited_env(std::env::vars_os()))
            .envs(
                config
                    .env
                    .iter()
                    .map(|(name, value)| (name, value.as_str())),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // Server logs may contain personal data, so they are neither kept nor buffered.
            .stderr(Stdio::null());
        // Not the daemon's directory: servers tend to read `.env` from where they are started.
        if let Some(dir) = config
            .working_dir
            .as_deref()
            .or_else(|| config.program.parent())
        {
            command.current_dir(dir);
        }

        let child = wrap_tree(command).spawn().map_err(|err| lost("start", &err))?;
        let mut tree = ProcessTree { child, gone: false };
        let (Some(stdin), Some(stdout)) = (tree.child.stdin().take(), tree.child.stdout().take())
        else {
            return Err(McpError::Internal("child process has no pipes".to_owned()));
        };
        Ok(Self {
            tree,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 1,
        })
    }

    fn is_running(&mut self) -> bool {
        matches!(self.tree.child.inner_mut().try_wait(), Ok(None))
    }

    async fn initialize(&mut self) -> McpResult<()> {
        let reply = self.request("initialize", &initialize_params()?).await?;
        negotiated_version(reply)?;
        self.send(encode(&initialized_notification())?).await
    }

    async fn request(&mut self, method: &str, params: &RawValue) -> McpResult<Reply> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(encode_request(id, method, params)?).await?;
        let mut budget = MAX_EXCHANGE_BYTES;
        loop {
            let line = read_line(&mut self.stdout).await?;
            budget = budget
                .checked_sub(line.len() + 1)
                .ok_or(McpError::ResponseTooLarge)?;
            if line.trim_ascii().is_empty() {
                continue;
            }
            match interpret(&line, id)? {
                Incoming::Reply(reply) => return Ok(reply),
                Incoming::Answer(answer) => self.send(encode(&answer)?).await?,
                Incoming::Ignore => {}
            }
        }
    }

    async fn send(&mut self, mut message: Vec<u8>) -> McpResult<()> {
        message.push(b'\n');
        let written = async {
            self.stdin.write_all(&message).await?;
            self.stdin.flush().await
        };
        written.await.map_err(|err| lost("write to", &err))
    }

    async fn shut_down(mut self) {
        drop(self.stdin);
        let _ = timeout(EXIT_GRACE, self.tree.wait_leader()).await;
        // Also ends descendants that outlived the server.
        self.tree.kill_and_reap().await;
    }
}

fn lost(what: &str, err: &io::Error) -> McpError {
    McpError::Connection(format!("could not {what} the server ({})", err.kind()))
}

/// Reads one line of at most [`MAX_MESSAGE_BYTES`], without the line break.
async fn read_line(reader: &mut (impl AsyncBufRead + Unpin)) -> McpResult<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|err| lost("read from", &err))?;
        if available.is_empty() {
            return Err(McpError::Connection("the server has exited".to_owned()));
        }
        let end = available.iter().position(|byte| *byte == b'\n');
        let part = &available[..end.unwrap_or(available.len())];
        if line.len() + part.len() > MAX_MESSAGE_BYTES {
            return Err(McpError::ResponseTooLarge);
        }
        line.extend_from_slice(part);
        let used = part.len() + usize::from(end.is_some());
        reader.consume(used);
        if end.is_some() {
            return Ok(line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Issue #87b: dropping the wrapped child without an explicit kill, which is all that happens
    /// when the daemon crashes, must still kill what it started. `cmd /c ping` makes `ping` a
    /// grandchild that holds our end of stdout open until it is gone. process-wrap 9.1.1 never set
    /// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so `ping` outlived the dropped job for its full minute.
    #[cfg(windows)]
    #[tokio::test]
    async fn dropping_the_wrapped_child_kills_its_grandchildren() {
        use tokio::io::AsyncReadExt;

        let mut command = Command::new("cmd");
        command
            .args(["/d", "/c", "ping -n 60 127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = wrap_tree(command).spawn().expect("spawn");
        let mut stdout = child.stdout().take().expect("stdout");
        // `ping` has started inside the job once it prints.
        let mut first = [0u8; 64];
        let read = timeout(Duration::from_secs(10), stdout.read(&mut first))
            .await
            .expect("ping did not start")
            .expect("read");
        assert!(read > 0);

        drop(child);
        let mut rest = Vec::new();
        timeout(Duration::from_secs(10), stdout.read_to_end(&mut rest))
            .await
            .expect("the grandchild outlived the dropped job")
            .expect("read");
    }

    #[tokio::test]
    async fn lines_are_bounded_while_they_are_read() {
        let mut two: &[u8] = b"one\ntwo\npartial";
        assert_eq!(read_line(&mut two).await.expect("one"), b"one");
        assert_eq!(read_line(&mut two).await.expect("two"), b"two");
        assert!(read_line(&mut two).await.is_err());

        let mut longest = vec![b'x'; MAX_MESSAGE_BYTES];
        longest.push(b'\n');
        assert!(read_line(&mut longest.as_slice()).await.is_ok());

        // Never ends, so it can only be refused before it was read completely.
        let mut endless = BufReader::new(tokio::io::repeat(b'x'));
        assert!(matches!(
            read_line(&mut endless).await,
            Err(McpError::ResponseTooLarge)
        ));
    }

    #[test]
    fn fingerprint_changes_with_every_part_of_the_command() {
        let base = StdioServerConfig::new(std::env::current_exe().expect("exe"));
        let variant = |change: fn(&mut StdioServerConfig)| {
            let mut config = base.clone();
            change(&mut config);
            StdioTransport::new(config).expect("config").fingerprint()
        };
        let variants = [
            variant(|_| {}),
            variant(|c| c.program.set_file_name("other.exe")),
            variant(|c| c.working_dir = Some(std::env::temp_dir())),
            variant(|c| c.args = vec!["ab".into()]),
            variant(|c| c.args = vec!["a".into(), "b".into()]),
            variant(|c| {
                c.env.insert("A".to_owned(), Zeroizing::new("b".to_owned()));
            }),
            variant(|c| {
                c.env.insert("A".to_owned(), Zeroizing::new("c".to_owned()));
            }),
        ];
        let distinct: std::collections::BTreeSet<_> = variants.iter().collect();
        assert_eq!(distinct.len(), variants.len());
        assert_eq!(variants[0], variant(|_| {}), "stable");
        // A limit does not change which server it is.
        assert_eq!(
            variants[0],
            variant(|c| c.call_timeout = Duration::from_secs(1))
        );
    }

    #[test]
    fn environment_is_an_allowlist() {
        let db_key = format!("{ENV_PREFIX}_DB_KEY");
        let parent = [
            ("PATH", "/bin"),
            (db_key.as_str(), "leak"),
            ("OPENAI_API_KEY", "leak"),
            ("NODE_OPTIONS", "leak"),
            ("LD_PRELOAD", "leak"),
        ]
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));
        let env: Vec<_> = inherited_env(parent).collect();
        assert_eq!(env, [("PATH".into(), "/bin".into())]);
    }

    #[test]
    fn unsafe_commands_and_the_daemons_own_variables_are_refused() {
        let program = std::env::current_exe().expect("exe");
        assert!(StdioTransport::new(StdioServerConfig::new(&program)).is_ok());
        assert!(StdioTransport::new(StdioServerConfig::new("npx")).is_err());
        if cfg!(windows) {
            for name in ["npx.cmd", "run.BAT", "run.bat.", "run.cmd ", "npx"] {
                let script = program.with_file_name(name);
                assert!(
                    StdioTransport::new(StdioServerConfig::new(script)).is_err(),
                    "{name}"
                );
            }
        }
        let in_dir = |dir: PathBuf| {
            let mut config = StdioServerConfig::new(&program);
            config.working_dir = Some(dir);
            StdioTransport::new(config)
        };
        assert!(in_dir(std::env::temp_dir()).is_ok());
        for relative in ["work", ".", ""] {
            assert!(in_dir(relative.into()).is_err(), "{relative}");
        }

        let mut config = StdioServerConfig::new(&program);
        let name = format!("{ENV_PREFIX}_DB_KEY").to_lowercase();
        config.env.insert(name, Zeroizing::new("s3cret".to_owned()));
        assert!(!format!("{config:?}").contains("s3cret"));
        assert!(StdioTransport::new(config).is_err());
    }
}
