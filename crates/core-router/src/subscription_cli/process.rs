//! Child process lifecycle: spawn, bounded I/O, deadline, and killing the whole tree.

use std::future::Future;
use std::io;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

#[cfg(windows)]
use process_wrap::tokio::{CreationFlags, JobObject};
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_stream::wrappers::ReceiverStream;
use core_types::EffectiveEffort;
use zeroize::Zeroizing;

use super::command::{arguments, environment, ResolvedProgram, Scratch};
use super::protocol::{classify_failure, limit_hint, CliEvent, OutputParser};
use super::SubscriptionCliProvider;
use crate::error::{RouterError, RouterResult};
use crate::providers::{ProviderStream, StreamChunk, UsageMetrics, MAX_SSE_LINE_BYTES};

/// Most stdout a turn may produce. JSON framing costs a few hundred bytes per streamed token, so
/// this is far above the limit on the reply itself. Lines are handled one at a time, not kept.
const MAX_STDOUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 8 * 1024;
const MAX_VERSION_BYTES: usize = 4 * 1024;
const MAX_VERSION_CHARS: usize = 128;
/// How long the CLI gets to exit by itself after it has reported the end of the turn.
const EXIT_GRACE: Duration = Duration::from_secs(3);
/// How long to wait for the last of stderr when explaining a failure.
const STDERR_GRACE: Duration = Duration::from_millis(500);
/// How long a killed process gets to be reaped.
const REAP_LIMIT: Duration = Duration::from_secs(5);
const CLEANUP_ATTEMPTS: u32 = 20;
const CLEANUP_INTERVAL: Duration = Duration::from_millis(25);
const CHANNEL_CAPACITY: usize = 32;

type ChunkSender = mpsc::Sender<RouterResult<StreamChunk>>;

/// A child and everything it started. Killing only the child is not enough: CLIs installed through
/// npm are Node wrappers around a second process.
struct ProcessTree {
    child: Box<dyn ChildWrapper>,
    /// Killed and reaped. The OS may reuse the process group id from then on.
    gone: bool,
}

impl ProcessTree {
    /// Waits for the CLI itself, not for its descendants. The wrapper's own `wait` also covers
    /// descendants, but can block a runtime thread for as long as one of them lives.
    async fn wait_leader(&mut self) -> io::Result<ExitStatus> {
        self.child.inner_mut().wait().await
    }

    async fn kill_and_reap(&mut self) {
        // An error means that nothing is left to kill.
        let _ = self.child.start_kill();
        self.gone = timeout(REAP_LIMIT, self.wait_leader()).await.is_ok();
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

fn spawn(
    provider: SubscriptionCliProvider,
    program: &ResolvedProgram,
    config_dir: Option<&Path>,
    scratch: &Scratch,
    configure: impl FnOnce(&mut Command),
) -> RouterResult<ProcessTree> {
    let mut command = Command::new(&program.program);
    command
        .args(&program.script)
        .current_dir(scratch.work_dir())
        .env_clear()
        .envs(environment(
            provider,
            std::env::vars_os(),
            config_dir,
            scratch,
        ))
        .stdout(Stdio::piped());
    configure(&mut command);

    let child = wrap_tree(command)
        .spawn()
        .map_err(|err| io_error(provider, "could not start", &err))?;
    Ok(ProcessTree { child, gone: false })
}

fn io_error(provider: SubscriptionCliProvider, what: &str, err: &io::Error) -> RouterError {
    cli_error(provider, &format!("{what} ({})", err.kind()))
}

fn cli_error(provider: SubscriptionCliProvider, what: &str) -> RouterError {
    RouterError::SubscriptionCli(format!("{}: {what}", provider.default_executable()))
}

fn create_scratch(
    provider: SubscriptionCliProvider,
    model: Option<&str>,
    config_dir: Option<&Path>,
    web_search: bool,
) -> RouterResult<Scratch> {
    Scratch::create(provider, model, config_dir, web_search)
        .map_err(|err| io_error(provider, "could not create a working directory", &err))
}

/// Windows cannot delete a directory while a dying process still has it open.
async fn remove_scratch(scratch: &Scratch) {
    for _ in 0..CLEANUP_ATTEMPTS {
        if scratch.try_remove() {
            return;
        }
        sleep(CLEANUP_INTERVAL).await;
    }
    tracing::warn!("could not remove a subscription CLI working directory");
}

/// Runs `--version` and returns its first line, stripped to printable ASCII.
pub(super) async fn probe_version(
    provider: SubscriptionCliProvider,
    program: &ResolvedProgram,
    config_dir: Option<&Path>,
    limit: Duration,
) -> RouterResult<String> {
    let scratch = create_scratch(provider, None, config_dir, false)?;
    let mut tree = spawn(provider, program, config_dir, &scratch, |command| {
        command
            .arg("--version")
            .stdin(Stdio::null())
            .stderr(Stdio::null());
    })?;
    let stdout = tree.child.stdout().take();

    let outcome = timeout(limit, async {
        let mut output = Vec::new();
        if let Some(stdout) = stdout {
            stdout
                .take(MAX_VERSION_BYTES as u64)
                .read_to_end(&mut output)
                .await?;
        }
        tree.wait_leader().await.map(|status| (status, output))
    })
    .await;
    tree.kill_and_reap().await;
    remove_scratch(&scratch).await;

    let (status, output) = outcome
        .map_err(|_| cli_error(provider, "did not answer --version in time"))?
        .map_err(|err| io_error(provider, "could not be checked", &err))?;
    let version: String = String::from_utf8_lossy(&output)
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(MAX_VERSION_CHARS)
        .collect();
    let version = version.trim();
    if !status.success() || version.is_empty() {
        return Err(cli_error(provider, "did not answer --version cleanly"));
    }
    Ok(version.to_owned())
}

/// Starts one turn. The child is owned by a background task, so the deadline holds even if the
/// returned stream is never polled, and dropping the stream ends the child.
///
/// `web_search` (Issue #96, `ADR-058`): the CLI may run its own server-side web search on this
/// turn. Decided by the dispatcher from the cleared request; nothing the prompt says changes it.
#[allow(clippy::too_many_arguments)]
pub(super) fn start_turn(
    provider: SubscriptionCliProvider,
    program: &ResolvedProgram,
    model: Option<&str>,
    effort: Option<EffectiveEffort>,
    web_search: bool,
    config_dir: Option<&Path>,
    payload: Zeroizing<Vec<u8>>,
    limit: Duration,
) -> RouterResult<ProviderStream> {
    let scratch = create_scratch(provider, model, config_dir, web_search)?;
    let mut tree = spawn(provider, program, config_dir, &scratch, |command| {
        command
            .args(arguments(provider, model, effort, web_search, &scratch))
            .stdin(Stdio::piped())
            .stderr(Stdio::piped());
    })?;
    let (Some(stdin), Some(stdout), Some(stderr)) = (
        tree.child.stdin().take(),
        tree.child.stdout().take(),
        tree.child.stderr().take(),
    ) else {
        return Err(cli_error(provider, "could not be connected to"));
    };
    let turn = Turn {
        provider,
        web_search,
        tree,
        scratch,
    };
    let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
    tokio::spawn(turn.run(stdin, stdout, stderr, payload, limit, sender));
    Ok(ProviderStream::new(
        Box::pin(ReceiverStream::new(receiver)),
        None,
    ))
}

/// Field order matters: the process tree is dropped, and so killed, before its directory.
struct Turn {
    provider: SubscriptionCliProvider,
    web_search: bool,
    tree: ProcessTree,
    scratch: Scratch,
}

impl Turn {
    async fn run(
        mut self,
        stdin: ChildStdin,
        stdout: ChildStdout,
        stderr: ChildStderr,
        payload: Zeroizing<Vec<u8>>,
        limit: Duration,
        sender: ChunkSender,
    ) {
        let provider = self.provider;
        let outcome = tokio::select! {
            () = sender.closed() => None,
            result = timeout(limit, self.exchange(stdin, stdout, stderr, payload, &sender)) => {
                Some(result.unwrap_or_else(|_| {
                    Err(cli_error(provider, "timed out and was stopped"))
                }))
            }
        };
        self.tree.kill_and_reap().await;
        remove_scratch(&self.scratch).await;

        // A send fails only when the stream was dropped, and then nobody is left to tell.
        match outcome {
            None => {}
            Some(Ok(usage)) => {
                let _ = sender.send(Ok(StreamChunk::Usage(usage))).await;
                let _ = sender.send(Ok(StreamChunk::Done)).await;
            }
            Some(Err(err)) => {
                let _ = sender.send(Err(err)).await;
            }
        }
    }

    /// Delivers the prompt and forwards the reply. Succeeds only if the whole prompt was accepted,
    /// the CLI reported a finished turn, and (except for Gemini) it did not then exit with an error.
    async fn exchange(
        &mut self,
        stdin: ChildStdin,
        stdout: ChildStdout,
        mut stderr: ChildStderr,
        payload: Zeroizing<Vec<u8>>,
        sender: &ChunkSender,
    ) -> RouterResult<UsageMetrics> {
        let provider = self.provider;
        let web_search = self.web_search;
        let mut stdout = BufReader::new(stdout);
        let mut stderr_head = Vec::new();

        let finished = {
            let deliver = async {
                // A CLI that exits early breaks the pipe. Its exit status says more than that
                // does, so the failure is only recorded here.
                Ok::<_, RouterError>(write_prompt(stdin, payload).await.is_ok())
            };
            let converse = async {
                tokio::try_join!(deliver, forward_reply(provider, web_search, &mut stdout, sender))
            };
            // A CLI must not be able to block on a full stderr pipe.
            while_running(converse, drain_stderr(&mut stderr, &mut stderr_head)).await?
        };

        match finished {
            (true, Some(usage)) => {
                // Keep reading, so that the CLI cannot block on a full pipe or die of a closed one.
                let mut rest = tokio::io::sink();
                let exit = while_running(
                    self.tree.wait_leader(),
                    tokio::io::copy_buf(&mut stdout, &mut rest),
                );
                match timeout(EXIT_GRACE, exit).await {
                    // Still running after a finished turn: it gets killed, and the reply stands.
                    Err(_) => Ok(usage),
                    Ok(Ok(status)) if status.success() => Ok(usage),
                    // Gemini on Windows with Node 24 sometimes crashes while shutting down, after
                    // it has reported success. The reply is complete by then.
                    Ok(Ok(_)) if provider == SubscriptionCliProvider::Gemini => Ok(usage),
                    Ok(_) => Err(cli_error(provider, "failed after replying")),
                }
            }
            (false, Some(_)) => Err(cli_error(provider, "replied without reading the prompt")),
            (_, None) => {
                let status = match timeout(EXIT_GRACE, self.tree.wait_leader()).await {
                    Ok(Ok(status)) => status.to_string(),
                    _ => "no exit status".to_owned(),
                };
                // Bounded, because a leftover process may hold the pipe open.
                let _ = timeout(STDERR_GRACE, drain_stderr(&mut stderr, &mut stderr_head)).await;
                let stderr_text =
                    Zeroizing::new(String::from_utf8_lossy(&stderr_head).into_owned());
                let (kind, wording) = classify_failure(&stderr_text);
                Err(RouterError::SubscriptionCliFailed {
                    kind,
                    message: format!(
                        "{}: ended before completing its reply ({status}){wording}",
                        provider.default_executable()
                    ),
                    hint: limit_hint(kind, &stderr_text),
                })
            }
        }
    }
}

async fn write_prompt(mut stdin: ChildStdin, payload: Zeroizing<Vec<u8>>) -> io::Result<()> {
    stdin.write_all(&payload).await?;
    // On Windows, writes are handed to another thread, and only `flush` reports how they went.
    stdin.flush().await?;
    stdin.shutdown().await
}

/// Forwards text until the CLI reports the end of the turn. Returns `None` if stdout ends first.
async fn forward_reply(
    provider: SubscriptionCliProvider,
    web_search: bool,
    stdout: &mut (impl AsyncBufRead + Unpin),
    sender: &ChunkSender,
) -> RouterResult<Option<UsageMetrics>> {
    let mut parser = OutputParser::new(provider, web_search);
    let mut lines = BoundedLines::new(MAX_SSE_LINE_BYTES, MAX_STDOUT_BYTES);
    while let Some(line) = lines
        .next(stdout)
        .await
        .map_err(|err| io_error(provider, "output could not be read or is too large", &err))?
    {
        for event in parser.parse_line(line)? {
            match event {
                // A send fails only when the stream was dropped, which ends the turn elsewhere.
                CliEvent::Text(text) => {
                    let _ = sender.send(Ok(StreamChunk::TextDelta(text))).await;
                }
                // Issue #96: progress only. The router never stores it.
                CliEvent::Reasoning(text) => {
                    let _ = sender.send(Ok(StreamChunk::ReasoningDelta(text))).await;
                }
                CliEvent::WebSearch => {
                    let _ = sender.send(Ok(StreamChunk::WebSearch)).await;
                }
                CliEvent::Finished(usage) => return Ok(Some(usage)),
            }
        }
    }
    Ok(None)
}

/// Reads stderr to its end, keeping only the beginning.
async fn drain_stderr(stderr: &mut (impl AsyncRead + Unpin), head: &mut Vec<u8>) {
    let mut chunk = [0_u8; 1024];
    while let Ok(read @ 1..) = stderr.read(&mut chunk).await {
        let room = MAX_STDERR_BYTES.saturating_sub(head.len());
        head.extend_from_slice(&chunk[..read.min(room)]);
    }
}

/// Polls `background` for as long as `work` takes, and no longer.
async fn while_running<T>(work: impl Future<Output = T>, background: impl Future) -> T {
    let background = async {
        background.await;
        std::future::pending::<()>().await;
    };
    tokio::select! {
        () = background => unreachable!("background never completes"),
        result = work => result,
    }
}

/// Line reader that fails instead of buffering an oversized line or reading without end.
struct BoundedLines {
    line: Vec<u8>,
    max_line: usize,
    remaining: usize,
}

impl BoundedLines {
    const fn new(max_line: usize, max_total: usize) -> Self {
        Self {
            line: Vec::new(),
            max_line,
            remaining: max_total,
        }
    }

    async fn next(
        &mut self,
        reader: &mut (impl AsyncBufRead + Unpin),
    ) -> io::Result<Option<&[u8]>> {
        self.line.clear();
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                return Ok((!self.line.is_empty()).then_some(self.line.as_slice()));
            }
            let newline = available.iter().position(|&byte| byte == b'\n');
            let content = &available[..newline.unwrap_or(available.len())];
            let consumed = content.len() + usize::from(newline.is_some());
            if self.line.len() + content.len() > self.max_line || consumed > self.remaining {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.line.extend_from_slice(content);
            self.remaining -= consumed;
            reader.consume(consumed);
            if newline.is_some() {
                return Ok(Some(&self.line));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_all(
        input: &[u8],
        capacity: usize,
        max_line: usize,
        max_total: usize,
    ) -> io::Result<Vec<String>> {
        let mut reader = BufReader::with_capacity(capacity, input);
        let mut lines = BoundedLines::new(max_line, max_total);
        let mut out = Vec::new();
        while let Some(line) = lines.next(&mut reader).await? {
            out.push(String::from_utf8_lossy(line).into_owned());
        }
        Ok(out)
    }

    #[tokio::test]
    async fn lines_are_split_and_bounded_at_any_buffer_size() {
        for capacity in [1, 2, 3, 64] {
            let lines = read_all(b"ab\n\ncde\nf", capacity, 3, 9).await;
            assert_eq!(lines.expect("within limits"), ["ab", "", "cde", "f"]);
            assert!(read_all(b"ab\ncdef\n", capacity, 3, 100).await.is_err());
            assert!(read_all(b"ab\ncde\nf", capacity, 3, 7).await.is_err());
        }
    }

    /// Issue #87b: dropping the wrapped child without an explicit kill, which is all that happens
    /// when the daemon crashes, must still kill what it started. `cmd /c ping` makes `ping` a
    /// grandchild that holds our end of stdout open until it is gone. process-wrap 9.1.1 never set
    /// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so `ping` outlived the dropped job for its full minute.
    #[cfg(windows)]
    #[tokio::test]
    async fn dropping_the_wrapped_child_kills_its_grandchildren() {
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
}
