//! PDF text extraction in a disposable, OS-memory-limited worker process (Issue #77b,
//! `docs/DECISIONS.md` ADR-055, `docs/ARCHITECTURE.md` §6.6a).
//!
//! [`crate::pdf`] bounds what `lopdf` decodes, but not the parsed objects themselves: a 39 KiB
//! PDF of integer arrays was measured at 1,951 MiB (#77 re-check N-1). Only the OS can bound
//! that, so inside the daemon every PDF is read by a short-lived child process, `<daemon>
//! extract-pdf`, which runs the unchanged [`crate::pdf::extract_pdf_text`] (every #77 guard
//! included) and dies with the PDF. A hostile PDF can then only take the worker down.
//!
//! The worker ([`PdfSandbox`]):
//!
//! - starts with a cleared environment ([`WORKER_ENV`]: `SystemRoot` on Windows, nothing on
//!   Unix), no console window, standard error discarded, and is given no path, configuration,
//!   database or vault: it reads the request from standard input and answers on standard output;
//! - runs on Windows in a kill-on-close Job Object (`process-wrap`) to which
//!   [`crate::pdf_sandbox_os`] adds a committed-memory limit ([`PDF_WORKER_MEMORY_LIMIT_BYTES`]),
//!   a one-process limit and no error dialog, all checked to be in force *before* the first byte
//!   of the PDF is written to it; on Unix as the leader of its own process group with
//!   `RLIMIT_DATA` and `RLIMIT_CORE` = 0 set between `fork` and `exec`;
//! - is killed and reaped after [`PDF_WORKER_TIMEOUT`] (wall clock, from the spawn), when its
//!   output exceeds [`MAX_PDF_WORKER_OUTPUT_BYTES`], or when the caller goes away (kill-on-drop
//!   and the Job Object);
//! - shares the [`crate::pdf::PDF_EXTRACT_CONCURRENCY`] slots of the in-process extractor, so at
//!   most two workers exist at once.
//!
//! A worker that dies (out of memory, a stack overflow, any crash) is
//! [`PdfRejection::ResourceLimitExceeded`]; one that cannot be started is
//! [`PdfRejection::Unavailable`]; an answer that breaks the protocol is
//! [`PdfRejection::Malformed`]. The answer is checked again by the parent (page numbers, the text
//! cap, scrubbing) before it is used. Errors never carry the file's content.
//!
//! The daemon [`install_extractor`]s a [`PdfSandbox`] at start; [`extract_pdf`] and
//! [`extract_pdf_blocking`] (the chat route and the drop folder) use what is installed, or the
//! in-process extractor where nothing is (unit tests of this and dependent crates, and the
//! worker itself).

#![forbid(unsafe_code)]

use std::{
    ffi::OsString,
    io::{self, Read, Write},
    path::PathBuf,
    process::Stdio,
    sync::{Arc, OnceLock},
    time::Duration,
};

use async_trait::async_trait;
use core_types::{is_pdf, PdfRejection, MAX_TEXT_ATTACHMENT_BYTES};
use process_wrap::tokio::{ChildWrapper, CommandWrap};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::pdf::{
    extract_pdf_text, extract_pdf_text_blocking, scrub_extracted_text, PdfLimits, PdfPage,
    PdfText, MAX_PDF_DROP_FOLDER_TEXT_BYTES, MAX_PDF_FILE_BYTES, MAX_PDF_PAGES,
    PDF_EXTRACT_TIMEOUT, PDF_PERMITS,
};

/// The daemon's hidden subcommand that runs [`serve_worker`].
pub const PDF_WORKER_SUBCOMMAND: &str = "extract-pdf";
/// Memory one worker may use: committed private memory on Windows (Job Object), `RLIMIT_DATA` on
/// Unix. Many times what the in-process caps let an ordinary PDF use (the cumulative decode
/// budget is 32 MiB), far below what an object-tree bomb asks for.
pub const PDF_WORKER_MEMORY_LIMIT_BYTES: usize = 256 * 1024 * 1024;
/// Wall-clock life of one worker, from the spawn: start-up, the worker's own cooperative
/// [`PDF_EXTRACT_TIMEOUT`] and writing its answer.
pub const PDF_WORKER_TIMEOUT: Duration = Duration::from_secs(10);
/// Most bytes read from a worker's standard output. The largest honest answer is the 512 KiB text
/// cap, at most doubled by JSON escaping, plus a little per page.
pub const MAX_PDF_WORKER_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
/// Longest request header line.
const MAX_HEADER_BYTES: usize = 512;
/// Version of the request and the answer.
const PROTOCOL_VERSION: u32 = 1;
/// How long a killed worker may take to be reaped before the supervisor stops waiting (the
/// kill-on-drop and the Job Object still finish it).
const REAP_TIMEOUT: Duration = Duration::from_secs(5);

/// The only environment variables a worker gets from the daemon. Windows wants `SystemRoot` to
/// load some system libraries; nothing else, and never a setting, token or key of the daemon.
#[cfg(windows)]
pub const WORKER_ENV: &[&str] = &["SystemRoot"];
/// The only environment variables a worker gets from the daemon: none.
#[cfg(not(windows))]
pub const WORKER_ENV: &[&str] = &[];

// ---------------------------------------------------------------------------------------------
// The installed extractor
// ---------------------------------------------------------------------------------------------

/// Something that reads the text of a PDF.
#[async_trait]
pub trait PdfExtractor: Send + Sync {
    /// The text of `bytes`, within `limits`.
    async fn extract(
        &self,
        bytes: Zeroizing<Vec<u8>>,
        limits: PdfLimits,
    ) -> Result<PdfText, PdfRejection>;
}

/// [`crate::pdf::extract_pdf_text`] in this process.
#[derive(Debug, Clone, Copy, Default)]
pub struct InProcessExtractor;

#[async_trait]
impl PdfExtractor for InProcessExtractor {
    async fn extract(
        &self,
        bytes: Zeroizing<Vec<u8>>,
        limits: PdfLimits,
    ) -> Result<PdfText, PdfRejection> {
        extract_pdf_text(bytes, limits).await
    }
}

static EXTRACTOR: OnceLock<Arc<dyn PdfExtractor>> = OnceLock::new();

/// Makes `extractor` read every PDF of this process from now on. Only the first call counts;
/// `false` when one was installed before.
pub fn install_extractor(extractor: Arc<dyn PdfExtractor>) -> bool {
    EXTRACTOR.set(extractor).is_ok()
}

/// Whether [`install_extractor`] was called.
#[must_use]
pub fn extractor_installed() -> bool {
    EXTRACTOR.get().is_some()
}

/// Reads a PDF with the installed extractor (in the daemon, a [`PdfSandbox`] worker), or in this
/// process when none is installed. For async callers (the chat route).
pub async fn extract_pdf(
    bytes: Zeroizing<Vec<u8>>,
    limits: PdfLimits,
) -> Result<PdfText, PdfRejection> {
    match EXTRACTOR.get() {
        Some(extractor) => extractor.extract(bytes, limits).await,
        None => extract_pdf_text(bytes, limits).await,
    }
}

/// [`extract_pdf`] for code on one of a Tokio runtime's blocking threads (the drop-folder
/// walker). Outside a runtime the PDF is refused as [`PdfRejection::Busy`].
///
/// # Panics
///
/// When called on an async worker thread (`Handle::block_on` panics there).
pub fn extract_pdf_blocking(bytes: &[u8], limits: &PdfLimits) -> Result<PdfText, PdfRejection> {
    match EXTRACTOR.get() {
        Some(extractor) => {
            let handle = tokio::runtime::Handle::try_current().map_err(|_| PdfRejection::Busy)?;
            if bytes.len() > limits.max_file_bytes.min(MAX_PDF_FILE_BYTES) {
                return Err(PdfRejection::TooLarge);
            }
            handle.block_on(extractor.extract(Zeroizing::new(bytes.to_vec()), *limits))
        }
        None => extract_pdf_text_blocking(bytes, limits),
    }
}

// ---------------------------------------------------------------------------------------------
// The supervisor
// ---------------------------------------------------------------------------------------------

/// Runs each extraction in a fresh, memory-limited worker process.
#[derive(Debug, Clone)]
pub struct PdfSandbox {
    /// `None`: no worker can be started (every PDF is [`PdfRejection::Unavailable`]).
    program: Option<PathBuf>,
    args: Vec<OsString>,
    memory_limit: usize,
    timeout: Duration,
}

/// How a worker run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerEnd {
    /// It exited by itself; `success` is a zero exit code.
    Exited { success: bool, code: Option<i32> },
    /// It outlived the sandbox's timeout and was killed.
    TimedOut,
    /// It wrote more than [`MAX_PDF_WORKER_OUTPUT_BYTES`] and was killed.
    OutputTooLarge,
}

/// One finished worker run. By the time it is returned, the worker process is gone.
pub struct WorkerRun {
    /// The worker's process ID, while it ran.
    pub pid: Option<u32>,
    pub end: WorkerEnd,
    /// What it wrote, at most [`MAX_PDF_WORKER_OUTPUT_BYTES`].
    pub stdout: Zeroizing<Vec<u8>>,
    /// Windows: the most committed memory it used (Job Object accounting).
    pub peak_memory_bytes: Option<u64>,
}

impl std::fmt::Debug for WorkerRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The output is the user's document.
        f.debug_struct("WorkerRun")
            .field("pid", &self.pid)
            .field("end", &self.end)
            .field("stdout_bytes", &self.stdout.len())
            .field("peak_memory_bytes", &self.peak_memory_bytes)
            .finish()
    }
}

impl PdfSandbox {
    /// `<program> extract-pdf`: in production, the daemon's own executable.
    #[must_use]
    pub fn worker(program: PathBuf) -> Self {
        Self::command(program, vec![PDF_WORKER_SUBCOMMAND.into()])
    }

    /// Any program and arguments speaking the worker protocol, with the production limits.
    #[must_use]
    pub fn command(program: PathBuf, args: Vec<OsString>) -> Self {
        Self {
            program: Some(program),
            args,
            memory_limit: PDF_WORKER_MEMORY_LIMIT_BYTES,
            timeout: PDF_WORKER_TIMEOUT,
        }
    }

    /// A sandbox without a worker: every PDF is refused as [`PdfRejection::Unavailable`]. For a
    /// daemon that cannot find its own executable (fail closed, never in-process).
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            program: None,
            args: Vec::new(),
            memory_limit: PDF_WORKER_MEMORY_LIMIT_BYTES,
            timeout: PDF_WORKER_TIMEOUT,
        }
    }

    /// Another memory limit (tests).
    #[must_use]
    pub fn with_memory_limit(mut self, bytes: usize) -> Self {
        self.memory_limit = bytes;
        self
    }

    /// Another wall-clock limit (tests).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Starts one worker, writes `input` to it, closes its standard input and collects its
    /// output until it exits, is killed for its timeout, or writes too much. The worker is gone
    /// (reaped) when this returns; when the future is dropped early it is killed (kill-on-drop,
    /// the Job Object on Windows). Takes no extraction slot: [`Self::extract`] does.
    ///
    /// # Errors
    ///
    /// The worker could not be started or limited (it is then killed before it sees `input`).
    pub async fn run(&self, input: &[u8]) -> io::Result<WorkerRun> {
        let program = self
            .program
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no PDF worker program"))?;
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(&self.args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for name in WORKER_ENV {
            if let Some(value) = std::env::var_os(name) {
                cmd.env(name, value);
            }
        }
        #[cfg(unix)]
        crate::pdf_sandbox_os::limit_on_exec(&mut cmd, self.memory_limit as u64);
        let mut wrap = CommandWrap::from(cmd);
        #[cfg(windows)]
        {
            use process_wrap::tokio::{CreationFlags, JobObject, KillOnDrop};
            // `JobObject` adds its `CREATE_SUSPENDED` to these flags and assigns the job before
            // the worker's first instruction.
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
        let mut child = wrap.spawn()?;
        let pid = child.id();

        // Windows: the memory limit goes on the job now, before the worker is given anything.
        #[cfg(windows)]
        let job = {
            let job = job_of(&*child).cloned();
            let limited = match &job {
                Some(job) => crate::pdf_sandbox_os::limit_job(job, self.memory_limit),
                None => Err(io::Error::other("the PDF worker is not in a Job Object")),
            };
            if let Err(err) = limited {
                kill_and_reap(&mut *child).await;
                return Err(err);
            }
            job
        };

        let stdin = child.stdin().take();
        let stdout = child.stdout().take();
        let exchange = async {
            let write = async move {
                if let Some(mut stdin) = stdin {
                    // A worker that stops reading (it died, or refused the request) breaks the
                    // pipe; its exit status tells what happened.
                    let _ = stdin.write_all(input).await;
                    let _ = stdin.shutdown().await;
                }
            };
            let (_, read) = tokio::join!(write, read_capped(stdout));
            read
        };
        let outcome = tokio::time::timeout(self.timeout, async {
            let (output, overflow) = exchange.await;
            if overflow {
                return (output, None);
            }
            let status = child.wait().await;
            (output, Some(status))
        })
        .await;
        let end = match outcome {
            Ok((output, Some(Ok(status)))) => (
                output,
                WorkerEnd::Exited {
                    success: status.success(),
                    code: status.code(),
                },
            ),
            Ok((output, Some(Err(err)))) => {
                kill_and_reap(&mut *child).await;
                drop(output);
                return Err(err);
            }
            Ok((output, None)) => {
                kill_and_reap(&mut *child).await;
                (output, WorkerEnd::OutputTooLarge)
            }
            Err(_) => {
                kill_and_reap(&mut *child).await;
                (Zeroizing::new(Vec::new()), WorkerEnd::TimedOut)
            }
        };
        #[cfg(windows)]
        let peak_memory_bytes = job
            .as_ref()
            .and_then(|job| crate::pdf_sandbox_os::peak_process_memory(job).ok());
        #[cfg(not(windows))]
        let peak_memory_bytes = None;
        Ok(WorkerRun {
            pid,
            end: end.1,
            stdout: end.0,
            peak_memory_bytes,
        })
    }

    /// Reads a PDF in a worker. Waits at most [`PDF_EXTRACT_TIMEOUT`] for one of the
    /// process-wide extraction slots ([`PdfRejection::Busy`]) and holds it until the worker is
    /// gone.
    pub async fn extract(
        &self,
        bytes: Zeroizing<Vec<u8>>,
        limits: PdfLimits,
    ) -> Result<PdfText, PdfRejection> {
        if bytes.len() > limits.max_file_bytes.min(MAX_PDF_FILE_BYTES) {
            return Err(PdfRejection::TooLarge);
        }
        if !is_pdf(&bytes) {
            return Err(PdfRejection::NotPdf);
        }
        let limits = clamp_limits(limits);
        let request = encode_request(&bytes, &limits);
        drop(bytes);
        let permit = tokio::time::timeout(PDF_EXTRACT_TIMEOUT, PDF_PERMITS.acquire())
            .await
            .map_err(|_| PdfRejection::Busy)?
            .map_err(|_| PdfRejection::Busy)?;
        let run = self.run(&request).await;
        drop(request);
        drop(permit);
        let run = match run {
            Ok(run) => run,
            Err(err) => {
                tracing::warn!(error = %err, "the PDF worker could not be started");
                return Err(PdfRejection::Unavailable);
            }
        };
        match run.end {
            WorkerEnd::Exited { success: true, .. } => decode_response(&run.stdout, &limits),
            WorkerEnd::Exited { success: false, code } => {
                tracing::warn!(
                    ?code,
                    peak_memory_bytes = ?run.peak_memory_bytes,
                    "the PDF worker died (out of memory or crashed)"
                );
                Err(PdfRejection::ResourceLimitExceeded)
            }
            WorkerEnd::TimedOut => Err(PdfRejection::Timeout),
            WorkerEnd::OutputTooLarge => {
                tracing::warn!("the PDF worker wrote more than it may and was killed");
                Err(PdfRejection::Malformed)
            }
        }
    }
}

#[async_trait]
impl PdfExtractor for PdfSandbox {
    async fn extract(
        &self,
        bytes: Zeroizing<Vec<u8>>,
        limits: PdfLimits,
    ) -> Result<PdfText, PdfRejection> {
        PdfSandbox::extract(self, bytes, limits).await
    }
}

/// The Job Object `process-wrap` put the worker in.
#[cfg(windows)]
fn job_of(child: &dyn ChildWrapper) -> Option<&process_wrap::tokio::JobObjectHandle> {
    use std::any::Any;

    use process_wrap::tokio::JobObjectChild;

    let mut layer = child;
    for _ in 0..8 {
        if let Some(job) = (layer as &dyn Any).downcast_ref::<JobObjectChild>() {
            return Some(job.job_handle());
        }
        let next = layer.inner();
        if std::ptr::addr_eq(next, layer) {
            break;
        }
        layer = next;
    }
    None
}

/// Kills the worker (its whole job or process group) and waits, bounded, for it to be gone.
async fn kill_and_reap(child: &mut dyn ChildWrapper) {
    let _ = child.start_kill();
    if tokio::time::timeout(REAP_TIMEOUT, child.wait()).await.is_err() {
        tracing::warn!("a killed PDF worker was not reaped in time");
    }
}

/// Everything the worker writes, up to the cap; `true` when it wrote more.
async fn read_capped(stdout: Option<tokio::process::ChildStdout>) -> (Zeroizing<Vec<u8>>, bool) {
    // One allocation of the whole cap: the buffer never moves, so no copy is left unwiped.
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_PDF_WORKER_OUTPUT_BYTES));
    let Some(mut stdout) = stdout else {
        return (out, false);
    };
    let mut buf = Zeroizing::new([0u8; 16 * 1024]);
    loop {
        match stdout.read(&mut buf[..]).await {
            Ok(0) | Err(_) => return (out, false),
            Ok(n) => {
                if out.len() + n > MAX_PDF_WORKER_OUTPUT_BYTES {
                    return (out, true);
                }
                out.extend_from_slice(&buf[..n]);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The protocol
// ---------------------------------------------------------------------------------------------

/// The request header, one JSON line before the PDF's bytes.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestHeader {
    v: u32,
    max_file_bytes: usize,
    max_pages: usize,
    max_text_bytes: usize,
    timeout_ms: u64,
}

/// The answer: exactly one of `ok` and `err`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response<P> {
    v: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    ok: Option<Extracted<P>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    err: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Extracted<P> {
    page_count: usize,
    truncated: bool,
    pages: Vec<P>,
}

#[derive(Serialize)]
struct PageOut<'a> {
    number: u32,
    text: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageIn {
    number: u32,
    text: String,
}

/// The largest text a caller may ask for.
const MAX_REQUEST_TEXT_BYTES: usize = if MAX_PDF_DROP_FOLDER_TEXT_BYTES > MAX_TEXT_ATTACHMENT_BYTES
{
    MAX_PDF_DROP_FOLDER_TEXT_BYTES
} else {
    MAX_TEXT_ATTACHMENT_BYTES
};

/// `limits` within the extractor's fixed caps, on both sides of the pipe.
fn clamp_limits(limits: PdfLimits) -> PdfLimits {
    PdfLimits {
        max_file_bytes: limits.max_file_bytes.min(MAX_PDF_FILE_BYTES),
        max_pages: limits.max_pages.min(MAX_PDF_PAGES),
        max_text_bytes: limits.max_text_bytes.min(MAX_REQUEST_TEXT_BYTES),
        timeout: limits.timeout.min(PDF_EXTRACT_TIMEOUT),
    }
}

/// What [`PdfSandbox::extract`] writes to a worker: one JSON header line with `limits`, then the
/// PDF's bytes, in one wiped buffer. Public for tests that drive [`PdfSandbox::run`] directly.
#[must_use]
pub fn encode_request(bytes: &[u8], limits: &PdfLimits) -> Zeroizing<Vec<u8>> {
    let header = RequestHeader {
        v: PROTOCOL_VERSION,
        max_file_bytes: limits.max_file_bytes,
        max_pages: limits.max_pages,
        max_text_bytes: limits.max_text_bytes,
        timeout_ms: u64::try_from(limits.timeout.as_millis()).unwrap_or(u64::MAX),
    };
    let line = serde_json::to_vec(&header).unwrap_or_default();
    let mut out = Zeroizing::new(Vec::with_capacity(line.len() + 1 + bytes.len()));
    out.extend_from_slice(&line);
    out.push(b'\n');
    out.extend_from_slice(bytes);
    out
}

/// The stable wire name of a refusal.
const fn rejection_code(rejection: PdfRejection) -> &'static str {
    match rejection {
        PdfRejection::TooLarge => "too_large",
        PdfRejection::NotPdf => "not_pdf",
        PdfRejection::TooManyPages => "too_many_pages",
        PdfRejection::Encrypted => "encrypted",
        PdfRejection::Malformed => "malformed",
        PdfRejection::DecompressionBomb => "decompression_bomb",
        PdfRejection::TooComplex => "too_complex",
        PdfRejection::NoText => "no_text",
        PdfRejection::Timeout => "timeout",
        PdfRejection::Busy => "busy",
        PdfRejection::ResourceLimitExceeded => "resource_limit_exceeded",
        PdfRejection::Unavailable => "unavailable",
    }
}

/// The refusal a worker named; anything unknown is a protocol error.
fn rejection_from_code(code: &str) -> PdfRejection {
    const ALL: [PdfRejection; 12] = [
        PdfRejection::TooLarge,
        PdfRejection::NotPdf,
        PdfRejection::TooManyPages,
        PdfRejection::Encrypted,
        PdfRejection::Malformed,
        PdfRejection::DecompressionBomb,
        PdfRejection::TooComplex,
        PdfRejection::NoText,
        PdfRejection::Timeout,
        PdfRejection::Busy,
        PdfRejection::ResourceLimitExceeded,
        PdfRejection::Unavailable,
    ];
    ALL.into_iter()
        .find(|&r| rejection_code(r) == code)
        .unwrap_or(PdfRejection::Malformed)
}

/// The worker's answer, checked again: the worker ran a hostile file, so its answer is only
/// believed within the caller's limits.
fn decode_response(stdout: &[u8], limits: &PdfLimits) -> Result<PdfText, PdfRejection> {
    let response: Response<PageIn> =
        serde_json::from_slice(stdout).map_err(|_| PdfRejection::Malformed)?;
    if response.v != PROTOCOL_VERSION {
        return Err(PdfRejection::Malformed);
    }
    let extracted = match (response.ok, response.err) {
        (Some(ok), None) => ok,
        (None, Some(code)) => return Err(rejection_from_code(&code)),
        _ => return Err(PdfRejection::Malformed),
    };
    if extracted.page_count == 0
        || extracted.page_count > limits.max_pages
        || extracted.pages.len() > extracted.page_count
    {
        return Err(PdfRejection::Malformed);
    }
    let mut pages = Vec::with_capacity(extracted.pages.len());
    let mut previous = 0u32;
    let mut used = 0usize;
    let mut any_word = false;
    for page in extracted.pages {
        let raw = Zeroizing::new(page.text);
        if page.number <= previous || page.number as usize > extracted.page_count {
            return Err(PdfRejection::Malformed);
        }
        previous = page.number;
        let text = Zeroizing::new(scrub_extracted_text(&raw));
        used += text.len();
        if used > limits.max_text_bytes || text.trim().is_empty() {
            return Err(PdfRejection::Malformed);
        }
        any_word |= text.chars().any(char::is_alphanumeric);
        pages.push(PdfPage {
            number: page.number,
            text,
        });
    }
    if !any_word {
        return Err(PdfRejection::NoText);
    }
    Ok(PdfText {
        pages,
        page_count: extracted.page_count,
        truncated: extracted.truncated,
    })
}

/// The worker's whole job: read one request from `input`, extract in this process (every
/// [`crate::pdf`] guard), write one answer to `output`. Opens nothing else: no file, socket,
/// configuration, database or vault. Errors only when the pipes fail; a bad request is answered.
///
/// # Errors
///
/// Reading the request or writing the answer failed.
pub fn serve_worker(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let result = read_request(&mut input).and_then(|(bytes, limits)| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .map_err(|_| PdfRejection::Unavailable)?;
        let result = runtime.block_on(extract_pdf_text(bytes, limits));
        // A parse stuck past its deadline is not waited for: the process ends after the answer.
        runtime.shutdown_background();
        result
    });
    let answer = match &result {
        Ok(text) => {
            let pages: Vec<PageOut<'_>> = text
                .pages
                .iter()
                .map(|page| PageOut {
                    number: page.number,
                    text: page.text.as_str(),
                })
                .collect();
            serde_json::to_vec(&Response {
                v: PROTOCOL_VERSION,
                ok: Some(Extracted {
                    page_count: text.page_count,
                    truncated: text.truncated,
                    pages,
                }),
                err: None,
            })
        }
        Err(rejection) => serde_json::to_vec(&Response::<PageOut<'_>> {
            v: PROTOCOL_VERSION,
            ok: None,
            err: Some(rejection_code(*rejection).to_owned()),
        }),
    }
    .map(Zeroizing::new)
    .map_err(io::Error::other)?;
    output.write_all(&answer)?;
    output.flush()
}

/// The header line and the PDF; a request that breaks the protocol is [`PdfRejection::Malformed`].
fn read_request(input: &mut impl Read) -> Result<(Zeroizing<Vec<u8>>, PdfLimits), PdfRejection> {
    let mut header = Vec::with_capacity(MAX_HEADER_BYTES);
    let mut byte = [0u8; 1];
    loop {
        match input.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) if header.len() < MAX_HEADER_BYTES => header.push(byte[0]),
            Ok(0) => return Err(PdfRejection::Malformed),
            Ok(_) => return Err(PdfRejection::Malformed),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(PdfRejection::Malformed),
        }
    }
    let header: RequestHeader =
        serde_json::from_slice(&header).map_err(|_| PdfRejection::Malformed)?;
    if header.v != PROTOCOL_VERSION {
        return Err(PdfRejection::Malformed);
    }
    let limits = clamp_limits(PdfLimits {
        max_file_bytes: header.max_file_bytes,
        max_pages: header.max_pages,
        max_text_bytes: header.max_text_bytes,
        timeout: Duration::from_millis(header.timeout_ms),
    });
    // One allocation of the whole cap (+1 to see a longer file), never moved.
    let cap = limits.max_file_bytes + 1;
    let mut bytes = Zeroizing::new(Vec::with_capacity(cap));
    let mut buf = Zeroizing::new([0u8; 64 * 1024]);
    loop {
        match input.read(&mut buf[..]) {
            Ok(0) => break,
            Ok(n) => {
                if bytes.len() + n > limits.max_file_bytes {
                    return Err(PdfRejection::TooLarge);
                }
                bytes.extend_from_slice(&buf[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(PdfRejection::Malformed),
        }
    }
    Ok((bytes, limits))
}

#[cfg(test)]
mod tests;
