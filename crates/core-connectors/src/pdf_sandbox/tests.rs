//! Issue #77b: the worker protocol, the parent's re-checks of an answer, and the supervisor's
//! limits against real child processes.
//!
//! The child processes are this test executable itself, run as [`probe_worker`] (an ignored test
//! that only runs when asked for by name). The probe reads its "mode" from a `probe:<mode>` line
//! of the request it is sent, so the supervisor runs it exactly as it runs the real worker: same
//! cleared environment, Job Object / process group, memory limit, timeout and output cap. The
//! real `<daemon> extract-pdf` worker is exercised end to end by the daemon's integration tests.

use std::time::{Duration, Instant};

use super::*;

const MIB: usize = 1024 * 1024;

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

/// A PDF with one Helvetica text line per page, and `comment` as a PDF comment line.
fn text_pdf(pages: &[&str], comment: &str) -> Vec<u8> {
    let n = pages.len();
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        format!(
            "<< /Type /Pages /Kids [{}] /Count {n} >>",
            (0..n)
                .map(|i| format!("{} 0 R", 4 + 2 * i))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_owned(),
    ];
    for (i, text) in pages.iter().enumerate() {
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {} 0 R \
             /Resources << /Font << /F1 3 0 R >> >> >>",
            5 + 2 * i
        ));
        let content = format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET\n");
        objects.push(format!(
            "<< /Length {} >>\nstream\n{content}\nendstream",
            content.len()
        ));
    }
    let mut out = format!("%PDF-1.7\n%{comment}\n").into_bytes();
    let mut offsets = Vec::new();
    for (i, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1).as_bytes());
    for offset in offsets {
        out.extend(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

fn all_text(text: &PdfText) -> String {
    text.joined().as_str().to_owned()
}

/// What the worker answers to `request`, run in this process.
fn serve(request: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    serve_worker(request, &mut out).expect("pipes");
    out
}

fn answer(json: &str) -> Result<PdfText, PdfRejection> {
    decode_response(json.as_bytes(), &clamp_limits(PdfLimits::CHAT))
}

// ---------------------------------------------------------------------------------------------
// Protocol, in process
// ---------------------------------------------------------------------------------------------

#[test]
fn the_worker_answers_with_the_text_of_each_page_and_the_parent_reads_it_back() {
    let pdf = text_pdf(&["First page", "Second page", "Third page"], "x");
    let limits = clamp_limits(PdfLimits::CHAT);
    let out = serve(&encode_request(&pdf, &limits));
    let text = decode_response(&out, &limits).expect("text");
    assert_eq!(text.page_count, 3);
    assert!(!text.truncated);
    assert_eq!(
        all_text(&text),
        "--- Page 1 ---\nFirst page\n\n--- Page 2 ---\nSecond page\n\n--- Page 3 ---\nThird page"
    );
}

#[test]
fn every_refusal_crosses_the_pipe_by_name_and_never_quotes_the_file() {
    let encrypted = {
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ];
        let mut out = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::new();
        for (i, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
        }
        offsets.push(out.len());
        out.extend(
            format!(
                "4 0 obj\n<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <{}> /U <{}> >>\nendobj\n",
                "ab".repeat(32),
                "cd".repeat(32)
            )
            .as_bytes(),
        );
        let xref = out.len();
        out.extend(b"xref\n0 5\n0000000000 65535 f \n");
        for offset in offsets {
            out.extend(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend(
            format!(
                "trailer\n<< /Size 5 /Root 1 0 R /Encrypt 4 0 R /ID [<00112233> <00112233>] >>\n\
                 startxref\n{xref}\n%%EOF\n"
            )
            .as_bytes(),
        );
        out
    };
    let limits = clamp_limits(PdfLimits::CHAT);
    let out = serve(&encode_request(&encrypted, &limits));
    assert_eq!(
        String::from_utf8_lossy(&out),
        r#"{"v":1,"err":"encrypted"}"#
    );
    assert_eq!(decode_response(&out, &limits).unwrap_err(), PdfRejection::Encrypted);

    let damaged = b"%PDF-1.7\nSECRET-CONTENT garbage\n%%EOF".to_vec();
    let out = serve(&encode_request(&damaged, &limits));
    assert!(!String::from_utf8_lossy(&out).contains("SECRET"));
    assert_eq!(decode_response(&out, &limits).unwrap_err(), PdfRejection::Malformed);

    for rejection in [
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
    ] {
        assert_eq!(rejection_from_code(rejection_code(rejection)), rejection);
    }
    assert_eq!(rejection_from_code("no_such_code"), PdfRejection::Malformed);
}

#[test]
fn a_broken_request_is_answered_not_panicked_on() {
    let pdf = text_pdf(&["Hello"], "x");
    let limits = clamp_limits(PdfLimits::CHAT);
    // No header line, a header that is not JSON, another version, unknown fields, a header too
    // long to be one, and a body over the size the header allows.
    let mut over = encode_request(&pdf, &PdfLimits {
        max_file_bytes: 64,
        ..limits
    })
    .to_vec();
    over.extend_from_slice(&[b' '; 128]);
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"".to_vec(), "malformed"),
        (pdf.clone(), "malformed"),
        (b"not json\n%PDF-1.7".to_vec(), "malformed"),
        (
            b"{\"v\":2,\"max_file_bytes\":1,\"max_pages\":1,\"max_text_bytes\":1,\"timeout_ms\":1}\n%PDF-"
                .to_vec(),
            "malformed",
        ),
        (
            b"{\"v\":1,\"max_file_bytes\":1,\"max_pages\":1,\"max_text_bytes\":1,\"timeout_ms\":1,\"x\":1}\n"
                .to_vec(),
            "malformed",
        ),
        ([b' '; 4096].to_vec(), "malformed"),
        (over, "too_large"),
    ];
    for (request, code) in cases {
        let out = serve(&request);
        assert_eq!(
            String::from_utf8_lossy(&out),
            format!(r#"{{"v":1,"err":"{code}"}}"#)
        );
    }
}

#[test]
fn a_request_cannot_raise_the_extractor_caps() {
    let limits = clamp_limits(PdfLimits {
        max_file_bytes: usize::MAX,
        max_pages: usize::MAX,
        max_text_bytes: usize::MAX,
        timeout: Duration::from_secs(3600),
    });
    assert_eq!(limits.max_file_bytes, MAX_PDF_FILE_BYTES);
    assert_eq!(limits.max_pages, MAX_PDF_PAGES);
    assert_eq!(limits.max_text_bytes, MAX_PDF_DROP_FOLDER_TEXT_BYTES);
    assert_eq!(limits.timeout, PDF_EXTRACT_TIMEOUT);
}

#[test]
fn the_parent_believes_an_answer_only_within_its_limits() {
    let ok = |pages: &str, page_count: usize| {
        format!(r#"{{"v":1,"ok":{{"page_count":{page_count},"truncated":false,"pages":[{pages}]}}}}"#)
    };
    let page = |n: u32, text: &str| format!(r#"{{"number":{n},"text":"{text}"}}"#);
    // Accepted, and scrubbed again: a worker cannot smuggle a bidi override or a tag character.
    let smuggled = concat!("Pay", "\\", "u202e 100", "\\", "udb40", "\\", "udc41");
    let text = answer(&ok(&page(1, smuggled), 1)).expect("accepted");
    assert_eq!(text.pages[0].text.as_str(), "Pay 100");

    let too_long = "a".repeat(MAX_TEXT_ATTACHMENT_BYTES + 1);
    for bad in [
        String::new(),
        "not json".to_owned(),
        r#"{"v":2,"err":"encrypted"}"#.to_owned(),
        r#"{"v":1}"#.to_owned(),
        r#"{"v":1,"err":"encrypted","ok":{"page_count":1,"truncated":false,"pages":[]}}"#.to_owned(),
        r#"{"v":1,"err":"encrypted","extra":1}"#.to_owned(),
        ok(&page(1, "x"), 0),
        ok(&page(1, "x"), MAX_PDF_PAGES + 1),
        ok(&page(2, "x"), 1),
        ok(&page(0, "x"), 1),
        ok(&format!("{},{}", page(2, "x"), page(1, "y")), 2),
        ok(&format!("{},{}", page(1, "x"), page(1, "y")), 2),
        ok(&format!("{},{}", page(1, "x"), page(2, "y")), 1),
        ok(&page(1, concat!("\\", "u200b")), 1),
        ok(&page(1, &too_long), 1),
    ] {
        assert_eq!(answer(&bad).unwrap_err(), PdfRejection::Malformed, "{bad:.120}");
    }
    assert_eq!(answer(&ok(&page(1, "- -"), 1)).unwrap_err(), PdfRejection::NoText);
    assert_eq!(answer(r#"{"v":1,"err":"zzz"}"#).unwrap_err(), PdfRejection::Malformed);
}

// ---------------------------------------------------------------------------------------------
// The supervisor, against real child processes
// ---------------------------------------------------------------------------------------------

const PROBE: &str = "pdf_sandbox::tests::probe_worker";

/// This test executable, run as [`probe_worker`], inside the production sandbox.
fn probe_sandbox() -> PdfSandbox {
    let exe = std::env::current_exe().expect("test executable");
    PdfSandbox::command(
        exe,
        ["--exact", PROBE, "--ignored", "--nocapture", "--test-threads=1"]
            .iter()
            .map(Into::into)
            .collect(),
    )
}

/// A request for the probe: a PDF (so [`PdfSandbox::extract`] sends it) naming `mode`.
fn probe_request(mode: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(text_pdf(&["probe"], &format!("probe:{mode}")))
}

fn is_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()
            .expect("tasklist");
        String::from_utf8_lossy(&out.stdout).contains(&format!("\"{pid}\""))
    }
    #[cfg(unix)]
    {
        // Killed but not yet reaped (a zombie, Linux) is not running.
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            return !stat.rsplit_once(") ").is_some_and(|(_, rest)| rest.starts_with('Z'));
        }
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stderr(Stdio::null())
            .status()
            .expect("kill")
            .success()
    }
}

/// The child side of the supervisor tests. Does nothing unless run by them.
#[test]
#[ignore = "only run as a child process by the pdf_sandbox tests"]
fn probe_worker() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).expect("stdin");
    let input = String::from_utf8_lossy(&input);
    let Some(mode) = input
        .lines()
        .find_map(|line| line.strip_prefix("%probe:"))
        .map(str::to_owned)
    else {
        return;
    };
    match mode.as_str() {
        "env" => {
            println!("PROBE-ENV-BEGIN");
            for (name, value) in std::env::vars_os() {
                println!("{}={}", name.to_string_lossy(), value.to_string_lossy());
            }
            println!("PROBE-ENV-END");
        }
        "alloc" => {
            // 1 GiB, one touched MiB at a time.
            let mut kept: Vec<Vec<u8>> = Vec::new();
            for i in 0..1024 {
                kept.push(vec![u8::try_from(i % 251).unwrap_or(1); MIB]);
            }
            println!("PROBE-SURVIVED {}", kept.len());
        }
        "flood" => {
            let block = vec![b'x'; MIB];
            let mut stdout = std::io::stdout().lock();
            for _ in 0..4 {
                let _ = stdout.write_all(&block);
            }
        }
        "spawn" => {
            let spawned = std::process::Command::new(std::env::current_exe().expect("exe"))
                .arg("--list")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            println!("PROBE-SPAWN {}", if spawned.is_ok() { "allowed" } else { "refused" });
        }
        mode => {
            if let Some(path) = mode.strip_prefix("pidfile:") {
                std::fs::write(path, std::process::id().to_string()).expect("pid file");
            }
            std::thread::sleep(Duration::from_secs(60));
            println!("PROBE-WOKE");
        }
    }
}

#[tokio::test]
async fn the_worker_gets_no_secret_from_the_daemon_environment() {
    let secret_name = core_types::env_var_name("PDF_SANDBOX_TEST_SECRET");
    std::env::set_var(&secret_name, "sk-live-do-not-leak");
    assert!(std::env::var_os("PATH").is_some() || std::env::var_os("Path").is_some());

    let run = probe_sandbox().run(&probe_request("env")).await.expect("run");
    let out = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(out.contains("PROBE-ENV-BEGIN") && out.contains("PROBE-ENV-END"), "{out}");
    assert!(!out.contains("sk-live-do-not-leak"), "{out}");
    assert!(!out.contains(&secret_name), "{out}");
    let names: Vec<&str> = out
        .split("PROBE-ENV-BEGIN")
        .nth(1)
        .and_then(|rest| rest.split("PROBE-ENV-END").next())
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
        .filter(|name| !name.is_empty())
        .collect();
    // Only the allowlist; Windows itself may add a few per-process variables (`=C:` style ones
    // are filtered above by the empty name).
    for name in &names {
        assert!(
            WORKER_ENV.iter().any(|allowed| allowed.eq_ignore_ascii_case(name)),
            "{name} reached the worker: {names:?}"
        );
    }
    assert_eq!(run.end, WorkerEnd::Exited { success: true, code: Some(0) });
}

#[tokio::test]
async fn a_worker_over_its_memory_limit_dies_and_is_refused_cleanly() {
    let limited = probe_sandbox().with_memory_limit(64 * MIB);
    let run = limited.run(&probe_request("alloc")).await.expect("run");
    let out = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(!out.contains("PROBE-SURVIVED"), "{out}");
    assert!(matches!(run.end, WorkerEnd::Exited { success: false, .. }), "{run:?}");
    assert!(!is_alive(run.pid.expect("pid")), "the worker is still running");
    if let Some(peak) = run.peak_memory_bytes {
        assert!(peak <= 64 * MIB as u64, "peak {peak}");
    }
    assert_eq!(
        limited
            .extract(probe_request("alloc"), PdfLimits::CHAT)
            .await
            .unwrap_err(),
        PdfRejection::ResourceLimitExceeded
    );

    // The control: the same probe with room enough lives, so it is the limit that killed it.
    let roomy = probe_sandbox().with_memory_limit(2048 * MIB);
    let run = roomy.run(&probe_request("alloc")).await.expect("run");
    let out = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(out.contains("PROBE-SURVIVED 1024"), "{run:?} {out}");
}

#[tokio::test]
async fn a_worker_past_its_timeout_is_killed_and_reaped() {
    let sandbox = probe_sandbox().with_timeout(Duration::from_millis(1500));
    let started = Instant::now();
    let run = sandbox.run(&probe_request("sleep")).await.expect("run");
    assert_eq!(run.end, WorkerEnd::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    assert!(!is_alive(run.pid.expect("pid")), "the worker outlived its timeout");
    assert!(!String::from_utf8_lossy(&run.stdout).contains("PROBE-WOKE"));
    assert_eq!(
        sandbox
            .extract(probe_request("sleep"), PdfLimits::CHAT)
            .await
            .unwrap_err(),
        PdfRejection::Timeout
    );
}

#[tokio::test]
async fn a_dropped_extraction_kills_its_worker() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pid_file = dir.path().join("pid");
    let request = probe_request(&format!("pidfile:{}", pid_file.display()));
    let sandbox = probe_sandbox();
    let task = tokio::spawn(async move { sandbox.run(&request).await.map(|run| run.end) });
    let deadline = Instant::now() + Duration::from_secs(20);
    let pid = loop {
        if let Ok(pid) = std::fs::read_to_string(&pid_file) {
            if let Ok(pid) = pid.trim().parse::<u32>() {
                break pid;
            }
        }
        assert!(Instant::now() < deadline, "the probe never started");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(is_alive(pid));
    task.abort();
    let _ = task.await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while is_alive(pid) {
        assert!(Instant::now() < deadline, "the worker outlived its caller");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn a_worker_writing_too_much_is_cut_off() {
    let sandbox = probe_sandbox();
    let run = sandbox.run(&probe_request("flood")).await.expect("run");
    assert_eq!(run.end, WorkerEnd::OutputTooLarge);
    assert!(run.stdout.len() <= MAX_PDF_WORKER_OUTPUT_BYTES);
    assert!(!is_alive(run.pid.expect("pid")));
    assert_eq!(
        sandbox
            .extract(probe_request("flood"), PdfLimits::CHAT)
            .await
            .unwrap_err(),
        PdfRejection::Malformed
    );
}

#[tokio::test]
async fn an_answer_that_is_not_the_protocol_is_malformed() {
    // Without a probe line the probe exits 0 having written only the test harness's own lines.
    let quiet = Zeroizing::new(text_pdf(&["no probe line"], "plain"));
    assert_eq!(
        probe_sandbox()
            .extract(quiet, PdfLimits::CHAT)
            .await
            .unwrap_err(),
        PdfRejection::Malformed
    );
}

#[cfg(windows)]
#[tokio::test]
async fn a_windows_worker_cannot_start_another_process() {
    let run = probe_sandbox().run(&probe_request("spawn")).await.expect("run");
    let out = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(out.contains("PROBE-SPAWN refused"), "{out}");
}

#[tokio::test]
async fn a_sandbox_without_a_worker_fails_closed() {
    let pdf = Zeroizing::new(text_pdf(&["Hello"], "x"));
    assert_eq!(
        PdfSandbox::unavailable()
            .extract(pdf.clone(), PdfLimits::CHAT)
            .await
            .unwrap_err(),
        PdfRejection::Unavailable
    );
    let missing = PdfSandbox::worker(std::env::temp_dir().join("no-such-pdf-worker.exe"));
    assert_eq!(
        missing.extract(pdf, PdfLimits::CHAT).await.unwrap_err(),
        PdfRejection::Unavailable
    );
    // Refused before any process: too large, or not a PDF.
    assert_eq!(
        PdfSandbox::unavailable()
            .extract(Zeroizing::new(b"hello".to_vec()), PdfLimits::CHAT)
            .await
            .unwrap_err(),
        PdfRejection::NotPdf
    );
}
