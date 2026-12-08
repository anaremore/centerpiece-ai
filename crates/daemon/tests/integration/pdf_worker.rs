//! Issue #77b: the real `<daemon> extract-pdf` worker, run by the real supervisor
//! (`core_connectors::pdf_sandbox`) with its production limits unless a test says otherwise.

use std::{
    env,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use core_connectors::{
    pdf::{PdfLimits, PdfText},
    pdf_sandbox::{
        encode_request, extract_pdf, extract_pdf_blocking, install_extractor, PdfSandbox,
        WorkerEnd, WorkerRun, PDF_WORKER_MEMORY_LIMIT_BYTES,
    },
};
use core_types::{PdfRejection, DAEMON_NAME};
use zeroize::Zeroizing;

const MIB: usize = 1024 * 1024;

/// Cargo puts the package's binaries one level above its test executables.
fn binary() -> PathBuf {
    let test = env::current_exe().expect("test executable");
    let dir = test.parent().and_then(|deps| deps.parent());
    dir.expect("target directory")
        .join(format!("{DAEMON_NAME}{}", env::consts::EXE_SUFFIX))
}

fn sandbox() -> PdfSandbox {
    PdfSandbox::worker(binary())
}

/// Objects `1..=n` in order, object 1 the catalog, with a classic cross-reference table.
fn build_pdf(objects: &[String], trailer_extra: &str) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend(body.as_bytes());
        out.extend(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for offset in offsets {
        out.extend(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R {trailer_extra} >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// Catalog, page tree, Helvetica, then a page and its content stream per entry of `pages`.
fn page_objects(pages: &[&str]) -> Vec<String> {
    let n = pages.len();
    let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", 4 + 2 * i)).collect();
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        format!("<< /Type /Pages /Kids [{}] /Count {n} >>", kids.join(" ")),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_owned(),
    ];
    for (i, text) in pages.iter().enumerate() {
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {} 0 R \
             /Resources << /Font << /F1 3 0 R >> >> >>",
            5 + 2 * i
        ));
        let shown: Vec<String> = text.split('\n').map(|l| format!("({l}) Tj T*")).collect();
        let content = format!("BT /F1 12 Tf 14 TL 72 720 Td {} ET", shown.join(" "));
        objects.push(format!(
            "<< /Length {} >>\nstream\n{content}\nendstream",
            content.len()
        ));
    }
    objects
}

/// A PDF with the given text on each page.
pub(crate) fn text_pdf(pages: &[&str]) -> Vec<u8> {
    build_pdf(&page_objects(pages), "")
}

/// An object-tree bomb (#77 re-check N-1, `docs/ARCHITECTURE.md` §6.6a): one page with text,
/// plus one unreferenced object that is a flat array of `n` integers. Every `0 ` (2 bytes) costs
/// `lopdf` one `Object` (over 100 bytes) while loading, before any stream budget sees it: no
/// in-process cap bounds it.
fn object_tree_bomb(n: usize) -> Vec<u8> {
    let mut objects = page_objects(&["Bomb"]);
    let mut array = String::with_capacity(2 * n + 2);
    array.push('[');
    for _ in 0..n {
        array.push_str("0 ");
    }
    array.push(']');
    objects.push(array);
    let pdf = build_pdf(&objects, "");
    assert!(pdf.len() <= core_connectors::pdf::MAX_PDF_FILE_BYTES, "{}", pdf.len());
    pdf
}

/// The largest bomb under the 8 MiB file cap.
const BOMB_INTEGERS: usize = 4_000_000;

fn all_text(text: &PdfText) -> String {
    text.joined().as_str().to_owned()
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
            .stderr(std::process::Stdio::null())
            .status()
            .expect("kill")
            .success()
    }
}

#[tokio::test]
async fn the_worker_reads_each_page_of_a_pdf_exactly() {
    let pdf = text_pdf(&[
        "Lease agreement\nTenant: A. Example",
        "Rent is due on the 1st",
        "Signed in Springfield",
    ]);
    let text = sandbox()
        .extract(Zeroizing::new(pdf.clone()), PdfLimits::CHAT)
        .await
        .expect("text");
    assert_eq!(text.page_count, 3);
    assert!(!text.truncated);
    assert_eq!(
        all_text(&text),
        "--- Page 1 ---\nLease agreement\nTenant: A. Example\n\n\
         --- Page 2 ---\nRent is due on the 1st\n\n\
         --- Page 3 ---\nSigned in Springfield"
    );
    // The caller's limits cross the pipe: the text cap cuts and marks.
    let long: Vec<String> = (0..2_000).map(|i| format!("line {i} of a long page")).collect();
    let long = long.join("\n");
    let pdf = text_pdf(&[long.as_str(); 8]);
    let text = sandbox()
        .extract(Zeroizing::new(pdf), PdfLimits::CHAT)
        .await
        .expect("text");
    assert!(text.truncated);
    assert!(text.text_bytes() <= PdfLimits::CHAT.max_text_bytes);
}

#[tokio::test]
async fn the_worker_refuses_by_name_and_never_quotes_the_file() {
    let encrypted = {
        let mut objects = page_objects(&["secret"]);
        objects.push(format!(
            "<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <{}> /U <{}> >>",
            "ab".repeat(32),
            "cd".repeat(32)
        ));
        build_pdf(&objects, "/Encrypt 6 0 R /ID [<00112233> <00112233>]")
    };
    let scan = build_pdf(
        &{
            let mut objects = page_objects(&[""]);
            objects[4] = "<< /Length 22 >>\nstream\nq 612 0 0 792 0 0 cm Q\nendstream".to_owned();
            objects
        },
        "",
    );
    let cases: [(Vec<u8>, PdfRejection); 4] = [
        (encrypted, PdfRejection::Encrypted),
        (scan, PdfRejection::NoText),
        (b"%PDF-1.7\nSECRET-CONTENT\n%%EOF".to_vec(), PdfRejection::Malformed),
        (b"not a pdf".to_vec(), PdfRejection::NotPdf),
    ];
    for (bytes, reason) in cases {
        let refused = sandbox()
            .extract(Zeroizing::new(bytes), PdfLimits::CHAT)
            .await
            .unwrap_err();
        assert_eq!(refused, reason);
        assert!(!refused.to_string().contains("SECRET"));
    }
}

/// The residual risk of §6.6a: no in-process cap bounds the object tree, the OS limit does.
#[tokio::test]
async fn an_object_tree_bomb_runs_the_worker_out_of_memory_not_the_daemon() {
    let bomb = object_tree_bomb(BOMB_INTEGERS);

    let run = run_request(&sandbox(), &bomb, PdfLimits::CHAT).await;
    assert!(matches!(run.end, WorkerEnd::Exited { success: false, .. }), "{run:?}");
    assert!(!is_alive(run.pid.expect("pid")), "the worker is still running");
    if let Some(peak) = run.peak_memory_bytes {
        assert!(peak <= PDF_WORKER_MEMORY_LIMIT_BYTES as u64, "peak {peak}");
        eprintln!("bomb under the 256 MiB limit: peak {} MiB", peak / MIB as u64);
    }
    assert_eq!(
        sandbox()
            .extract(Zeroizing::new(bomb.clone()), PdfLimits::CHAT)
            .await
            .unwrap_err(),
        PdfRejection::ResourceLimitExceeded
    );

    // The control: with room enough, the same file is not refused for memory (and on Windows,
    // used more than the limit): it is the OS limit, not one of the in-process caps, that stops it.
    let roomy = sandbox()
        .with_memory_limit(8192 * MIB)
        .with_timeout(Duration::from_secs(120));
    let run = run_request(&roomy, &bomb, PdfLimits::CHAT).await;
    eprintln!("bomb without a binding limit: {run:?}");
    assert_ne!(run.end, WorkerEnd::TimedOut);
    assert!(matches!(run.end, WorkerEnd::Exited { success: true, .. }), "{run:?}");
    if let Some(peak) = run.peak_memory_bytes {
        assert!(peak > PDF_WORKER_MEMORY_LIMIT_BYTES as u64, "peak {peak}");
    }
    let answer = String::from_utf8_lossy(&run.stdout).into_owned();
    eprintln!("its answer: {answer}");
    assert!(!answer.contains("resource_limit_exceeded"), "{answer}");
}

#[tokio::test]
async fn a_worker_past_its_wall_clock_is_killed_and_reaped() {
    let bomb = object_tree_bomb(BOMB_INTEGERS);
    let slow = sandbox()
        .with_memory_limit(8192 * MIB)
        .with_timeout(Duration::from_millis(300));
    let started = Instant::now();
    let run = run_request(&slow, &bomb, PdfLimits::CHAT).await;
    assert_eq!(run.end, WorkerEnd::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(6), "{:?}", started.elapsed());
    assert!(!is_alive(run.pid.expect("pid")), "the worker outlived its timeout");
    assert_eq!(
        slow.extract(Zeroizing::new(bomb), PdfLimits::CHAT)
            .await
            .unwrap_err(),
        PdfRejection::Timeout
    );
}

/// What the daemon's `serve` does: once installed, the chat route's and the drop folder's entry
/// points both go to the worker.
#[tokio::test(flavor = "multi_thread")]
async fn the_installed_sandbox_reads_chat_and_drop_folder_pdfs() {
    assert!(install_extractor(Arc::new(
        sandbox().with_memory_limit(PDF_WORKER_MEMORY_LIMIT_BYTES)
    )));
    let pdf = text_pdf(&["Read by the worker"]);
    let text = extract_pdf(Zeroizing::new(pdf.clone()), PdfLimits::CHAT)
        .await
        .expect("chat");
    assert_eq!(all_text(&text), "--- Page 1 ---\nRead by the worker");
    let text = tokio::task::spawn_blocking(move || {
        extract_pdf_blocking(&pdf, &PdfLimits::DROP_FOLDER).map(|t| all_text(&t))
    })
    .await
    .expect("join")
    .expect("drop folder");
    assert_eq!(text, "--- Page 1 ---\nRead by the worker");
    // The bomb is refused through the same entry point, and this process lives on.
    assert_eq!(
        extract_pdf(Zeroizing::new(object_tree_bomb(BOMB_INTEGERS)), PdfLimits::CHAT)
            .await
            .unwrap_err(),
        PdfRejection::ResourceLimitExceeded
    );
}

/// The supervisor's raw run of one request, as [`PdfSandbox::extract`] builds it.
async fn run_request(sandbox: &PdfSandbox, pdf: &[u8], limits: PdfLimits) -> WorkerRun {
    let request = encode_request(pdf, &limits);
    sandbox.run(&request).await.expect("worker started")
}
