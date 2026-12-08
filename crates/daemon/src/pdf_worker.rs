//! The disposable PDF worker (Issue #77b, `docs/DECISIONS.md` ADR-055).
//!
//! `serve` installs a [`PdfSandbox`] that runs `<this executable> extract-pdf` once per PDF, with
//! a cleared environment and an OS memory limit (`core_connectors::pdf_sandbox`). The subcommand
//! itself ([`serve_worker`]) reads one request from standard input, extracts in process with every
//! #77 guard and writes one answer to standard output. It runs before anything else of the
//! daemon: no configuration, log, database, vault, key or socket is ever opened in it.

use std::{process::ExitCode, sync::Arc};

use core_connectors::pdf_sandbox::{install_extractor, PdfSandbox};
use tracing::warn;

/// `<daemon> extract-pdf`: one PDF in, one answer out. Standard error is discarded by the
/// supervisor, and nothing written there quotes the PDF.
pub fn serve_worker() -> ExitCode {
    match core_connectors::pdf_sandbox::serve_worker(std::io::stdin().lock(), std::io::stdout().lock())
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("extract-pdf: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Makes every PDF of this process (chat attachments, drop folders) go to a worker process of this
/// executable. Without a path to it, PDFs are refused rather than read in process.
pub fn install_sandbox() {
    let sandbox = match std::env::current_exe() {
        Ok(program) => PdfSandbox::worker(program),
        Err(err) => {
            warn!(error = %err, "PDFs cannot be read: no path to this program for the PDF worker");
            PdfSandbox::unavailable()
        }
    };
    if !install_extractor(Arc::new(sandbox)) {
        warn!("a PDF extractor was already installed");
    }
}
