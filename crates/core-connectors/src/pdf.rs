//! Sandboxed, pure-Rust PDF text extraction (Issue #77, `docs/DECISIONS.md` ADR-047).
//!
//! One extractor serves both places a PDF enters the daemon: a file attached to a chat turn
//! (`core-api`, kept in RAM only) and a PDF dropped into a watched folder (chunked into memories by
//! [`crate::drop_folder`]). Everything a PDF says about itself is untrusted, so the parser
//! ([`lopdf`], itself `#![forbid(unsafe_code)]`) only ever runs inside these bounds:
//!
//! - **Before parsing:** at most [`MAX_PDF_FILE_BYTES`], `%PDF-` magic bytes, and at most
//!   [`MAX_PDF_XREF_SECTIONS`] cross-reference sections (a lexical count of `/Prev` and `/XRefStm`
//!   names, `#xx` escapes decoded), because cross-reference streams are decoded by `lopdf` before
//!   any object reaches the load filter below; and at most [`MAX_PDF_OBJECT_STREAMS`] object-stream
//!   containers (a lexical count of `/First` keys with a direct value), because `lopdf` decodes
//!   and keeps a container whenever a stream's indirect `/Length` lives in it, before the load
//!   filter sees the stream or the container.
//! - **While loading:** every object passes [`budget_filter`] *before* `lopdf` can decode it. The
//!   filter charges what each object keeps in memory against one cumulative budget per document
//!   ([`MAX_PDF_DECODED_BYTES`]): a filtered stream is decoded in place against it, so `n` small
//!   bombs cannot add up to `n` times a per-stream limit; an unfiltered stream, a string and a name
//!   are charged their length, because cross-reference entries may point into the middle of one
//!   another's data and so turn one stretch of the file into `n` copies of it. Streams text
//!   extraction never reads (images, font programs, form XObjects, metadata) are emptied without
//!   being decoded; a stream whose filters this crate cannot decode is emptied; after
//!   [`MAX_PDF_STREAM_DECODE_FAILURES`] streams that fail to decode, no further stream is decoded.
//!   Once the budget is spent or the deadline has passed, the filter aborts the load on the spot
//!   (a silent unwind caught in [`load`]), so `lopdf` parses no further object. `lopdf`'s own
//!   per-stream bound ([`MAX_PDF_LOAD_STREAM_BYTES`]) caps object and cross-reference streams on
//!   top.
//! - **While reading pages:** at most `max_pages` pages and [`MAX_PDF_FONTS_PER_PAGE`] fonts per
//!   page; page content and each font's `ToUnicode` map are bounded by
//!   [`MAX_PDF_PAGE_CONTENT_BYTES`]; content operators are decoded one at a time; a string operand
//!   longer than [`MAX_PDF_STRING_OPERAND_BYTES`] is skipped (a `ToUnicode` map may expand each code
//!   into a long string); the text stops at `max_text_bytes` (`truncated`); a cooperative deadline
//!   is checked between pages and every [`DEADLINE_CHECK_OPS`] operators.
//! - **Around it all:** at most [`PDF_EXTRACT_CONCURRENCY`] extractions run at once in the whole
//!   process. The semaphore permit is moved *into* the blocking task, so a parse that outlives
//!   its caller's [`PDF_EXTRACT_TIMEOUT`] still occupies its slot until it actually stops. Panics
//!   are caught and reported as [`PdfRejection::Malformed`].
//! - **After:** NUL, C0/C1 controls, bidi and zero-width characters, Unicode tag characters and
//!   other invisible code points are removed ([`scrub_extracted_text`]); a PDF without a single
//!   letter or digit is a scan ([`PdfRejection::NoText`]); a password-protected PDF is refused
//!   ([`PdfRejection::Encrypted`]), one encrypted only with the empty user password is read.
//!
//! The text is returned in [`Zeroizing`] buffers. Copies inside `lopdf` (the parsed document) are
//! freed but not wiped. `lopdf` logs through the `log` crate, which this daemon does not install a
//! logger for, so nothing a PDF contains reaches a log.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

use core_types::{
    is_invisible_format, is_pdf, PdfRejection, MAX_PDF_ATTACHMENT_BYTES, MAX_TEXT_ATTACHMENT_BYTES,
};
use lopdf::content::Content;
use lopdf::{
    DecompressError, Dictionary, Document, Encoding, LoadOptions, Object, ObjectId, Stream,
};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

/// Largest PDF read, chat attachment or drop folder alike.
pub const MAX_PDF_FILE_BYTES: usize = MAX_PDF_ATTACHMENT_BYTES;
/// Most pages read.
pub const MAX_PDF_PAGES: usize = 200;
/// Every stream of one document together, decoded (the decompression-bomb budget).
pub const MAX_PDF_DECODED_BYTES: usize = 32 * 1024 * 1024;
/// `lopdf`'s own bound on one object or cross-reference stream while loading.
pub const MAX_PDF_LOAD_STREAM_BYTES: usize = 1024 * 1024;
/// Most cross-reference sections (`/Prev` + `/XRefStm`) a document may name.
pub const MAX_PDF_XREF_SECTIONS: usize = 16;
/// Most object-stream containers a document may hold. `lopdf` keeps every container it decoded
/// to resolve an object (each at most [`MAX_PDF_LOAD_STREAM_BYTES`] decoded) until the load ends,
/// outside the load filter's budget, so together they stay within [`MAX_PDF_DECODED_BYTES`].
pub const MAX_PDF_OBJECT_STREAMS: usize = MAX_PDF_DECODED_BYTES / MAX_PDF_LOAD_STREAM_BYTES;
/// One page's content streams together, and each of its fonts' `ToUnicode` maps.
pub const MAX_PDF_PAGE_CONTENT_BYTES: usize = 2 * 1024 * 1024;
/// Most fonts one page may use.
pub const MAX_PDF_FONTS_PER_PAGE: usize = 32;
/// Longest string operand of a text-showing operator that is decoded.
pub const MAX_PDF_STRING_OPERAND_BYTES: usize = 4 * 1024;
/// Streams that fail to decode before no further stream is decoded.
pub const MAX_PDF_STREAM_DECODE_FAILURES: usize = 16;
/// Wall-clock budget of one extraction, waiting for a slot included.
pub const PDF_EXTRACT_TIMEOUT: Duration = Duration::from_secs(5);
/// Extractions running at once in this process.
pub const PDF_EXTRACT_CONCURRENCY: usize = 2;
/// Text kept from one dropped PDF (the chat keeps [`MAX_TEXT_ATTACHMENT_BYTES`]).
pub const MAX_PDF_DROP_FOLDER_TEXT_BYTES: usize = 512 * 1024;
/// Characters per drop-folder memory chunk.
pub const PDF_CHUNK_CHARS: usize = 1_200;
/// Characters a chunk repeats from the end of the one before it.
pub const PDF_CHUNK_OVERLAP_CHARS: usize = 150;
/// Content operators between two deadline checks.
const DEADLINE_CHECK_OPS: usize = 1_024;

/// The process-wide extraction slots, also taken by the worker processes of
/// [`crate::pdf_sandbox`] (Issue #77b).
pub(crate) static PDF_PERMITS: Semaphore = Semaphore::const_new(PDF_EXTRACT_CONCURRENCY);

/// The caller-specific bounds of one extraction. The structural caps above are fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdfLimits {
    /// Clamped to [`MAX_PDF_FILE_BYTES`].
    pub max_file_bytes: usize,
    /// Clamped to [`MAX_PDF_PAGES`].
    pub max_pages: usize,
    /// Text kept; the rest is dropped and [`PdfText::truncated`] set.
    pub max_text_bytes: usize,
    /// Waiting for a slot plus parsing.
    pub timeout: Duration,
}

impl PdfLimits {
    /// A file attached to a chat turn: as much text as a text attachment.
    pub const CHAT: Self = Self {
        max_file_bytes: MAX_PDF_FILE_BYTES,
        max_pages: MAX_PDF_PAGES,
        max_text_bytes: MAX_TEXT_ATTACHMENT_BYTES,
        timeout: PDF_EXTRACT_TIMEOUT,
    };
    /// A PDF dropped into a watched folder.
    pub const DROP_FOLDER: Self = Self {
        max_file_bytes: MAX_PDF_FILE_BYTES,
        max_pages: MAX_PDF_PAGES,
        max_text_bytes: MAX_PDF_DROP_FOLDER_TEXT_BYTES,
        timeout: PDF_EXTRACT_TIMEOUT,
    };
}

/// The scrubbed text of one page that has any.
pub struct PdfPage {
    /// 1-based.
    pub number: u32,
    pub text: Zeroizing<String>,
}

/// What was read from a PDF.
pub struct PdfText {
    /// Pages with text, in order.
    pub pages: Vec<PdfPage>,
    /// Pages in the document.
    pub page_count: usize,
    /// Text was cut at `max_text_bytes`.
    pub truncated: bool,
}

impl fmt::Debug for PdfText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The text is the user's document.
        f.debug_struct("PdfText")
            .field("page_count", &self.page_count)
            .field("pages_with_text", &self.pages.len())
            .field("text_bytes", &self.text_bytes())
            .field("truncated", &self.truncated)
            .finish()
    }
}

impl PdfText {
    /// Bytes of text over all pages.
    #[must_use]
    pub fn text_bytes(&self) -> usize {
        self.pages.iter().map(|p| p.text.len()).sum()
    }

    /// All pages as one text for a model: `--- Page N ---` before each page with text.
    #[must_use]
    pub fn joined(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(
            self.text_bytes() + self.pages.len() * 24,
        ));
        for page in &self.pages {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(&format!("--- Page {} ---\n", page.number));
            out.push_str(&page.text);
        }
        if self.truncated {
            out.push_str("\n\n--- The rest of this PDF was cut off: it is too long. ---");
        }
        out
    }
}

/// Extracts the text of a PDF on a blocking thread, for async callers (the chat route).
///
/// Waits at most `limits.timeout` for one of the [`PDF_EXTRACT_CONCURRENCY`] slots
/// ([`PdfRejection::Busy`]), then gives the parse the rest of that time
/// ([`PdfRejection::Timeout`]). The slot stays taken until the blocking task really ends.
pub async fn extract_pdf_text(
    bytes: Zeroizing<Vec<u8>>,
    limits: PdfLimits,
) -> Result<PdfText, PdfRejection> {
    precheck(&bytes, &limits)?;
    let deadline = Instant::now() + limits.timeout;
    let permit = tokio::time::timeout_at(deadline.into(), PDF_PERMITS.acquire())
        .await
        .map_err(|_| PdfRejection::Busy)?
        .map_err(|_| PdfRejection::Busy)?;
    let task = tokio::task::spawn_blocking(move || {
        let result = run_guarded(&bytes, &limits, deadline);
        // Only now does the slot free up, whether or not the caller is still waiting.
        drop(permit);
        result
    });
    match tokio::time::timeout_at(deadline.into(), task).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(PdfRejection::Malformed),
        Err(_) => Err(PdfRejection::Timeout),
    }
}

/// Extracts the text of a PDF on the calling thread, for code already on one of a Tokio
/// runtime's blocking threads (the drop-folder walker). Shares the process-wide slots with
/// [`extract_pdf_text`]; the timeout is the cooperative deadline only. Outside a runtime there is
/// no slot to take, and the PDF is refused as [`PdfRejection::Busy`].
///
/// # Panics
///
/// When called on an async worker thread (`Handle::block_on` panics there).
pub fn extract_pdf_text_blocking(
    bytes: &[u8],
    limits: &PdfLimits,
) -> Result<PdfText, PdfRejection> {
    precheck(bytes, limits)?;
    let deadline = Instant::now() + limits.timeout;
    let handle = tokio::runtime::Handle::try_current().map_err(|_| PdfRejection::Busy)?;
    let permit = match PDF_PERMITS.try_acquire() {
        Ok(permit) => permit,
        Err(_) => handle
            .block_on(tokio::time::timeout_at(
                deadline.into(),
                PDF_PERMITS.acquire(),
            ))
            .map_err(|_| PdfRejection::Busy)?
            .map_err(|_| PdfRejection::Busy)?,
    };
    let result = run_guarded(bytes, limits, deadline);
    drop(permit);
    result
}

fn precheck(bytes: &[u8], limits: &PdfLimits) -> Result<(), PdfRejection> {
    if bytes.len() > limits.max_file_bytes.min(MAX_PDF_FILE_BYTES) {
        return Err(PdfRejection::TooLarge);
    }
    if !is_pdf(bytes) {
        return Err(PdfRejection::NotPdf);
    }
    Ok(())
}

/// [`extract_until`] with panics turned into [`PdfRejection::Malformed`].
fn run_guarded(
    bytes: &[u8],
    limits: &PdfLimits,
    deadline: Instant,
) -> Result<PdfText, PdfRejection> {
    catch_unwind(AssertUnwindSafe(|| extract_until(bytes, limits, deadline)))
        .unwrap_or(Err(PdfRejection::Malformed))
}

fn extract_until(
    bytes: &[u8],
    limits: &PdfLimits,
    deadline: Instant,
) -> Result<PdfText, PdfRejection> {
    precheck(bytes, limits)?;
    if count_xref_section_names(bytes) > MAX_PDF_XREF_SECTIONS {
        return Err(PdfRejection::TooComplex);
    }
    if count_object_stream_containers(bytes) > MAX_PDF_OBJECT_STREAMS {
        return Err(PdfRejection::DecompressionBomb);
    }
    let mut doc = load(bytes, false, deadline)?;
    if doc.get_pages().is_empty() {
        // A damaged cross-reference table: rebuild it by scanning for objects, once (a filtered
        // load does not do this by itself). Each load has its own decode budget, so the first
        // document goes before the second is loaded: never two budgets' worth at once.
        drop(doc);
        if Instant::now() >= deadline {
            return Err(PdfRejection::Timeout);
        }
        doc = load(bytes, true, deadline)?;
    }
    if Instant::now() >= deadline {
        return Err(PdfRejection::Timeout);
    }
    let pages = doc.get_pages();
    if pages.is_empty() {
        return Err(PdfRejection::Malformed);
    }
    if pages.len() > limits.max_pages.min(MAX_PDF_PAGES) {
        return Err(PdfRejection::TooManyPages);
    }
    let mut out = PdfText {
        pages: Vec::new(),
        page_count: pages.len(),
        truncated: false,
    };
    let mut used = 0usize;
    let mut any_word = false;
    for (&number, &page_id) in &pages {
        if Instant::now() >= deadline {
            return Err(PdfRejection::Timeout);
        }
        let remaining = limits.max_text_bytes.saturating_sub(used);
        // A little room for what scrubbing removes, so a page is not cut short for nothing.
        let raw = Zeroizing::new(page_text(&doc, page_id, remaining + 4096, deadline)?);
        let mut text = Zeroizing::new(scrub_extracted_text(&raw));
        if text.len() > remaining {
            truncate_at_char_boundary(&mut text, remaining);
            out.truncated = true;
        }
        if !text.trim().is_empty() {
            any_word |= text.chars().any(char::is_alphanumeric);
            used += text.len();
            out.pages.push(PdfPage { number, text });
        }
        if out.truncated {
            break;
        }
    }
    if !any_word {
        return Err(PdfRejection::NoText);
    }
    Ok(out)
}

/// One `lopdf` load with the decode budget and `deadline` in force on this thread.
fn load(bytes: &[u8], reconstruct: bool, deadline: Instant) -> Result<Document, PdfRejection> {
    let session = BudgetSession::start(MAX_PDF_DECODED_BYTES, deadline, bytes.len());
    let options = LoadOptions {
        password: None,
        filter: Some(budget_filter),
        strict: false,
        max_decompressed_size: Some(MAX_PDF_LOAD_STREAM_BYTES),
        force_reconstruct: reconstruct,
    };
    // The filter stops a load by unwinding with `LoadAborted`; everything `lopdf` built so far
    // is dropped on the way out.
    let loaded = catch_unwind(AssertUnwindSafe(|| {
        Document::load_mem_with_options(bytes, options)
    }));
    let budget = session.finish();
    if budget.timed_out {
        return Err(PdfRejection::Timeout);
    }
    if budget.exceeded {
        return Err(PdfRejection::DecompressionBomb);
    }
    let loaded = match loaded {
        Ok(loaded) => loaded,
        Err(payload) if payload.is::<LoadAborted>() => return Err(PdfRejection::DecompressionBomb),
        // A real panic in `lopdf`: [`run_guarded`] reports it.
        Err(payload) => std::panic::resume_unwind(payload),
    };
    let doc = loaded.map_err(|err| match err {
        lopdf::Error::Decompress(DecompressError::MemoryLimitExceeded { .. }) => {
            PdfRejection::DecompressionBomb
        }
        lopdf::Error::InvalidPassword | lopdf::Error::Decryption(_) => PdfRejection::Encrypted,
        _ => PdfRejection::Malformed,
    })?;
    // Still encrypted after loading: the empty user password did not open it.
    if doc.is_encrypted() && !doc.was_encrypted() {
        return Err(PdfRejection::Encrypted);
    }
    Ok(doc)
}

// ---------------------------------------------------------------------------------------------
// Cumulative decode budget (the load filter)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Budget {
    remaining: usize,
    exceeded: bool,
    failures: usize,
    /// The extraction's deadline, checked before every object.
    deadline: Instant,
    timed_out: bool,
    /// Size of the file being loaded: the most `lopdf` can copy out of it for one stream.
    file_len: usize,
}

impl Budget {
    fn new(bytes: usize, deadline: Instant, file_len: usize) -> Self {
        Self {
            remaining: bytes,
            exceeded: false,
            failures: 0,
            deadline,
            timed_out: false,
            file_len,
        }
    }

    fn charge(&mut self, bytes: usize) {
        match self.remaining.checked_sub(bytes) {
            Some(left) => self.remaining = left,
            None => self.exceeded = true,
        }
    }

    const fn stopped(&self) -> bool {
        self.exceeded || self.timed_out
    }
}

/// The unwind payload with which [`budget_filter`] stops a load. Raised with
/// [`std::panic::resume_unwind`], which does not run the panic hook: nothing is printed.
struct LoadAborted;

thread_local! {
    /// The budget of the load running on this thread. `lopdf` is built without `rayon`, so its
    /// load filter runs on the thread that called it.
    static BUDGET: RefCell<Option<Budget>> = const { RefCell::new(None) };
}

/// Puts a budget in force on this thread until [`BudgetSession::finish`] or drop (also on
/// unwind).
struct BudgetSession;

impl BudgetSession {
    fn start(bytes: usize, deadline: Instant, file_len: usize) -> Self {
        BUDGET.with_borrow_mut(|slot| *slot = Some(Budget::new(bytes, deadline, file_len)));
        Self
    }

    fn finish(self) -> Budget {
        BUDGET.with_borrow_mut(Option::take).unwrap_or_else(|| {
            let mut budget = Budget::new(0, Instant::now(), 0);
            budget.exceeded = true;
            budget
        })
    }
}

impl Drop for BudgetSession {
    fn drop(&mut self) {
        BUDGET.with_borrow_mut(|slot| *slot = None);
    }
}

/// The filters [`Stream::decompress_with_limit`] decodes.
const DECODABLE_FILTERS: &[&[u8]] = &[
    b"FlateDecode",
    b"Fl",
    b"LZWDecode",
    b"LZW",
    b"ASCII85Decode",
    b"A85",
    b"ASCIIHexDecode",
    b"AHx",
    b"RunLengthDecode",
    b"RL",
    b"BrotliDecode",
];

/// What [`budget_filter`] does with one object.
enum Verdict {
    Keep,
    Drop,
    Abort,
}

/// `lopdf`'s load filter. Every object passes here before `lopdf` decodes any stream (object
/// streams included): what it keeps is charged to the thread's budget, streams decoded in place.
/// On a thread without a budget (never the case without `rayon`) nothing is kept: fail closed.
/// Once the budget is spent or the deadline has passed, the load is aborted ([`LoadAborted`]):
/// `lopdf` would otherwise go on parsing every remaining object only to have it dropped here.
///
/// `lopdf` keeps the object it passed in (as changed here) for a top-level object, and the
/// returned one for a member of an object stream. Members are never streams, so a member is
/// returned as a copy, and a stream (always top-level) as a placeholder rather than a second
/// copy of its decoded content.
fn budget_filter(id: ObjectId, object: &mut Object) -> Option<(ObjectId, Object)> {
    let verdict = BUDGET.with_borrow_mut(|slot| {
        let Some(budget) = slot.as_mut() else {
            return Verdict::Drop;
        };
        if budget.stopped() {
            return Verdict::Abort;
        }
        if Instant::now() >= budget.deadline {
            budget.timed_out = true;
            return Verdict::Abort;
        }
        match &mut *object {
            Object::Stream(stream) => charge_stream(budget, stream),
            other => budget.charge(object_bytes(other)),
        }
        if budget.stopped() {
            Verdict::Abort
        } else {
            Verdict::Keep
        }
    });
    match verdict {
        Verdict::Keep => Some(match object {
            Object::Stream(_) => (id, Object::Null),
            other => (id, other.clone()),
        }),
        Verdict::Drop => None,
        // Outside the `RefCell` borrow above.
        Verdict::Abort => std::panic::resume_unwind(Box::new(LoadAborted)),
    }
}

/// The bytes an object holds beyond its fixed size: strings, names and stream content, nested
/// ones included (`lopdf` bounds the nesting depth).
fn object_bytes(object: &Object) -> usize {
    match object {
        Object::String(bytes, _) | Object::Name(bytes) => bytes.len(),
        Object::Array(items) => items.iter().map(object_bytes).sum(),
        Object::Dictionary(dict) => dict_bytes(dict),
        Object::Stream(stream) => dict_bytes(&stream.dict) + stream.content.len(),
        _ => 0,
    }
}

fn dict_bytes(dict: &Dictionary) -> usize {
    dict.iter()
        .map(|(key, value)| key.len() + object_bytes(value))
        .sum()
}

fn charge_stream(budget: &mut Budget, stream: &mut Stream) {
    budget.charge(dict_bytes(&stream.dict));
    if is_never_read(&stream.dict) {
        // `/Length 0`: nothing for `lopdf` to read back later either.
        stream.set_plain_content(Vec::new());
        return;
    }
    if stream.content.is_empty() && stream.start_position.is_some() {
        // `lopdf` could not resolve `/Length` while parsing and copies the content out of the
        // file after this filter ran: charge the most it can copy.
        let start = stream.start_position.unwrap_or_default();
        budget.charge(budget.file_len.saturating_sub(start));
        return;
    }
    let Some(filters) = stream_filters(&stream.dict) else {
        // No `/Filter`: the bytes are a copy of the file's own, but streams may overlap, so
        // `n` of them can copy the same stretch `n` times.
        budget.charge(stream.content.len());
        return;
    };
    if budget.failures >= MAX_PDF_STREAM_DECODE_FAILURES
        || !filters
            .iter()
            .all(|f| DECODABLE_FILTERS.contains(&f.as_slice()))
    {
        stream.set_plain_content(Vec::new());
        return;
    }
    match stream.decompress_with_limit(budget.remaining) {
        Ok(()) => budget.charge(stream.content.len()),
        Err(lopdf::Error::Decompress(DecompressError::MemoryLimitExceeded { .. })) => {
            budget.exceeded = true;
        }
        Err(_) => {
            // Never decoded again (by `lopdf` either): the work it took is bounded by the budget
            // and the failure count.
            budget.failures += 1;
            stream.set_plain_content(Vec::new());
        }
    }
}

/// `/Filter` as names; `None` when there is none, an empty list naming an unusable filter.
fn stream_filters(dict: &Dictionary) -> Option<Vec<Vec<u8>>> {
    match dict.get(b"Filter").ok()? {
        Object::Name(name) => Some(vec![name.clone()]),
        Object::Array(items) => Some(
            items
                .iter()
                .map(|item| item.as_name().map(<[u8]>::to_vec).unwrap_or_default())
                .collect(),
        ),
        _ => Some(vec![Vec::new()]),
    }
}

/// Streams text extraction never reads: images, form XObjects, font programs, metadata,
/// attachments, functions, shadings and patterns.
fn is_never_read(dict: &Dictionary) -> bool {
    let name = |key: &[u8]| dict.get(key).and_then(Object::as_name).ok();
    matches!(
        name(b"Subtype"),
        Some(b"Image" | b"Form" | b"PS" | b"XML" | b"Type1C" | b"CIDFontType0C" | b"OpenType")
    ) || matches!(
        name(b"Type"),
        Some(b"XObject" | b"Metadata" | b"EmbeddedFile")
    ) || [
        &b"Length1"[..],
        b"Length2",
        b"Length3",
        b"FunctionType",
        b"ShadingType",
        b"PatternType",
    ]
    .iter()
    .any(|key| dict.has(key))
}

/// How many `/Prev` and `/XRefStm` names the raw file holds (`#xx` escapes decoded). Every
/// cross-reference section after the first is named by one; streams cannot hide one, since a
/// trailer or cross-reference stream dictionary is never inside a compressed object stream.
fn count_xref_section_names(bytes: &[u8]) -> usize {
    raw_names(bytes)
        .filter(|(name, _)| name.is(b"Prev") || name.is(b"XRefStm"))
        .count()
}

/// How many object-stream containers the raw file may hold: its `/First` names that are not
/// followed by an indirect reference (an outline item's `/First`).
///
/// `lopdf` decodes a container, and keeps the objects it parsed from it until the load ends,
/// whenever it resolves an object through it: a stream whose `/Length` is a reference to an
/// object in a container makes it do so before the load filter sees the stream or the container
/// (#77 re-check N-1). It reads the container's `/First` as a direct integer and keeps nothing
/// from a non-empty container without one. A container is a stream, so its dictionary is in the
/// raw file, never inside another object stream; `/Type /ObjStm` is not what is counted, because
/// `lopdf` does not require it of a container it resolves an object through.
fn count_object_stream_containers(bytes: &[u8]) -> usize {
    raw_names(bytes)
        .filter(|(name, end)| name.is(b"First") && !starts_with_reference(&bytes[*end..]))
        .count()
}

/// Whether `bytes` starts with an indirect reference (`n g R`) spelled with white space only
/// and numbers in range, which `lopdf` always reads as a reference. Any other spelling (a
/// comment in between, a sign, an out-of-range number) is not taken for one, so that a container
/// is never left uncounted.
fn starts_with_reference(bytes: &[u8]) -> bool {
    let Some((number, rest)) = leading_number(skip_pdf_whitespace(bytes)) else {
        return false;
    };
    let Some((generation, rest)) = leading_number(skip_pdf_whitespace(rest)) else {
        return false;
    };
    u32::try_from(number).is_ok()
        && u16::try_from(generation).is_ok()
        && skip_pdf_whitespace(rest).first() == Some(&b'R')
}

/// The unsigned decimal number `bytes` starts with, and what follows it.
fn leading_number(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let value = bytes[..digits].iter().try_fold(0u64, |value, &digit| {
        value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
    })?;
    Some((value, &bytes[digits..]))
}

const fn is_pdf_whitespace(b: u8) -> bool {
    matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

fn skip_pdf_whitespace(bytes: &[u8]) -> &[u8] {
    let blanks = bytes.iter().take_while(|&&b| is_pdf_whitespace(b)).count();
    &bytes[blanks..]
}

/// The first nine bytes of a name: enough to tell apart every name looked for here.
struct ShortName {
    bytes: [u8; 9],
    len: usize,
}

impl ShortName {
    fn is(&self, name: &[u8]) -> bool {
        &self.bytes[..self.len] == name
    }
}

/// Every name in the raw file as `lopdf` reads one (a `#` and two hexadecimal digits stand for
/// one byte; any other `#` ends the name), with the offset just after it.
fn raw_names(bytes: &[u8]) -> impl Iterator<Item = (ShortName, usize)> + '_ {
    const fn is_delimiter_or_space(b: u8) -> bool {
        is_pdf_whitespace(b)
            || matches!(
                b,
                b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
            )
    }
    fn hex(b: u8) -> Option<u8> {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    }
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < bytes.len() && bytes[i] != b'/' {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        i += 1;
        let mut name = ShortName {
            bytes: [0; 9],
            len: 0,
        };
        while i < bytes.len() && !is_delimiter_or_space(bytes[i]) {
            let byte = if bytes[i] == b'#' {
                let high = bytes.get(i + 1).copied().and_then(hex);
                let low = bytes.get(i + 2).copied().and_then(hex);
                let (Some(high), Some(low)) = (high, low) else {
                    break;
                };
                i += 3;
                high << 4 | low
            } else {
                i += 1;
                bytes[i - 1]
            };
            if name.len < name.bytes.len() {
                name.bytes[name.len] = byte;
                name.len += 1;
            }
        }
        Some((name, i))
    })
}

// ---------------------------------------------------------------------------------------------
// Page text
// ---------------------------------------------------------------------------------------------

/// The raw (unscrubbed) text of one page, at most about `cap` bytes.
fn page_text(
    doc: &Document,
    page_id: ObjectId,
    cap: usize,
    deadline: Instant,
) -> Result<String, PdfRejection> {
    let is_bomb = |err: &lopdf::Error| {
        matches!(
            err,
            lopdf::Error::Decompress(DecompressError::MemoryLimitExceeded { .. })
        )
    };
    let fonts = doc.get_page_fonts(page_id).unwrap_or_default();
    if fonts.len() > MAX_PDF_FONTS_PER_PAGE {
        return Err(PdfRejection::TooComplex);
    }
    let mut encodings: BTreeMap<Vec<u8>, Encoding<'_>> = BTreeMap::new();
    for (name, font) in fonts {
        match font.get_font_encoding_with_limit(doc, MAX_PDF_PAGE_CONTENT_BYTES) {
            Ok(encoding) => {
                encodings.insert(name, encoding);
            }
            Err(err) if is_bomb(&err) => return Err(PdfRejection::DecompressionBomb),
            Err(_) => {}
        }
    }
    let content = match doc.get_page_content_with_limit(page_id, MAX_PDF_PAGE_CONTENT_BYTES) {
        Ok(content) => Zeroizing::new(content),
        Err(err) if is_bomb(&err) => return Err(PdfRejection::DecompressionBomb),
        Err(_) => return Ok(String::new()),
    };
    let mut text = String::new();
    let mut font: Option<&Encoding<'_>> = None;
    for (n, operation) in Content::decode_iter(&content).enumerate() {
        if n % DEADLINE_CHECK_OPS == 0 && Instant::now() >= deadline {
            return Err(PdfRejection::Timeout);
        }
        // Text after a syntax error is not trusted to be in order; keep what came before.
        let Ok(operation) = operation else { break };
        let operands = operation.operands.as_slice();
        match operation.operator.as_str() {
            "Tf" => {
                font = operands
                    .first()
                    .and_then(|o| o.as_name().ok())
                    .and_then(|name| encodings.get(name));
            }
            "Tj" | "TJ" => show_text(&mut text, font, operands, cap),
            // `'` is `T* Tj`; `"` is `aw ac string "`, also moving to the next line first.
            "'" => {
                new_line(&mut text);
                show_text(&mut text, font, operands, cap);
            }
            "\"" => {
                new_line(&mut text);
                show_text(&mut text, font, operands.get(2..3).unwrap_or_default(), cap);
            }
            "T*" | "ET" => new_line(&mut text),
            // A move to another line (`ty != 0`) ends the line; a move along it is a gap.
            "Td" | "TD" => match operands.get(1).and_then(number) {
                Some(ty) if ty != 0.0 => new_line(&mut text),
                _ => gap(&mut text),
            },
            "Tm" => new_line(&mut text),
            _ => {}
        }
        if text.len() > cap {
            break;
        }
    }
    Ok(text)
}

fn number(object: &Object) -> Option<f64> {
    match object {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(r) => Some(*r),
        _ => None,
    }
}

fn new_line(text: &mut String) {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
}

fn gap(text: &mut String) {
    if !text.is_empty() && !text.ends_with([' ', '\n']) {
        text.push(' ');
    }
}

/// Appends what `Tj`/`TJ` shows, checking `cap` after every string.
fn show_text(text: &mut String, font: Option<&Encoding<'_>>, operands: &[Object], cap: usize) {
    let Some(encoding) = font else { return };
    let show = |bytes: &[u8], text: &mut String| {
        if bytes.len() <= MAX_PDF_STRING_OPERAND_BYTES {
            // An undecodable string adds nothing.
            let _ = encoding.write_to_string(bytes, text);
        }
    };
    for operand in operands {
        match operand {
            Object::String(bytes, _) => show(bytes, text),
            Object::Array(items) => {
                for item in items {
                    match item {
                        Object::String(bytes, _) => show(bytes, text),
                        // A large negative adjustment is a word gap.
                        other if number(other).is_some_and(|n| n < -100.0) => gap(text),
                        _ => {}
                    }
                    if text.len() > cap {
                        return;
                    }
                }
            }
            _ => {}
        }
        if text.len() > cap {
            return;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Scrubbing
// ---------------------------------------------------------------------------------------------

/// Invisible code points beyond [`is_invisible_format`] that can hide or smuggle text: soft hyphen,
/// combining grapheme joiner, Arabic letter mark, Hangul fillers, Mongolian/Khmer invisibles,
/// variation selectors, interlinear annotation and object replacement characters, noncharacters,
/// and Unicode tag characters (invisible ASCII look-alikes used for prompt smuggling).
const fn is_hidden(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFC}'
            | '\u{FFFE}'
            | '\u{FFFF}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Text fit for a prompt and a memory: line breaks normalized (`\r\n`, `\r`, form feed, vertical
/// tab, NEL, line/paragraph separators), every other control character, bidi/zero-width/BOM
/// mark and hidden code point removed, runs of spaces collapsed to one, blank lines collapsed to
/// one, no space at a line's ends and no blank line at either end.
#[must_use]
pub fn scrub_extracted_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut space = false;
    let mut newlines = 0usize;
    for c in raw.chars() {
        let c = match c {
            '\r' | '\n' | '\u{0B}' | '\u{0C}' | '\u{85}' | '\u{2028}' | '\u{2029}' => '\n',
            '\t' => ' ',
            c if c.is_control() || is_invisible_format(c) || is_hidden(c) => continue,
            c if c.is_whitespace() => ' ',
            c => c,
        };
        match c {
            '\n' => {
                newlines += 1;
                space = false;
            }
            ' ' => space = newlines == 0 && !out.is_empty(),
            c => {
                if !out.is_empty() {
                    if newlines >= 2 {
                        out.push_str("\n\n");
                    } else if newlines == 1 {
                        out.push('\n');
                    } else if space {
                        out.push(' ');
                    }
                }
                newlines = 0;
                space = false;
                out.push(c);
            }
        }
    }
    out
}

fn truncate_at_char_boundary(text: &mut String, max: usize) {
    if text.len() <= max {
        return;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
}

// ---------------------------------------------------------------------------------------------
// Chunking (drop folder → semantic recall)
// ---------------------------------------------------------------------------------------------

/// One drop-folder memory's worth of a PDF.
#[derive(Clone, PartialEq, Eq)]
pub struct PdfChunk {
    /// Page the chunk starts on (that of its overlap, if any).
    pub first_page: u32,
    pub last_page: u32,
    pub text: String,
}

impl fmt::Debug for PdfChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PdfChunk")
            .field("first_page", &self.first_page)
            .field("last_page", &self.last_page)
            .field("chars", &self.text.chars().count())
            .finish()
    }
}

/// A piece of a paragraph, with how it joins what comes before it.
struct Unit<'a> {
    page: u32,
    text: &'a str,
    /// `"\n\n"` for a new paragraph, `"\n"`/`" "` for the next piece of a split one.
    joiner: &'static str,
}

/// Splits pages into chunks of at most [`PDF_CHUNK_CHARS`] characters, each but the first
/// starting with up to [`PDF_CHUNK_OVERLAP_CHARS`] characters (whole words where possible) from
/// the end of the one before. Paragraphs (blank-line separated) are kept whole when they fit;
/// a longer one is cut at a line break, then a sentence end, then a space, and only as a last
/// resort inside a word. Deterministic: the same pages always give the same chunks.
#[must_use]
pub fn chunk_pdf_pages(pages: &[PdfPage]) -> Vec<PdfChunk> {
    // Room for an overlap and a joiner in front of every unit.
    const MAX_UNIT: usize = PDF_CHUNK_CHARS - PDF_CHUNK_OVERLAP_CHARS - 2;
    let mut units = Vec::new();
    for page in pages {
        for paragraph in page
            .text
            .split("\n\n")
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            let mut joiner = "\n\n";
            let mut rest = paragraph;
            while !rest.is_empty() {
                let (piece, next, cut) = split_piece(rest, MAX_UNIT);
                units.push(Unit {
                    page: page.number,
                    text: piece,
                    joiner,
                });
                joiner = cut;
                rest = next;
            }
        }
    }

    let mut chunks = Vec::new();
    let mut text = String::new();
    let mut chars = 0usize;
    let mut first_page = 0;
    let mut last_page = 0;
    let mut fresh = false;
    for unit in units {
        let unit_chars = unit.text.chars().count();
        if fresh && chars + unit.joiner.len() + unit_chars > PDF_CHUNK_CHARS {
            let tail = overlap_tail(&text, PDF_CHUNK_OVERLAP_CHARS).to_owned();
            chunks.push(PdfChunk {
                first_page,
                last_page,
                text: std::mem::take(&mut text),
            });
            chars = tail.chars().count();
            text = tail;
            first_page = last_page;
        }
        if text.is_empty() {
            first_page = unit.page;
        } else {
            text.push_str(unit.joiner);
            chars += unit.joiner.len();
        }
        text.push_str(unit.text);
        chars += unit_chars;
        last_page = unit.page;
        fresh = true;
    }
    if fresh {
        chunks.push(PdfChunk {
            first_page,
            last_page,
            text,
        });
    }
    chunks
}

/// The first piece of `text` of at most `max` characters, the rest (trimmed), and how the rest
/// joins the piece.
fn split_piece(text: &str, max: usize) -> (&str, &str, &'static str) {
    let Some((limit, _)) = text.char_indices().nth(max) else {
        return (text, "", " ");
    };
    let head = &text[..limit];
    let cut = |at: usize, skip: usize, joiner| {
        let piece = text[..at].trim_end();
        (piece, text[at + skip..].trim_start(), joiner)
    };
    // Not so early that a piece is tiny: past half the limit.
    let half = head.len() / 2;
    if let Some(at) = head.rfind('\n').filter(|&at| at > half) {
        return cut(at, 1, "\n");
    }
    if let Some(at) = [". ", "! ", "? "]
        .iter()
        .filter_map(|end| head.rfind(end))
        .max()
        .filter(|&at| at > half)
    {
        return cut(at + 1, 1, " ");
    }
    if let Some(at) = head.rfind(' ').filter(|&at| at > half) {
        return cut(at, 1, " ");
    }
    (head, &text[limit..], "")
}

/// The last `max` characters of `text`, starting after a space or line break when there is one.
fn overlap_tail(text: &str, max: usize) -> &str {
    let count = text.chars().count();
    if count <= max {
        return text.trim_start();
    }
    let start = text.char_indices().nth(count - max).map_or(0, |(i, _)| i);
    let tail = &text[start..];
    let cut_inside_word = !text[..start].ends_with([' ', '\n']);
    if cut_inside_word {
        if let Some(at) = tail.find([' ', '\n']) {
            return tail[at..].trim_start();
        }
    }
    tail.trim_start()
}

#[cfg(test)]
mod tests;
