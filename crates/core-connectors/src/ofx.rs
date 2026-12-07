//! Pure-Rust OFX 1.x (SGML) and 2.x (XML) bank and credit-card statement parser (Issue #76).
//!
//! `.ofx` and `.qfx` (Quicken's OFX with an `INTU.BID` tag) files are read into
//! [`LedgerTransaction`]s (`<STMTTRN>`) and one balance memory per statement (`<LEDGERBAL>`), all
//! `DomainTag::Finance` + `TrustTaint::UntrustedExternal`.
//!
//! The parser never trusts the document: it is bounded in bytes ([`MAX_OFX_BYTES`]), elements
//! ([`MAX_OFX_ELEMENTS`]), nesting ([`MAX_OFX_DEPTH`]), transactions ([`MAX_OFX_TRANSACTIONS`]) and
//! field length ([`MAX_OFX_FIELD_CHARS`]), builds its tree iteratively (no recursion an input can
//! drive), and has no dependency beyond `std`, `chrono` and `sha2`.
//!
//! SGML leaves may omit their end tag (`<TRNAMT>-12.34` then the next tag). In OFX only leaves may
//! do so, so an element still open when an ancestor closes is a leaf with an omitted end tag: it
//! is closed as an empty leaf and whatever was parsed after it is moved up to its parent.
//!
//! Identity: a transaction is `(account, FITID)`, which the OFX spec makes unique per account. The
//! dedup key is namespaced by [`OFX_DEDUP_NAMESPACE`] rather than the source slug, so the same
//! statement imported through a drop folder and through `POST /finance/import` is stored once. The
//! account number itself is never stored: the account label keeps only its last four characters,
//! and the dedup identity uses a SHA-256 of it.
//!
//! Not read: investment statements (`<INVSTMTRS>`), loan and 401(k) statements, and `<CURRENCY>`
//! conversion rates (amounts are stored in the statement's `<CURDEF>`).

#![forbid(unsafe_code)]

use std::collections::HashMap;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use core_types::{DomainTag, LedgerTransaction, MemoryEntry, TrustTaint};
use sha2::{Digest, Sha256};

use crate::drop_folder::{parse_amount_cents, CsvParseOutput, MAX_ERRORS_PER_FILE};
use crate::error::ConnectorError;
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, hex_encode, IngestItem, IngestRecord,
    DEFAULT_MAX_PAYLOAD_BYTES,
};
use crate::webhook::validate_timestamp_bounds;

/// Largest OFX document read (8 MiB, the drop-folder file cap).
pub const MAX_OFX_BYTES: usize = DEFAULT_MAX_PAYLOAD_BYTES;
/// Most tags and text runs tokenized from one document.
pub const MAX_OFX_ELEMENTS: usize = 400_000;
/// Deepest aggregate nesting accepted (real statements nest about 8 deep).
pub const MAX_OFX_DEPTH: usize = 64;
/// Most `<STMTTRN>` read from one document; later ones are reported as one error.
pub const MAX_OFX_TRANSACTIONS: usize = 50_000;
/// Longest field value kept (names, memos); longer values are cut at a character boundary.
pub const MAX_OFX_FIELD_CHARS: usize = 512;
/// The namespace of OFX dedup keys: OFX identity is the account and FITID, not the import path.
pub const OFX_DEDUP_NAMESPACE: &str = "ofx";
/// The text every OFX balance memory `source_ref` starts with.
pub const OFX_BALANCE_REF_PREFIX: &str = "ofx:";

/// Whether `bytes` look like an OFX/QFX document (SGML header, XML processing instruction, or an
/// `<OFX>` root near the start).
#[must_use]
pub fn looks_like_ofx(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(4096)];
    let head = String::from_utf8_lossy(head).to_ascii_uppercase();
    let trimmed = head.trim_start_matches('\u{feff}').trim_start();
    trimmed.starts_with("OFXHEADER") || head.contains("<?OFX") || head.contains("<OFX>")
}

/// Parses an OFX 1.x (SGML) or 2.x (XML) document into ledger transactions and balance memories.
///
/// Malformed transactions are reported in `errors` (at most [`MAX_ERRORS_PER_FILE`]) without
/// dropping the valid ones; a document that is not OFX at all, too large, too deep or unterminated
/// is an `Err`.
pub fn parse_ofx(
    bytes: &[u8],
    now: DateTime<Utc>,
) -> Result<CsvParseOutput, ConnectorError> {
    if bytes.len() > MAX_OFX_BYTES {
        return Err(ConnectorError::PayloadTooLarge {
            size: bytes.len(),
            max_bytes: MAX_OFX_BYTES,
        });
    }
    let text = decode_ofx_bytes(bytes);
    let tokens = tokenize(&text)?;
    let root = build_tree(tokens)?;

    let org = find_first(&root, "FI")
        .and_then(|fi| child_value(fi, "ORG"))
        .map(|org| clean_field(org, 40));

    let mut out = CsvParseOutput::default();
    let mut suppressed = 0usize;
    let mut transactions_seen = 0usize;
    let mut statements = Vec::new();
    collect_all(&root, &["STMTRS", "CCSTMTRS"], &mut statements);
    if statements.is_empty() {
        return Err(ConnectorError::ParseError(
            "OFX document has no bank or credit-card statement".to_owned(),
        ));
    }

    for statement in statements {
        let account = StatementAccount::read(statement, org.as_deref());
        let currency = child_value(statement, "CURDEF")
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_alphabetic()))
            .unwrap_or_else(|| "USD".to_owned());

        let mut occurrences: HashMap<(String, String, i64), usize> = HashMap::new();
        if let Some(list) = child(statement, "BANKTRANLIST") {
            for trn in list.children.iter().filter(|c| c.name == "STMTTRN") {
                transactions_seen += 1;
                if transactions_seen > MAX_OFX_TRANSACTIONS {
                    suppressed += 1;
                    continue;
                }
                match transaction(&account, &currency, trn, &mut occurrences) {
                    Ok(item) => out.items.push(item),
                    Err(msg) => push_error(&mut out.errors, &mut suppressed, msg),
                }
            }
        }

        if let Some(ledger) = child(statement, "LEDGERBAL") {
            match balance_memory(&account, &currency, ledger, child(statement, "AVAILBAL"), now) {
                Ok(item) => out.items.push(item),
                Err(msg) => push_error(&mut out.errors, &mut suppressed, msg),
            }
        }
    }

    if transactions_seen > MAX_OFX_TRANSACTIONS {
        out.errors.push(format!(
            "OFX has more than {MAX_OFX_TRANSACTIONS} transactions; the rest were skipped"
        ));
    }
    if suppressed > 0 {
        out.errors.push(format!(
            "OFX suppressed {suppressed} additional error(s) after reaching cap of {MAX_ERRORS_PER_FILE}"
        ));
    }
    Ok(out)
}

/// UTF-8 when valid, else Latin-1 (OFX 1.x files are often `CHARSET:1252`).
fn decode_ofx_bytes(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

fn push_error(errors: &mut Vec<String>, suppressed: &mut usize, msg: String) {
    if errors.len() < MAX_ERRORS_PER_FILE {
        errors.push(msg);
    } else {
        *suppressed += 1;
    }
}

// ---------------------------------------------------------------------------
// Tokenizer and tree
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Open(String),
    /// `<TAG/>`: an empty element.
    Empty(String),
    Close(String),
    Text(String),
}

fn tokenize(text: &str) -> Result<Vec<Token>, ConnectorError> {
    let upper = text.to_ascii_uppercase();
    let start = upper.find("<OFX>").or_else(|| upper.find("<OFX ")).ok_or_else(|| {
        ConnectorError::ParseError("not an OFX document (no <OFX> root)".to_owned())
    })?;
    let mut tokens = Vec::new();
    let mut rest = &text[start..];
    while !rest.is_empty() {
        if tokens.len() >= MAX_OFX_ELEMENTS {
            return Err(ConnectorError::ParseError(format!(
                "OFX document has more than {MAX_OFX_ELEMENTS} elements"
            )));
        }
        let Some(lt) = rest.find('<') else {
            push_text(&mut tokens, rest);
            break;
        };
        if lt > 0 {
            push_text(&mut tokens, &rest[..lt]);
        }
        rest = &rest[lt..];
        if let Some(after) = rest.strip_prefix("<!--") {
            let end = after.find("-->").ok_or_else(|| unterminated("comment"))?;
            rest = &after[end + 3..];
            continue;
        }
        if rest.starts_with("<?") || rest.starts_with("<!") {
            let end = rest.find('>').ok_or_else(|| unterminated("declaration"))?;
            rest = &rest[end + 1..];
            continue;
        }
        let end = rest.find('>').ok_or_else(|| unterminated("tag"))?;
        let inner = &rest[1..end];
        rest = &rest[end + 1..];
        let (closing, inner) = match inner.strip_prefix('/') {
            Some(name) => (true, name),
            None => (false, inner),
        };
        let (self_closing, inner) = match inner.trim_end().strip_suffix('/') {
            Some(name) => (true, name),
            None => (false, inner),
        };
        // Attributes (OFX 2.x has none on elements, but tolerate them) are dropped.
        let name = inner.split_whitespace().next().unwrap_or("");
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        {
            return Err(ConnectorError::ParseError(
                "OFX document has a malformed tag".to_owned(),
            ));
        }
        let name = name.to_ascii_uppercase();
        tokens.push(if closing {
            Token::Close(name)
        } else if self_closing {
            Token::Empty(name)
        } else {
            Token::Open(name)
        });
    }
    Ok(tokens)
}

fn unterminated(what: &str) -> ConnectorError {
    ConnectorError::ParseError(format!("OFX document has an unterminated {what}"))
}

fn push_text(tokens: &mut Vec<Token>, raw: &str) {
    let trimmed = raw.trim();
    if !trimmed.is_empty() {
        tokens.push(Token::Text(decode_entities(trimmed)));
    }
}

fn decode_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let decoded = rest.find(';').filter(|&semi| semi <= 10).and_then(|semi| {
            let entity = &rest[1..semi];
            let ch = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                _ => entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                    .or_else(|| entity.strip_prefix('#').and_then(|dec| dec.parse().ok()))
                    .and_then(char::from_u32),
            }?;
            Some((ch, semi))
        });
        match decoded {
            Some((ch, semi)) => {
                out.push(ch);
                rest = &rest[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Default)]
struct Element {
    name: String,
    value: Option<String>,
    children: Vec<Element>,
}

/// Builds the element tree iteratively (see the module docs for omitted SGML end tags).
fn build_tree(tokens: Vec<Token>) -> Result<Element, ConnectorError> {
    let mut stack: Vec<Element> = vec![Element::default()];
    let mut tokens = tokens.into_iter().peekable();
    while let Some(token) = tokens.next() {
        match token {
            Token::Open(name) => {
                if let Some(Token::Text(_)) = tokens.peek() {
                    let Some(Token::Text(value)) = tokens.next() else {
                        unreachable!("peeked a text token");
                    };
                    if matches!(tokens.peek(), Some(Token::Close(close)) if *close == name) {
                        tokens.next();
                    }
                    attach(&mut stack, Element { name, value: Some(value), children: Vec::new() });
                } else {
                    if stack.len() > MAX_OFX_DEPTH {
                        return Err(ConnectorError::ParseError(format!(
                            "OFX document nests deeper than {MAX_OFX_DEPTH} levels"
                        )));
                    }
                    stack.push(Element { name, value: None, children: Vec::new() });
                }
            }
            Token::Empty(name) => {
                attach(&mut stack, Element { name, value: None, children: Vec::new() });
            }
            Token::Close(name) => {
                let Some(target) = stack.iter().skip(1).rposition(|e| e.name == name) else {
                    // A stray end tag (or one closing a leaf already closed) changes nothing.
                    continue;
                };
                let target = target + 1;
                while stack.len() > target + 1 {
                    close_implicitly(&mut stack);
                }
                let done = stack.pop().expect("target is on the stack");
                attach(&mut stack, done);
            }
            // Text outside a leaf (after an aggregate closed) carries nothing OFX defines.
            Token::Text(_) => {}
        }
    }
    while stack.len() > 1 {
        close_implicitly(&mut stack);
    }
    Ok(stack.pop().expect("root"))
}

fn attach(stack: &mut [Element], element: Element) {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(element);
    }
}

/// Closes the innermost open element as a leaf whose end tag was omitted: it becomes an empty
/// leaf and the elements parsed after it are its siblings.
fn close_implicitly(stack: &mut Vec<Element>) {
    let Some(mut open) = stack.pop() else {
        return;
    };
    let hoisted = std::mem::take(&mut open.children);
    attach(stack, open);
    if let Some(parent) = stack.last_mut() {
        parent.children.extend(hoisted);
    }
}

fn child<'a>(element: &'a Element, name: &str) -> Option<&'a Element> {
    element.children.iter().find(|c| c.name == name)
}

fn child_value<'a>(element: &'a Element, name: &str) -> Option<&'a str> {
    child(element, name)
        .and_then(|c| c.value.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// The first element named `name`, breadth-first.
fn find_first<'a>(root: &'a Element, name: &str) -> Option<&'a Element> {
    let mut queue = std::collections::VecDeque::from([root]);
    while let Some(element) = queue.pop_front() {
        if element.name == name {
            return Some(element);
        }
        queue.extend(element.children.iter());
    }
    None
}

/// Every element named one of `names`, in document order (not descending into matches).
fn collect_all<'a>(root: &'a Element, names: &[&str], out: &mut Vec<&'a Element>) {
    let mut stack = vec![root];
    while let Some(element) = stack.pop() {
        if names.contains(&element.name.as_str()) {
            out.push(element);
            continue;
        }
        stack.extend(element.children.iter().rev());
    }
}

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

struct StatementAccount {
    /// What is stored and shown: institution, kind and the last four characters only.
    label: String,
    /// SHA-256 (hex) of the bank id and full account id: the dedup identity, never shown.
    identity: String,
}

impl StatementAccount {
    fn read(statement: &Element, org: Option<&str>) -> Self {
        let from = child(statement, "BANKACCTFROM").or_else(|| child(statement, "CCACCTFROM"));
        let account_id = from.and_then(|f| child_value(f, "ACCTID")).unwrap_or("");
        let bank_id = from.and_then(|f| child_value(f, "BANKID")).unwrap_or("");
        let kind = if statement.name == "CCSTMTRS" {
            "credit card".to_owned()
        } else {
            from.and_then(|f| child_value(f, "ACCTTYPE"))
                .map(|t| clean_field(t, 20).to_ascii_lowercase())
                .unwrap_or_else(|| "account".to_owned())
        };
        let digits: Vec<char> = account_id.chars().filter(char::is_ascii_alphanumeric).collect();
        let last4: String = digits[digits.len().saturating_sub(4)..].iter().collect();
        let mut label = match org {
            Some(org) if !org.is_empty() => format!("{org} {kind}"),
            _ => kind,
        };
        if !last4.is_empty() {
            label.push_str(&format!(" \u{2022}\u{2022}{last4}"));
        }
        let mut hasher = Sha256::new();
        hasher.update(b"ofx:account:v1:");
        hasher.update((bank_id.len() as u64).to_be_bytes());
        hasher.update(bank_id.as_bytes());
        hasher.update(account_id.as_bytes());
        let identity = hex_encode(&hasher.finalize()[..16]);
        Self { label, identity }
    }
}

fn transaction(
    account: &StatementAccount,
    currency: &str,
    trn: &Element,
    occurrences: &mut HashMap<(String, String, i64), usize>,
) -> Result<IngestItem, String> {
    let fitid = child_value(trn, "FITID").map(|f| clean_field(f, 255));
    let at_raw = child_value(trn, "DTPOSTED")
        .or_else(|| child_value(trn, "DTUSER"))
        .ok_or_else(|| ofx_row_error(fitid.as_deref(), "missing DTPOSTED"))?;
    let transacted_at = parse_ofx_datetime(at_raw)
        .map_err(|_| ofx_row_error(fitid.as_deref(), "invalid DTPOSTED"))?;
    let amount_raw = child_value(trn, "TRNAMT")
        .ok_or_else(|| ofx_row_error(fitid.as_deref(), "missing TRNAMT"))?;
    let amount_cents = parse_ofx_amount_cents(amount_raw)
        .map_err(|_| ofx_row_error(fitid.as_deref(), "invalid TRNAMT"))?;

    let payee_name = child(trn, "PAYEE").and_then(|p| child_value(p, "NAME"));
    let name = child_value(trn, "NAME").or(payee_name);
    let memo = child_value(trn, "MEMO").map(|m| clean_field(m, MAX_OFX_FIELD_CHARS));
    let trntype = child_value(trn, "TRNTYPE").map(|t| clean_field(t, 20).to_ascii_uppercase());
    let merchant = name
        .map(|n| clean_field(n, MAX_OFX_FIELD_CHARS))
        .filter(|n| !n.is_empty())
        .or_else(|| memo.clone())
        .or_else(|| trntype.clone())
        .unwrap_or_else(|| "Transaction".to_owned());
    let memo = memo.filter(|m| *m != merchant);

    let date_iso = transacted_at.to_rfc3339();
    let canonical = match &fitid {
        Some(fitid) if !fitid.is_empty() => format!("{}\0fitid\0{fitid}", account.identity),
        _ => {
            let key = (date_iso.clone(), merchant.clone(), amount_cents);
            let occurrence = occurrences.entry(key).or_insert(0);
            let index = *occurrence;
            *occurrence += 1;
            format!(
                "{}\0nofitid\0{date_iso}\0{merchant}\0{amount_cents}\0{index}",
                account.identity
            )
        }
    };
    let dedup_key = compute_dedup_key(OFX_DEDUP_NAMESPACE, "ofx:ledger", canonical.as_bytes());
    let tx = LedgerTransaction {
        id: deterministic_uuid(&dedup_key),
        account: account.label.clone(),
        merchant,
        amount_cents,
        currency: currency.to_owned(),
        category: None,
        memo,
        transacted_at,
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
    };
    Ok(IngestItem::new(dedup_key, IngestRecord::LedgerTransaction(tx)))
}

fn ofx_row_error(fitid: Option<&str>, what: &str) -> String {
    // FITIDs are opaque bank ids, not account numbers; still, only their length is reported.
    match fitid {
        Some(f) => format!("OFX transaction (FITID of {} chars): {what}", f.len()),
        None => format!("OFX transaction: {what}"),
    }
}

/// The source ref of an OFX account's balance memories (the hashed account identity, never the
/// number), the same whichever way the statement was imported.
#[must_use]
pub fn ofx_balance_ref(account_identity: &str) -> String {
    format!("{OFX_BALANCE_REF_PREFIX}account:{account_identity}")
}

fn balance_memory(
    account: &StatementAccount,
    currency: &str,
    ledger: &Element,
    available: Option<&Element>,
    now: DateTime<Utc>,
) -> Result<IngestItem, String> {
    let amount_raw =
        child_value(ledger, "BALAMT").ok_or_else(|| "OFX LEDGERBAL: missing BALAMT".to_owned())?;
    let cents =
        parse_ofx_amount_cents(amount_raw).map_err(|_| "OFX LEDGERBAL: invalid BALAMT".to_owned())?;
    let as_of = child_value(ledger, "DTASOF")
        .ok_or_else(|| "OFX LEDGERBAL: missing DTASOF".to_owned())
        .and_then(|raw| parse_ofx_datetime(raw).map_err(|_| "OFX LEDGERBAL: invalid DTASOF".to_owned()))?;
    let available = available
        .and_then(|a| child_value(a, "BALAMT"))
        .and_then(|raw| parse_ofx_amount_cents(raw).ok());

    let label = &account.label;
    let mut content = format!(
        "Account: {label} ({currency}) | Balance: {} | As of: {}",
        format_cents(cents),
        as_of.format("%Y-%m-%d")
    );
    if let Some(available) = available {
        content.push_str(&format!(" | Available: {}", format_cents(available)));
    }
    let canonical = format!("{}\0{}\0{cents}", account.identity, as_of.to_rfc3339());
    let dedup_key = compute_dedup_key(OFX_DEDUP_NAMESPACE, "ofx:balance", canonical.as_bytes());
    let entry = MemoryEntry {
        id: deterministic_uuid(&dedup_key),
        title: format!("Account balance: {label}"),
        content,
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
        source_refs: vec![ofx_balance_ref(&account.identity)],
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    Ok(IngestItem::new(dedup_key, IngestRecord::Memory(entry)))
}

fn format_cents(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let abs = cents.unsigned_abs();
    format!("{sign}{}.{:02}", abs / 100, abs % 100)
}

/// Collapses whitespace and control characters and cuts to `max_chars`.
fn clean_field(raw: &str, max_chars: usize) -> String {
    raw.split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars)
        .collect()
}

/// Parses an OFX amount (`-12.34`, `+5`, `1234.5`, the comma decimal `-12,34` some banks use,
/// and trailing zero decimals such as `10.000`) into exact cents.
pub fn parse_ofx_amount_cents(raw: &str) -> Result<i64, ConnectorError> {
    let mut s = raw.trim().to_owned();
    if s.contains(',') && !s.contains('.') && s.matches(',').count() == 1 {
        s = s.replace(',', ".");
    }
    if let Some((whole, frac)) = s.split_once('.') {
        if frac.len() > 2 {
            let (keep, extra) = frac.split_at(2);
            if !extra.bytes().all(|b| b == b'0') {
                return Err(ConnectorError::ParseError(format!(
                    "OFX amount has sub-cent precision: '{raw}'"
                )));
            }
            s = format!("{whole}.{keep}");
        }
    }
    if s.contains(',') {
        return Err(ConnectorError::ParseError(format!("invalid OFX amount: '{raw}'")));
    }
    parse_amount_cents(&s)
}

/// Parses an OFX date-time: `YYYYMMDD[HHMM[SS[.XXX]]][[+-]H[.MM]:TZ]`, UTC when no offset is given.
pub fn parse_ofx_datetime(raw: &str) -> Result<DateTime<Utc>, ConnectorError> {
    let bad = || ConnectorError::ParseError(format!("invalid OFX date: '{raw}'"));
    let s = raw.trim();
    let (main, offset) = match s.split_once('[') {
        Some((main, tz)) => {
            let tz = tz.strip_suffix(']').ok_or_else(bad)?;
            let offset = tz.split(':').next().unwrap_or("").trim();
            (main, Some(parse_ofx_offset_minutes(offset).ok_or_else(bad)?))
        }
        None => (s, None),
    };
    let (digits, _fraction) = match main.split_once('.') {
        Some((digits, fraction)) if fraction.bytes().all(|b| b.is_ascii_digit()) => (digits, fraction),
        Some(_) => return Err(bad()),
        None => (main, ""),
    };
    if !digits.bytes().all(|b| b.is_ascii_digit()) || !matches!(digits.len(), 8 | 12 | 14) {
        return Err(bad());
    }
    let num = |range: std::ops::Range<usize>| -> Result<u32, ConnectorError> {
        digits.get(range).and_then(|p| p.parse().ok()).ok_or_else(bad)
    };
    let year = i32::try_from(num(0..4)?).map_err(|_| bad())?;
    let date = NaiveDate::from_ymd_opt(year, num(4..6)?, num(6..8)?).ok_or_else(bad)?;
    let (hour, minute, second) = match digits.len() {
        8 => (0, 0, 0),
        12 => (num(8..10)?, num(10..12)?, 0),
        _ => (num(8..10)?, num(10..12)?, num(12..14)?),
    };
    let local = date.and_hms_opt(hour, minute, second).ok_or_else(bad)?;
    let utc = local.and_utc() - Duration::minutes(i64::from(offset.unwrap_or(0)));
    validate_timestamp_bounds(utc)
}

/// The offset of an OFX time zone in minutes: `-5`, `+10`, `0`, or `+5.30` (the part after `.` is
/// minutes, as banks write India's `+5:30`).
fn parse_ofx_offset_minutes(raw: &str) -> Option<i32> {
    if raw.is_empty() {
        return Some(0);
    }
    let (negative, rest) = match raw.as_bytes()[0] {
        b'-' => (true, &raw[1..]),
        b'+' => (false, &raw[1..]),
        _ => (false, raw),
    };
    let (hours, minutes) = rest.split_once('.').unwrap_or((rest, "0"));
    if hours.is_empty()
        || hours.len() > 2
        || minutes.len() > 2
        || !hours.bytes().all(|b| b.is_ascii_digit())
        || !minutes.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let hours: i32 = hours.parse().ok()?;
    let minutes: i32 = minutes.parse().ok()?;
    if hours > 14 || minutes > 59 {
        return None;
    }
    let total = hours * 60 + minutes;
    Some(if negative { -total } else { total })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap()
    }

    fn ledger(items: &[IngestItem]) -> Vec<LedgerTransaction> {
        items
            .iter()
            .filter_map(|i| match i.record.clone().into_local_payload() {
                IngestRecord::LedgerTransaction(tx) => Some(tx),
                _ => None,
            })
            .collect()
    }

    fn memories(items: &[IngestItem]) -> Vec<MemoryEntry> {
        items
            .iter()
            .filter_map(|i| match i.record.clone().into_local_payload() {
                IngestRecord::Memory(m) => Some(m),
                _ => None,
            })
            .collect()
    }

    const SGML: &str = "OFXHEADER:100\r\nDATA:OFXSGML\r\nVERSION:102\r\nSECURITY:NONE\r\nENCODING:USASCII\r\nCHARSET:1252\r\n\r\n\
<OFX>\r\n<SIGNONMSGSRSV1><SONRS><STATUS><CODE>0<SEVERITY>INFO</STATUS><DTSERVER>20261130120000[-5:EST]<LANGUAGE>ENG<FI><ORG>Example Credit Union<FID>1234</FI></SONRS></SIGNONMSGSRSV1>\r\n\
<BANKMSGSRSV1><STMTTRNRS><TRNUID>1<STATUS><CODE>0<SEVERITY>INFO</STATUS><STMTRS><CURDEF>USD\r\n\
<BANKACCTFROM><BANKID>123456789<ACCTID>000987654321<ACCTTYPE>CHECKING</BANKACCTFROM>\r\n\
<BANKTRANLIST><DTSTART>20261101<DTEND>20261130\r\n\
<STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20261115120000.000[-5:EST]<TRNAMT>-42.17<FITID>T-1001<NAME>GROCERY &amp; MORE #12<MEMO>POS PURCHASE</STMTTRN>\r\n\
<STMTTRN><TRNTYPE>CREDIT<DTPOSTED>20261120<TRNAMT>1500.00<FITID>T-1002<NAME>PAYROLL</STMTTRN>\r\n\
<STMTTRN><TRNTYPE>DEBIT<DTPOSTED>2026112<TRNAMT>-1.00<FITID>T-BAD</STMTTRN>\r\n\
</BANKTRANLIST><LEDGERBAL><BALAMT>2345.67<DTASOF>20261130</LEDGERBAL><AVAILBAL><BALAMT>2300.00<DTASOF>20261130</AVAILBAL>\r\n\
</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>\r\n";

    /// Issue #76: an OFX 1.x SGML statement (leaves without end tags) yields its transactions with
    /// exact cents and UTC times, the ledger balance as a memory, a per-row error for the broken
    /// one, and never the full account number.
    #[test]
    fn sgml_statement_yields_transactions_balance_and_row_errors() {
        let out = parse_ofx(SGML.as_bytes(), now()).expect("parsed");
        let txs = ledger(&out.items);
        assert_eq!(txs.len(), 2, "errors: {:?}", out.errors);
        assert_eq!(txs[0].amount_cents, -4217);
        assert_eq!(txs[0].merchant, "GROCERY & MORE #12");
        assert_eq!(txs[0].memo.as_deref(), Some("POS PURCHASE"));
        assert_eq!(txs[0].transacted_at, Utc.with_ymd_and_hms(2026, 11, 15, 17, 0, 0).unwrap());
        assert_eq!(txs[1].amount_cents, 150_000);
        for tx in &txs {
            assert_eq!(tx.domain, DomainTag::Finance);
            assert_eq!(tx.trust, TrustTaint::UntrustedExternal);
            assert_eq!(tx.currency, "USD");
            assert_eq!(tx.account, "Example Credit Union checking \u{2022}\u{2022}4321");
            assert!(!tx.account.contains("987654321"));
        }
        assert_eq!(out.errors.len(), 1, "{:?}", out.errors);
        assert!(out.errors[0].contains("invalid DTPOSTED"));

        let balances = memories(&out.items);
        assert_eq!(balances.len(), 1);
        assert_eq!(balances[0].domain, DomainTag::Finance);
        assert_eq!(balances[0].trust, TrustTaint::UntrustedExternal);
        assert!(balances[0].content.contains("Balance: 2345.67"), "{}", balances[0].content);
        assert!(balances[0].content.contains("Available: 2300.00"));
        assert!(balances[0].content.contains("As of: 2026-11-30"));
        assert!(!balances[0].content.contains("987654321"));
    }

    /// The same statement as OFX 2.x XML (every element closed, XML prolog) parses identically,
    /// and its dedup keys match the SGML ones: identity is account + FITID, not syntax or slug.
    #[test]
    fn xml_statement_matches_sgml_identity_across_slugs() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<?OFX OFXHEADER="200" VERSION="211" SECURITY="NONE" OLDFILEUID="NONE" NEWFILEUID="NONE"?>
<OFX><SIGNONMSGSRSV1><SONRS><FI><ORG>Example Credit Union</ORG></FI></SONRS></SIGNONMSGSRSV1>
<BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>USD</CURDEF>
<BANKACCTFROM><BANKID>123456789</BANKID><ACCTID>000987654321</ACCTID><ACCTTYPE>CHECKING</ACCTTYPE></BANKACCTFROM>
<BANKTRANLIST>
<STMTTRN><TRNTYPE>DEBIT</TRNTYPE><DTPOSTED>20261115120000.000[-5:EST]</DTPOSTED><TRNAMT>-42.17</TRNAMT><FITID>T-1001</FITID><NAME>GROCERY &amp; MORE #12</NAME><MEMO>POS PURCHASE</MEMO></STMTTRN>
<STMTTRN><TRNTYPE>CREDIT</TRNTYPE><DTPOSTED>20261120</DTPOSTED><TRNAMT>1500.00</TRNAMT><FITID>T-1002</FITID><NAME>PAYROLL</NAME></STMTTRN>
</BANKTRANLIST><LEDGERBAL><BALAMT>2345.67</BALAMT><DTASOF>20261130</DTASOF></LEDGERBAL>
</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"#;
        let from_xml = parse_ofx(xml.as_bytes(), now()).expect("xml");
        let from_sgml = parse_ofx(SGML.as_bytes(), now()).expect("sgml");
        assert!(from_xml.errors.is_empty(), "{:?}", from_xml.errors);
        let keys = |out: &CsvParseOutput| {
            out.items
                .iter()
                .filter(|i| matches!(i.record.clone().into_local_payload(), IngestRecord::LedgerTransaction(_)))
                .map(|i| i.dedup_key.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(&from_xml), keys(&from_sgml));
        assert_eq!(ledger(&from_xml.items)[0].transacted_at, ledger(&from_sgml.items)[0].transacted_at);
    }

    /// A QFX credit-card statement (`CCSTMTRS`, `INTU.BID`) and a leaf whose value is empty, so its
    /// end tag is omitted with nothing after it: the following fields must stay in the transaction.
    #[test]
    fn qfx_credit_card_and_empty_sgml_leaf_keep_their_siblings() {
        let qfx = "OFXHEADER:100\nDATA:OFXSGML\n\n<OFX><SIGNONMSGSRSV1><SONRS><FI><ORG>B1<FID>10898</FI><INTU.BID>10898</SONRS></SIGNONMSGSRSV1>\
<CREDITCARDMSGSRSV1><CCSTMTTRNRS><CCSTMTRS><CURDEF>EUR<CCACCTFROM><ACCTID>4111111111111111</CCACCTFROM>\
<BANKTRANLIST><STMTTRN><TRNTYPE>DEBIT<MEMO><DTPOSTED>20261102<TRNAMT>-9,99<FITID>cc-1<NAME>CAFE</STMTTRN></BANKTRANLIST>\
</CCSTMTRS></CCSTMTTRNRS></CREDITCARDMSGSRSV1></OFX>";
        let out = parse_ofx(qfx.as_bytes(), now()).expect("qfx");
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        let txs = ledger(&out.items);
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].amount_cents, -999);
        assert_eq!(txs[0].currency, "EUR");
        assert_eq!(txs[0].merchant, "CAFE");
        assert_eq!(txs[0].account, "B1 credit card \u{2022}\u{2022}1111");
    }

    #[test]
    fn rejects_non_ofx_unterminated_and_too_deep_documents() {
        assert!(parse_ofx(b"date,description,amount\n", now()).is_err());
        assert!(parse_ofx(b"<OFX><STMTRS><CURDEF", now()).is_err());
        let deep = format!("<OFX>{}", "<A>".repeat(MAX_OFX_DEPTH + 5));
        assert!(parse_ofx(deep.as_bytes(), now()).is_err());
        // An OFX with no statement is not silently "0 items".
        assert!(parse_ofx(b"<OFX><SIGNONMSGSRSV1></SIGNONMSGSRSV1></OFX>", now()).is_err());
        let huge = vec![b' '; MAX_OFX_BYTES + 1];
        assert!(matches!(
            parse_ofx(&huge, now()),
            Err(ConnectorError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn ofx_dates_and_amounts() {
        assert_eq!(
            parse_ofx_datetime("20261115").unwrap(),
            Utc.with_ymd_and_hms(2026, 11, 15, 0, 0, 0).unwrap()
        );
        assert_eq!(
            parse_ofx_datetime("20261115083000[+5.30:IST]").unwrap(),
            Utc.with_ymd_and_hms(2026, 11, 15, 3, 0, 0).unwrap()
        );
        assert_eq!(
            parse_ofx_datetime("202611150830").unwrap(),
            Utc.with_ymd_and_hms(2026, 11, 15, 8, 30, 0).unwrap()
        );
        for bad in ["2026111", "20261332", "20261115[x:EST]", "20261115.ab", "abc"] {
            assert!(parse_ofx_datetime(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_ofx_amount_cents("-12.34").unwrap(), -1234);
        assert_eq!(parse_ofx_amount_cents("-12,34").unwrap(), -1234);
        assert_eq!(parse_ofx_amount_cents("10.000").unwrap(), 1000);
        assert_eq!(parse_ofx_amount_cents("+5").unwrap(), 500);
        assert!(parse_ofx_amount_cents("1.005").is_err());
        assert!(parse_ofx_amount_cents("1,234,56").is_err());
    }

    #[test]
    fn detects_ofx_documents() {
        assert!(looks_like_ofx(SGML.as_bytes()));
        assert!(looks_like_ofx(b"<?xml version=\"1.0\"?><?OFX OFXHEADER=\"200\"?><OFX>"));
        assert!(!looks_like_ofx(b"Date,Description,Amount\n"));
    }
}
