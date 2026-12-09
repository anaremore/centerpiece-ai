//! Single-binary ephemeral in-memory read-only SQLite tabular engine (`data__inspect`,
//! `data__query`) and RAM-only oversized tool buffers (`TurnBufferPool`, `data__read_buffer`)
//! for Issue #105 (`ADR-071`, Tier A).
//!
//! Security & privacy invariants:
//! - `#![forbid(unsafe_code)]` (crate-wide) — pure safe Rust + bundled `rusqlite` (`:memory:`).
//! - **Zero plaintext files on disk:** Every tabular SQLite database is opened strictly with
//!   `Connection::open_in_memory()` plus `PRAGMA temp_store = MEMORY;` before lockdown, and every
//!   oversized tool buffer lives strictly in `Zeroizing<String>` inside a turn-scoped
//!   [`TurnBufferPool`]. Both are dropped when the turn finishes, errors, is cancelled, or panics
//!   (zeroizing `TurnBufferPool`'s `Zeroizing<String>` entries and closing/freeing the `:memory:`
//!   SQLite connection).
//! - **Defense-in-depth read-only SQL sandbox:** Before any model-supplied SQL is prepared:
//!   1. `PRAGMA query_only = ON;`, `PRAGMA trusted_schema = OFF;`, `PRAGMA cell_size_check = ON;`.
//!   2. Hard `sqlite3_limit` caps (`LENGTH = 4_096`, `SQL_LENGTH`, `COLUMN`, `EXPR_DEPTH`,
//!      `COMPOUND_SELECT`, `VDBE_OP`, `ATTACHED = 0`).
//!   3. Strict SQLite authorizer allowlist permitting ONLY `Select`, `Recursive`, `Read` on the
//!      loaded user table names (never `sqlite_master` / `sqlite_schema`), and `Function` on a
//!      closed list of pure scalar/aggregate/date/math/JSON inspection functions (denying
//!      `load_extension`, `zeroblob`, `randomblob`, `printf`, `format`, `char`, `unicode`,
//!      `instr`, `replace`, etc.).
//!   4. Single-statement scanner rejecting trailing statements after `;` outside quotes/comments.
//!   5. Strict 2-second execution deadline AND deterministic `500_000`-opcode VDBE runtime budget
//!      via `progress_handler` (`2_000`-op stride × `250` ticks) inside `spawn_blocking`, plus an
//!      abort flag triggered immediately if the async future is cancelled/dropped.
//! - **Strict local-only taint:** Every `data__*` tool is `EffectClass::ReadOnly`, registered on
//!   the local in-process MCP server `data`, stays out of the generic keyword ranker, and always
//!   returns `LocalOutputTaint { force_local_only: true, .. }` while monotonically inheriting the
//!   domains of all loaded tables / read buffers. All returned text is escaped via
//!   [`core_router::sanitize_context_data`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{
    atomic::{AtomicBool, AtomicU32, Ordering},
    Arc, Mutex as StdMutex, PoisonError,
};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use core_mcp::{
    EffectClass, LocalMcpTransport, LocalOutputTaint, McpError, McpHost, McpResult,
    McpServerConfig, McpToolCall, McpToolOutput, ToolDescriptor,
};
use core_router::{sanitize_context_data, AttachedText, ToolDefinition, TurnAttachments};
use core_types::{
    sanitize_attachment_name, DomainTag, TaintedContext, TrustTaint, MAX_TABULAR_ATTACHMENT_BYTES,
};
use rusqlite::{
    hooks::{AuthAction, AuthContext, Authorization},
    limits::Limit,
    types::{Value as SqlValue, ValueRef},
    Connection, ErrorCode,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

/// Built-in local MCP server id for the tabular & RAM buffer tools (`data__*`).
pub const DATA_SERVER_ID: &str = "data";

pub(crate) const INSPECT: &str = "inspect";
pub(crate) const QUERY: &str = "query";
pub(crate) const READ_BUFFER: &str = "read_buffer";

/// Unmatchable tool-required keywords so `data__*` tools never enter the generic keyword ranker
/// (`tools::offer`). They are offered solely by `chat::tool_offer` / `chat::use_tools` when the
/// turn carries tabular attachments or active RAM buffers.
const NEVER_RANKED_INSPECT: &str = "data__inspect";
const NEVER_RANKED_QUERY: &str = "data__query";
const NEVER_RANKED_READ_BUFFER: &str = "data__read_buffer";

// ---------------------------------------------------------------------------------------------
// Tabular ingestion & query bounds
// ---------------------------------------------------------------------------------------------

/// Maximum rows ingested per tabular file.
pub const MAX_TABULAR_ROWS: usize = 50_000;
/// Maximum columns ingested per tabular file.
pub const MAX_TABULAR_COLS: usize = 128;
/// Maximum UTF-8 bytes kept for a single cell during ingestion (matches query-time
/// `SQLITE_LIMIT_LENGTH = 4_096` so every ingested cell stays readable during `SELECT`).
pub const MAX_CELL_BYTES: usize = 4_096;
/// Maximum cumulative raw UTF-8 bytes parsed across all tabular files in one turn (8 MiB).
pub const MAX_TABULAR_INPUT_BYTES: usize = MAX_TABULAR_ATTACHMENT_BYTES;
/// Maximum rows returned by a single `data__query` execution.
pub const MAX_QUERY_ROWS: usize = 100;
/// Maximum serialized characters returned by `data__query` before setting `truncated = true`.
pub const MAX_QUERY_OUTPUT_CHARS: usize = 12_000;
/// Maximum SQL string length accepted by `data__query` (bytes).
pub const MAX_SQL_BYTES: usize = 4_096;
/// Maximum SQL query execution time before `progress_handler` aborts the query.
pub const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
/// Approximate SQLite VDBE instructions between `progress_handler` checks.
const PROGRESS_HANDLER_OPS: i32 = 2_000;
/// Maximum `progress_handler` ticks permitted per query (`1_500 * 2_000 = 3_000_000` VDBE opcodes),
/// allowing legitimate 50,000-row `GROUP BY` / `ORDER BY` / `strftime` aggregations while
/// deterministically aborting infinite CTEs and runaway cross-join bombs.
const MAX_PROGRESS_TICKS: u32 = 1_500;
/// Maximum concurrent in-memory SQLite tabular queries across the daemon process so concurrent
/// turns cannot stack multiple transient SQLite sort heaps simultaneously.
const MAX_CONCURRENT_TABULAR_QUERIES: usize = 2;
/// Sample rows captured per table for `data__inspect`.
pub const SAMPLE_ROW_COUNT: usize = 3;
/// Maximum characters of a single cell returned in `data__query` / `data__inspect` output.
const MAX_OUTPUT_CELL_CHARS: usize = 2_000;
/// Maximum tabular attachment characters kept verbatim inline in Zone 3; larger tabular files
/// keep a compact preview + schema hint inline while the full dataset lives in `:memory:` SQLite.
pub const MAX_INLINE_TABULAR_CHARS: usize = 4_000;
/// Head characters kept in the inline preview of an oversized tabular attachment.
const INLINE_TABULAR_PREVIEW_CHARS: usize = 1_500;

// SQLite resource limits applied immediately after table load (before any model SQL runs).
// `SQLITE_LIMIT_LENGTH = 65_536` allows sorting/grouping wide multi-column rows (SQLite applies
// this limit to the full sorter/index record, not just single cells) while still capping
// `group_concat` / `||` string construction at 64 KiB (`instr` and `replace` remain denied).
const SQLITE_CAP_LENGTH_BYTES: i32 = 65_536;
const SQLITE_CAP_SQL_LENGTH_BYTES: i32 = 8_192;
const SQLITE_CAP_COLUMNS: i32 = 128;
const SQLITE_CAP_EXPR_DEPTH: i32 = 32;
const SQLITE_CAP_COMPOUND_SELECT: i32 = 8;
const SQLITE_CAP_VDBE_OP: i32 = 50_000;

// ---------------------------------------------------------------------------------------------
// RAM-only oversized tool buffer bounds
// ---------------------------------------------------------------------------------------------

/// Maximum oversized tool-output buffers kept in RAM during a single chat turn.
pub const MAX_BUFFERS_PER_TURN: usize = 16;
/// Maximum UTF-8 bytes kept for a single buffer in `TurnBufferPool` (1 MiB).
pub const MAX_BUFFER_BYTES: usize = 1024 * 1024;
/// Maximum cumulative UTF-8 bytes across all buffers in a single turn (4 MiB).
pub const MAX_TOTAL_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// Tool outputs longer than this (in characters) are diverted into `TurnBufferPool` with a
/// bounded inline preview + opaque handle (`buf_1`, `buf_2`, ...).
pub const OVERSIZED_TOOL_RESULT_CHARS: usize = 8_000;
/// Head characters included in the inline preview of a buffered tool result.
pub const BUFFER_PREVIEW_CHARS: usize = 1_500;
/// Maximum characters returned by one `data__read_buffer` slice call.
pub const MAX_BUFFER_SLICE_CHARS: usize = 4_000;
/// Default slice size when `max_chars` is omitted in `data__read_buffer`.
pub const DEFAULT_BUFFER_SLICE_CHARS: usize = 2_000;
/// Maximum matching lines returned by `data__read_buffer` substring search.
pub const MAX_BUFFER_SEARCH_MATCHES: usize = 20;
/// Maximum search term characters in `data__read_buffer`.
const MAX_BUFFER_SEARCH_TERM_CHARS: usize = 200;
/// Maximum characters per returned line in `data__read_buffer` search mode.
const MAX_BUFFER_MATCH_LINE_CHARS: usize = 300;
/// Maximum sequential tool rounds allowed in a turn that uses `data__*` tools or buffers
/// (Round 1 + up to 2 read-only `data__*` follow-up rounds before forcing a final answer).
pub const MAX_DATA_TOOL_ROUNDS: usize = 3;

/// Closed allowlist of pure, bounded SQLite scalar/aggregate/date/math/JSON inspection functions
/// permitted by the read-only SQLite authorizer.
///
/// Explicitly EXCLUDES `load_extension`, `randomblob`, `zeroblob`, `printf`, `format`, `char`,
/// `unicode`, `instr`, `replace`, `sqlite_version`, `sqlite_source_id`, `sqlite_compileoption_*`,
/// `changes`, `total_changes`, `last_insert_rowid`, `random`, etc.
const ALLOWED_SQL_FUNCTIONS: &[&str] = &[
    // Aggregates
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "total",
    "group_concat",
    // Conditional / null helpers
    "coalesce",
    "ifnull",
    "nullif",
    "iif",
    // Math
    "abs",
    "round",
    // Bounded string helpers (no printf/format/char/unicode/instr/replace DoS bombs)
    "lower",
    "upper",
    "length",
    "substr",
    "substring",
    "trim",
    "ltrim",
    "rtrim",
    // Type inspection
    "typeof",
    // Date & time
    "date",
    "time",
    "datetime",
    "julianday",
    "strftime",
    // Read-only JSON1 inspection
    "json_extract",
    "json_type",
    "json_array_length",
    // Pattern matching operators (`LIKE`, `GLOB`)
    "like",
    "glob",
];

/// SQL keywords that would require quoting if used directly as an unquoted table name.
const RESERVED_TABLE_WORDS: &[&str] = &[
    "select", "from", "where", "group", "order", "limit", "table", "index", "values", "insert",
    "update", "delete", "create", "drop", "alter", "join", "union", "with", "as", "on", "in",
    "and", "or", "not", "null", "true", "false", "case", "when", "then", "else", "end",
];

// ---------------------------------------------------------------------------------------------
// Tabular types & errors
// ---------------------------------------------------------------------------------------------

/// Supported tabular file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TabularFormat {
    Csv,
    Tsv,
    Jsonl,
}

impl TabularFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Jsonl => "jsonl",
        }
    }
}

/// Inferred SQLite column storage affinity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ColumnType {
    Integer,
    Real,
    Text,
}

impl ColumnType {
    #[must_use]
    pub const fn sql_type(self) -> &'static str {
        match self {
            Self::Integer => "INTEGER",
            Self::Real => "REAL",
            Self::Text => "TEXT",
        }
    }
}

/// Metadata for one column of a loaded table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ColumnSchema {
    pub name: String,
    #[serde(rename = "type")]
    pub col_type: ColumnType,
}

/// Metadata + bounded sample preview for one table loaded into [`TabularEngine`].
#[derive(Clone, Serialize)]
pub struct TableSchema {
    pub table_name: String,
    pub source_file: String,
    pub format: TabularFormat,
    pub row_count: usize,
    pub truncated_rows: bool,
    pub truncated_cols: bool,
    pub columns: Vec<ColumnSchema>,
    pub sample_rows: Vec<Vec<Value>>,
}

impl fmt::Debug for TableSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TableSchema")
            .field("table_name", &self.table_name)
            .field("format", &self.format)
            .field("row_count", &self.row_count)
            .field("cols", &self.columns.len())
            .field("truncated_rows", &self.truncated_rows)
            .field("truncated_cols", &self.truncated_cols)
            .finish_non_exhaustive()
    }
}

/// Non-fatal parse error recorded for one attached tabular file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TabularParseNotice {
    pub source_file: String,
    pub reason: String,
}

/// Result of one read-only `SELECT` query executed via [`TabularEngine::query`].
#[derive(Clone, Serialize)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub row_count: usize,
    pub truncated: bool,
}

impl fmt::Debug for QueryResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueryResult")
            .field("columns", &self.columns.len())
            .field("row_count", &self.row_count)
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

/// Errors produced by tabular ingestion or sandboxed SQL query execution.
#[derive(Debug, thiserror::Error)]
pub enum TabularError {
    #[error("tabular input exceeds the 8 MiB per-turn ingestion cap")]
    InputTooLarge,
    #[error("tabular file has no header or data rows")]
    EmptyTable,
    #[error("invalid JSONL at line {line}: {reason}")]
    InvalidJsonl { line: usize, reason: &'static str },
    #[error("SQL query must not be empty")]
    EmptySql,
    #[error("SQL query exceeds the {MAX_SQL_BYTES}-byte limit")]
    SqlTooLong,
    #[error("SQL query contains a NUL byte")]
    SqlContainsNul,
    #[error("only a single read-only SELECT statement is allowed")]
    MultiStatementNotAllowed,
    #[error("only read-only SELECT or WITH queries are allowed")]
    ReadOnlyStatementRequired,
    #[error("SQL statement rejected by read-only sandbox: {0}")]
    SandboxDenied(String),
    #[error("query exceeded the 2-second execution deadline and was aborted")]
    QueryTimedOut,
    #[error("query exceeded the execution step limit and was aborted")]
    QueryResourceLimit,
    #[error("SQL error: {0}")]
    SqlError(String),
    #[error("internal tabular engine error")]
    Internal,
}

/// Detects whether an attached text file is a supported tabular format (CSV, TSV, or JSONL/NDJSON).
///
/// Extension takes precedence over generic MIME hints (`text/plain`, `application/json`, or
/// browsers/clients that send `.tsv` as `text/csv`).
#[must_use]
pub fn detect_tabular_format(name: &str, mime: &str) -> Option<TabularFormat> {
    let lower_name = name.to_ascii_lowercase();
    if lower_name.ends_with(".tsv") {
        return Some(TabularFormat::Tsv);
    }
    if lower_name.ends_with(".jsonl") || lower_name.ends_with(".ndjson") {
        return Some(TabularFormat::Jsonl);
    }
    if lower_name.ends_with(".csv") {
        return Some(TabularFormat::Csv);
    }
    let essence = mime
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match essence.as_str() {
        "text/csv" => Some(TabularFormat::Csv),
        "text/tab-separated-values" => Some(TabularFormat::Tsv),
        "application/x-ndjson"
        | "application/ndjson"
        | "application/jsonl"
        | "application/jsonlines"
        | "text/jsonl"
        | "text/x-ndjson" => Some(TabularFormat::Jsonl),
        _ => None,
    }
}

/// Whether `attachments` contains at least one tabular text file (`.csv`, `.tsv`, `.jsonl`).
#[must_use]
pub fn has_tabular_attachments(attachments: &TurnAttachments) -> bool {
    attachments
        .texts
        .iter()
        .any(|text| detect_tabular_format(&text.name, text.mime).is_some())
}

// ---------------------------------------------------------------------------------------------
// Identifier sanitization & bounded UTF-8 helpers
// ---------------------------------------------------------------------------------------------

/// Sanitizes a filename into a deterministic safe SQLite table name matching
/// `[a-z][a-z0-9_]{0,31}` (never starting with `sqlite_` and never colliding with `used`).
#[must_use]
pub fn sanitize_table_name(filename: &str, used: &BTreeSet<String>, fallback_index: usize) -> String {
    let clean = sanitize_attachment_name(filename);
    // Strip the final extension (e.g. `.csv`, `.tsv`, `.jsonl`).
    let stem = clean
        .rsplit_once('.')
        .map_or(clean.as_str(), |(base, _)| if base.is_empty() { clean.as_str() } else { base });
    let mut raw = String::with_capacity(stem.len().min(32));
    let mut last_underscore = false;
    for ch in stem.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            raw.push(lower);
            last_underscore = false;
        } else if !last_underscore {
            raw.push('_');
            last_underscore = true;
        }
    }
    let trimmed = raw.trim_matches('_');
    let mut base = if trimmed.is_empty() {
        format!("t{fallback_index}")
    } else if !trimmed.as_bytes()[0].is_ascii_lowercase()
        || trimmed.starts_with("sqlite_")
        || trimmed == "sqlite"
        || RESERVED_TABLE_WORDS.contains(&trimmed)
    {
        format!("t_{trimmed}")
    } else {
        trimmed.to_owned()
    };
    base.truncate(32);
    if !used.contains(&base) {
        return base;
    }
    for suffix in 2..=10_000 {
        let tag = format!("_{suffix}");
        let prefix_len = 32usize.saturating_sub(tag.len());
        let candidate = format!("{}{tag}", &base[..base.len().min(prefix_len)]);
        if !used.contains(&candidate) {
            return candidate;
        }
    }
    format!("t{fallback_index}")
}

/// Sanitizes a raw header/key name into a unique lowercase identifier matching
/// `[a-z_][a-z0-9_]{0,63}`.
fn sanitize_column_name(raw: &str, col_index_1based: usize, used: &mut BTreeSet<String>) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut last_underscore = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            last_underscore = false;
        } else if !last_underscore {
            out.push('_');
            last_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_');
    let mut base = if trimmed.is_empty() {
        format!("col_{col_index_1based}")
    } else if trimmed.as_bytes()[0].is_ascii_digit() {
        format!("c_{trimmed}")
    } else {
        trimmed.to_owned()
    };
    base.truncate(64);
    if used.insert(base.clone()) {
        return base;
    }
    for suffix in 2..=10_000 {
        let tag = format!("_{suffix}");
        let prefix_len = 64usize.saturating_sub(tag.len());
        let candidate = format!("{}{tag}", &base[..base.len().min(prefix_len)]);
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    let fallback = format!("col_{col_index_1based}");
    used.insert(fallback.clone());
    fallback
}

/// Truncates `s` to at most `max_bytes` UTF-8 bytes without splitting a multi-byte character.
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Truncates `s` to at most `max_chars` Unicode scalar values, appending `…` if truncated.
fn truncate_chars_ellipsis(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        None => s.to_owned(),
        Some((idx, _)) => {
            if max_chars == 0 {
                String::new()
            } else {
                let keep = s[..idx]
                    .char_indices()
                    .last()
                    .map_or(0, |(last_idx, _)| last_idx);
                format!("{}…", &s[..keep])
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Parsed intermediate representation & type inference
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum ParsedCell {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
}

struct ParsedTable {
    columns: Vec<ColumnSchema>,
    rows: Vec<Vec<ParsedCell>>,
    truncated_rows: bool,
    truncated_cols: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InferredKind {
    Empty,
    Integer,
    Real,
    Text,
}

impl InferredKind {
    fn observe_text(self, cell: &str) -> Self {
        let trimmed = cell.trim();
        if trimmed.is_empty() {
            return self;
        }
        if self == Self::Text {
            return Self::Text;
        }
        if parse_inferred_int(trimmed).is_some() {
            return match self {
                Self::Empty | Self::Integer => Self::Integer,
                Self::Real => Self::Real,
                Self::Text => Self::Text,
            };
        }
        if parse_inferred_real(trimmed).is_some() {
            return Self::Real;
        }
        Self::Text
    }

    fn observe_cell(self, cell: &ParsedCell) -> Self {
        match (self, cell) {
            (cur, ParsedCell::Null) => cur,
            (Self::Text, _) | (_, ParsedCell::Text(_)) => Self::Text,
            (Self::Empty | Self::Integer, ParsedCell::Integer(_)) => Self::Integer,
            (Self::Real, ParsedCell::Integer(_))
            | (Self::Empty | Self::Integer | Self::Real, ParsedCell::Real(_)) => Self::Real,
        }
    }

    const fn finish(self) -> ColumnType {
        match self {
            Self::Integer => ColumnType::Integer,
            Self::Real => ColumnType::Real,
            Self::Empty | Self::Text => ColumnType::Text,
        }
    }
}

/// Parses an integer for type inference while preserving leading-zero identifiers (like zip codes
/// `"02138"` or `"007"`) as `TEXT`.
fn parse_inferred_int(trimmed: &str) -> Option<i64> {
    let digits = trimmed
        .strip_prefix('-')
        .or_else(|| trimmed.strip_prefix('+'))
        .unwrap_or(trimmed);
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    trimmed.parse::<i64>().ok()
}

/// Parses a finite floating-point number (rejecting `NaN`, `inf`, `-inf`, and leading-zero IDs).
fn parse_inferred_real(trimmed: &str) -> Option<f64> {
    let v = trimmed.parse::<f64>().ok()?;
    if !v.is_finite() {
        return None;
    }
    // Reject hex/special tokens or leading zeros without a decimal point.
    if !trimmed.contains('.') && !trimmed.contains('e') && !trimmed.contains('E') {
        return None;
    }
    Some(v)
}

// ---------------------------------------------------------------------------------------------
// RFC 4180 CSV / TSV parser (pure safe Rust, bounded)
// ---------------------------------------------------------------------------------------------

fn parse_csv_tsv(input: &str, delimiter: u8) -> Result<ParsedTable, TabularError> {
    let input = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut raw_rows: Vec<Vec<String>> = Vec::new();
    let mut truncated_rows = false;
    let mut truncated_cols = false;

    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let len = bytes.len();

    while pos < len {
        // Skip empty lines outside quotes.
        if bytes[pos] == b'\r' || bytes[pos] == b'\n' {
            pos += 1;
            continue;
        }
        // Stop once we have header + MAX_TABULAR_ROWS data rows.
        if raw_rows.len() > MAX_TABULAR_ROWS {
            truncated_rows = true;
            break;
        }

        let mut row: Vec<String> = Vec::new();
        loop {
            let mut field_bytes: Vec<u8> = Vec::new();
            let mut field_capped = false;
            if pos < len && bytes[pos] == b'"' {
                // RFC 4180 quoted field.
                pos += 1;
                while pos < len {
                    if bytes[pos] == b'"' {
                        if pos + 1 < len && bytes[pos + 1] == b'"' {
                            push_bounded_byte(&mut field_bytes, b'"', &mut field_capped);
                            pos += 2;
                        } else {
                            pos += 1;
                            break;
                        }
                    } else {
                        push_bounded_byte(&mut field_bytes, bytes[pos], &mut field_capped);
                        pos += 1;
                    }
                }
                // Consume any trailing characters until delimiter or EOL cleanly.
                while pos < len && bytes[pos] != delimiter && bytes[pos] != b'\r' && bytes[pos] != b'\n' {
                    pos += 1;
                }
            } else {
                // Unquoted field.
                while pos < len && bytes[pos] != delimiter && bytes[pos] != b'\r' && bytes[pos] != b'\n' {
                    push_bounded_byte(&mut field_bytes, bytes[pos], &mut field_capped);
                    pos += 1;
                }
            }

            if row.len() < MAX_TABULAR_COLS {
                let s = decode_bounded_utf8(&field_bytes);
                row.push(s);
            } else {
                truncated_cols = true;
            }

            if pos < len && bytes[pos] == delimiter {
                pos += 1;
                // Handle trailing delimiter at end of line or EOF -> final empty field.
                if pos == len || bytes[pos] == b'\r' || bytes[pos] == b'\n' {
                    if row.len() < MAX_TABULAR_COLS {
                        row.push(String::new());
                    } else {
                        truncated_cols = true;
                    }
                    if pos < len && bytes[pos] == b'\r' {
                        pos += 1;
                        if pos < len && bytes[pos] == b'\n' {
                            pos += 1;
                        }
                    } else if pos < len && bytes[pos] == b'\n' {
                        pos += 1;
                    }
                    break;
                }
            } else {
                if pos < len && bytes[pos] == b'\r' {
                    pos += 1;
                    if pos < len && bytes[pos] == b'\n' {
                        pos += 1;
                    }
                } else if pos < len && bytes[pos] == b'\n' {
                    pos += 1;
                }
                break;
            }
        }

        if row.iter().all(|c| c.is_empty()) && raw_rows.is_empty() {
            continue;
        }
        raw_rows.push(row);
    }

    if raw_rows.is_empty() {
        return Err(TabularError::EmptyTable);
    }

    let mut header = raw_rows.remove(0);
    // Determine max column width across header + data rows (capped at MAX_TABULAR_COLS).
    let max_width = raw_rows
        .iter()
        .map(Vec::len)
        .fold(header.len(), usize::max)
        .min(MAX_TABULAR_COLS);
    if max_width == 0 {
        return Err(TabularError::EmptyTable);
    }
    while header.len() < max_width {
        header.push(String::new());
    }

    let mut used_cols = BTreeSet::new();
    let col_names: Vec<String> = header
        .iter()
        .enumerate()
        .map(|(idx, raw)| sanitize_column_name(raw, idx + 1, &mut used_cols))
        .collect();

    // Infer column types across all data rows.
    let mut kinds = vec![InferredKind::Empty; max_width];
    for row in &raw_rows {
        for (col_idx, kind) in kinds.iter_mut().enumerate() {
            if let Some(cell) = row.get(col_idx) {
                *kind = kind.observe_text(cell);
            }
        }
    }
    let col_types: Vec<ColumnType> = kinds.into_iter().map(InferredKind::finish).collect();

    let mut typed_rows = Vec::with_capacity(raw_rows.len());
    for mut row in raw_rows {
        let mut out_row = Vec::with_capacity(max_width);
        for (col_idx, col_type) in col_types.iter().enumerate() {
            let cell = row.get(col_idx).map(String::as_str).unwrap_or("");
            let trimmed = cell.trim();
            if trimmed.is_empty() {
                out_row.push(ParsedCell::Null);
            } else {
                match col_type {
                    ColumnType::Integer => {
                        if let Some(v) = parse_inferred_int(trimmed) {
                            out_row.push(ParsedCell::Integer(v));
                        } else {
                            out_row.push(ParsedCell::Text(cell.to_owned()));
                        }
                    }
                    ColumnType::Real => {
                        if let Some(v) = trimmed.parse::<f64>().ok().filter(|v| v.is_finite()) {
                            out_row.push(ParsedCell::Real(v));
                        } else {
                            out_row.push(ParsedCell::Text(cell.to_owned()));
                        }
                    }
                    ColumnType::Text => out_row.push(ParsedCell::Text(cell.to_owned())),
                }
            }
        }
        // Wipe intermediate raw strings as we convert.
        for s in &mut row {
            s.zeroize();
        }
        typed_rows.push(out_row);
    }

    let columns = col_names
        .into_iter()
        .zip(col_types)
        .map(|(name, col_type)| ColumnSchema { name, col_type })
        .collect();

    Ok(ParsedTable {
        columns,
        rows: typed_rows,
        truncated_rows,
        truncated_cols,
    })
}

fn push_bounded_byte(buf: &mut Vec<u8>, b: u8, capped: &mut bool) {
    if buf.len() < MAX_CELL_BYTES {
        buf.push(b);
    } else {
        *capped = true;
    }
}

/// Decodes a byte slice (clipped from valid UTF-8 at `MAX_CELL_BYTES`) cleanly without panicking.
fn decode_bounded_utf8(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(err) => std::str::from_utf8(&bytes[..err.valid_up_to()])
            .unwrap_or_default()
            .to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------
// JSONL / NDJSON parser (pure safe Rust, bounded)
// ---------------------------------------------------------------------------------------------

fn parse_jsonl(input: &str) -> Result<ParsedTable, TabularError> {
    let input = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut key_to_col: BTreeMap<String, usize> = BTreeMap::new();
    let mut ordered_raw_keys: Vec<String> = Vec::new();
    let mut sparse_rows: Vec<Vec<(usize, ParsedCell)>> = Vec::new();
    let mut truncated_rows = false;
    let mut truncated_cols = false;

    for (line_idx, raw_line) in input.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if sparse_rows.len() >= MAX_TABULAR_ROWS {
            truncated_rows = true;
            break;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|_| TabularError::InvalidJsonl {
            line: line_idx + 1,
            reason: "malformed JSON",
        })?;
        let obj = val.as_object().ok_or(TabularError::InvalidJsonl {
            line: line_idx + 1,
            reason: "expected a JSON object per line",
        })?;
        let mut row_entries = Vec::with_capacity(obj.len().min(MAX_TABULAR_COLS));
        for (k, v) in obj {
            let col_idx = if let Some(&existing) = key_to_col.get(k) {
                existing
            } else if ordered_raw_keys.len() < MAX_TABULAR_COLS {
                let idx = ordered_raw_keys.len();
                ordered_raw_keys.push(k.clone());
                key_to_col.insert(k.clone(), idx);
                idx
            } else {
                truncated_cols = true;
                continue;
            };
            let cell = json_value_to_cell(v);
            row_entries.push((col_idx, cell));
        }
        sparse_rows.push(row_entries);
    }

    if sparse_rows.is_empty() || ordered_raw_keys.is_empty() {
        return Err(TabularError::EmptyTable);
    }

    let col_count = ordered_raw_keys.len();
    let mut used_cols = BTreeSet::new();
    let col_names: Vec<String> = ordered_raw_keys
        .iter()
        .enumerate()
        .map(|(idx, raw)| sanitize_column_name(raw, idx + 1, &mut used_cols))
        .collect();

    let mut kinds = vec![InferredKind::Empty; col_count];
    for row in &sparse_rows {
        for (col_idx, cell) in row {
            kinds[*col_idx] = kinds[*col_idx].observe_cell(cell);
        }
    }
    let col_types: Vec<ColumnType> = kinds.into_iter().map(InferredKind::finish).collect();

    let mut rows = Vec::with_capacity(sparse_rows.len());
    for sparse in sparse_rows {
        let mut dense = vec![ParsedCell::Null; col_count];
        for (col_idx, cell) in sparse {
            dense[col_idx] = coerce_cell(cell, col_types[col_idx]);
        }
        rows.push(dense);
    }

    let columns = col_names
        .into_iter()
        .zip(col_types)
        .map(|(name, col_type)| ColumnSchema { name, col_type })
        .collect();

    Ok(ParsedTable {
        columns,
        rows,
        truncated_rows,
        truncated_cols,
    })
}

fn json_value_to_cell(v: &Value) -> ParsedCell {
    match v {
        Value::Null => ParsedCell::Null,
        Value::Bool(b) => ParsedCell::Integer(i64::from(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                ParsedCell::Integer(i)
            } else if let Some(f) = n.as_f64().filter(|f| f.is_finite()) {
                ParsedCell::Real(f)
            } else {
                ParsedCell::Text(truncate_utf8_bytes(&n.to_string(), MAX_CELL_BYTES).to_owned())
            }
        }
        Value::String(s) => ParsedCell::Text(truncate_utf8_bytes(s, MAX_CELL_BYTES).to_owned()),
        Value::Array(_) | Value::Object(_) => {
            let serialized = v.to_string();
            ParsedCell::Text(truncate_utf8_bytes(&serialized, MAX_CELL_BYTES).to_owned())
        }
    }
}

fn coerce_cell(cell: ParsedCell, target: ColumnType) -> ParsedCell {
    match (target, cell) {
        (_, ParsedCell::Null) => ParsedCell::Null,
        (ColumnType::Integer, ParsedCell::Integer(i)) => ParsedCell::Integer(i),
        (ColumnType::Real, ParsedCell::Integer(i)) => ParsedCell::Real(i as f64),
        (ColumnType::Real, ParsedCell::Real(f)) => ParsedCell::Real(f),
        (ColumnType::Text, ParsedCell::Integer(i)) => ParsedCell::Text(i.to_string()),
        (ColumnType::Text, ParsedCell::Real(f)) => ParsedCell::Text(f.to_string()),
        (_, ParsedCell::Text(s)) => ParsedCell::Text(s),
        (ColumnType::Integer, ParsedCell::Real(f)) => ParsedCell::Text(f.to_string()),
    }
}

// ---------------------------------------------------------------------------------------------
// Single-statement SQL scanner (rejects multi-statement & non-SELECT before prepare)
// ---------------------------------------------------------------------------------------------

/// Validates and normalizes model-supplied SQL:
/// - non-empty, `<= MAX_SQL_BYTES`, no NUL bytes,
/// - rejects any `;` outside quotes/comments that is followed by non-whitespace/non-comment tokens,
/// - strips at most one trailing `;`,
/// - requires the first SQL keyword (ignoring leading whitespace and comments) to be `SELECT` or
///   `WITH` (belt-and-suspenders alongside the SQLite authorizer & `PRAGMA query_only = ON`).
pub fn validate_readonly_sql(raw: &str) -> Result<String, TabularError> {
    if raw.len() > MAX_SQL_BYTES {
        return Err(TabularError::SqlTooLong);
    }
    if raw.as_bytes().contains(&0) {
        return Err(TabularError::SqlContainsNul);
    }
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut first_keyword: Option<(usize, usize)> = None;
    let mut first_semi: Option<usize> = None;

    while i < len {
        // Whitespace
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment `-- ...`
        if bytes[i] == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(TabularError::SqlError("unterminated block comment".to_owned()));
            }
            continue;
        }
        // Any token after a semicolon means multi-statement SQL -> reject!
        if first_semi.is_some() {
            return Err(TabularError::MultiStatementNotAllowed);
        }
        // Semicolon
        if bytes[i] == b';' {
            first_semi = Some(i);
            i += 1;
            continue;
        }
        // Single-quoted string literal `'...'` (with `''` escapes)
        if bytes[i] == b'\'' {
            if first_keyword.is_none() {
                return Err(TabularError::ReadOnlyStatementRequired);
            }
            i += 1;
            while i < len {
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Double-quoted identifier `"..."` (with `""` escapes)
        if bytes[i] == b'"' {
            if first_keyword.is_none() {
                return Err(TabularError::ReadOnlyStatementRequired);
            }
            i += 1;
            while i < len {
                if bytes[i] == b'"' {
                    if i + 1 < len && bytes[i + 1] == b'"' {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Backtick identifier `` `...` ``
        if bytes[i] == b'`' {
            if first_keyword.is_none() {
                return Err(TabularError::ReadOnlyStatementRequired);
            }
            i += 1;
            while i < len {
                if bytes[i] == b'`' {
                    if i + 1 < len && bytes[i + 1] == b'`' {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Bracketed identifier `[...]`
        if bytes[i] == b'[' {
            if first_keyword.is_none() {
                return Err(TabularError::ReadOnlyStatementRequired);
            }
            i += 1;
            while i < len && bytes[i] != b']' {
                i += 1;
            }
            if i < len {
                i += 1;
            }
            continue;
        }
        // Word token
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if first_keyword.is_none() {
                first_keyword = Some((start, i));
            }
            continue;
        }
        // Other non-whitespace punctuation/digit
        if first_keyword.is_none() {
            return Err(TabularError::ReadOnlyStatementRequired);
        }
        i += 1;
    }

    let Some((kw_start, kw_end)) = first_keyword else {
        return Err(TabularError::EmptySql);
    };
    let kw = &raw[kw_start..kw_end];
    if !kw.eq_ignore_ascii_case("SELECT") && !kw.eq_ignore_ascii_case("WITH") {
        return Err(TabularError::ReadOnlyStatementRequired);
    }

    let end = first_semi.unwrap_or(len);
    let cleaned = raw[..end].trim();
    if cleaned.is_empty() {
        return Err(TabularError::EmptySql);
    }
    Ok(cleaned.to_owned())
}

// ---------------------------------------------------------------------------------------------
// Ephemeral In-Memory Read-Only SQLite Tabular Engine
// ---------------------------------------------------------------------------------------------

struct TabularConn {
    conn: Connection,
    /// CTE names declared by the currently executing `WITH` query (set only for the duration of
    /// `prepare` while `TabularConn`'s mutex is held, and cleared immediately afterwards).
    active_ctes: Arc<StdMutex<BTreeSet<String>>>,
}

/// Ephemeral `:memory:` SQLite tabular engine locked down to strict read-only `SELECT` queries.
///
/// Created strictly per chat turn and dropped (releasing the in-memory SQLite database) when the
/// turn ends, errors, or is cancelled. Immutable metadata (`tables`, `parse_notices`, `domains`)
/// lives directly on `TabularEngine` so async worker threads never contend on the SQLite
/// connection mutex while a `data__query` runs inside `spawn_blocking`.
pub struct TabularEngine {
    conn: Arc<StdMutex<TabularConn>>,
    tables: Vec<TableSchema>,
    parse_notices: Vec<TabularParseNotice>,
    domains: BTreeSet<DomainTag>,
    /// Maps the index in `TurnAttachments::texts` (or `TabularInput` slice) to the index in
    /// `tables`, so duplicate filenames map deterministically to their exact SQLite table.
    attachment_table_map: BTreeMap<usize, usize>,
    #[cfg(test)]
    temp_store_mode: i64,
}

impl fmt::Debug for TabularEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TabularEngine")
            .field("tables", &self.tables.len())
            .finish_non_exhaustive()
    }
}

/// Input file descriptor for building a [`TabularEngine`].
pub struct TabularInput<'a> {
    pub filename: &'a str,
    pub format: TabularFormat,
    pub text: &'a str,
}

impl TabularEngine {
    /// Builds a locked-down in-memory SQLite tabular engine from one or more tabular inputs.
    ///
    /// Fails closed if total bytes exceed [`MAX_TABULAR_INPUT_BYTES`]. Individual file parse
    /// errors are returned immediately when using this direct constructor.
    pub fn from_inputs(
        inputs: &[TabularInput<'_>],
        domains: BTreeSet<DomainTag>,
    ) -> Result<Self, TabularError> {
        let total_bytes: usize = inputs.iter().map(|i| i.text.len()).sum();
        if total_bytes > MAX_TABULAR_INPUT_BYTES {
            return Err(TabularError::InputTooLarge);
        }
        let mut conn = Connection::open_in_memory().map_err(|e| TabularError::SqlError(e.to_string()))?;
        // Guarantee temp sorts/CTEs stay strictly in RAM (zero temp files on disk).
        conn.execute_batch("PRAGMA temp_store = MEMORY;")
            .map_err(|e| TabularError::SqlError(e.to_string()))?;

        let mut used_tables = BTreeSet::new();
        let mut schemas = Vec::with_capacity(inputs.len());
        let mut attachment_table_map = BTreeMap::new();

        for (idx, input) in inputs.iter().enumerate() {
            let parsed = match input.format {
                TabularFormat::Csv => parse_csv_tsv(input.text, b',')?,
                TabularFormat::Tsv => parse_csv_tsv(input.text, b'\t')?,
                TabularFormat::Jsonl => parse_jsonl(input.text)?,
            };
            let table_name = sanitize_table_name(input.filename, &used_tables, idx + 1);
            used_tables.insert(table_name.clone());
            let schema = load_parsed_table(
                &mut conn,
                &table_name,
                &sanitize_attachment_name(input.filename),
                input.format,
                parsed,
            )?;
            attachment_table_map.insert(idx, schemas.len());
            schemas.push(schema);
        }

        let active_ctes = Arc::new(StdMutex::new(BTreeSet::new()));
        let temp_store_mode = lock_down_connection(&conn, used_tables, Arc::clone(&active_ctes))?;
        #[cfg(not(test))]
        let _ = temp_store_mode;

        let mut effective_domains = domains;
        effective_domains.insert(DomainTag::Notes);

        Ok(Self {
            conn: Arc::new(StdMutex::new(TabularConn { conn, active_ctes })),
            tables: schemas,
            parse_notices: Vec::new(),
            domains: effective_domains,
            attachment_table_map,
            #[cfg(test)]
            temp_store_mode,
        })
    }

    /// Builds a locked-down engine from a turn's validated [`TurnAttachments`].
    ///
    /// Non-tabular attachments are ignored. Individual malformed tabular files are recorded as
    /// [`TabularParseNotice`]s instead of aborting the whole turn. Returns `None` if there were no
    /// tabular attachments at all.
    pub fn from_turn_attachments(
        attachments: &TurnAttachments,
        domains: BTreeSet<DomainTag>,
    ) -> Option<Self> {
        let mut tabular_files: Vec<(usize, &AttachedText, TabularFormat)> = Vec::new();
        for (text_idx, text) in attachments.texts.iter().enumerate() {
            if let Some(format) = detect_tabular_format(&text.name, text.mime) {
                tabular_files.push((text_idx, text, format));
            }
        }
        if tabular_files.is_empty() {
            return None;
        }

        let mut conn = match Connection::open_in_memory() {
            Ok(c) => c,
            Err(_) => return None,
        };
        if conn.execute_batch("PRAGMA temp_store = MEMORY;").is_err() {
            return None;
        }

        let mut used_tables = BTreeSet::new();
        let mut schemas = Vec::new();
        let mut notices = Vec::new();
        let mut attachment_table_map = BTreeMap::new();
        let mut consumed_bytes = 0usize;

        for (idx, (text_idx, file, format)) in tabular_files.into_iter().enumerate() {
            let safe_file = sanitize_attachment_name(&file.name);
            let safe_notice_file = sanitize_context_data(&safe_file);
            let file_bytes = file.text.len();
            if consumed_bytes.saturating_add(file_bytes) > MAX_TABULAR_INPUT_BYTES {
                notices.push(TabularParseNotice {
                    source_file: safe_notice_file,
                    reason: TabularError::InputTooLarge.to_string(),
                });
                continue;
            }
            consumed_bytes += file_bytes;
            let parsed = match format {
                TabularFormat::Csv => parse_csv_tsv(file.text.as_str(), b','),
                TabularFormat::Tsv => parse_csv_tsv(file.text.as_str(), b'\t'),
                TabularFormat::Jsonl => parse_jsonl(file.text.as_str()),
            };
            match parsed {
                Ok(table) => {
                    let table_name = sanitize_table_name(&safe_file, &used_tables, idx + 1);
                    used_tables.insert(table_name.clone());
                    match load_parsed_table(&mut conn, &table_name, &safe_file, format, table) {
                        Ok(schema) => {
                            attachment_table_map.insert(text_idx, schemas.len());
                            schemas.push(schema);
                        }
                        Err(err) => notices.push(TabularParseNotice {
                            source_file: safe_notice_file,
                            reason: err.to_string(),
                        }),
                    }
                }
                Err(err) => notices.push(TabularParseNotice {
                    source_file: safe_notice_file,
                    reason: err.to_string(),
                }),
            }
        }

        let active_ctes = Arc::new(StdMutex::new(BTreeSet::new()));
        let Ok(temp_store_mode) = lock_down_connection(&conn, used_tables, Arc::clone(&active_ctes))
        else {
            return None;
        };
        #[cfg(not(test))]
        let _ = temp_store_mode;

        let mut effective_domains = domains;
        effective_domains.insert(DomainTag::Notes);

        Some(Self {
            conn: Arc::new(StdMutex::new(TabularConn { conn, active_ctes })),
            tables: schemas,
            parse_notices: notices,
            domains: effective_domains,
            attachment_table_map,
            #[cfg(test)]
            temp_store_mode,
        })
    }

    /// Snapshot of all loaded tables' schemas and bounded 3-row previews (lock-free).
    #[must_use]
    pub fn tables(&self) -> Vec<TableSchema> {
        self.tables.clone()
    }

    /// Non-fatal parse notices for files that could not be ingested (lock-free).
    #[must_use]
    pub fn parse_notices(&self) -> Vec<TabularParseNotice> {
        self.parse_notices.clone()
    }

    /// Domains associated with the attached files loaded into this engine (lock-free).
    #[must_use]
    pub fn domains(&self) -> BTreeSet<DomainTag> {
        self.domains.clone()
    }

    /// Looks up the loaded table corresponding to `attachments.texts[text_idx]` (lock-free).
    #[must_use]
    fn table_for_attachment(&self, text_idx: usize) -> Option<&TableSchema> {
        self.attachment_table_map
            .get(&text_idx)
            .and_then(|&schema_idx| self.tables.get(schema_idx))
    }

    /// Executes a read-only `SELECT` query inside `tokio::task::spawn_blocking` with the strict
    /// 2-second `progress_handler` deadline, deterministic `500_000`-opcode VDBE step budget, and
    /// automatic cancellation abort on future drop.
    pub async fn query(&self, sql: &str, max_rows: Option<usize>) -> Result<QueryResult, TabularError> {
        self.query_with_timeout(sql, max_rows, DEFAULT_QUERY_TIMEOUT)
            .await
    }

    fn query_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
        static SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
        SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TABULAR_QUERIES)))
    }

    /// Like [`Self::query`], with an explicit deadline (used by tests to verify timeout abort
    /// deterministically without waiting 2 full seconds when desired).
    pub async fn query_with_timeout(
        &self,
        sql: &str,
        max_rows: Option<usize>,
        timeout: Duration,
    ) -> Result<QueryResult, TabularError> {
        let validated_sql = validate_readonly_sql(sql)?;
        let limit = max_rows.unwrap_or(MAX_QUERY_ROWS).clamp(1, MAX_QUERY_ROWS);
        let permit = Arc::clone(Self::query_semaphore())
            .acquire_owned()
            .await
            .map_err(|_| TabularError::Internal)?;
        let conn = Arc::clone(&self.conn);
        let abort_flag = Arc::new(AtomicBool::new(false));
        let _abort_guard = AbortOnDrop(Arc::clone(&abort_flag));

        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            execute_locked_query(&conn, &validated_sql, limit, timeout, &abort_flag)
        })
        .await
        .map_err(|_| TabularError::Internal)?
    }

    /// Test-only helper that sends raw SQL directly to the locked `rusqlite::Connection`
    /// WITHOUT running [`validate_readonly_sql`] first, proving the SQLite authorizer +
    /// `PRAGMA query_only = ON` independently block every forbidden operation.
    #[cfg(test)]
    pub(crate) fn raw_execute_for_sandbox_test(&self, sql: &str) -> Result<(), rusqlite::Error> {
        let guard = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        guard.conn.execute_batch(sql)
    }

    /// Test-only helper returning the `PRAGMA temp_store` integer verified on the engine's
    /// connection (`2` == `MEMORY`).
    #[cfg(test)]
    pub(crate) fn pragma_temp_store_for_test(&self) -> i64 {
        self.temp_store_mode
    }
}

struct AbortOnDrop(Arc<AtomicBool>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn load_parsed_table(
    conn: &mut Connection,
    table_name: &str,
    source_file: &str,
    format: TabularFormat,
    parsed: ParsedTable,
) -> Result<TableSchema, TabularError> {
    let col_defs: Vec<String> = parsed
        .columns
        .iter()
        .map(|c| format!("\"{}\" {}", c.name, c.col_type.sql_type()))
        .collect();
    let create_sql = format!("CREATE TABLE \"{table_name}\" ({})", col_defs.join(", "));
    conn.execute(&create_sql, [])
        .map_err(|e| TabularError::SqlError(e.to_string()))?;

    let placeholders: Vec<&str> = vec!["?"; parsed.columns.len()];
    let insert_sql = format!(
        "INSERT INTO \"{table_name}\" VALUES ({})",
        placeholders.join(", ")
    );

    let mut sample_rows = Vec::with_capacity(SAMPLE_ROW_COUNT);
    let row_count = parsed.rows.len();

    {
        let tx = conn
            .transaction()
            .map_err(|e| TabularError::SqlError(e.to_string()))?;
        {
            let mut stmt = tx
                .prepare(&insert_sql)
                .map_err(|e| TabularError::SqlError(e.to_string()))?;
            for (row_idx, row) in parsed.rows.into_iter().enumerate() {
                if row_idx < SAMPLE_ROW_COUNT {
                    let sample: Vec<Value> = row.iter().map(parsed_cell_to_sanitized_json).collect();
                    sample_rows.push(sample);
                }
                let params: Vec<SqlValue> = row
                    .into_iter()
                    .map(|cell| match cell {
                        ParsedCell::Null => SqlValue::Null,
                        ParsedCell::Integer(i) => SqlValue::Integer(i),
                        ParsedCell::Real(f) => SqlValue::Real(f),
                        ParsedCell::Text(s) => SqlValue::Text(s),
                    })
                    .collect();
                stmt.execute(rusqlite::params_from_iter(params))
                    .map_err(|e| TabularError::SqlError(e.to_string()))?;
            }
        }
        tx.commit()
            .map_err(|e| TabularError::SqlError(e.to_string()))?;
    }

    Ok(TableSchema {
        table_name: table_name.to_owned(),
        source_file: sanitize_context_data(source_file),
        format,
        row_count,
        truncated_rows: parsed.truncated_rows,
        truncated_cols: parsed.truncated_cols,
        columns: parsed.columns,
        sample_rows,
    })
}

fn parsed_cell_to_sanitized_json(cell: &ParsedCell) -> Value {
    match cell {
        ParsedCell::Null => Value::Null,
        ParsedCell::Integer(i) => json!(i),
        ParsedCell::Real(f) => json!(f),
        ParsedCell::Text(s) => {
            let clipped = truncate_chars_ellipsis(s, MAX_OUTPUT_CELL_CHARS);
            Value::String(sanitize_context_data(&clipped))
        }
    }
}

/// Immediately locks down `conn` after ingestion:
/// - `PRAGMA query_only = ON`, `PRAGMA trusted_schema = OFF`, `PRAGMA cell_size_check = ON`
/// - `sqlite3_limit` resource caps
/// - strict authorizer allowlist (ONLY `Select`, `Recursive`, `Read` on `allowed_tables` in `main`
///   or zero-column `count(*)` references to the active query's declared non-system CTEs, and
///   `Function` on [`ALLOWED_SQL_FUNCTIONS`]).
fn lock_down_connection(
    conn: &Connection,
    allowed_tables: BTreeSet<String>,
    active_ctes: Arc<StdMutex<BTreeSet<String>>>,
) -> Result<i64, TabularError> {
    conn.execute_batch(
        "PRAGMA query_only = ON;
         PRAGMA trusted_schema = OFF;
         PRAGMA cell_size_check = ON;",
    )
    .map_err(|e| TabularError::SqlError(e.to_string()))?;

    let temp_store: i64 = conn
        .query_row("PRAGMA temp_store", [], |row| row.get(0))
        .map_err(|e| TabularError::SqlError(e.to_string()))?;
    if temp_store != 2 {
        return Err(TabularError::Internal);
    }

    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, SQLITE_CAP_LENGTH_BYTES);
    conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, SQLITE_CAP_SQL_LENGTH_BYTES);
    conn.set_limit(Limit::SQLITE_LIMIT_COLUMN, SQLITE_CAP_COLUMNS);
    conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, SQLITE_CAP_EXPR_DEPTH);
    conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, SQLITE_CAP_COMPOUND_SELECT);
    conn.set_limit(Limit::SQLITE_LIMIT_VDBE_OP, SQLITE_CAP_VDBE_OP);
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);

    conn.authorizer(Some(move |ctx: AuthContext<'_>| -> Authorization {
        match ctx.action {
            AuthAction::Select | AuthAction::Recursive => Authorization::Allow,
            AuthAction::Read {
                table_name,
                column_name,
            } => {
                let is_main = ctx
                    .database_name
                    .is_none_or(|db| db.eq_ignore_ascii_case("main"));
                if is_main && allowed_tables.contains(table_name) {
                    return Authorization::Allow;
                }
                // SQLite emits `SQLITE_READ(cte_name, "", NULL)` for `SELECT count(*) FROM cte`
                // on a subquery/CTE when no columns are extracted. Permit ONLY names explicitly
                // declared as CTEs by the current query (never `sqlite_*` or `pragma_*`).
                if ctx.database_name.is_none()
                    && column_name.is_empty()
                    && !is_forbidden_system_table(table_name)
                {
                    let lower = table_name.to_ascii_lowercase();
                    if active_ctes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .contains(&lower)
                    {
                        return Authorization::Allow;
                    }
                }
                Authorization::Deny
            }
            AuthAction::Function { function_name } => {
                let lower = function_name.to_ascii_lowercase();
                if ALLOWED_SQL_FUNCTIONS.contains(&lower.as_str()) {
                    Authorization::Allow
                } else {
                    Authorization::Deny
                }
            }
            _ => Authorization::Deny,
        }
    }));

    Ok(temp_store)
}

fn is_forbidden_system_table(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("sqlite_") || lower.starts_with("pragma_")
}

/// Extracts lowercase CTE names declared at top level in a `WITH [RECURSIVE] ...` query.
/// Never returns `sqlite_*` or `pragma_*` names.
fn extract_cte_names(sql: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let tokens = tokenize_sql_top_level(sql);
    let mut idx = 0usize;
    let Some(first) = tokens.get(idx) else {
        return out;
    };
    if !first.eq_ignore_ascii_case("WITH") {
        return out;
    }
    idx += 1;
    if tokens
        .get(idx)
        .is_some_and(|t| t.eq_ignore_ascii_case("RECURSIVE"))
    {
        idx += 1;
    }
    while idx < tokens.len() {
        let name = tokens[idx].trim_matches('"').trim_matches('`').to_ascii_lowercase();
        if !name.is_empty()
            && !is_forbidden_system_table(&name)
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            out.insert(name);
        }
        idx += 1;
        // Skip optional column list `(...)`, `AS`, optional `[NOT] MATERIALIZED`, and body `(...)`.
        while idx < tokens.len() && !tokens[idx].eq_ignore_ascii_case("AS") {
            if tokens[idx] == "," {
                break;
            }
            idx += 1;
        }
        if tokens.get(idx).is_some_and(|t| t.eq_ignore_ascii_case("AS")) {
            idx += 1;
            if tokens.get(idx).is_some_and(|t| t.eq_ignore_ascii_case("NOT")) {
                idx += 1;
            }
            if tokens
                .get(idx)
                .is_some_and(|t| t.eq_ignore_ascii_case("MATERIALIZED"))
            {
                idx += 1;
            }
            // Skip the CTE body token `(...)`.
            if tokens.get(idx).is_some_and(|t| t == "()") {
                idx += 1;
            }
        }
        if tokens.get(idx).is_some_and(|t| t == ",") {
            idx += 1;
        } else {
            break;
        }
    }
    out
}

/// Tokenizes top-level SQL words and `,` while collapsing any balanced `(...)` group into `"()"`.
fn tokenize_sql_top_level(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == quote {
                    if i + 1 < len && bytes[i + 1] == quote {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            if depth == 0 && quote != b'\'' {
                out.push(sql[start..i].to_owned());
            }
            continue;
        }
        if b == b'(' {
            if depth == 0 {
                out.push("()".to_owned());
            }
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth > 0 {
            i += 1;
            continue;
        }
        if b == b',' {
            out.push(",".to_owned());
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(sql[start..i].to_owned());
            continue;
        }
        i += 1;
    }
    out
}

fn execute_locked_query(
    conn_lock: &StdMutex<TabularConn>,
    sql: &str,
    limit: usize,
    timeout: Duration,
    abort_flag: &Arc<AtomicBool>,
) -> Result<QueryResult, TabularError> {
    let guard = conn_lock.lock().unwrap_or_else(PoisonError::into_inner);
    let ctes = extract_cte_names(sql);
    *guard
        .active_ctes
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = ctes;

    let deadline = Instant::now() + timeout;
    let timed_out = Arc::new(AtomicBool::new(false));
    let tick_limit_hit = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicU32::new(0));
    let timed_out_cb = Arc::clone(&timed_out);
    let tick_limit_cb = Arc::clone(&tick_limit_hit);
    let ticks_cb = Arc::clone(&ticks);
    let abort_cb = Arc::clone(abort_flag);

    guard.conn.progress_handler(
        PROGRESS_HANDLER_OPS,
        Some(move || {
            if abort_cb.load(Ordering::Relaxed) {
                return true;
            }
            if Instant::now() >= deadline {
                timed_out_cb.store(true, Ordering::Relaxed);
                return true;
            }
            if ticks_cb.fetch_add(1, Ordering::Relaxed).saturating_add(1) >= MAX_PROGRESS_TICKS {
                tick_limit_cb.store(true, Ordering::Relaxed);
                return true;
            }
            false
        }),
    );

    let outcome = run_prepared_select(&guard.conn, sql, limit, &timed_out, &tick_limit_hit);

    // Always clear the progress handler and active CTE set before releasing the mutex.
    guard
        .conn
        .progress_handler(0, None::<fn() -> bool>);
    guard
        .active_ctes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();

    outcome
}

fn run_prepared_select(
    conn: &Connection,
    sql: &str,
    limit: usize,
    timed_out: &AtomicBool,
    tick_limit_hit: &AtomicBool,
) -> Result<QueryResult, TabularError> {
    let mut stmt = conn.prepare(sql).map_err(map_sqlite_error)?;
    let col_count = stmt.column_count();
    let columns: Vec<String> = (0..col_count)
        .map(|i| sanitize_context_data(stmt.column_name(i).unwrap_or("col")))
        .collect();

    let mut rows_out: Vec<Vec<Value>> = Vec::new();
    let mut truncated = false;
    let mut total_chars: usize = columns.iter().map(String::len).sum();

    let mut rows = stmt
        .query([])
        .map_err(|e| map_exec_error(e, timed_out, tick_limit_hit))?;
    loop {
        let next = rows
            .next()
            .map_err(|e| map_exec_error(e, timed_out, tick_limit_hit))?;
        let Some(row) = next else {
            break;
        };
        if rows_out.len() >= limit {
            truncated = true;
            break;
        }
        let mut json_row = Vec::with_capacity(col_count);
        let mut row_chars = 4usize;
        for idx in 0..col_count {
            let val_ref = row
                .get_ref(idx)
                .map_err(|e| map_exec_error(e, timed_out, tick_limit_hit))?;
            let json_val = sqlite_value_to_sanitized_json(val_ref);
            row_chars += estimate_json_chars(&json_val) + 2;
            json_row.push(json_val);
        }
        if !rows_out.is_empty() && total_chars.saturating_add(row_chars) > MAX_QUERY_OUTPUT_CHARS {
            truncated = true;
            break;
        }
        total_chars = total_chars.saturating_add(row_chars);
        rows_out.push(json_row);
    }

    let row_count = rows_out.len();
    Ok(QueryResult {
        columns,
        rows: rows_out,
        row_count,
        truncated,
    })
}

fn sqlite_value_to_sanitized_json(val: ValueRef<'_>) -> Value {
    match val {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => {
            if f.is_finite() {
                json!(f)
            } else {
                Value::Null
            }
        }
        ValueRef::Text(bytes) => {
            let text = String::from_utf8_lossy(bytes);
            let clipped = truncate_chars_ellipsis(&text, MAX_OUTPUT_CELL_CHARS);
            Value::String(sanitize_context_data(&clipped))
        }
        ValueRef::Blob(bytes) => Value::String(format!("[binary {} B]", bytes.len())),
    }
}

fn estimate_json_chars(v: &Value) -> usize {
    match v {
        Value::Null => 4,
        Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        Value::Number(n) => n.to_string().len(),
        Value::String(s) => s.len() + 2,
        other => other.to_string().len(),
    }
}

fn map_sqlite_error(err: rusqlite::Error) -> TabularError {
    match err {
        rusqlite::Error::SqliteFailure(code, ref msg) => {
            if code.code == ErrorCode::AuthorizationForStatementDenied
                || code.code == ErrorCode::ReadOnly
                || msg
                    .as_deref()
                    .is_some_and(|m| m.to_ascii_lowercase().contains("not authorized"))
            {
                return TabularError::SandboxDenied(
                    msg.clone().unwrap_or_else(|| "not authorized".to_owned()),
                );
            }
            if code.code == ErrorCode::OperationInterrupted {
                return TabularError::QueryTimedOut;
            }
            if code.code == ErrorCode::TooBig {
                return TabularError::SqlError(
                    "Query row or string exceeded the 64 KiB SQLite limit; select fewer columns or use substr()."
                        .to_owned(),
                );
            }
        }
        rusqlite::Error::SqlInputError {
            error, ref msg, ..
        } => {
            if error.code == ErrorCode::AuthorizationForStatementDenied
                || error.code == ErrorCode::ReadOnly
                || msg.to_ascii_lowercase().contains("not authorized")
            {
                return TabularError::SandboxDenied(msg.clone());
            }
            if error.code == ErrorCode::OperationInterrupted {
                return TabularError::QueryTimedOut;
            }
        }
        _ => {}
    }
    TabularError::SqlError(err.to_string())
}

fn map_exec_error(
    err: rusqlite::Error,
    timed_out: &AtomicBool,
    tick_limit_hit: &AtomicBool,
) -> TabularError {
    if timed_out.load(Ordering::Relaxed) {
        return TabularError::QueryTimedOut;
    }
    if tick_limit_hit.load(Ordering::Relaxed) {
        return TabularError::QueryResourceLimit;
    }
    map_sqlite_error(err)
}

/// Replaces oversized tabular attachment bodies (`> MAX_INLINE_TABULAR_CHARS`) in a cloned
/// [`TurnAttachments`] with a bounded preview + SQLite table reference so huge CSV/TSV/JSONL
/// attachments never blow up the local model's prompt window while small files stay verbatim.
#[must_use]
pub fn compact_tabular_attachments_for_prompt(
    attachments: &TurnAttachments,
    engine: Option<&TabularEngine>,
) -> TurnAttachments {
    let mut texts = Vec::with_capacity(attachments.texts.len());
    for (text_idx, file) in attachments.texts.iter().enumerate() {
        let is_tabular = detect_tabular_format(&file.name, file.mime).is_some();
        if is_tabular && file.text.chars().count() > MAX_INLINE_TABULAR_CHARS {
            let table_info = engine
                .and_then(|eng| eng.table_for_attachment(text_idx))
                .map(|t| {
                    let cols: Vec<String> = t
                        .columns
                        .iter()
                        .map(|c| format!("{} ({})", c.name, c.col_type.sql_type()))
                        .collect();
                    format!(
                        "Loaded into local read-only SQLite table `{}` ({} rows, {} columns: {}). \
                         Use `data__inspect` and `data__query` to explore and query all rows.",
                        t.table_name,
                        t.row_count,
                        t.columns.len(),
                        cols.join(", ")
                    )
                })
                .unwrap_or_else(|| {
                    if engine.is_some() {
                        "Tabular file attached. Use `data__inspect` to check loaded tables."
                            .to_owned()
                    } else {
                        "Oversized tabular file attached (showing head preview; SQLite tabular tools were not available for this file)."
                            .to_owned()
                    }
                });
            let head = truncate_chars_ellipsis(file.text.as_str(), INLINE_TABULAR_PREVIEW_CHARS);
            texts.push(AttachedText {
                name: file.name.clone(),
                mime: file.mime,
                text: Zeroizing::new(format!("{table_info}\n\nPreview:\n{head}")),
            });
        } else {
            texts.push(AttachedText {
                name: file.name.clone(),
                mime: file.mime,
                text: file.text.clone(),
            });
        }
    }
    let images = attachments
        .images
        .iter()
        .map(|img| core_router::AttachedImage {
            name: img.name.clone(),
            mime: img.mime,
            width: img.width,
            height: img.height,
            base64: img.base64.clone(),
        })
        .collect();
    TurnAttachments {
        summaries: attachments.summaries.clone(),
        images,
        texts,
    }
}

// ---------------------------------------------------------------------------------------------
// RAM-Only Ephemeral Oversized Tool Buffers (`TurnBufferPool`)
// ---------------------------------------------------------------------------------------------

struct ToolBufferEntry {
    id: String,
    source_tool: String,
    content: Zeroizing<String>,
    char_count: usize,
    line_count: usize,
    truncated_on_store: bool,
    domains: BTreeSet<DomainTag>,
    trust: TrustTaint,
    force_local_only: bool,
}

impl fmt::Debug for ToolBufferEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolBufferEntry")
            .field("id", &self.id)
            .field("source_tool", &self.source_tool)
            .field("char_count", &self.char_count)
            .field("line_count", &self.line_count)
            .field("domains", &self.domains)
            .field("trust", &self.trust)
            .field("force_local_only", &self.force_local_only)
            .finish_non_exhaustive()
    }
}

/// Public metadata for an active RAM tool buffer (returned by `data__inspect`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BufferMetadata {
    pub buffer_id: String,
    pub source_tool: String,
    pub char_count: usize,
    pub line_count: usize,
    pub truncated_on_store: bool,
}

/// Summary returned immediately when an oversized tool output is stored in [`TurnBufferPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferHandleSummary {
    pub buffer_id: String,
    pub source_tool: String,
    pub char_count: usize,
    pub line_count: usize,
    pub truncated_on_store: bool,
}

/// Bounded slice returned by [`TurnBufferPool::read_slice`], carrying inherited taint metadata.
#[derive(Clone)]
pub struct BufferReadResult {
    pub buffer_id: String,
    pub source_tool: String,
    pub offset_chars: usize,
    pub returned_chars: usize,
    pub total_chars: usize,
    pub line_count: usize,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    pub text: String,
    pub domains: BTreeSet<DomainTag>,
    pub trust: TrustTaint,
    pub force_local_only: bool,
}

/// One matching line returned by [`TurnBufferPool::search_contains`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BufferSearchMatch {
    pub line: usize,
    pub text: String,
}

/// Bounded line search result returned by [`TurnBufferPool::search_contains`].
#[derive(Clone)]
pub struct BufferSearchResult {
    pub buffer_id: String,
    pub source_tool: String,
    pub matches: Vec<BufferSearchMatch>,
    pub total_matches: usize,
    pub truncated: bool,
    pub domains: BTreeSet<DomainTag>,
    pub trust: TrustTaint,
    pub force_local_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BufferError {
    #[error("unknown buffer_id `{0}`; pass an active buffer handle (e.g. `buf_1`) from a truncated tool result")]
    NotFound(String),
    #[error("contains search term must be 1 to {MAX_BUFFER_SEARCH_TERM_CHARS} characters")]
    InvalidSearchTerm,
}

/// Per-turn RAM-only pool of oversized tool outputs backed by [`Zeroizing<String>`].
///
/// Never writes to disk. Enforces [`MAX_BUFFERS_PER_TURN`], [`MAX_BUFFER_BYTES`], and
/// [`MAX_TOTAL_BUFFER_BYTES`]. Dropping the pool at the end of the turn zeroes and frees every
/// stored buffer.
#[derive(Default)]
pub struct TurnBufferPool {
    next_id: usize,
    total_bytes: usize,
    buffers: Vec<ToolBufferEntry>,
}

impl fmt::Debug for TurnBufferPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnBufferPool")
            .field("count", &self.buffers.len())
            .field("total_bytes", &self.total_bytes)
            .finish_non_exhaustive()
    }
}

impl Drop for TurnBufferPool {
    fn drop(&mut self) {
        // Explicit clear alongside `Zeroizing<String>` Drop on each entry.
        self.buffers.clear();
        self.total_bytes = 0;
    }
}

impl TurnBufferPool {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buffers.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.buffers.len()
    }

    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Stores an oversized tool output in RAM under an opaque handle (`buf_1`, `buf_2`, ...).
    ///
    /// Returns `None` if [`MAX_BUFFERS_PER_TURN`] or [`MAX_TOTAL_BUFFER_BYTES`] is already full.
    pub fn insert(
        &mut self,
        source_tool: String,
        mut raw_text: String,
        domains: BTreeSet<DomainTag>,
        trust: TrustTaint,
        force_local_only: bool,
    ) -> Option<BufferHandleSummary> {
        if self.buffers.len() >= MAX_BUFFERS_PER_TURN {
            raw_text.zeroize();
            return None;
        }
        let remaining = MAX_TOTAL_BUFFER_BYTES.saturating_sub(self.total_bytes);
        if remaining == 0 {
            raw_text.zeroize();
            return None;
        }
        let cap = MAX_BUFFER_BYTES.min(remaining);
        let (stored, truncated_on_store) = if raw_text.len() > cap {
            let clipped = truncate_utf8_bytes(&raw_text, cap).to_owned();
            raw_text.zeroize();
            (Zeroizing::new(clipped), true)
        } else {
            (Zeroizing::new(raw_text), false)
        };

        self.next_id += 1;
        let id = format!("buf_{}", self.next_id);
        let byte_len = stored.len();
        let char_count = stored.chars().count();
        let line_count = if stored.is_empty() {
            0
        } else {
            stored.lines().count()
        };
        let safe_source = sanitize_context_data(&source_tool);

        self.total_bytes += byte_len;
        self.buffers.push(ToolBufferEntry {
            id: id.clone(),
            source_tool: safe_source.clone(),
            content: stored,
            char_count,
            line_count,
            truncated_on_store,
            domains,
            trust,
            force_local_only,
        });

        Some(BufferHandleSummary {
            buffer_id: id,
            source_tool: safe_source,
            char_count,
            line_count,
            truncated_on_store,
        })
    }

    /// Lists metadata for all active buffers in this turn (without revealing their content).
    #[must_use]
    pub fn list(&self) -> Vec<BufferMetadata> {
        self.buffers
            .iter()
            .map(|entry| BufferMetadata {
                buffer_id: entry.id.clone(),
                source_tool: entry.source_tool.clone(),
                char_count: entry.char_count,
                line_count: entry.line_count,
                truncated_on_store: entry.truncated_on_store,
            })
            .collect()
    }

    /// Union of all domains across all active buffers (for `data__inspect` taint propagation).
    #[must_use]
    pub fn all_domains(&self) -> BTreeSet<DomainTag> {
        let mut out = BTreeSet::new();
        for entry in &self.buffers {
            out.extend(entry.domains.iter().copied());
        }
        out
    }

    /// Reads a bounded character slice from `buffer_id`, sanitizing prompt delimiters and
    /// preserving the entry's monotonic taint metadata.
    pub fn read_slice(
        &self,
        buffer_id: &str,
        offset_chars: usize,
        max_chars: usize,
    ) -> Result<BufferReadResult, BufferError> {
        let entry = self
            .buffers
            .iter()
            .find(|e| e.id == buffer_id)
            .ok_or_else(|| BufferError::NotFound(sanitize_context_data(buffer_id)))?;
        let capped = max_chars.clamp(1, MAX_BUFFER_SLICE_CHARS);
        let raw_slice: String = entry
            .content
            .chars()
            .skip(offset_chars)
            .take(capped)
            .collect();
        let returned_chars = raw_slice.chars().count();
        let next_pos = offset_chars.saturating_add(returned_chars);
        let has_more = next_pos < entry.char_count;
        let sanitized = sanitize_context_data(&raw_slice);

        Ok(BufferReadResult {
            buffer_id: entry.id.clone(),
            source_tool: entry.source_tool.clone(),
            offset_chars,
            returned_chars,
            total_chars: entry.char_count,
            line_count: entry.line_count,
            has_more,
            next_offset: has_more.then_some(next_pos),
            text: sanitized,
            domains: entry.domains.clone(),
            trust: entry.trust,
            force_local_only: entry.force_local_only,
        })
    }

    /// Case-insensitive substring search across lines of `buffer_id` (up to
    /// [`MAX_BUFFER_SEARCH_MATCHES`] lines, each bounded and prompt-sanitized), preserving taint.
    pub fn search_contains(
        &self,
        buffer_id: &str,
        needle: &str,
    ) -> Result<BufferSearchResult, BufferError> {
        let trimmed = needle.trim();
        let needle_chars = trimmed.chars().count();
        if needle_chars == 0 || needle_chars > MAX_BUFFER_SEARCH_TERM_CHARS {
            return Err(BufferError::InvalidSearchTerm);
        }
        let entry = self
            .buffers
            .iter()
            .find(|e| e.id == buffer_id)
            .ok_or_else(|| BufferError::NotFound(sanitize_context_data(buffer_id)))?;
        let needle_lower = trimmed.to_lowercase();
        let mut matches = Vec::new();
        let mut total_matches = 0usize;

        for (idx, line) in entry.content.lines().enumerate() {
            if line.to_lowercase().contains(&needle_lower) {
                total_matches += 1;
                if matches.len() < MAX_BUFFER_SEARCH_MATCHES {
                    let clipped = truncate_chars_ellipsis(line, MAX_BUFFER_MATCH_LINE_CHARS);
                    matches.push(BufferSearchMatch {
                        line: idx + 1,
                        text: sanitize_context_data(&clipped),
                    });
                }
            }
        }
        let truncated = total_matches > matches.len();

        Ok(BufferSearchResult {
            buffer_id: entry.id.clone(),
            source_tool: entry.source_tool.clone(),
            matches,
            total_matches,
            truncated,
            domains: entry.domains.clone(),
            trust: entry.trust,
            force_local_only: entry.force_local_only,
        })
    }
}

/// Formats the bounded inline preview placed into Zone 3 when an oversized tool output is stored
/// in [`TurnBufferPool`].
#[must_use]
pub fn format_buffered_preview(raw_text: &str, handle: &BufferHandleSummary) -> String {
    let head = sanitize_context_data(&truncate_chars_ellipsis(raw_text, BUFFER_PREVIEW_CHARS));
    let truncated_note = if handle.truncated_on_store {
        " (capped at buffer limit)"
    } else {
        ""
    };
    format!(
        "{head}\n\n[Output truncated for context window: {} chars, {} lines{} stored in RAM buffer `{}` (source: {}). Call `data__read_buffer` with buffer_id=\"{}\" and offset_chars/max_chars or contains=\"...\" to inspect more.]",
        handle.char_count,
        handle.line_count,
        truncated_note,
        handle.buffer_id,
        handle.source_tool,
        handle.buffer_id,
    )
}

// ---------------------------------------------------------------------------------------------
// Turn-scoped ephemeral context (`tokio::task_local!`)
// ---------------------------------------------------------------------------------------------

/// Per-turn ephemeral in-RAM data context holding the optional `:memory:` [`TabularEngine`] and
/// the turn's [`TurnBufferPool`].
///
/// Scoped strictly to one chat turn via [`with_turn_data`] and dropped on turn completion, error,
/// cancellation, or panic. Never persisted to disk or shared across threads.
pub struct TurnDataContext {
    tabular: Option<Arc<TabularEngine>>,
    buffers: StdMutex<TurnBufferPool>,
}

impl fmt::Debug for TurnDataContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnDataContext")
            .field("has_tabular", &self.tabular.is_some())
            .field(
                "buffer_count",
                &self
                    .buffers
                    .lock()
                    .map(|b| b.len())
                    .unwrap_or(0),
            )
            .finish()
    }
}

impl TurnDataContext {
    #[must_use]
    pub fn new(tabular: Option<Arc<TabularEngine>>) -> Self {
        Self {
            tabular,
            buffers: StdMutex::new(TurnBufferPool::new()),
        }
    }

    #[must_use]
    pub fn tabular(&self) -> Option<&Arc<TabularEngine>> {
        self.tabular.as_ref()
    }

    #[must_use]
    pub fn has_tables(&self) -> bool {
        self.tabular
            .as_ref()
            .is_some_and(|engine| !engine.tables.is_empty())
    }

    #[must_use]
    pub fn has_buffers(&self) -> bool {
        !self
            .buffers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Inserts an oversized tool output into this turn's RAM buffer pool.
    pub fn store_oversized_output(
        &self,
        source_tool: String,
        raw_text: String,
        domains: BTreeSet<DomainTag>,
        trust: TrustTaint,
        force_local_only: bool,
    ) -> Option<BufferHandleSummary> {
        self.buffers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(source_tool, raw_text, domains, trust, force_local_only)
    }

    #[must_use]
    pub fn list_buffers(&self) -> Vec<BufferMetadata> {
        self.buffers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .list()
    }

    #[must_use]
    pub fn buffer_domains(&self) -> BTreeSet<DomainTag> {
        self.buffers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .all_domains()
    }

    pub fn read_buffer_slice(
        &self,
        buffer_id: &str,
        offset_chars: usize,
        max_chars: usize,
    ) -> Result<BufferReadResult, BufferError> {
        self.buffers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .read_slice(buffer_id, offset_chars, max_chars)
    }

    pub fn search_buffer_contains(
        &self,
        buffer_id: &str,
        needle: &str,
    ) -> Result<BufferSearchResult, BufferError> {
        self.buffers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .search_contains(buffer_id, needle)
    }
}

tokio::task_local! {
    static TURN_DATA: Arc<TurnDataContext>;
}

/// Runs `fut` with `ctx` bound as the active turn's ephemeral data context.
///
/// When `fut` finishes, errors, is cancelled, or panics, the task-local slot drops `ctx` (wiping
/// every `Zeroizing<String>` buffer and closing the `:memory:` SQLite connection).
pub async fn with_turn_data<F: std::future::Future>(ctx: Arc<TurnDataContext>, fut: F) -> F::Output {
    TURN_DATA.scope(ctx, fut).await
}

/// Returns the active turn's [`TurnDataContext`], if running inside [`with_turn_data`].
#[must_use]
pub fn current_turn_data() -> Option<Arc<TurnDataContext>> {
    TURN_DATA.try_with(Arc::clone).ok()
}

/// Whether the active turn currently holds at least one RAM tool buffer.
#[must_use]
pub(crate) fn current_turn_has_buffers() -> bool {
    current_turn_data().is_some_and(|ctx| ctx.has_buffers())
}

// ---------------------------------------------------------------------------------------------
// Built-in Local MCP Server: `data__inspect`, `data__query`, `data__read_buffer`
// ---------------------------------------------------------------------------------------------

/// Server configuration for the built-in local `data` MCP server.
#[must_use]
pub fn data_server_config() -> McpServerConfig {
    McpServerConfig::new(DATA_SERVER_ID, DomainTag::Notes)
        .with_effect(INSPECT, EffectClass::ReadOnly)
        .with_effect(QUERY, EffectClass::ReadOnly)
        .with_effect(READ_BUFFER, EffectClass::ReadOnly)
        .with_tool_required_keywords(INSPECT, [NEVER_RANKED_INSPECT])
        .with_tool_required_keywords(QUERY, [NEVER_RANKED_QUERY])
        .with_tool_required_keywords(READ_BUFFER, [NEVER_RANKED_READ_BUFFER])
}

fn inspect_descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: INSPECT.to_owned(),
        description: "Inspect tabular datasets attached to this turn (table names, row counts, \
            inferred SQLite column types, and 3 sample rows) and any active RAM buffers from \
            oversized tool outputs. Stays strictly on this device."
            .to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }),
    }
}

fn query_descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: QUERY.to_owned(),
        description: "Run a read-only SQLite SELECT query against tabular files attached to this \
            turn (returns up to 100 rows within a 2-second limit). Call `data__inspect` first to \
            see exact table and column names. Stays strictly on this device."
            .to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": "Single read-only SQLite SELECT or WITH query"
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_QUERY_ROWS,
                    "description": "Maximum rows to return (default and max 100)"
                }
            },
            "required": ["sql"],
            "additionalProperties": false
        }),
    }
}

fn read_buffer_descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: READ_BUFFER.to_owned(),
        description: "Read a bounded character slice or search for matching lines inside an \
            oversized tool output stored in RAM (`buf_1`, `buf_2`, ...) during this turn. \
            Stays strictly on this device."
            .to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "buffer_id": {
                    "type": "string",
                    "description": "Buffer handle from a truncated tool result or `data__inspect` (e.g. `buf_1`)"
                },
                "offset_chars": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Starting character offset for slice mode (default 0)"
                },
                "max_chars": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_BUFFER_SLICE_CHARS,
                    "description": "Maximum characters to return in slice mode (default 2000, max 4000)"
                },
                "contains": {
                    "type": "string",
                    "description": "Optional case-insensitive substring to search across lines (returns up to 20 matching lines with line numbers)"
                }
            },
            "required": ["buffer_id"],
            "additionalProperties": false
        }),
    }
}

#[must_use]
pub(crate) fn inspect_tool_definition() -> ToolDefinition {
    let d = inspect_descriptor();
    ToolDefinition {
        name: format!("{DATA_SERVER_ID}__{}", d.name),
        description: d.description,
        parameters: d.input_schema,
    }
}

#[must_use]
pub(crate) fn query_tool_definition() -> ToolDefinition {
    let d = query_descriptor();
    ToolDefinition {
        name: format!("{DATA_SERVER_ID}__{}", d.name),
        description: d.description,
        parameters: d.input_schema,
    }
}

#[must_use]
pub(crate) fn read_buffer_tool_definition() -> ToolDefinition {
    let d = read_buffer_descriptor();
    ToolDefinition {
        name: format!("{DATA_SERVER_ID}__{}", d.name),
        description: d.description,
        parameters: d.input_schema,
    }
}

/// Whether `call` targets one of the built-in read-only `data` tools (`data__inspect`,
/// `data__query`, or `data__read_buffer`). Callers must additionally check
/// `state.has_builtin_data_tools()` before applying built-in `data` behavior.
#[must_use]
pub(crate) fn is_data_tool(call: &McpToolCall) -> bool {
    call.server_id() == DATA_SERVER_ID
        && matches!(call.tool_name(), INSPECT | QUERY | READ_BUFFER)
}

/// Built-in read-only `data__*` tool definitions offered on a multi-round continuation turn.
/// Never returns non-`data__*` or mutating tools, and never truncates `data__query`.
#[must_use]
pub(crate) fn continuation_data_tools(
    state: &crate::AppState,
    turn_data: Option<&TurnDataContext>,
) -> Vec<ToolDefinition> {
    if !state.has_builtin_data_tools() {
        return Vec::new();
    }
    let registered = state.mcp.tools();
    let has_tool = |name: &str| {
        registered
            .iter()
            .any(|t| t.server_id == DATA_SERVER_ID && t.name == name)
    };
    let has_tables = turn_data.is_some_and(TurnDataContext::has_tables);
    let has_buffers = turn_data.is_some_and(TurnDataContext::has_buffers);
    let mut out = Vec::with_capacity(3);
    if has_tool(INSPECT) {
        out.push(inspect_tool_definition());
    }
    if has_tables && has_tool(QUERY) {
        out.push(query_tool_definition());
    }
    if has_buffers && has_tool(READ_BUFFER) {
        out.push(read_buffer_tool_definition());
    }
    out
}

/// Redacts SQL query literals and buffer search terms before persisting `[Action run: ...]`
/// breadcrumbs so zero PII or dataset literals ever enter stored message history.
#[must_use]
pub(crate) fn redact_data_breadcrumb_args(call: &McpToolCall) -> String {
    match call.tool_name() {
        INSPECT | QUERY => "{}".to_owned(),
        READ_BUFFER => {
            let parsed: Value = serde_json::from_str(call.arguments_json()).unwrap_or(json!({}));
            if let Some(id) = parsed.get("buffer_id").and_then(Value::as_str) {
                if is_safe_buffer_id(id) {
                    return json!({ "buffer_id": id }).to_string();
                }
            }
            "{}".to_owned()
        }
        _ => "{}".to_owned(),
    }
}

fn is_safe_buffer_id(id: &str) -> bool {
    id.strip_prefix("buf_")
        .is_some_and(|rest| !rest.is_empty() && rest.len() <= 8 && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// Registers the built-in local `data` server on `mcp`, unless a server named `data` is already
/// configured.
pub async fn register_data_tools(mcp: &McpHost) -> McpResult<bool> {
    if mcp.locality(DATA_SERVER_ID).is_some() {
        tracing::warn!(
            "an MCP server named data is configured; the built-in tabular/buffer data tools are not added"
        );
        return Ok(false);
    }
    mcp.register_local(data_server_config(), Arc::new(DataLocalTools))?;
    mcp.refresh_tools(DATA_SERVER_ID).await?;
    Ok(true)
}

/// Registers the built-in `data` server on the daemon's [`AppState::mcp`].
pub async fn start_data_tools(state: &crate::AppState) {
    match register_data_tools(&state.mcp).await {
        Ok(true) => {
            state.set_builtin_data_tools(true);
            tracing::info!("built-in local data tools (inspect, query, read_buffer) added");
        }
        Ok(false) => {}
        Err(err) => tracing::warn!(error = %err, "the built-in data tools could not be added"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryArgs {
    sql: String,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadBufferArgs {
    buffer_id: String,
    offset_chars: Option<usize>,
    max_chars: Option<usize>,
    contains: Option<String>,
}

/// In-process local MCP transport for `data__inspect`, `data__query`, and `data__read_buffer`.
pub struct DataLocalTools;

impl DataLocalTools {
    fn local_only_taint(extra_domains: BTreeSet<DomainTag>) -> LocalOutputTaint {
        let mut domains = extra_domains;
        domains.insert(DomainTag::Notes);
        LocalOutputTaint {
            domains,
            force_local_only: true,
        }
    }

    fn text_output(text: String, structured: Option<Value>, is_error: bool) -> McpToolOutput {
        McpToolOutput {
            content: vec![json!({ "type": "text", "text": text })],
            structured_content: structured,
            is_error,
        }
    }

    async fn run_inspect(&self) -> McpResult<(McpToolOutput, LocalOutputTaint)> {
        let Some(ctx) = current_turn_data() else {
            return Ok((
                Self::text_output(
                    "No tabular attachments or active RAM buffers in this turn.".to_owned(),
                    None,
                    true,
                ),
                Self::local_only_taint(BTreeSet::new()),
            ));
        };

        let mut domains = ctx.buffer_domains();
        let (tables, parse_notices) = match ctx.tabular() {
            Some(engine) => {
                domains.extend(engine.domains());
                (engine.tables(), engine.parse_notices())
            }
            None => (Vec::new(), Vec::new()),
        };
        let buffers = ctx.list_buffers();

        let payload = json!({
            "tables": tables,
            "buffers": buffers,
            "parse_notices": parse_notices,
        });
        let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
        Ok((
            Self::text_output(text, Some(payload), false),
            Self::local_only_taint(domains),
        ))
    }

    async fn run_query(&self, call: &McpToolCall) -> McpResult<(McpToolOutput, LocalOutputTaint)> {
        let args: QueryArgs = serde_json::from_str(call.arguments_json())
            .map_err(|_| McpError::InvalidArguments("expected {\"sql\": string, \"limit\"?: 1..=100}"))?;

        let Some(ctx) = current_turn_data() else {
            return Ok((
                Self::text_output(
                    "No tabular attachments are loaded in this turn.".to_owned(),
                    None,
                    true,
                ),
                Self::local_only_taint(BTreeSet::new()),
            ));
        };
        let Some(engine) = ctx.tabular() else {
            return Ok((
                Self::text_output(
                    "No tabular attachments are loaded in this turn.".to_owned(),
                    None,
                    true,
                ),
                Self::local_only_taint(BTreeSet::new()),
            ));
        };

        let taint = Self::local_only_taint(engine.domains());
        match engine.query(&args.sql, args.limit).await {
            Ok(res) => {
                let payload = json!({
                    "columns": res.columns,
                    "rows": res.rows,
                    "row_count": res.row_count,
                    "truncated": res.truncated,
                });
                let text =
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
                Ok((Self::text_output(text, Some(payload), false), taint))
            }
            Err(err) => Ok((Self::text_output(err.to_string(), None, true), taint)),
        }
    }

    async fn run_read_buffer(
        &self,
        call: &McpToolCall,
    ) -> McpResult<(McpToolOutput, LocalOutputTaint)> {
        let args: ReadBufferArgs = serde_json::from_str(call.arguments_json()).map_err(|_| {
            McpError::InvalidArguments(
                "expected {\"buffer_id\": string, \"offset_chars\"?: int, \"max_chars\"?: 1..=4000, \"contains\"?: string}",
            )
        })?;

        let Some(ctx) = current_turn_data() else {
            return Ok((
                Self::text_output(
                    "No active RAM tool buffers in this turn.".to_owned(),
                    None,
                    true,
                ),
                Self::local_only_taint(BTreeSet::new()),
            ));
        };

        if let Some(needle) = args.contains.as_deref().filter(|s| !s.is_empty()) {
            match ctx.search_buffer_contains(&args.buffer_id, needle) {
                Ok(res) => {
                    // `local_only_taint` unconditionally sets `force_local_only = true`, which is
                    // monotonically at least as strict as `res.force_local_only`.
                    let taint = Self::local_only_taint(res.domains);
                    let payload = json!({
                        "buffer_id": res.buffer_id,
                        "source_tool": res.source_tool,
                        "mode": "search",
                        "matches": res.matches,
                        "total_matches": res.total_matches,
                        "truncated": res.truncated,
                    });
                    let text = serde_json::to_string_pretty(&payload)
                        .unwrap_or_else(|_| payload.to_string());
                    Ok((Self::text_output(text, Some(payload), false), taint))
                }
                Err(err) => Ok((
                    Self::text_output(err.to_string(), None, true),
                    Self::local_only_taint(BTreeSet::new()),
                )),
            }
        } else {
            let offset = args.offset_chars.unwrap_or(0);
            let max_chars = args.max_chars.unwrap_or(DEFAULT_BUFFER_SLICE_CHARS);
            match ctx.read_buffer_slice(&args.buffer_id, offset, max_chars) {
                Ok(res) => {
                    let taint = Self::local_only_taint(res.domains);
                    let payload = json!({
                        "buffer_id": res.buffer_id,
                        "source_tool": res.source_tool,
                        "mode": "slice",
                        "offset_chars": res.offset_chars,
                        "returned_chars": res.returned_chars,
                        "total_chars": res.total_chars,
                        "line_count": res.line_count,
                        "has_more": res.has_more,
                        "next_offset": res.next_offset,
                        "text": res.text,
                    });
                    let text = serde_json::to_string_pretty(&payload)
                        .unwrap_or_else(|_| payload.to_string());
                    Ok((Self::text_output(text, Some(payload), false), taint))
                }
                Err(err) => Ok((
                    Self::text_output(err.to_string(), None, true),
                    Self::local_only_taint(BTreeSet::new()),
                )),
            }
        }
    }
}

#[async_trait]
impl LocalMcpTransport for DataLocalTools {
    fn fingerprint(&self) -> String {
        "in-process:data-local-tools:v1".to_owned()
    }

    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Ok(vec![
            inspect_descriptor(),
            query_descriptor(),
            read_buffer_descriptor(),
        ])
    }

    async fn call_tool(&self, call: &McpToolCall) -> McpResult<McpToolOutput> {
        let (output, _) = self.dispatch(call).await?;
        Ok(output)
    }

    async fn call_tool_tainted_with_output(
        &self,
        call: &TaintedContext<McpToolCall>,
    ) -> McpResult<(McpToolOutput, LocalOutputTaint)> {
        self.dispatch(call.as_local_ref()).await
    }
}

impl DataLocalTools {
    async fn dispatch(&self, call: &McpToolCall) -> McpResult<(McpToolOutput, LocalOutputTaint)> {
        match call.tool_name() {
            INSPECT => self.run_inspect().await,
            QUERY => self.run_query(call).await,
            READ_BUFFER => self.run_read_buffer(call).await,
            _ => Err(McpError::UnknownTool),
        }
    }
}

#[cfg(test)]
#[path = "tabular_tests.rs"]
mod tests;
