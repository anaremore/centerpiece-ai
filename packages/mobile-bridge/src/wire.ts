/**
 * The wire contract of `POST /api/v1/companion/ingest` (`crates/core-api/src/companion.rs`) and
 * `POST /api/v1/audio/memo` (`crates/core-api/src/audio.rs`), mirrored field for field.
 *
 * The daemon parses with `#[serde(deny_unknown_fields)]` and checks a whole batch before storing
 * any of it, so one bad item refuses the batch. Everything the bridges emit therefore goes through
 * the helpers here, and `validateCompanionBatch` re-checks a batch exactly as the daemon would
 * before it is queued or sent. `wire.test.ts` reads the Rust sources and fails if they drift.
 */

/** `MAX_COMPANION_BODY_BYTES`: largest accepted body, in UTF-8 bytes. */
export const MAX_COMPANION_BODY_BYTES = 64 * 1024;
/** `MAX_COMPANION_ITEMS`: most items in one request. */
export const MAX_COMPANION_ITEMS = 50;
/** `MAX_EXTERNAL_ID_LEN`, in bytes (the id is ASCII). */
export const MAX_EXTERNAL_ID_LEN = 128;
/** `MAX_TEXT_CHARS`, in Unicode scalar values (Rust `chars().count()`). */
export const MAX_TEXT_CHARS = 4_000;
/** `MAX_TITLE_CHARS`, in Unicode scalar values. */
export const MAX_TITLE_CHARS = 256;
/** `MAX_APP_CHARS`, in Unicode scalar values. */
export const MAX_APP_CHARS = 128;
/** `MAX_URL_LEN`, in UTF-8 bytes (Rust `str::len`). */
export const MAX_URL_LEN = 2_048;
/** `MAX_METRIC_TYPE_LEN`, in bytes. */
export const MAX_METRIC_TYPE_LEN = 64;
/** `MAX_UNIT_LEN`, in bytes. */
export const MAX_UNIT_LEN = 16;
/** `MAX_AGE_DAYS`: how old an item may be when the daemon receives it. */
export const MAX_AGE_DAYS = 400;
/** `MAX_FUTURE_MINUTES`: clock skew allowed for a phone whose clock runs ahead. */
export const MAX_FUTURE_MINUTES = 10;
/** Largest absolute health value the daemon accepts (`value.abs() > 1e9` is refused). */
export const MAX_ABS_HEALTH_VALUE = 1e9;

/** `core_audio::MAX_AUDIO_MEMO_BYTES`. */
export const MAX_AUDIO_MEMO_BYTES = 2 * 1024 * 1024;
/** The only `X-Audio-Source` values `core-api::audio::memo_source` accepts. */
export const AUDIO_SOURCES = ["user_mic", "meeting_feed"] as const;
export type AudioSourceHeader = (typeof AUDIO_SOURCES)[number];
export const AUDIO_SOURCE_HEADER = "X-Audio-Source";

const DAY_MS = 24 * 60 * 60 * 1000;
const MINUTE_MS = 60 * 1000;

/**
 * Bridges emit only items comfortably inside the daemon's window, so an item can wait in the
 * outbox for its whole TTL (7 days) and still be accepted: an item refused for age would take its
 * whole batch down with it.
 */
export const EMIT_MAX_AGE_MS = (MAX_AGE_DAYS - 8) * DAY_MS;
/** Same idea for the future: half the daemon's skew allowance. */
export const EMIT_MAX_FUTURE_MS = (MAX_FUTURE_MINUTES / 2) * MINUTE_MS;

/** `core_types::DomainTag` in snake_case, without `public`, which the daemon refuses here. */
export const COMPANION_DOMAINS = [
  "audio",
  "health",
  "finance",
  "email",
  "calendar",
  "notes",
  "tasks",
  "smart_home",
  "activity",
  "vision",
  "media",
] as const;
export type CompanionDomain = (typeof COMPANION_DOMAINS)[number];

/** `HealthItem`. No `domain`: the daemon files every metric under `health`. */
export interface HealthMetricItem {
  kind: "health_metric";
  external_id: string;
  metric_type: string;
  value: number;
  unit: string;
  recorded_at: string;
}

/** `ShareItem`. Needs at least one of title, text or url. */
export interface ShareItem {
  kind: "share";
  external_id: string;
  title?: string;
  text?: string;
  url?: string;
  domain?: CompanionDomain;
  captured_at: string;
}

/** `NotificationItem`. `app` and `text` must not be blank. */
export interface NotificationItem {
  kind: "notification";
  external_id: string;
  app: string;
  title?: string;
  text: string;
  domain?: CompanionDomain;
  posted_at: string;
}

/** `NoteItem`. `text` must not be blank. */
export interface NoteItem {
  kind: "note";
  external_id: string;
  text: string;
  domain?: CompanionDomain;
  captured_at: string;
}

export type CompanionItem = HealthMetricItem | ShareItem | NotificationItem | NoteItem;
export type CompanionKind = CompanionItem["kind"];

/** `CompanionBatch`: `{ "items": [...] }` and nothing else. */
export interface CompanionBatch {
  items: CompanionItem[];
}

/** Every field each kind may carry, `kind` included. Anything else is refused by the daemon. */
export const ITEM_FIELDS: Readonly<Record<CompanionKind, readonly string[]>> = {
  health_metric: ["kind", "external_id", "metric_type", "value", "unit", "recorded_at"],
  share: ["kind", "external_id", "title", "text", "url", "domain", "captured_at"],
  notification: ["kind", "external_id", "app", "title", "text", "domain", "posted_at"],
  note: ["kind", "external_id", "text", "domain", "captured_at"],
};

/** The fields each kind must carry (the non-`Option`, non-`#[serde(default)]` ones). */
export const REQUIRED_ITEM_FIELDS: Readonly<Record<CompanionKind, readonly string[]>> = {
  health_metric: ["kind", "external_id", "metric_type", "value", "recorded_at"],
  share: ["kind", "external_id", "captured_at"],
  notification: ["kind", "external_id", "app", "text", "posted_at"],
  note: ["kind", "external_id", "text", "captured_at"],
};

const encoder = new TextEncoder();

/** UTF-8 length, as Rust's `str::len` counts it. */
export function utf8Length(value: string): number {
  return encoder.encode(value).byteLength;
}

/** Unicode scalar values, as Rust's `chars().count()` counts them. Call on well-formed text. */
export function charCount(value: string): number {
  let count = 0;
  for (const _ of value) count += 1;
  return count;
}

/** `char::is_control` is general category `Cc`: U+0000–U+001F and U+007F–U+009F. */
const CONTROL = /[\u0000-\u001F\u007F-\u009F]/u;
/** The same set minus tab, line feed and carriage return, which the daemon allows in text. */
const DISALLOWED_CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/gu;
/** A surrogate without its partner: JSON would carry it as a `\uD8xx` escape serde refuses. */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

/**
 * Text the daemon accepts: lone surrogates replaced, control characters other than `\n`, `\r`
 * and `\t` removed, then cut to `maxChars` Unicode scalar values. Never splits a surrogate pair.
 * `singleLine` also turns line breaks and tabs into spaces (for app names and titles).
 */
export function cleanText(value: string, maxChars: number, singleLine = false): string {
  let text = value.replace(LONE_SURROGATE, "�").replace(DISALLOWED_CONTROL, "");
  if (singleLine) text = text.replace(/[\t\n\r]+/g, " ");
  return truncateChars(text, maxChars);
}

/** The first `maxChars` Unicode scalar values of `value`. */
export function truncateChars(value: string, maxChars: number): string {
  if (value.length <= maxChars) return value;
  let out = "";
  let count = 0;
  for (const ch of value) {
    if (count === maxChars) break;
    out += ch;
    count += 1;
  }
  return out;
}

const EXTERNAL_ID = /^[A-Za-z0-9._:-]{1,128}$/;

/** The daemon's `external_id` rule: 1 to 128 of `A-Z a-z 0-9 . _ : -`. */
export function isValidExternalId(id: string): boolean {
  return EXTERNAL_ID.test(id);
}

/** Lowercase hex SHA-256 of `parts` joined by NUL, for deterministic ids from untrusted input. */
export async function sha256Hex(...parts: string[]): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(parts.join("\u0000")));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * A deterministic `external_id` of the form `<prefix>:<type>:<id>`. When the native id is not
 * already made of allowed characters, or the whole would be too long, the id part is the first
 * 32 hex digits of its SHA-256, so the same record always gets the same id.
 */
export async function makeExternalId(
  prefix: string,
  type: string,
  nativeId: string,
  suffix?: string,
): Promise<string> {
  const tail = suffix ? `:${suffix}` : "";
  const direct = `${prefix}:${type}:${nativeId}${tail}`;
  if (nativeId.length > 0 && isValidExternalId(direct)) return direct;
  const hashed = `${prefix}:${type}:${(await sha256Hex(prefix, type, nativeId)).slice(0, 32)}${tail}`;
  if (!isValidExternalId(hashed)) throw new Error("external id prefix or type is not wire-safe");
  return hashed;
}

/** A timestamp as epoch milliseconds, or `NaN` when it is not one. */
export function toEpochMs(value: Date | number | string): number {
  if (value instanceof Date) return value.getTime();
  if (typeof value === "number") return Number.isFinite(value) ? value : Number.NaN;
  if (typeof value !== "string" || value.length > 64) return Number.NaN;
  return Date.parse(value);
}

/** RFC 3339 in UTC (`chrono::DateTime<Utc>` reads it), or `null` when not a usable instant. */
export function toRfc3339(epochMs: number): string | null {
  if (!Number.isFinite(epochMs)) return null;
  const date = new Date(epochMs);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

/** Whether a bridge may emit an item stamped `atMs` (see [`EMIT_MAX_AGE_MS`]). */
export function isEmittableTime(atMs: number, nowMs: number): boolean {
  return Number.isFinite(atMs) && atMs >= nowMs - EMIT_MAX_AGE_MS && atMs <= nowMs + EMIT_MAX_FUTURE_MS;
}

/** The daemon's own window: `[now - 400 days, now + 10 minutes]`. */
export function isWithinDaemonWindow(atMs: number, nowMs: number): boolean {
  return (
    Number.isFinite(atMs) &&
    atMs >= nowMs - MAX_AGE_DAYS * DAY_MS &&
    atMs <= nowMs + MAX_FUTURE_MINUTES * MINUTE_MS
  );
}

/**
 * `url` normalized as WHATWG parses it (punycode host, percent-encoded path) with any
 * `user:password@` removed, or `null` unless it is an absolute `http:` or `https:` address with a
 * host that fits in [`MAX_URL_LEN`] bytes.
 */
export function normalizeHttpUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_URL_LEN * 3) return null;
  // Control characters and whitespace inside a URL are a smuggling trick, not a typo to repair.
  if (CONTROL.test(trimmed) || /\s/u.test(trimmed)) return null;
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  if (url.hostname.length === 0) return null;
  url.username = "";
  url.password = "";
  const href = url.href;
  return utf8Length(href) <= MAX_URL_LEN ? href : null;
}

/** Serialized body bytes of `{ "items": items }`. */
export function batchBodyBytes(items: readonly CompanionItem[]): number {
  return utf8Length(JSON.stringify({ items }));
}

/** An item that cannot fit in any batch on its own. */
export class OversizedItemError extends Error {
  readonly externalId: string;

  constructor(externalId: string) {
    super("a single companion item is larger than the request body limit");
    this.externalId = externalId;
  }
}

/**
 * Splits `items` into batches of at most [`MAX_COMPANION_ITEMS`] items and
 * [`MAX_COMPANION_BODY_BYTES`] serialized UTF-8 bytes, keeping their order. An item that alone
 * exceeds the body limit is reported in `oversized` and left out.
 */
export function splitIntoBatches(items: readonly CompanionItem[]): {
  batches: CompanionBatch[];
  oversized: string[];
} {
  const envelope = utf8Length('{"items":[]}');
  const batches: CompanionBatch[] = [];
  const oversized: string[] = [];
  let current: CompanionItem[] = [];
  let bytes = envelope;
  for (const item of items) {
    const size = utf8Length(JSON.stringify(item));
    if (envelope + size > MAX_COMPANION_BODY_BYTES) {
      oversized.push(item.external_id);
      continue;
    }
    const added = current.length === 0 ? size : size + 1; // the comma
    if (current.length === MAX_COMPANION_ITEMS || bytes + added > MAX_COMPANION_BODY_BYTES) {
      batches.push({ items: current });
      current = [];
      bytes = envelope;
    }
    bytes += current.length === 0 ? size : size + 1;
    current.push(item);
  }
  if (current.length > 0) batches.push({ items: current });
  return { batches, oversized };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const HAS_LONE_SURROGATE = new RegExp(LONE_SURROGATE.source);
const HAS_DISALLOWED_CONTROL = new RegExp(DISALLOWED_CONTROL.source, "u");

/** Text the daemon's `text()` accepts: a string within `max` chars and no disallowed controls. */
function validText(value: unknown, max: number): value is string {
  if (typeof value !== "string") return false;
  return !HAS_LONE_SURROGATE.test(value) && !HAS_DISALLOWED_CONTROL.test(value) && charCount(value) <= max;
}

/** `Option<String>`: absent or `null`, or text within `max`. */
function optionalText(value: unknown, max: number): boolean {
  return value === undefined || value === null || validText(value, max);
}

function validTimestamp(value: unknown, nowMs: number): boolean {
  if (typeof value !== "string") return false;
  // RFC 3339 with a zone, as `chrono` requires; `Date.parse` alone accepts far more.
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/.test(value)) return false;
  return isWithinDaemonWindow(Date.parse(value), nowMs);
}

function validDomain(value: unknown): boolean {
  return value === undefined || value === null || (COMPANION_DOMAINS as readonly unknown[]).includes(value);
}

/**
 * Checks `batch` the way `companion::ingest` does, against `nowMs`. Returns the problems found;
 * an empty list means the daemon accepts the batch. Messages never quote item content.
 */
export function validateCompanionBatch(batch: unknown, nowMs: number, bodyBytes?: number): string[] {
  const errors: string[] = [];
  if (!isRecord(batch)) return ["the batch is not an object"];
  for (const key of Object.keys(batch)) if (key !== "items") errors.push(`unknown top-level field ${key}`);
  const items = batch.items;
  if (!Array.isArray(items)) return [...errors, "items is not an array"];
  if (items.length === 0 || items.length > MAX_COMPANION_ITEMS) {
    errors.push(`send 1 to ${MAX_COMPANION_ITEMS} items`);
  }
  const size = bodyBytes ?? utf8Length(JSON.stringify(batch));
  if (size > MAX_COMPANION_BODY_BYTES) errors.push("the body is larger than 64 KiB");
  items.forEach((item: unknown, index) => {
    const bad = (message: string) => errors.push(`item ${index}: ${message}`);
    if (!isRecord(item)) return bad("not an object");
    const kind = item.kind;
    if (typeof kind !== "string" || !(kind in ITEM_FIELDS)) return bad("unknown kind");
    const k = kind as CompanionKind;
    for (const key of Object.keys(item)) if (!ITEM_FIELDS[k].includes(key)) bad(`unknown field ${key}`);
    for (const key of REQUIRED_ITEM_FIELDS[k]) if (item[key] === undefined || item[key] === null) bad(`missing ${key}`);
    if (typeof item.external_id !== "string" || !isValidExternalId(item.external_id)) bad("bad external_id");
    switch (k) {
      case "health_metric": {
        if (!validTimestamp(item.recorded_at, nowMs)) bad("bad recorded_at");
        const type = item.metric_type;
        if (typeof type !== "string" || !/^[a-z0-9_]{1,64}$/.test(type)) bad("bad metric_type");
        const unit = item.unit ?? "";
        if (typeof unit !== "string" || !/^[A-Za-z0-9/%_.-]{0,16}$/.test(unit)) bad("bad unit");
        const value = item.value;
        if (typeof value !== "number" || !Number.isFinite(value) || Math.abs(value) > MAX_ABS_HEALTH_VALUE) {
          bad("bad value");
        }
        break;
      }
      case "share": {
        if (!validTimestamp(item.captured_at, nowMs)) bad("bad captured_at");
        if (!optionalText(item.title, MAX_TITLE_CHARS)) bad("bad title");
        if (!optionalText(item.text, MAX_TEXT_CHARS)) bad("bad text");
        const url = item.url;
        if (url !== undefined && url !== null) {
          if (typeof url !== "string" || utf8Length(url) > MAX_URL_LEN || normalizeHttpUrl(url) === null) {
            bad("bad url");
          }
        }
        const blank = (v: unknown) => typeof v !== "string" || v.trim().length === 0;
        if (blank(item.title) && blank(item.text) && (url === undefined || url === null)) {
          bad("a share needs a title, text or url");
        }
        if (!validDomain(item.domain)) bad("bad domain");
        break;
      }
      case "notification": {
        if (!validTimestamp(item.posted_at, nowMs)) bad("bad posted_at");
        if (!validText(item.app, MAX_APP_CHARS) || item.app.trim().length === 0) bad("bad app");
        if (!optionalText(item.title, MAX_TITLE_CHARS)) bad("bad title");
        if (!validText(item.text, MAX_TEXT_CHARS) || item.text.trim().length === 0) bad("bad text");
        if (!validDomain(item.domain)) bad("bad domain");
        break;
      }
      case "note": {
        if (!validTimestamp(item.captured_at, nowMs)) bad("bad captured_at");
        if (!validText(item.text, MAX_TEXT_CHARS) || item.text.trim().length === 0) bad("bad text");
        if (!validDomain(item.domain)) bad("bad domain");
        break;
      }
    }
    return undefined;
  });
  return errors;
}

/** The `Content-Type` essences `core-api::audio::memo_format` maps to Ogg/Opus or WAV. */
export const OGG_TYPES: ReadonlySet<string> = new Set(["audio/ogg", "audio/opus"]);
export const WAV_TYPES: ReadonlySet<string> = new Set([
  "audio/wav",
  "audio/wave",
  "audio/x-wav",
  "audio/vnd.wave",
]);
