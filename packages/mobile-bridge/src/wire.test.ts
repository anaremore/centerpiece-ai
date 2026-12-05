/**
 * Wire parity: reads the daemon's Rust sources and fails if the field names, limits, enum tags,
 * domains or audio rules this package mirrors drift from them.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  AUDIO_SOURCES,
  COMPANION_DOMAINS,
  ITEM_FIELDS,
  MAX_ABS_HEALTH_VALUE,
  MAX_AGE_DAYS,
  MAX_APP_CHARS,
  MAX_AUDIO_MEMO_BYTES,
  MAX_COMPANION_BODY_BYTES,
  MAX_COMPANION_ITEMS,
  MAX_EXTERNAL_ID_LEN,
  MAX_FUTURE_MINUTES,
  MAX_METRIC_TYPE_LEN,
  MAX_TEXT_CHARS,
  MAX_TITLE_CHARS,
  MAX_UNIT_LEN,
  MAX_URL_LEN,
  OGG_TYPES,
  REQUIRED_ITEM_FIELDS,
  WAV_TYPES,
  charCount,
  cleanText,
  makeExternalId,
  normalizeHttpUrl,
  splitIntoBatches,
  utf8Length,
  validateCompanionBatch,
  type CompanionItem,
} from "./wire.ts";
import { FORGET_WINDOWS_MS } from "./outbox.ts";

const root = new URL("../../../", import.meta.url);
const read = (path: string) => readFileSync(new URL(path, root), "utf8");
const companion = read("crates/core-api/src/companion.rs");
const audio = read("crates/core-api/src/audio.rs");
const memo = read("crates/core-audio/src/memo.rs");
const privacy = read("crates/core-types/src/privacy.rs");
const forget = read("crates/core-api/src/forget.rs");

function rustConst(source: string, name: string): number {
  const match = new RegExp(`const ${name}: (?:usize|i64|u64) = ([^;]+);`).exec(source);
  assert.ok(match, `${name} not found`);
  const expr = match[1]!.replaceAll("_", "");
  assert.match(expr, /^[\d\s*+]+$/, `${name} is not a plain arithmetic constant`);
  return expr.split("*").reduce((product, factor) => product * Number(factor.trim()), 1);
}

function rustStruct(name: string): { fields: string[]; required: string[]; denyUnknown: boolean } {
  const match = new RegExp(`(#\\[[^\\n]*\\]\\s*)*struct ${name} \\{([^}]*)\\}`).exec(companion);
  assert.ok(match, `struct ${name} not found`);
  const start = companion.lastIndexOf("#[derive", match.index + match[0].indexOf("struct"));
  const attrs = companion.slice(start, match.index + match[0].indexOf("struct"));
  const fields: string[] = [];
  const required: string[] = [];
  let defaulted = false;
  for (const line of match[2]!.split("\n").map((l) => l.trim())) {
    if (line.startsWith("#[serde(default)]")) defaulted = true;
    const field = /^(\w+): (.+),$/.exec(line);
    if (!field) continue;
    fields.push(field[1]!);
    if (!defaulted && !field[2]!.startsWith("Option<")) required.push(field[1]!);
    defaulted = false;
  }
  return { fields, required, denyUnknown: attrs.includes("deny_unknown_fields") };
}

test("limits match companion.rs, audio and core-audio", () => {
  assert.equal(rustConst(companion, "MAX_COMPANION_BODY_BYTES"), MAX_COMPANION_BODY_BYTES);
  assert.equal(rustConst(companion, "MAX_COMPANION_ITEMS"), MAX_COMPANION_ITEMS);
  assert.equal(rustConst(companion, "MAX_EXTERNAL_ID_LEN"), MAX_EXTERNAL_ID_LEN);
  assert.equal(rustConst(companion, "MAX_TEXT_CHARS"), MAX_TEXT_CHARS);
  assert.equal(rustConst(companion, "MAX_TITLE_CHARS"), MAX_TITLE_CHARS);
  assert.equal(rustConst(companion, "MAX_APP_CHARS"), MAX_APP_CHARS);
  assert.equal(rustConst(companion, "MAX_URL_LEN"), MAX_URL_LEN);
  assert.equal(rustConst(companion, "MAX_METRIC_TYPE_LEN"), MAX_METRIC_TYPE_LEN);
  assert.equal(rustConst(companion, "MAX_UNIT_LEN"), MAX_UNIT_LEN);
  assert.equal(rustConst(companion, "MAX_AGE_DAYS"), MAX_AGE_DAYS);
  assert.equal(rustConst(companion, "MAX_FUTURE_MINUTES"), MAX_FUTURE_MINUTES);
  assert.ok(companion.includes("item.value.abs() > 1e9"));
  assert.equal(MAX_ABS_HEALTH_VALUE, 1e9);
  assert.equal(rustConst(memo, "MAX_AUDIO_MEMO_BYTES"), MAX_AUDIO_MEMO_BYTES);
});

test("item kinds, field names and required fields match the Rust structs", () => {
  const variants = [...companion.matchAll(/^\s{4}(\w+)\((\w+)\),$/gm)].map((m) => [m[1]!, m[2]!] as const);
  const snake = (s: string) => s.replace(/[A-Z]/g, (c, i: number) => (i ? "_" : "") + c.toLowerCase());
  const kinds = Object.fromEntries(variants.map(([variant, struct]) => [snake(variant), struct]));
  assert.deepEqual(Object.keys(kinds).sort(), Object.keys(ITEM_FIELDS).sort());
  assert.match(companion, /#\[serde\(tag = "kind", rename_all = "snake_case"\)\]\s*enum CompanionItem/);
  for (const [kind, struct] of Object.entries(kinds)) {
    const rust = rustStruct(struct);
    const k = kind as keyof typeof ITEM_FIELDS;
    assert.ok(rust.denyUnknown, `${struct} must deny unknown fields`);
    assert.deepEqual(["kind", ...rust.fields].sort(), [...ITEM_FIELDS[k]].sort(), kind);
    assert.deepEqual(["kind", ...rust.required].sort(), [...REQUIRED_ITEM_FIELDS[k]].sort(), kind);
  }
  const batch = rustStruct("CompanionBatch");
  assert.ok(batch.denyUnknown);
  assert.deepEqual(batch.fields, ["items"]);
});

test("domains match DomainTag minus public; audio sources and types match audio.rs", () => {
  const body = /pub enum DomainTag \{([^}]*)\}/.exec(privacy)![1]!;
  const variants = [...body.matchAll(/^\s*(\w+),$/gm)].map((m) =>
    m[1]!.replace(/[A-Z]/g, (c, i: number) => (i ? "_" : "") + c.toLowerCase()),
  );
  assert.match(privacy, /#\[serde\(rename_all = "snake_case"\)\]\s*pub enum DomainTag/);
  assert.deepEqual([...COMPANION_DOMAINS, "public"].sort(), variants.sort());
  assert.ok(companion.includes("DomainTag::Public => Err("));
  const sources = [...audio.matchAll(/Ok\("(\w+)"\) => Ok\(AudioSource::/g)].map((m) => m[1]!);
  assert.deepEqual(sources.sort(), [...AUDIO_SOURCES].sort());
  for (const type of [...OGG_TYPES, ...WAV_TYPES]) assert.ok(audio.includes(`"${type}"`), type);
  const windows = [...forget.matchAll(/#\[serde\(rename = "(\w+)"\)\]/g)].map((m) => m[1]!);
  assert.deepEqual(windows.sort(), Object.keys(FORGET_WINDOWS_MS).sort());
});

const now = Date.parse("2026-12-05T12:00:00Z");
const at = new Date(now - 60_000).toISOString();

test("the validator refuses what companion.rs's own tests refuse", () => {
  const ok = { items: [{ kind: "note", external_id: "n-1", text: "hi", captured_at: at }] };
  assert.deepEqual(validateCompanionBatch(ok, now), []);
  const bad: unknown[] = [
    { items: [{ kind: "note", external_id: "n", text: "hi", captured_at: at, trust: "trusted_user" }] },
    { items: [], device_id: "x" },
    { items: [{ kind: "memory", external_id: "n", text: "hi", captured_at: at }] },
    { items: [{ kind: "note", external_id: "n", text: "hi", domain: "secret", captured_at: at }] },
    { items: [{ kind: "note", external_id: "n", text: "hi", domain: "public", captured_at: at }] },
    { items: [{ kind: "note", external_id: "a/b", text: "hi", captured_at: at }] },
    { items: [{ kind: "note", external_id: "x".repeat(129), text: "hi", captured_at: at }] },
    { items: [{ kind: "note", external_id: "n", text: "", captured_at: at }] },
    { items: [{ kind: "note", external_id: "n", text: "a\u0000b", captured_at: at }] },
    { items: [{ kind: "note", external_id: "n", text: "x".repeat(MAX_TEXT_CHARS + 1), captured_at: at }] },
    { items: [{ kind: "note", external_id: "n", text: "hi", captured_at: new Date(now + 3_600_000).toISOString() }] },
    { items: [{ kind: "health_metric", external_id: "h", metric_type: "Steps; DROP", value: 1, unit: "count", recorded_at: at }] },
    { items: [{ kind: "health_metric", external_id: "h", metric_type: "steps", value: Number.NaN, unit: "count", recorded_at: at }] },
    { items: [{ kind: "share", external_id: "s", url: "javascript:alert(1)", captured_at: at }] },
    { items: Array.from({ length: 51 }, (_, i) => ({ kind: "note", external_id: `n${i}`, text: "hi", captured_at: at })) },
  ];
  for (const batch of bad) assert.notDeepEqual(validateCompanionBatch(batch, now), [], JSON.stringify(batch).slice(0, 120));
});

test("text helpers count and cut like Rust chars and never split a surrogate pair", () => {
  assert.equal(charCount("a😀b"), 3);
  assert.equal(utf8Length("é😀"), 6);
  const emoji = "😀".repeat(300);
  const cut = cleanText(emoji, MAX_TITLE_CHARS);
  assert.equal(charCount(cut), MAX_TITLE_CHARS);
  assert.ok(!/[\uD800-\uDBFF]$/.test(cut), "no dangling high surrogate");
  assert.equal(cleanText("a\u0000b\u0007c\u009Fd\n\te\r", 100), "abcd\n\te\r");
  assert.equal(cleanText("x\uD800y", 10), "x�y");
  assert.equal(cleanText("a\nb\tc", 10, true), "a b c");
});

test("external ids are deterministic and wire-safe, hashing unsafe native ids", async () => {
  assert.equal(await makeExternalId("hk", "steps", "ABC-123"), "hk:steps:ABC-123");
  const hashed = await makeExternalId("hc", "steps", "id with spaces/and/slashes");
  assert.match(hashed, /^hc:steps:[0-9a-f]{32}$/);
  assert.equal(hashed, await makeExternalId("hc", "steps", "id with spaces/and/slashes"));
  assert.match(await makeExternalId("hk", "steps", "x".repeat(500)), /^hk:steps:[0-9a-f]{32}$/);
});

test("urls: only http(s), credentials removed, normalized within the byte cap", () => {
  for (const bad of [
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    "file:///etc/passwd",
    "data:text/html,<script>",
    "intent://scan/#Intent;scheme=zxing;end",
    "content://media/external/1",
    "ftp://example.com",
    "https://",
    "https://exa\tmple.com",
    "https://example.com/\u0000",
    "//example.com",
    `https://example.com/${"a".repeat(MAX_URL_LEN)}`,
  ]) {
    assert.equal(normalizeHttpUrl(bad), null, bad);
  }
  assert.equal(normalizeHttpUrl("https://user:pw@Example.COM/a b".replace(" ", "%20")), "https://example.com/a%20b");
  assert.equal(normalizeHttpUrl("https://bücher.example/ü"), "https://xn--bcher-kva.example/%C3%BC");
});

test("batches hold at most 50 items and 64 KiB of UTF-8, measured in bytes not UTF-16 units", () => {
  const note = (i: number, text: string): CompanionItem => ({ kind: "note", external_id: `n${i}`, text, captured_at: at });
  const many = Array.from({ length: 120 }, (_, i) => note(i, "hi"));
  const split = splitIntoBatches(many);
  assert.deepEqual(split.batches.map((b) => b.items.length), [50, 50, 20]);
  // 4000 three-byte chars: 12 KB of bytes but only 4000 UTF-16 units each.
  const wide = Array.from({ length: 20 }, (_, i) => note(i, "€".repeat(MAX_TEXT_CHARS)));
  const { batches } = splitIntoBatches(wide);
  assert.ok(batches.length >= 4, `got ${batches.length}`);
  for (const batch of batches) {
    assert.ok(utf8Length(JSON.stringify(batch)) <= MAX_COMPANION_BODY_BYTES);
    assert.deepEqual(validateCompanionBatch(batch, now), []);
  }
  assert.equal(batches.flatMap((b) => b.items).length, 20, "nothing lost");
  // Packing is tight: each batch but the last could not take the next item.
  for (let i = 0; i + 1 < batches.length; i++) {
    const next = batches[i + 1]!.items[0]!;
    assert.ok(utf8Length(JSON.stringify({ items: [...batches[i]!.items, next] })) > MAX_COMPANION_BODY_BYTES);
  }
});
