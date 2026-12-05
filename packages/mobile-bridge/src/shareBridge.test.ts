import assert from "node:assert/strict";
import { test } from "node:test";

import { mapShare } from "./shareBridge.ts";
import { MAX_TEXT_CHARS, MAX_TITLE_CHARS, charCount, splitIntoBatches, validateCompanionBatch } from "./wire.ts";

const NOW = Date.parse("2026-12-05T12:00:00Z");
const AT = NOW - 30_000;

test("a shared link maps to the exact share schema", async () => {
  const r = await mapShare({ url: "https://Example.com/article?id=1#top", title: "An article", text: "worth reading", sharedAt: AT }, NOW);
  assert.ok(r.ok);
  assert.equal(r.item.kind, "share");
  assert.deepEqual(Object.keys(r.item).sort(), ["captured_at", "external_id", "kind", "text", "title", "url"]);
  assert.equal(r.item.kind === "share" && r.item.url, "https://example.com/article?id=1#top");
  assert.equal(r.item.kind === "share" && r.item.captured_at, new Date(AT).toISOString());
  assert.match(r.item.external_id, /^share:[0-9a-f]{32}$/);
  assert.deepEqual(validateCompanionBatch({ items: [r.item] }, NOW), []);
});

test("bare text becomes a note; a lone link in text becomes the url", async () => {
  const note = await mapShare({ text: "  pick up milk  ", sharedAt: AT }, NOW);
  assert.ok(note.ok);
  assert.deepEqual(note.item, { kind: "note", external_id: note.item.external_id, text: "pick up milk", captured_at: new Date(AT).toISOString() });
  assert.match(note.item.external_id, /^note:[0-9a-f]{32}$/);
  const link = await mapShare({ text: " https://example.com/x ", sharedAt: AT }, NOW);
  assert.ok(link.ok && link.item.kind === "share");
  assert.equal(link.item.url, "https://example.com/x");
  assert.equal(link.item.text, undefined);
});

test("adversarial: non-web URL schemes refuse the whole share", async () => {
  for (const url of [
    "javascript:alert(document.cookie)",
    " JAVASCRIPT:alert(1)",
    "java\tscript:alert(1)",
    "file:///data/data/app/secret.db",
    "data:text/html;base64,PHNjcmlwdD4=",
    "intent://evil#Intent;scheme=http;package=com.evil;end",
    "content://com.android.contacts/contacts",
    "vbscript:msgbox",
    "blob:https://example.com/uuid",
  ]) {
    const r = await mapShare({ url, title: "click me", sharedAt: AT }, NOW);
    assert.deepEqual(r, { ok: false, reason: "unsupported_url" }, url);
  }
  // Also when the bad link arrives as the shared text.
  assert.deepEqual(await mapShare({ text: "javascript:alert(1)", sharedAt: AT }, NOW), { ok: false, reason: "unsupported_url" });
});

test("credentials in links are removed; control characters stripped", async () => {
  const r = await mapShare(
    { url: "https://alice:hunter2@example.com/p", title: "a\u0000b\u001bc\nd", text: "x\u0007y\n\tz", sharedAt: AT },
    NOW,
  );
  assert.ok(r.ok && r.item.kind === "share");
  assert.equal(r.item.url, "https://example.com/p");
  assert.equal(r.item.title, "abc d");
  assert.equal(r.item.text, "xy\n\tz");
});

test("text is cut to the caps on code point boundaries and still validates", async () => {
  const r = await mapShare({ url: "https://example.com", title: "😀".repeat(1000), text: "𝄞".repeat(9000), sharedAt: AT }, NOW);
  assert.ok(r.ok && r.item.kind === "share");
  assert.equal(charCount(r.item.title!), MAX_TITLE_CHARS);
  assert.equal(charCount(r.item.text!), MAX_TEXT_CHARS);
  assert.ok(!/[\uD800-\uDBFF]$/.test(r.item.text!));
  assert.deepEqual(validateCompanionBatch({ items: [r.item] }, NOW), []);
  // Lone surrogates from a broken source never reach JSON as escapes serde refuses.
  const broken = await mapShare({ text: "a\uD83Db", sharedAt: AT }, NOW);
  assert.ok(broken.ok);
  assert.equal(broken.item.kind === "note" && broken.item.text, "a�b");
});

test("empty, badly timed and public shares are refused", async () => {
  assert.deepEqual(await mapShare({ text: " \n\t ", title: "\u0000", sharedAt: AT }, NOW), { ok: false, reason: "empty" });
  assert.deepEqual(await mapShare({ text: "x", sharedAt: NOW + 3_600_000 }, NOW), { ok: false, reason: "bad_time" });
  assert.deepEqual(await mapShare({ text: "x", sharedAt: "yesterday-ish" }, NOW), { ok: false, reason: "bad_time" });
  assert.deepEqual(
    await mapShare({ text: "x", sharedAt: AT, domain: "public" as unknown as "notes" }, NOW),
    { ok: false, reason: "bad_domain" },
  );
  const filed = await mapShare({ text: "x", sharedAt: AT, domain: "tasks" }, NOW);
  assert.ok(filed.ok && filed.item.domain === "tasks");
});

test("external ids are deterministic; a native share id is used when wire-safe", async () => {
  const a = await mapShare({ url: "https://example.com", sharedAt: AT }, NOW);
  const b = await mapShare({ url: "https://example.com", sharedAt: AT }, NOW + 5000);
  assert.ok(a.ok && b.ok);
  assert.equal(a.item.external_id, b.item.external_id, "a retried share deduplicates");
  const c = await mapShare({ url: "https://example.com", sharedAt: AT + 1 }, NOW);
  assert.ok(c.ok && c.item.external_id !== a.item.external_id, "a later share is a new item");
  const native = await mapShare({ url: "https://example.com", sharedAt: AT, shareId: "ext-42" }, NOW);
  assert.ok(native.ok && native.item.external_id === "share:ext-42");
  const unsafe = await mapShare({ url: "https://example.com", sharedAt: AT, shareId: "a/b c" }, NOW);
  assert.ok(unsafe.ok && /^share:[0-9a-f]{32}$/.test(unsafe.item.external_id));
});

test("many maximal shares pack into valid batches", async () => {
  const items = [];
  for (let i = 0; i < 40; i++) {
    const r = await mapShare({ url: `https://example.com/${i}`, title: "é".repeat(300), text: "€".repeat(5000), sharedAt: AT + i }, NOW);
    assert.ok(r.ok);
    items.push(r.item);
  }
  const { batches, oversized } = splitIntoBatches(items);
  assert.deepEqual(oversized, []);
  for (const batch of batches) assert.deepEqual(validateCompanionBatch(batch, NOW), []);
  assert.equal(batches.flatMap((b) => b.items).length, 40);
});
