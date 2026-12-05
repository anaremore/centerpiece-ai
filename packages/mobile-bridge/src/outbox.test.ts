import assert from "node:assert/strict";
import { test } from "node:test";

import {
  BACKOFF_BASE_MS,
  DEFAULT_TTL_MS,
  EncryptedOfflineOutbox,
  InMemoryOutboxStorage,
  MAX_OUTBOX_BYTES,
  MAX_OUTBOX_ITEMS,
  OutboxError,
  generateOutboxKey,
  type OutboxDelivery,
  type OutboxLogEvent,
  type OutboxSender,
  type SendOutcome,
  type StoredOutboxEntry,
} from "./outbox.ts";
import type { CompanionBatch } from "./wire.ts";

const T0 = Date.parse("2026-12-05T12:00:00Z");
const MARKER = "SECRET-NOTE-TEXT-7f3a";

function batch(id: string, text = `${MARKER} ${id}`, at = T0 - 1000): CompanionBatch {
  return { items: [{ kind: "note", external_id: id, text, captured_at: new Date(at).toISOString() }] };
}

function wav(bytes: number, fill = 7): Uint8Array {
  const out = new Uint8Array(bytes).fill(fill);
  out.set(new TextEncoder().encode("RIFF"), 0);
  out.set(new TextEncoder().encode("WAVE"), 8);
  return out;
}

async function setup(options: { ttlMs?: number } = {}) {
  const storage = new InMemoryOutboxStorage();
  const key = await generateOutboxKey();
  const events: OutboxLogEvent[] = [];
  const outbox = new EncryptedOfflineOutbox({ storage, key, log: (e) => events.push(e), ...options });
  return { storage, key, outbox, events };
}

function recorder(outcome: (d: OutboxDelivery, n: number) => SendOutcome | Promise<SendOutcome> = () => ({ ok: true })) {
  const seen: Array<{ id: string; kind: string; text?: string }> = [];
  const send: OutboxSender = async (d) => {
    const p = d.payload;
    const entry: { id: string; kind: string; text?: string } = { id: d.id, kind: p.kind };
    if (p.kind === "companion_ingest") {
      const first = p.batch.items[0];
      if (first && "text" in first && first.text !== undefined) entry.text = first.text;
    }
    seen.push(entry);
    return outcome(d, seen.length);
  };
  return { send, seen };
}

const bytesContain = (haystack: Uint8Array, needle: string) =>
  Buffer.from(haystack).includes(Buffer.from(needle, "utf8"));

test("rejects keys that are extractable, the wrong size or the wrong algorithm", async () => {
  const storage = new InMemoryOutboxStorage();
  const extractable = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const short = await crypto.subtle.generateKey({ name: "AES-GCM", length: 128 }, false, ["encrypt", "decrypt"]);
  const cbc = await crypto.subtle.generateKey({ name: "AES-CBC", length: 256 }, false, ["encrypt", "decrypt"]);
  for (const key of [extractable, short, cbc]) {
    assert.throws(() => new EncryptedOfflineOutbox({ storage, key }), (e: unknown) => e instanceof OutboxError && e.code === "invalid_key");
  }
});

test("nothing in storage is plaintext; IVs are fresh and 96-bit", async () => {
  const { storage, outbox } = await setup();
  await outbox.enqueueIngestBatch(batch("n-1"), T0);
  await outbox.enqueueIngestBatch(batch("n-2"), T0);
  const audio = wav(4096);
  audio.set(new TextEncoder().encode(MARKER), 100);
  await outbox.enqueueVoiceMemo(
    { audio, contentType: "audio/wav", source: "user_mic", origin: "mobile_action_button", capturedAt: T0 },
    T0,
  );
  const entries = await storage.list();
  assert.equal(entries.length, 3);
  for (const e of entries) {
    assert.equal(e.iv.byteLength, 12);
    assert.ok(!bytesContain(e.ciphertext, MARKER), "content must not be readable at rest");
    assert.ok(!bytesContain(e.ciphertext, "n-1") && !bytesContain(e.ciphertext, "RIFF"));
    assert.ok(!JSON.stringify({ ...e, iv: [], ciphertext: [] }).includes(MARKER));
  }
  const ivs = new Set(entries.map((e) => Buffer.from(e.iv).toString("hex")));
  assert.equal(ivs.size, 3);
  assert.equal(audio[100], MARKER.charCodeAt(0), "the caller's buffer is the caller's to wipe");
});

test("round trip: drain delivers oldest first and empties the outbox", async () => {
  const { outbox } = await setup();
  await outbox.enqueueIngestBatch(batch("n-1"), T0);
  await outbox.enqueueIngestBatch(batch("n-2"), T0);
  await outbox.enqueueIngestBatch(batch("n-3"), T0 + 5);
  const { send, seen } = recorder();
  const result = await outbox.drain(send, T0 + 10);
  assert.equal(result.sent, 3);
  assert.equal(result.stopped, "empty");
  assert.equal(result.remaining, 0);
  assert.deepEqual(seen.map((s) => s.text), [`${MARKER} n-1`, `${MARKER} n-2`, `${MARKER} n-3`]);
});

test("adversarial: tampered ciphertext, IV, id or kind is dropped and never sent", async () => {
  const tamperings: Array<[string, (e: StoredOutboxEntry) => StoredOutboxEntry]> = [
    ["flipped ciphertext bit", (e) => { const c = e.ciphertext.slice(); c[3]! ^= 1; return { ...e, ciphertext: c }; }],
    ["flipped tag bit", (e) => { const c = e.ciphertext.slice(); c[c.length - 1]! ^= 0x80; return { ...e, ciphertext: c }; }],
    ["changed IV", (e) => { const iv = e.iv.slice(); iv[0]! ^= 1; return { ...e, iv }; }],
    ["truncated", (e) => ({ ...e, ciphertext: e.ciphertext.slice(0, 10) })],
    ["kind swapped (AAD)", (e) => ({ ...e, kind: "voice_memo" })],
  ];
  for (const [why, tamper] of tamperings) {
    const { storage, outbox, events } = await setup();
    await outbox.enqueueIngestBatch(batch("n-1"), T0);
    const [entry] = await storage.list();
    await storage.put(tamper(entry!));
    const { send, seen } = recorder();
    const result = await outbox.drain(send, T0 + 1);
    assert.equal(seen.length, 0, `${why}: must not be sent`);
    assert.equal(result.corrupt, 1, why);
    assert.equal((await storage.list()).length, 0, why);
    assert.ok(events.some((e) => e.type === "corrupt"));
  }
  // Moving a sealed entry to another id fails the AAD too.
  const { storage, outbox } = await setup();
  await outbox.enqueueIngestBatch(batch("n-1"), T0);
  const [entry] = await storage.list();
  await storage.delete(entry!.id);
  await storage.put({ ...entry!, id: "0".repeat(32) });
  const { send, seen } = recorder();
  assert.equal((await outbox.drain(send, T0 + 1)).corrupt, 1);
  assert.equal(seen.length, 0);
});

test("a different key cannot open the entries", async () => {
  const { storage, outbox } = await setup();
  await outbox.enqueueIngestBatch(batch("n-1"), T0);
  const other = new EncryptedOfflineOutbox({ storage, key: await generateOutboxKey() });
  const { send, seen } = recorder();
  assert.equal((await other.drain(send, T0 + 1)).corrupt, 1);
  assert.equal(seen.length, 0);
});

test("transient errors back off exponentially and keep the entry; 4xx drops it", async () => {
  const { outbox, events } = await setup();
  await outbox.enqueueIngestBatch(batch("n-1"), T0);
  await outbox.enqueueIngestBatch(batch("n-2"), T0);
  const down = recorder(() => ({ ok: false, error: "relay_unreachable" }));
  let r = await outbox.drain(down.send, T0);
  assert.equal(r.stopped, "transient");
  assert.equal(r.retryAt, T0 + BACKOFF_BASE_MS);
  assert.equal(r.remaining, 2);
  assert.equal(down.seen.length, 1, "stops at the first transient failure");
  r = await outbox.drain(down.send, T0 + 1);
  assert.equal(r.stopped, "backoff");
  assert.equal(down.seen.length, 1, "no attempt while backing off");
  r = await outbox.drain(down.send, T0 + BACKOFF_BASE_MS);
  assert.equal(r.retryAt, T0 + 2 * BACKOFF_BASE_MS + BACKOFF_BASE_MS, "doubles");
  const lost = recorder(() => ({ ok: false, error: "connection_lost" }));
  r = await outbox.drain(lost.send, r.retryAt!);
  assert.equal(r.stopped, "transient");
  const [first] = await outbox.pending();
  assert.equal(first!.attempts, 3);
  // 429 and 503 are transient too; 400 is permanent.
  const rateLimited = recorder(() => ({ ok: false, error: "http", status: 429 }));
  r = await outbox.drain(rateLimited.send, r.retryAt!);
  assert.equal(r.stopped, "transient");
  const refused = recorder(() => ({ ok: false, error: "http", status: 400 }));
  r = await outbox.drain(refused.send, r.retryAt!);
  assert.equal(r.rejected, 2);
  assert.equal(r.remaining, 0);
  const rejectedEvents = events.filter((e) => e.type === "rejected");
  assert.equal(rejectedEvents.length, 2);
  for (const e of events) assert.ok(!JSON.stringify(e).includes(MARKER), "logs never carry content");
  // A success resets the backoff.
  await outbox.enqueueIngestBatch(batch("n-3"), T0 + 1);
  const ok = recorder();
  assert.equal((await outbox.drain(ok.send, T0 + 10 * BACKOFF_BASE_MS)).sent, 1);
  assert.equal(outbox.retryAt, 0);
});

test("a throwing sender is a transient failure, not a lost entry", async () => {
  const { outbox } = await setup();
  await outbox.enqueueIngestBatch(batch("n-1"), T0);
  const r = await outbox.drain(async () => {
    throw new Error("socket closed");
  }, T0);
  assert.equal(r.stopped, "transient");
  assert.equal(r.remaining, 1);
});

test("expired entries are dropped on load and drain, by the sealed creation time too", async () => {
  const { storage, outbox } = await setup();
  await outbox.enqueueIngestBatch(batch("old", undefined, T0 - 2000), T0);
  await outbox.enqueueIngestBatch(batch("new", undefined, T0 + DEFAULT_TTL_MS - 2000), T0 + DEFAULT_TTL_MS - 1000);
  assert.equal(await outbox.load(T0 + DEFAULT_TTL_MS), 1);
  assert.equal((await storage.list()).length, 1);
  // Editing the stored creation time does not extend the life of an entry.
  const { storage: s2, outbox: o2 } = await setup();
  await o2.enqueueIngestBatch(batch("n-1"), T0);
  const [entry] = await s2.list();
  await s2.put({ ...entry!, createdAt: T0 + DEFAULT_TTL_MS });
  const { send, seen } = recorder();
  const r = await o2.drain(send, T0 + DEFAULT_TTL_MS + 1);
  assert.equal(seen.length, 0);
  assert.equal(r.expired, 1);
});

test("caps: at most 100 entries and 16 MiB, oldest evicted first", async () => {
  const { outbox } = await setup();
  const first = await outbox.enqueueIngestBatch(batch("n-0"), T0);
  for (let i = 1; i < MAX_OUTBOX_ITEMS; i++) await outbox.enqueueIngestBatch(batch(`n-${i}`), T0 + i);
  assert.equal((await outbox.pending()).length, MAX_OUTBOX_ITEMS);
  const over = await outbox.enqueueIngestBatch(batch("n-100"), T0 + 100);
  assert.deepEqual(over.evicted, [first.id]);
  const pending = await outbox.pending();
  assert.equal(pending.length, MAX_OUTBOX_ITEMS);
  assert.ok(!pending.some((p) => p.id === first.id));

  const { outbox: o2, storage: s2 } = await setup();
  const memo = (i: number) =>
    o2.enqueueVoiceMemo(
      { audio: wav(2 * 1024 * 1024, i), contentType: "audio/wav", source: "user_mic", origin: "mobile_voice_note", capturedAt: T0 },
      T0 + i,
    );
  const ids: string[] = [];
  for (let i = 0; i < 9; i++) ids.push((await memo(i)).id);
  const left = await s2.list();
  const bytes = left.reduce((sum, e) => sum + e.iv.byteLength + e.ciphertext.byteLength, 0);
  assert.ok(bytes <= MAX_OUTBOX_BYTES, `${bytes}`);
  assert.equal(left.length, 7);
  assert.ok(!left.some((e) => e.id === ids[0] || e.id === ids[1]), "the two oldest went");
});

test("refuses batches the daemon would refuse and memos over 2 MiB", async () => {
  const { outbox } = await setup();
  const tooMany: CompanionBatch = {
    items: Array.from({ length: 51 }, (_, i) => batch(`n-${i}`).items[0]!),
  };
  await assert.rejects(outbox.enqueueIngestBatch(tooMany, T0), (e: unknown) => e instanceof OutboxError && e.code === "invalid_batch");
  const huge: CompanionBatch = {
    items: Array.from({ length: 20 }, (_, i) => batch(`n-${i}`, "€".repeat(4000)).items[0]!),
  };
  await assert.rejects(outbox.enqueueIngestBatch(huge, T0), /64 KiB/);
  const unknownField = { items: [{ ...batch("n").items[0]!, trust: "trusted_user" }] } as unknown as CompanionBatch;
  await assert.rejects(outbox.enqueueIngestBatch(unknownField, T0), /unknown field/);
  await assert.rejects(
    outbox.enqueueVoiceMemo(
      { audio: wav(2 * 1024 * 1024 + 1), contentType: "audio/wav", source: "user_mic", origin: "mobile_voice_note", capturedAt: T0 },
      T0,
    ),
    (e: unknown) => e instanceof OutboxError && e.code === "invalid_memo",
  );
  assert.equal((await outbox.pending()).length, 0);
});

test("duplicates: re-queuing the same content is skipped, and repeats sent once", async () => {
  const { storage, outbox, key } = await setup();
  const a = await outbox.enqueueIngestBatch(batch("n-1"), T0);
  const b = await outbox.enqueueIngestBatch(batch("n-1"), T0 + 1);
  assert.equal(b.duplicate, true);
  assert.equal(b.id, a.id);
  assert.equal((await storage.list()).length, 1);
  // A second writer (another process on the same store) queued the same content too.
  const other = new InMemoryOutboxStorage();
  const second = new EncryptedOfflineOutbox({ storage: other, key });
  await second.enqueueIngestBatch(batch("n-1"), T0 + 1);
  const [copy] = await other.list();
  await storage.put({ ...copy!, seq: 99 });
  assert.equal((await storage.list()).length, 2);
  const { send, seen } = recorder();
  const r = await outbox.drain(send, T0 + 2);
  assert.equal(seen.length, 1, "sent once");
  assert.equal(r.sent, 1);
  assert.equal(r.duplicates, 1);
  assert.equal(r.remaining, 0);
});

test("wipeRecent scrubs the forget window; wipeAll scrubs everything", async () => {
  const { storage, outbox } = await setup();
  await outbox.enqueueIngestBatch(batch("old", undefined, T0 - 3_600_000), T0 - 3_600_000);
  await outbox.enqueueIngestBatch(batch("recent", undefined, T0 - 60_000), T0 - 60_000);
  await outbox.enqueueIngestBatch(batch("now"), T0);
  assert.equal(await outbox.wipeForgetWindow("15m", T0), 2);
  const left = await outbox.pending();
  assert.equal(left.length, 1);
  assert.equal(left[0]!.createdAt, T0 - 3_600_000);
  await outbox.wipeAll();
  assert.equal((await storage.list()).length, 0);
});

test("a wipe during delivery aborts it and the entry never comes back", async () => {
  const { storage, outbox } = await setup();
  await outbox.enqueueIngestBatch(batch("n-1"), T0);
  let release!: () => void;
  let signal!: AbortSignal;
  const started = new Promise<void>((resolve) => {
    void outbox
      .drain(async (d) => {
        signal = d.signal;
        resolve();
        await new Promise<void>((r) => (release = r));
        return { ok: false, error: "connection_lost" };
      }, T0)
      .then((r) => (drained = r));
  });
  let drained: Awaited<ReturnType<typeof outbox.drain>> | undefined;
  await started;
  assert.equal((await outbox.drain(recorder().send, T0)).stopped, "busy");
  await outbox.wipeForgetWindow("15m", T0);
  assert.equal(signal.aborted, true, "the in-flight delivery is aborted");
  release();
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(drained);
  assert.equal((await storage.list()).length, 0, "the failure path must not resurrect it");
  assert.equal(drained!.remaining, 0);
});

test("voice memos round-trip bit-exact with their upload metadata", async () => {
  const { outbox } = await setup();
  const audio = wav(10_000, 42);
  await outbox.enqueueVoiceMemo(
    { audio, contentType: "audio/wav", source: "user_mic", origin: "mobile_action_button", capturedAt: T0 - 5 },
    T0,
  );
  let got: OutboxDelivery | undefined;
  let copy: Uint8Array | undefined;
  await outbox.drain(async (d) => {
    got = d;
    if (d.payload.kind === "voice_memo") copy = d.payload.audio.slice();
    return { ok: true };
  }, T0 + 1);
  assert.ok(got && got.payload.kind === "voice_memo");
  assert.deepEqual(copy, audio);
  assert.equal(got.payload.contentType, "audio/wav");
  assert.equal(got.payload.source, "user_mic");
  assert.equal(got.payload.origin, "mobile_action_button");
  assert.equal(got.payload.capturedAt, T0 - 5);
  assert.ok(got.payload.audio.every((b) => b === 0), "the decrypted audio is zeroed after the send");
});

test("a wipeAll while an entry is being sealed drops it instead of resurrecting it", async () => {
  const { outbox, storage } = await setup();
  // Not awaited: the enqueue is suspended in WebCrypto (digest, encrypt) when the wipe runs.
  const ingest = outbox.enqueueIngestBatch(batch("mid-seal-a"), T0);
  const memo = outbox.enqueueVoiceMemo(
    { audio: wav(64), contentType: "audio/wav", source: "user_mic", origin: "mobile_voice_note", capturedAt: T0 },
    T0,
  );
  await outbox.wipeAll();
  const [a, b] = await Promise.all([ingest, memo]);
  assert.equal(a.wiped, true);
  assert.equal(b.wiped, true);
  assert.equal((await storage.list()).length, 0);
  assert.equal((await outbox.pending()).length, 0);
});

test("a wipeRecent covering an entry being sealed drops it; one not covering it keeps it", async () => {
  const { outbox, storage } = await setup();
  const covered = outbox.enqueueIngestBatch(batch("mid-seal-b"), T0);
  await outbox.wipeForgetWindow("15m", T0 + 1000);
  assert.equal((await covered).wiped, true);
  assert.equal((await storage.list()).length, 0);

  // A forget whose window starts after this entry was created does not touch it.
  const later = outbox.enqueueIngestBatch(batch("mid-seal-c"), T0);
  await outbox.wipeRecent(15 * 60_000, T0 + 20 * 60_000);
  const kept = await later;
  assert.equal(kept.wiped, undefined);
  assert.equal((await storage.list()).length, 1);
});

test("an enqueue that began before more remembered forgets than are kept is dropped", async () => {
  const { outbox, storage } = await setup();
  const pending = outbox.enqueueIngestBatch(batch("mid-seal-d"), T0);
  // None of these covers the entry, but there are too many to remember: fail safe.
  for (let i = 0; i < 70; i++) await outbox.wipeRecent(15 * 60_000, T0 + 20 * 60_000);
  assert.equal((await pending).wiped, true);
  assert.equal((await storage.list()).length, 0);
});
