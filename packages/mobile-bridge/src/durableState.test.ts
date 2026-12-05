import assert from "node:assert/strict";
import { test } from "node:test";

import {
  EncryptedHealthStateStore,
  HEALTH_STATE_AAD,
  HEALTH_STATE_NAME,
  InMemoryKeyValueFileStorage,
  PersistentOutboxStorage,
} from "./durableState.ts";
import { HealthDeltaTracker } from "./healthBridge.ts";
import { EncryptedOfflineOutbox, generateOutboxKey, type OutboxDelivery, type SendOutcome } from "./outbox.ts";
import type { CompanionBatch } from "./wire.ts";

const T0 = Date.parse("2026-12-05T12:00:00Z");
const MARKER = "SECRET-DURABLE-TEXT-91c2";

function batch(id: string, at = T0 - 1000): CompanionBatch {
  return { items: [{ kind: "note", external_id: id, text: `${MARKER} ${id}`, captured_at: new Date(at).toISOString() }] };
}

function wav(bytes: number, fill = 9): Uint8Array {
  const out = new Uint8Array(bytes).fill(fill);
  out.set(new TextEncoder().encode("RIFF"), 0);
  out.set(new TextEncoder().encode("WAVE"), 8);
  return out;
}

function collect() {
  const sent: Array<{ id: string; kind: string; text?: string | undefined; audio?: Uint8Array }> = [];
  const send = async (d: OutboxDelivery): Promise<SendOutcome> => {
    const p = d.payload;
    if (p.kind === "companion_ingest") {
      const first = p.batch.items[0];
      sent.push({ id: d.id, kind: p.kind, text: first && "text" in first ? first.text : undefined });
    } else {
      sent.push({ id: d.id, kind: p.kind, audio: p.audio.slice() });
    }
    return { ok: true };
  };
  return { sent, send };
}

/** A fresh outbox over the same "disk" and key: what an app restart looks like. */
function outboxOn(files: InMemoryKeyValueFileStorage, key: CryptoKey) {
  return new EncryptedOfflineOutbox({ storage: new PersistentOutboxStorage(files), key });
}

const contains = (bytes: Uint8Array, needle: string) => Buffer.from(bytes).includes(Buffer.from(needle, "utf8"));

async function seal(key: CryptoKey, plain: string, aad: string): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aad) }, key, new TextEncoder().encode(plain)),
  );
  const out = new Uint8Array(12 + ct.byteLength);
  out.set(iv);
  out.set(ct, 12);
  return out;
}

test("restart: queued ingest batches and voice memos reload and drain bit-exact", async () => {
  const files = new InMemoryKeyValueFileStorage();
  const key = await generateOutboxKey();
  const before = outboxOn(files, key);
  await before.enqueueIngestBatch(batch("a"), T0);
  const audio = wav(4096);
  await before.enqueueVoiceMemo(
    { audio, contentType: "audio/wav", source: "user_mic", origin: "mobile_voice_note", capturedAt: T0 },
    T0 + 1,
  );
  await before.enqueueIngestBatch(batch("b"), T0 + 2);

  // The process dies; a new one opens the same files with the key from the Keychain.
  const after = outboxOn(files, key);
  assert.equal(await after.load(T0 + 10), 0);
  assert.deepEqual(
    (await after.pending()).map((p) => p.kind),
    ["companion_ingest", "voice_memo", "companion_ingest"],
  );
  const { sent, send } = collect();
  const result = await after.drain(send, T0 + 10);
  assert.equal(result.sent, 3);
  assert.equal(result.remaining, 0);
  assert.deepEqual(sent.map((s) => s.text ?? "memo"), [`${MARKER} a`, "memo", `${MARKER} b`]);
  assert.deepEqual(sent[1]!.audio, audio);
  assert.deepEqual(await files.list(""), []);
});

test("restart keeps FIFO order and dedup across processes", async () => {
  const files = new InMemoryKeyValueFileStorage();
  const key = await generateOutboxKey();
  await outboxOn(files, key).enqueueIngestBatch(batch("same"), T0);
  const after = outboxOn(files, key);
  const again = await after.enqueueIngestBatch(batch("same"), T0 + 5);
  assert.equal(again.duplicate, true);
  await after.enqueueIngestBatch(batch("next"), T0);
  const { sent, send } = collect();
  await after.drain(send, T0 + 10);
  assert.deepEqual(sent.map((s) => s.text), [`${MARKER} same`, `${MARKER} next`], "the older seq goes first");
});

test("nothing on disk is plaintext: outbox records and health state", async () => {
  const files = new InMemoryKeyValueFileStorage();
  const key = await generateOutboxKey();
  await outboxOn(files, key).enqueueIngestBatch(batch("plain"), T0);
  const state = new EncryptedHealthStateStore({ storage: files, key });
  await state.save({ watermarks: { "healthkit:steps": { latestMs: T0, anchor: `${MARKER}-anchor` } }, forgetUntilMs: T0 });
  const disk = files.snapshot();
  assert.equal(disk.size, 2);
  for (const [name, bytes] of disk) {
    assert.ok(!contains(bytes, MARKER), `${name} holds plaintext`);
    assert.ok(!contains(bytes, "healthkit:steps"), `${name} holds a source name`);
  }
});

test("adversarial: unparseable outbox records are deleted and never sent", async () => {
  const files = new InMemoryKeyValueFileStorage();
  const key = await generateOutboxKey();
  const outbox = outboxOn(files, key);
  const { id } = await outbox.enqueueIngestBatch(batch("good"), T0);
  const good = (await files.get(`outbox/${id}`))!;
  const other = "f".repeat(32);
  await files.set(`outbox/${other}`, good); // the record names another id than its file
  await files.set(`outbox/${"e".repeat(32)}`, new Uint8Array([1, 0, 200, 1, 2, 3]));
  await files.set(`outbox/${"d".repeat(32)}`, good.subarray(0, 20));
  await files.set(`outbox/${"c".repeat(32)}`, Uint8Array.of(2, ...good.subarray(1)));

  const after = outboxOn(files, key);
  assert.equal((await after.pending()).length, 1);
  assert.deepEqual(await files.list("outbox/"), [`outbox/${id}`], "the bad records are gone from disk");
  const { sent, send } = collect();
  await after.drain(send, T0 + 10);
  assert.deepEqual(sent.map((s) => s.text), [`${MARKER} good`]);
});

test("adversarial: a record with altered ciphertext or metadata fails closed in drain", async () => {
  const files = new InMemoryKeyValueFileStorage();
  const key = await generateOutboxKey();
  const outbox = outboxOn(files, key);
  const a = await outbox.enqueueIngestBatch(batch("flip"), T0);
  const b = await outbox.enqueueIngestBatch(batch("kind"), T0);
  const flipped = (await files.get(`outbox/${a.id}`))!;
  flipped[flipped.length - 1]! ^= 1;
  await files.set(`outbox/${a.id}`, flipped);
  // Re-label an ingest batch as a voice memo: valid metadata, wrong AAD.
  const relabeled = (await files.get(`outbox/${b.id}`))!;
  const at = Buffer.from(relabeled).indexOf("companion_ingest");
  assert.ok(at > 0);
  const swapped = new Uint8Array(relabeled.byteLength - "companion_ingest".length + "voice_memo".length);
  swapped.set(relabeled.subarray(0, at));
  swapped.set(new TextEncoder().encode("voice_memo"), at);
  swapped.set(relabeled.subarray(at + "companion_ingest".length), at + "voice_memo".length);
  new DataView(swapped.buffer).setUint16(1, new DataView(relabeled.buffer).getUint16(1) - 6);
  await files.set(`outbox/${b.id}`, swapped);

  const after = outboxOn(files, key);
  const { sent, send } = collect();
  const result = await after.drain(send, T0 + 10);
  assert.equal(result.corrupt, 2);
  assert.equal(sent.length, 0);
  assert.deepEqual(await files.list("outbox/"), []);
});

test("another key cannot open persisted entries after a restart", async () => {
  const files = new InMemoryKeyValueFileStorage();
  await outboxOn(files, await generateOutboxKey()).enqueueIngestBatch(batch("x"), T0);
  const { sent, send } = collect();
  const result = await outboxOn(files, await generateOutboxKey()).drain(send, T0 + 10);
  assert.equal(result.corrupt, 1);
  assert.equal(sent.length, 0);
});

test("wipeRecent and wipeAll reach the disk, and clear leaves health state alone", async () => {
  const files = new InMemoryKeyValueFileStorage();
  const key = await generateOutboxKey();
  const outbox = outboxOn(files, key);
  await outbox.enqueueIngestBatch(batch("old", T0 - 2 * 3600_000 - 1000), T0 - 2 * 3600_000);
  await outbox.enqueueIngestBatch(batch("new"), T0);
  await new EncryptedHealthStateStore({ storage: files, key }).save({ watermarks: {}, forgetUntilMs: T0 });
  assert.equal(await outbox.wipeRecent(15 * 60_000, T0 + 60_000), 1);
  assert.equal((await outboxOn(files, key).pending()).length, 1);
  await outbox.wipeAll();
  assert.deepEqual(await files.list("outbox/"), []);
  assert.deepEqual(await files.list(""), [HEALTH_STATE_NAME]);
});

test("health state: watermarks and the forget cutoff survive a restart", async () => {
  const files = new InMemoryKeyValueFileStorage();
  const key = await generateOutboxKey();
  const tracker = new HealthDeltaTracker();
  const plan = await tracker.planHealthKit(
    [{ type: "steps", uuid: "S1", startDate: T0 - 3600_000, endDate: T0 - 1800_000, count: 900 }],
    T0,
    { "healthkit:steps": "anchor-1" },
  );
  tracker.commit(plan);
  await new EncryptedHealthStateStore({ storage: files, key }).save({ watermarks: tracker.toJSON(), forgetUntilMs: T0 - 60_000 });

  const loaded = await new EncryptedHealthStateStore({ storage: files, key }).load({ now: T0 + 1, expectExisting: true });
  assert.equal(loaded.status, "loaded");
  assert.equal(loaded.forgetUntilMs, T0 - 60_000);
  assert.deepEqual(loaded.tracker.toJSON(), tracker.toJSON());
  assert.equal(loaded.tracker.since("healthkit:steps"), tracker.since("healthkit:steps"));
  assert.ok(loaded.tracker.since("healthkit:steps") > 0, "never re-scans from zero");
});

test("health state: no forget yet round-trips as -Infinity; nothing stored and none expected is empty", async () => {
  const files = new InMemoryKeyValueFileStorage();
  const key = await generateOutboxKey();
  const store = new EncryptedHealthStateStore({ storage: files, key });
  const empty = await store.load({ now: T0, expectExisting: false });
  assert.equal(empty.status, "empty");
  assert.equal(empty.forgetUntilMs, Number.NEGATIVE_INFINITY);
  await store.save({ watermarks: {}, forgetUntilMs: Number.NEGATIVE_INFINITY });
  const loaded = await store.load({ now: T0, expectExisting: true });
  assert.equal(loaded.status, "loaded");
  assert.equal(loaded.forgetUntilMs, Number.NEGATIVE_INFINITY);
});

test("health state: missing when it should exist fails closed with the cutoff at load time", async () => {
  const store = new EncryptedHealthStateStore({ storage: new InMemoryKeyValueFileStorage(), key: await generateOutboxKey() });
  const loaded = await store.load({ now: T0, expectExisting: true });
  assert.equal(loaded.status, "corrupt");
  assert.equal(loaded.forgetUntilMs, T0);
  assert.deepEqual(loaded.tracker.toJSON(), {});
});

test("adversarial: tampered, truncated or wrongly-keyed health state fails closed and is deleted", async () => {
  const key = await generateOutboxKey();
  const cases: Array<[string, (files: InMemoryKeyValueFileStorage) => Promise<void>]> = [
    ["flipped tag", async (files) => {
      const bytes = (await files.get(HEALTH_STATE_NAME))!;
      bytes[bytes.length - 1]! ^= 0x80;
      await files.set(HEALTH_STATE_NAME, bytes);
    }],
    ["flipped iv", async (files) => {
      const bytes = (await files.get(HEALTH_STATE_NAME))!;
      bytes[0]! ^= 1;
      await files.set(HEALTH_STATE_NAME, bytes);
    }],
    ["truncated", async (files) => files.set(HEALTH_STATE_NAME, (await files.get(HEALTH_STATE_NAME))!.subarray(0, 20))],
    ["empty", async (files) => files.set(HEALTH_STATE_NAME, new Uint8Array())],
    ["another key", async (files) => files.set(HEALTH_STATE_NAME, await seal(await generateOutboxKey(), '{"v":1,"watermarks":{},"forgetUntilMs":null}', HEALTH_STATE_AAD))],
    ["bad version", async (files) => files.set(HEALTH_STATE_NAME, await seal(key, '{"v":2,"watermarks":{},"forgetUntilMs":null}', HEALTH_STATE_AAD))],
    ["bad cutoff", async (files) => files.set(HEALTH_STATE_NAME, await seal(key, '{"v":1,"watermarks":{},"forgetUntilMs":"0"}', HEALTH_STATE_AAD))],
    ["bad watermarks", async (files) => files.set(HEALTH_STATE_NAME, await seal(key, '{"v":1,"watermarks":[],"forgetUntilMs":null}', HEALTH_STATE_AAD))],
    ["not json", async (files) => files.set(HEALTH_STATE_NAME, await seal(key, "{", HEALTH_STATE_AAD))],
  ];
  for (const [name, tamper] of cases) {
    const files = new InMemoryKeyValueFileStorage();
    const store = new EncryptedHealthStateStore({ storage: files, key });
    await store.save({ watermarks: { "healthkit:steps": { latestMs: T0 - 3600_000 } }, forgetUntilMs: T0 - 7200_000 });
    await tamper(files);
    const loaded = await store.load({ now: T0, expectExisting: true });
    assert.equal(loaded.status, "corrupt", name);
    assert.equal(loaded.forgetUntilMs, T0, `${name}: the cutoff moves to now`);
    assert.deepEqual(loaded.tracker.toJSON(), {}, name);
    assert.equal(await files.get(HEALTH_STATE_NAME), undefined, `${name}: deleted`);
  }
});

test("adversarial: outbox ciphertext and health state cannot stand in for each other (AAD)", async () => {
  const files = new InMemoryKeyValueFileStorage();
  const key = await generateOutboxKey();
  const outbox = outboxOn(files, key);
  const { id } = await outbox.enqueueIngestBatch(batch("swap"), T0);
  const record = (await files.get(`outbox/${id}`))!;
  // iv + ciphertext of the outbox entry, laid out as a health state record.
  const metaLength = new DataView(record.buffer).getUint16(1);
  await files.set(HEALTH_STATE_NAME, record.slice(3 + metaLength));
  const store = new EncryptedHealthStateStore({ storage: files, key });
  assert.equal((await store.load({ now: T0, expectExisting: true })).status, "corrupt");

  // And health state sealed under the health AAD, put in place of an outbox entry's ciphertext.
  const health = await seal(key, '{"v":1,"watermarks":{},"forgetUntilMs":null}', HEALTH_STATE_AAD);
  const forged = new Uint8Array(3 + metaLength + health.byteLength);
  forged.set(record.subarray(0, 3 + metaLength));
  forged.set(health, 3 + metaLength);
  await files.set(`outbox/${id}`, forged);
  const { sent, send } = collect();
  const result = await outboxOn(files, key).drain(send, T0 + 10);
  assert.equal(result.corrupt, 1);
  assert.equal(sent.length, 0);
});

test("health state: a save called before a wipe never lands", async () => {
  const files = new InMemoryKeyValueFileStorage();
  const store = new EncryptedHealthStateStore({ storage: files, key: await generateOutboxKey() });
  const save = store.save({ watermarks: { "healthkit:steps": { latestMs: T0 } }, forgetUntilMs: T0 });
  const wipe = store.wipe();
  await Promise.all([save, wipe]);
  assert.equal(await files.get(HEALTH_STATE_NAME), undefined);
  await store.save({ watermarks: {}, forgetUntilMs: T0 });
  assert.ok(await files.get(HEALTH_STATE_NAME), "saves after the wipe work");
});
