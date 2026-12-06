import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  EncryptedOfflineOutbox,
  generateOutboxKey,
  PersistentOutboxStorage,
} from "../../../../packages/mobile-bridge/src/index.ts";
import {
  IdbKeyValueFileStorage,
  IdbStorageError,
  indexedDbRecordBackend,
  openIdbStorage,
  type RecordBackend,
} from "./idbStorage.ts";

/** IndexedDB stand-in: a `Map`, holding what structured clone would (the same object here). */
function mapBackend() {
  const records = new Map<string, unknown>();
  const backend: RecordBackend = {
    get: async (name) => records.get(name),
    put: async (name, value) => void records.set(name, value),
    delete: async (name) => void records.delete(name),
    keys: async () => [...records.keys()],
    clear: async () => records.clear(),
  };
  return { records, backend };
}

describe("IdbKeyValueFileStorage", () => {
  it("round-trips bytes, copying on the way in and out", async () => {
    const { records, backend } = mapBackend();
    const storage = new IdbKeyValueFileStorage(backend);
    const input = new Uint8Array([1, 2, 3]);
    await storage.set("outbox/a", input);
    input.fill(0);
    const out = await storage.get("outbox/a");
    assert.deepEqual(out, new Uint8Array([1, 2, 3]));
    out!.fill(9);
    assert.deepEqual(records.get("outbox/a"), new Uint8Array([1, 2, 3]));
    assert.equal(await storage.get("outbox/missing"), undefined);
  });

  it("deletes, lists by prefix and clears", async () => {
    const { records, backend } = mapBackend();
    const storage = new IdbKeyValueFileStorage(backend);
    await storage.set("outbox/b", new Uint8Array([1]));
    await storage.set("outbox/a", new Uint8Array([2]));
    await storage.set("state/health", new Uint8Array([3]));
    assert.deepEqual(await storage.list("outbox/"), ["outbox/a", "outbox/b"]);
    await storage.delete("outbox/a");
    assert.deepEqual(await storage.list("outbox/"), ["outbox/b"]);
    assert.equal(await storage.get("outbox/a"), undefined);
    await storage.clear();
    assert.equal(records.size, 0);
    assert.deepEqual(await storage.list(""), []);
  });

  it("refuses anything but bytes, and strange names", async () => {
    const { records, backend } = mapBackend();
    const storage = new IdbKeyValueFileStorage(backend);
    await assert.rejects(storage.set("outbox/a", "plaintext" as never), IdbStorageError);
    await assert.rejects(storage.set("outbox/a", { secret: 1 } as never), IdbStorageError);
    for (const name of ["", "a b", "é", "x".repeat(201), 5 as never]) {
      await assert.rejects(storage.set(name, new Uint8Array([1])), IdbStorageError);
    }
    assert.equal(records.size, 0);
    // A record this code never wrote fails closed instead of being handed on.
    records.set("outbox/x", "not bytes");
    await assert.rejects(storage.get("outbox/x"), (error: unknown) => (error as IdbStorageError).code === "invalid");
    // Non-string keys never show up in a listing.
    (records as Map<unknown, unknown>).set(7, new Uint8Array());
    assert.deepEqual(await storage.list(""), ["outbox/x"]);
  });

  it("keeps a sealed outbox across a restart and holds only ciphertext", async () => {
    const { records, backend } = mapBackend();
    const key = await generateOutboxKey();
    const now = Date.now();
    const first = new EncryptedOfflineOutbox({ storage: new PersistentOutboxStorage(new IdbKeyValueFileStorage(backend)), key });
    await first.load(now);
    await first.enqueueIngestBatch(
      { items: [{ kind: "note", external_id: "n1", text: "secret words", captured_at: new Date(now).toISOString() }] },
      now,
    );
    for (const value of records.values()) {
      assert.ok(value instanceof Uint8Array);
      assert.ok(!Buffer.from(value).toString("latin1").includes("secret words"));
    }
    // The app was killed: a new outbox over the same database finds the entry.
    const second = new EncryptedOfflineOutbox({ storage: new PersistentOutboxStorage(new IdbKeyValueFileStorage(backend)), key });
    await second.load(now);
    const sent: string[] = [];
    const result = await second.drain(async (delivery) => {
      if (delivery.payload.kind === "companion_ingest") sent.push(JSON.stringify(delivery.payload.batch));
      return { ok: true };
    }, now);
    assert.equal(result.sent, 1);
    assert.match(sent[0]!, /secret words/);
  });
});

describe("openIdbStorage", () => {
  it("is null when this WebView has no IndexedDB", () => {
    assert.equal(openIdbStorage("x-mobile-outbox", undefined), null);
    assert.equal(openIdbStorage("x-mobile-outbox", null), null);
    assert.equal(openIdbStorage("x-mobile-outbox", {}), null);
  });

  it("fails cleanly, with a fixed code, when opening the database throws or errors", async () => {
    const throwing = openIdbStorage("x", {
      open() {
        throw new Error("SecurityError");
      },
    });
    assert.ok(throwing);
    await assert.rejects(throwing.get("outbox/a"), (error: unknown) => (error as IdbStorageError).code === "unavailable");

    const request = {} as { onerror?: () => void; onsuccess?: () => void; onupgradeneeded?: () => void };
    const erroring = indexedDbRecordBackend("x", {
      open() {
        queueMicrotask(() => request.onerror?.());
        return request as unknown as IDBOpenDBRequest;
      },
    });
    await assert.rejects(erroring.keys(), (error: unknown) => (error as IdbStorageError).code === "unavailable");
  });
});
