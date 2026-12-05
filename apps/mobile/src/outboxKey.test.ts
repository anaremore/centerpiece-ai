import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SECURE_STORAGE_OPTIONS, type NativeSecureStoragePlugin } from "./nativeKeyStore.ts";
import { OUTBOX_KEY_NAME, OutboxKeyError, deleteOutboxKey, loadOrCreateOutboxKey } from "./outboxKey.ts";

function storage() {
  const calls: Array<{ method: string; options: Record<string, unknown> }> = [];
  const values = new Map<string, string>();
  const plugin = {
    values,
    calls,
    available: true as unknown,
    isAvailable: async () => ({ available: plugin.available as boolean }),
    get: async (options: { key: string }) => {
      calls.push({ method: "get", options });
      return { value: values.get(options.key) ?? null };
    },
    set: async (options: { key: string; value: string }) => {
      calls.push({ method: "set", options });
      values.set(options.key, options.value);
    },
    remove: async (options: { key: string }) => {
      calls.push({ method: "remove", options });
      values.delete(options.key);
    },
  };
  return plugin;
}

async function roundTrip(key: CryptoKey, other: CryptoKey): Promise<void> {
  const iv = new Uint8Array(12);
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode("probe"));
  assert.equal(new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, other, sealed)), "probe");
}

describe("loadOrCreateOutboxKey", () => {
  it("creates a non-extractable AES-GCM-256 key, stores it with the Keychain invariants, and reloads the same key", async () => {
    const plugin = storage();
    const first = await loadOrCreateOutboxKey(plugin);
    assert.equal(first.created, true);
    assert.equal(first.key.extractable, false);
    assert.deepEqual(first.key.algorithm, { name: "AES-GCM", length: 256 });
    assert.deepEqual([...first.key.usages].sort(), ["decrypt", "encrypt"]);
    assert.deepEqual([...plugin.values.keys()], [OUTBOX_KEY_NAME]);
    assert.match(plugin.values.get(OUTBOX_KEY_NAME)!, /^k1\.[A-Za-z0-9_-]{43}$/);
    for (const call of plugin.calls) {
      assert.equal(call.options.key, OUTBOX_KEY_NAME);
      assert.equal(call.options.accessibility, SECURE_STORAGE_OPTIONS.accessibility);
      assert.equal(call.options.syncable, false);
    }

    const second = await loadOrCreateOutboxKey(plugin);
    assert.equal(second.created, false);
    await roundTrip(first.key, second.key);
  });

  it("zeroes the raw key bytes it generated or decoded", async () => {
    const plugin = storage();
    const seen: Uint8Array[] = [];
    const subtle = crypto.subtle as SubtleCrypto & { importKey: SubtleCrypto["importKey"] };
    const original = subtle.importKey;
    Object.defineProperty(subtle, "importKey", {
      configurable: true,
      writable: true,
      value: (...args: Parameters<SubtleCrypto["importKey"]>) => {
        seen.push(args[1] as Uint8Array);
        return (original as (...a: unknown[]) => Promise<CryptoKey>).apply(subtle, args);
      },
    });
    try {
      await loadOrCreateOutboxKey(plugin); // generated
      await loadOrCreateOutboxKey(plugin); // decoded
    } finally {
      delete (subtle as unknown as Record<string, unknown>).importKey;
    }
    assert.equal(seen.length, 2);
    for (const raw of seen) {
      assert.equal(raw.byteLength, 32);
      assert.ok(raw.every((b) => b === 0), "wiped after import");
    }
  });

  it("replaces a malformed stored value with a fresh key", async () => {
    for (const bad of ["", "k1.", "k1." + "A".repeat(42), "k2." + "A".repeat(43), "k1." + "A".repeat(42) + "B", "k1." + "+".repeat(43)]) {
      const plugin = storage();
      plugin.values.set(OUTBOX_KEY_NAME, bad);
      const loaded = await loadOrCreateOutboxKey(plugin);
      assert.equal(loaded.created, true, JSON.stringify(bad));
      assert.notEqual(plugin.values.get(OUTBOX_KEY_NAME), bad);
    }
  });

  it("fails closed without overwriting when the store is missing, unavailable or throws", async () => {
    await assert.rejects(loadOrCreateOutboxKey(null), OutboxKeyError);
    for (const available of [false, "true", 1, undefined]) {
      const plugin = storage();
      plugin.available = available;
      await assert.rejects(loadOrCreateOutboxKey(plugin), OutboxKeyError);
      assert.equal(plugin.calls.length, 0);
    }
    const throwing = storage();
    throwing.values.set(OUTBOX_KEY_NAME, "k1." + "A".repeat(43));
    throwing.get = async () => {
      throw new Error("errSecInteractionNotAllowed");
    };
    await assert.rejects(loadOrCreateOutboxKey(throwing), (e: unknown) => e instanceof OutboxKeyError && !String((e as Error).message).includes("errSec"));
    assert.equal(throwing.values.get(OUTBOX_KEY_NAME), "k1." + "A".repeat(43), "never overwritten");
  });

  it("fails when the new key does not read back, or cannot be written", async () => {
    const lossy = storage();
    lossy.set = async () => {}; // claims success, keeps nothing
    await assert.rejects(loadOrCreateOutboxKey(lossy), OutboxKeyError);
    const refusing = storage();
    refusing.set = async () => {
      throw new Error("invalid");
    };
    await assert.rejects(loadOrCreateOutboxKey(refusing), OutboxKeyError);
  });
});

describe("deleteOutboxKey", () => {
  it("removes exactly the outbox key with the Keychain invariants", async () => {
    const plugin = storage();
    plugin.values.set("device_pairing.v1", "x");
    await loadOrCreateOutboxKey(plugin);
    await deleteOutboxKey(plugin);
    assert.deepEqual([...plugin.values.keys()], ["device_pairing.v1"]);
    assert.deepEqual(plugin.calls.at(-1), { method: "remove", options: { key: OUTBOX_KEY_NAME, ...SECURE_STORAGE_OPTIONS } });
  });

  it("reports a failed removal as a fixed code", async () => {
    const plugin: NativeSecureStoragePlugin = {
      ...storage(),
      remove: async () => {
        throw new Error("keystore down");
      },
    };
    await assert.rejects(deleteOutboxKey(plugin), { name: "OutboxKeyError", code: "unavailable" });
  });
});
