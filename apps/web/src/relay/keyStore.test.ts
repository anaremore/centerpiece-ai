import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
  type EncryptedEntry,
  InMemoryKeyStore,
  KeyStoreError,
  type KeyValueBackend,
  type StoredPairing,
  UnavailableKeyStore,
  WebCryptoIndexedDbKeyStore,
  chooseDeviceKeyStore,
} from "./keyStore.ts";

/** IndexedDB stand-in: values are kept as stored, like structured clone keeps a `CryptoKey`. */
class MapBackend implements KeyValueBackend {
  readonly map = new Map<string, unknown>();
  async get(key: string) {
    return this.map.get(key);
  }
  async put(key: string, value: unknown) {
    this.map.set(key, value);
  }
  async delete(key: string) {
    this.map.delete(key);
  }
}

const record = () => Uint8Array.from({ length: 97 }, (_, i) => (i * 7 + 1) & 0xff);
const pairing = (): StoredPairing => ({ relayUrl: "wss://relay.example", record: record(), pairedAt: 1_800_000_000_000 });

/** Any use of web storage fails the test. */
function forbidWebStorage() {
  const trap = new Proxy(
    {},
    {
      get() {
        throw new Error("web storage must not be used");
      },
    },
  );
  Object.defineProperty(globalThis, "localStorage", { value: trap, configurable: true });
  Object.defineProperty(globalThis, "sessionStorage", { value: trap, configurable: true });
}

describe("WebCryptoIndexedDbKeyStore", () => {
  beforeEach(forbidWebStorage);
  afterEach(() => {
    delete (globalThis as Record<string, unknown>).localStorage;
    delete (globalThis as Record<string, unknown>).sessionStorage;
  });

  it("round-trips a pairing", async () => {
    const store = new WebCryptoIndexedDbKeyStore({ backend: new MapBackend() });
    assert.equal(await store.load(), null);
    await store.save(pairing());
    assert.deepEqual(await store.load(), pairing());
  });

  it("stores only version, IV and ciphertext, under a non-extractable AES-GCM-256 key", async () => {
    const backend = new MapBackend();
    const store = new WebCryptoIndexedDbKeyStore({ backend });
    await store.save(pairing());
    const entry = backend.map.get("pairing") as EncryptedEntry;
    assert.deepEqual(Object.keys(entry).sort(), ["ciphertext", "iv", "version"]);
    assert.equal(entry.iv.length, 12);
    // 1 + 2 + 19 + 8 + 97 bytes of plaintext and a 16-byte tag.
    assert.equal(entry.ciphertext.length, 1 + 2 + 19 + 8 + 97 + 16);
    const plain = record();
    for (let i = 0; i + 8 <= plain.length; i++) {
      const window = plain.subarray(i, i + 8);
      const found = entry.ciphertext.some((_, j) => window.every((b, k) => entry.ciphertext[j + k] === b));
      assert.equal(found, false, "no stretch of the record appears in the ciphertext");
    }
    const key = backend.map.get("wrapping_key") as CryptoKey;
    assert.equal(key.extractable, false);
    assert.equal((key.algorithm as AesKeyAlgorithm).name, "AES-GCM");
    assert.equal((key.algorithm as AesKeyAlgorithm).length, 256);
    await assert.rejects(crypto.subtle.exportKey("raw", key));
    assert.deepEqual([...backend.map.keys()].sort(), ["pairing", "wrapping_key"]);
  });

  it("uses a fresh IV for every write", async () => {
    const backend = new MapBackend();
    const store = new WebCryptoIndexedDbKeyStore({ backend });
    const ivs = new Set<string>();
    const ciphertexts = new Set<string>();
    for (let i = 0; i < 20; i++) {
      await store.save(pairing());
      const entry = backend.map.get("pairing") as EncryptedEntry;
      ivs.add(entry.iv.join());
      ciphertexts.add(entry.ciphertext.join());
    }
    assert.equal(ivs.size, 20);
    assert.equal(ciphertexts.size, 20);
  });

  it("refuses tampered, truncated or rewrapped entries", async () => {
    for (const tamper of [
      (entry: EncryptedEntry) => (entry.ciphertext[0]! ^= 1),
      (entry: EncryptedEntry) => (entry.iv[0]! ^= 1),
      (entry: EncryptedEntry) => (entry.ciphertext = entry.ciphertext.slice(0, -1)),
      (entry: EncryptedEntry) => (entry.version = 2),
      (entry: EncryptedEntry) => (entry.iv = new Uint8Array(16)),
    ]) {
      const backend = new MapBackend();
      const store = new WebCryptoIndexedDbKeyStore({ backend });
      await store.save(pairing());
      const entry = backend.map.get("pairing") as EncryptedEntry;
      tamper(entry);
      await assert.rejects(store.load(), (error: unknown) => error instanceof KeyStoreError && error.code === "corrupt");
    }
  });

  it("cannot decrypt without its own wrapping key", async () => {
    const backend = new MapBackend();
    await new WebCryptoIndexedDbKeyStore({ backend }).save(pairing());
    const other = new MapBackend();
    await new WebCryptoIndexedDbKeyStore({ backend: other }).save(pairing());
    backend.map.set("wrapping_key", other.map.get("wrapping_key"));
    await assert.rejects(new WebCryptoIndexedDbKeyStore({ backend }).load(), KeyStoreError);
    backend.map.delete("wrapping_key");
    await assert.rejects(new WebCryptoIndexedDbKeyStore({ backend }).load(), KeyStoreError);
  });

  it("ignores a planted extractable key and replaces it", async () => {
    const backend = new MapBackend();
    const planted = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    backend.map.set("wrapping_key", planted);
    const store = new WebCryptoIndexedDbKeyStore({ backend });
    await store.save(pairing());
    assert.notEqual(backend.map.get("wrapping_key"), planted);
    assert.equal((backend.map.get("wrapping_key") as CryptoKey).extractable, false);
  });

  it("ignores a planted 128-bit key and replaces it (review note N1)", async () => {
    const backend = new MapBackend();
    const planted = await crypto.subtle.generateKey({ name: "AES-GCM", length: 128 }, false, ["encrypt", "decrypt"]);
    backend.map.set("wrapping_key", planted);
    await new WebCryptoIndexedDbKeyStore({ backend }).save(pairing());
    const key = backend.map.get("wrapping_key") as CryptoKey;
    assert.notEqual(key, planted);
    assert.equal((key.algorithm as AesKeyAlgorithm).length, 256);
  });

  it("clear() removes both the pairing and the key", async () => {
    const backend = new MapBackend();
    const store = new WebCryptoIndexedDbKeyStore({ backend });
    await store.save(pairing());
    await store.clear();
    assert.equal(backend.map.size, 0);
    assert.equal(await store.load(), null);
  });

  it("refuses to store a plaintext relay URL to another host", async () => {
    const store = new WebCryptoIndexedDbKeyStore({ backend: new MapBackend() });
    await assert.rejects(store.save({ ...pairing(), relayUrl: "ws://relay.example" }), RangeError);
  });
});

describe("InMemoryKeyStore", () => {
  it("keeps copies, so wiping what it handed out leaves the stored pairing intact", async () => {
    const store = new InMemoryKeyStore();
    const saved = pairing();
    await store.save(saved);
    saved.record.fill(0);
    const loaded = await store.load();
    assert.deepEqual(loaded, pairing());
    loaded!.record.fill(0);
    assert.deepEqual(await store.load(), pairing());
    await store.clear();
    assert.equal(await store.load(), null);
  });
});

describe("chooseDeviceKeyStore", () => {
  beforeEach(forbidWebStorage);
  afterEach(() => {
    delete (globalThis as Record<string, unknown>).localStorage;
    delete (globalThis as Record<string, unknown>).sessionStorage;
  });

  const noBrowserStore = () => {
    throw new Error("the browser store must not be used");
  };

  it("uses the store a native shell registered", () => {
    const native = new InMemoryKeyStore();
    assert.equal(chooseDeviceKeyStore({ registered: native, nativeShell: true, browser: noBrowserStore }), native);
  });

  it("fails closed in a native shell without a registered store, never falling back to the browser", async () => {
    const store = chooseDeviceKeyStore({ registered: null, nativeShell: true, browser: noBrowserStore });
    assert.ok(store instanceof UnavailableKeyStore);
    for (const attempt of [() => store.load(), () => store.save(pairing()), () => store.clear()]) {
      await assert.rejects(attempt, (error: unknown) => error instanceof KeyStoreError && error.code === "unavailable");
    }
  });

  it("uses the browser store in a browser", () => {
    const browser = new InMemoryKeyStore();
    assert.equal(chooseDeviceKeyStore({ registered: null, nativeShell: false, browser: () => browser }), browser);
  });
});
