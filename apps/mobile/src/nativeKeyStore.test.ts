import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { KeyStoreError, type StoredPairing } from "../../web/src/relay/keyStore.ts";
import {
  CapacitorSecureKeyStore,
  DEFAULT_KEY,
  type NativeSecureStoragePlugin,
  SECURE_STORAGE_OPTIONS,
  type SecureStorageOptions,
  decodeBase64Url,
  decodeEnvelope,
  encodeBase64Url,
} from "./nativeKeyStore.ts";

const record = () => Uint8Array.from({ length: 97 }, (_, i) => (i * 7 + 1) & 0xff);
const pairing = (relayUrl = "wss://relay.example"): StoredPairing => ({
  relayUrl,
  record: record(),
  pairedAt: 1_800_000_000_000,
});

/** Keychain stand-in that records every call and the options it was given. */
class FakeSecureStorage implements NativeSecureStoragePlugin {
  readonly map = new Map<string, string>();
  readonly calls: Array<{ method: string; options: Partial<SecureStorageOptions> & { key?: string } }> = [];
  available: unknown = true;
  fail: string | null = null;
  override: unknown = undefined;

  #check(method: string, options: object) {
    this.calls.push({ method, options: options as never });
    if (this.fail === method || this.fail === "*") throw new Error(`native ${method} failed: SECRET-NATIVE-DETAIL`);
  }
  async isAvailable() {
    this.#check("isAvailable", {});
    return { available: this.available as boolean };
  }
  async get(options: { key: string } & SecureStorageOptions) {
    this.#check("get", options);
    if (this.override !== undefined) return this.override as { value: string | null };
    return { value: this.map.get(options.key) ?? null };
  }
  async set(options: { key: string; value: string } & SecureStorageOptions) {
    this.#check("set", options);
    this.map.set(options.key, options.value);
  }
  async remove(options: { key: string } & SecureStorageOptions) {
    this.#check("remove", options);
    this.map.delete(options.key);
  }
}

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
  for (const name of ["localStorage", "sessionStorage", "indexedDB"]) {
    Object.defineProperty(globalThis, name, { get: () => trap, configurable: true });
  }
}

const isError = (code: "corrupt" | "unavailable") => (error: unknown) => {
  assert.ok(error instanceof KeyStoreError, String(error));
  assert.equal(error.code, code);
  assert.doesNotMatch(error.message, /SECRET|relay\.example|native/);
  return true;
};

describe("CapacitorSecureKeyStore", () => {
  let plugin: FakeSecureStorage;
  let store: CapacitorSecureKeyStore;
  beforeEach(() => {
    forbidWebStorage();
    plugin = new FakeSecureStorage();
    store = new CapacitorSecureKeyStore({ plugin });
  });
  afterEach(() => {
    for (const name of ["localStorage", "sessionStorage", "indexedDB"]) {
      delete (globalThis as Record<string, unknown>)[name];
    }
  });

  it("round-trips a pairing and returns null when nothing is stored", async () => {
    assert.equal(await store.load(), null);
    await store.save(pairing());
    assert.deepEqual(await store.load(), pairing());
    await store.clear();
    assert.equal(await store.load(), null);
  });

  it("asks for this-device-only, after-first-unlock, non-syncing storage on every call", async () => {
    await store.save(pairing());
    await store.load();
    await store.clear();
    const native = plugin.calls.filter((call) => call.method !== "isAvailable");
    assert.deepEqual(
      native.map((call) => call.method),
      ["set", "get", "remove"],
    );
    for (const call of native) {
      assert.equal(call.options.key, DEFAULT_KEY);
      assert.equal(call.options.accessibility, "after_first_unlock_this_device_only");
      assert.equal(call.options.syncable, false);
    }
    assert.deepEqual(SECURE_STORAGE_OPTIONS, { accessibility: "after_first_unlock_this_device_only", syncable: false });
  });

  it("stores an exact versioned envelope: 1 + 2 + url + 8 + 97 bytes", async () => {
    await store.save(pairing());
    const bytes = decodeBase64Url(plugin.map.get(DEFAULT_KEY)!)!;
    assert.equal(bytes.length, 1 + 2 + 19 + 8 + 97);
    assert.equal(bytes[0], 1);
    assert.deepEqual(bytes.subarray(30), record());
  });

  it("refuses to save a plaintext relay to another host, before touching native storage", async () => {
    for (const url of ["ws://relay.example", "ws://127.0.0.1.evil.example", "https://relay.example", "wss://", "javascript:alert(1)"]) {
      await assert.rejects(store.save(pairing(url)), RangeError, url);
    }
    assert.equal(plugin.calls.length, 0);
    await store.save(pairing("ws://127.0.0.1:8080"));
    assert.equal((await store.load())?.relayUrl, "ws://127.0.0.1:8080");
  });

  it("refuses a record that is not 97 bytes of format 1", async () => {
    for (const bad of [new Uint8Array(96), new Uint8Array(98), new Uint8Array(97)]) {
      if (bad.length === 97) bad[0] = 2;
      await assert.rejects(store.save({ ...pairing(), record: bad }), RangeError);
    }
    for (const pairedAt of [Number.NaN, Infinity, -1, 0, 1.5]) {
      await assert.rejects(store.save({ ...pairing(), pairedAt }), RangeError);
    }
    assert.equal(plugin.calls.length, 0);
  });

  it("rejects a stored plaintext ws:// relay to another host on load", async () => {
    // Written by something else (or tampered with) with a URL that save() would have refused.
    const url = "ws://relay.example";
    const bytes = new Uint8Array(1 + 2 + url.length + 8 + 97);
    const view = new DataView(bytes.buffer);
    bytes[0] = 1;
    view.setUint16(1, url.length);
    bytes.set(new TextEncoder().encode(url), 3);
    view.setFloat64(3 + url.length, 1_800_000_000_000);
    bytes.set(record(), 11 + url.length);
    plugin.map.set(DEFAULT_KEY, encodeBase64Url(bytes));
    await assert.rejects(store.load(), isError("corrupt"));
  });

  it("fails closed as corrupt on any tampering", async () => {
    await store.save(pairing());
    const good = plugin.map.get(DEFAULT_KEY)!;
    const bytes = decodeBase64Url(good)!;
    const mutate = (edit: (b: Uint8Array) => Uint8Array) => encodeBase64Url(edit(bytes.slice()));
    const tampered = [
      "",
      `${good}A`,
      `${good}=`,
      `${good}==`,
      good.replace(/.$/, "*"),
      good.slice(0, -1),
      good.slice(0, -4),
      ` ${good}`,
      "!",
      mutate((b) => ((b[0] = 2), b)),
      mutate((b) => ((b[0] = 0), b)),
      mutate((b) => Uint8Array.from([...b, 0])),
      mutate((b) => b.subarray(0, b.length - 1)),
      mutate((b) => (new DataView(b.buffer).setUint16(1, 18), b)),
      mutate((b) => (new DataView(b.buffer).setUint16(1, 0), b)),
      mutate((b) => (new DataView(b.buffer).setUint16(1, 0xffff), b)),
      mutate((b) => (new DataView(b.buffer).setFloat64(3 + 19, Number.NaN), b)),
      mutate((b) => ((b[30] = 9), b)),
      mutate((b) => ((b[3 + 6] = 0x20), b)),
      mutate((b) => ((b[3 + 6] = 0xc3), b)),
      "A".repeat(100_000),
    ];
    for (const value of tampered) {
      plugin.map.set(DEFAULT_KEY, value);
      await assert.rejects(store.load(), isError("corrupt"), JSON.stringify(value.slice(0, 40)));
    }
    plugin.map.set(DEFAULT_KEY, good);
    assert.deepEqual(await store.load(), pairing());
  });

  it("fails closed as corrupt when the plugin answers in the wrong shape", async () => {
    for (const answer of [null, 42, "x", {}, { value: 42 }, { value: undefined }, { value: {} }, { value: new Uint8Array(3) }]) {
      plugin.override = answer;
      await assert.rejects(store.load(), isError("corrupt"), JSON.stringify(answer));
    }
  });

  it("fails closed as unavailable when the native store is missing or throws, with no detail", async () => {
    for (const available of [false, undefined, "true", 1]) {
      plugin.available = available;
      await assert.rejects(store.load(), isError("unavailable"));
      await assert.rejects(store.save(pairing()), isError("unavailable"));
    }
    plugin.available = true;
    for (const method of ["isAvailable", "get", "set", "remove"]) {
      plugin.fail = method;
      const attempt =
        method === "set" ? store.save(pairing()) : method === "remove" ? store.clear() : store.load();
      await assert.rejects(attempt, isError("unavailable"), method);
    }
    assert.equal(plugin.map.size, 0, "nothing was written anywhere else either");
  });

  it("hands out copies: wiping a loaded record leaves the stored one intact", async () => {
    await store.save(pairing());
    const first = (await store.load())!;
    first.record.fill(0);
    assert.deepEqual(await store.load(), pairing());
  });
});

describe("base64url", () => {
  it("round-trips every length and rejects non-canonical text", () => {
    for (let n = 1; n < 40; n++) {
      const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff);
      const text = encodeBase64Url(bytes);
      assert.deepEqual(decodeBase64Url(text), bytes);
      assert.equal(Buffer.from(bytes).toString("base64url"), text);
    }
    assert.equal(decodeBase64Url("AB"), null, "non-zero spare bits");
    assert.equal(decodeBase64Url("A"), null);
    assert.equal(decodeBase64Url(""), null, "empty is never a value");
    assert.equal(decodeBase64Url("AA=="), null);
    assert.equal(decodeBase64Url("AA+/"), null);
  });

  it("decodeEnvelope never throws on junk", () => {
    for (const junk of ["", "A", "AAAA", "____", "-".repeat(500)]) assert.equal(decodeEnvelope(junk), null);
  });
});
