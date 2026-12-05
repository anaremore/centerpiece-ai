/**
 * Where a paired device keeps its identity. The transport only sees `DeviceKeyStore`, so a native
 * build can swap in the platform keychain without touching it.
 *
 * Nothing here ever touches `localStorage` or `sessionStorage`.
 */

import { isValidRelayUrl } from "./relayUrl.ts";
import { type RuntimeWindow, isNativeShell, registeredDeviceKeyStore } from "./runtime.ts";

export interface StoredPairing {
  relayUrl: string;
  /** Secret device record from `PairedDevice.exportRecord()`. Wipe it after use. */
  record: Uint8Array;
  /** Unix milliseconds. */
  pairedAt: number;
}

export interface DeviceKeyStore {
  /** `null` if nothing is stored. Throws `KeyStoreError` if what is stored cannot be read. */
  load(): Promise<StoredPairing | null>;
  save(pairing: StoredPairing): Promise<void>;
  clear(): Promise<void>;
}

export class KeyStoreError extends Error {
  readonly code: "corrupt" | "unavailable";

  constructor(code: "corrupt" | "unavailable") {
    super(
      code === "corrupt"
        ? "The stored pairing cannot be read. Pair this device again."
        : "This browser cannot store a pairing (storage is blocked).",
    );
    this.name = "KeyStoreError";
    this.code = code;
  }
}

const FORMAT = 1;

/** `format(1) || url length(2) || url || paired at (f64) || record`. */
function serialize(pairing: StoredPairing): Uint8Array {
  const url = new TextEncoder().encode(pairing.relayUrl);
  if (url.length > 0xffff) throw new RangeError("relay URL");
  const out = new Uint8Array(1 + 2 + url.length + 8 + pairing.record.length);
  const view = new DataView(out.buffer);
  out[0] = FORMAT;
  view.setUint16(1, url.length);
  out.set(url, 3);
  view.setFloat64(3 + url.length, pairing.pairedAt);
  out.set(pairing.record, 11 + url.length);
  return out;
}

function deserialize(bytes: Uint8Array): StoredPairing | null {
  if (bytes.length < 11 || bytes[0] !== FORMAT) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const urlLength = view.getUint16(1);
  if (bytes.length < 11 + urlLength) return null;
  let relayUrl: string;
  try {
    relayUrl = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(3, 3 + urlLength));
  } catch {
    return null;
  }
  const pairedAt = view.getFloat64(3 + urlLength);
  if (!isValidRelayUrl(relayUrl) || !Number.isFinite(pairedAt)) return null;
  return { relayUrl, pairedAt, record: bytes.slice(11 + urlLength) };
}

/** For tests and for sessions that should not outlive the page. Keeps copies, never the caller's. */
export class InMemoryKeyStore implements DeviceKeyStore {
  #stored: StoredPairing | null = null;

  async load(): Promise<StoredPairing | null> {
    const stored = this.#stored;
    return stored && { ...stored, record: stored.record.slice() };
  }

  async save(pairing: StoredPairing): Promise<void> {
    this.#stored?.record.fill(0);
    this.#stored = { ...pairing, record: pairing.record.slice() };
  }

  async clear(): Promise<void> {
    this.#stored?.record.fill(0);
    this.#stored = null;
  }
}

/** Structured-clone key-value storage: IndexedDB in browsers, a `Map` in tests. */
export interface KeyValueBackend {
  get(key: string): Promise<unknown>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
}

const OBJECT_STORE = "keys";

export function indexedDbBackend(dbName: string): KeyValueBackend {
  let opened: Promise<IDBDatabase> | null = null;
  const db = () =>
    (opened ??= new Promise<IDBDatabase>((resolve, reject) => {
      let request: IDBOpenDBRequest;
      try {
        request = indexedDB.open(dbName, 1);
      } catch {
        reject(new KeyStoreError("unavailable"));
        return;
      }
      request.onupgradeneeded = () => request.result.createObjectStore(OBJECT_STORE);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => {
        opened = null;
        reject(new KeyStoreError("unavailable"));
      };
    }));
  const run = async <T>(mode: IDBTransactionMode, act: (store: IDBObjectStore) => IDBRequest<T>) => {
    const transaction = (await db()).transaction(OBJECT_STORE, mode);
    const request = act(transaction.objectStore(OBJECT_STORE));
    return new Promise<T>((resolve, reject) => {
      transaction.oncomplete = () => resolve(request.result);
      transaction.onerror = transaction.onabort = () => reject(new KeyStoreError("unavailable"));
    });
  };
  return {
    get: (key) => run("readonly", (store) => store.get(key)),
    put: async (key, value) => void (await run("readwrite", (store) => store.put(value, key))),
    delete: async (key) => void (await run("readwrite", (store) => store.delete(key))),
  };
}

const WRAPPING_KEY = "wrapping_key";
const PAIRING = "pairing";
/** Binds the ciphertext to its purpose and format. */
const AAD = new TextEncoder().encode("device-pairing/v1");

/** What IndexedDB holds for the pairing: nothing but ciphertext. */
export interface EncryptedEntry {
  version: number;
  iv: Uint8Array;
  ciphertext: Uint8Array;
}

function isWrappingKey(value: unknown): value is CryptoKey {
  if (typeof value !== "object" || value === null) return false;
  const key = value as CryptoKey;
  return (
    key.type === "secret" &&
    key.extractable === false &&
    (key.algorithm as Partial<AesKeyAlgorithm>)?.name === "AES-GCM" &&
    (key.algorithm as Partial<AesKeyAlgorithm>)?.length === 256
  );
}

function isEntry(value: unknown): value is EncryptedEntry {
  if (typeof value !== "object" || value === null) return false;
  const entry = value as EncryptedEntry;
  return (
    entry.version === FORMAT &&
    entry.iv instanceof Uint8Array &&
    entry.iv.length === 12 &&
    entry.ciphertext instanceof Uint8Array &&
    entry.ciphertext.length > 16
  );
}

/**
 * Encrypts the pairing with AES-GCM-256 under a key that WebCrypto generates as non-extractable, so
 * no script, this one included, can read the key: IndexedDB stores the `CryptoKey` object itself.
 * Each write uses a fresh 96-bit random IV.
 *
 * This protects against reading the browser profile's files and against code that can read storage
 * but not run in this origin. Script running in this origin can still ask WebCrypto to decrypt; see
 * `docs/ARCHITECTURE.md` §3.3.
 */
export class WebCryptoIndexedDbKeyStore implements DeviceKeyStore {
  readonly #backend: KeyValueBackend;
  readonly #subtle: SubtleCrypto;

  constructor(options: { backend: KeyValueBackend; subtle?: SubtleCrypto }) {
    this.#backend = options.backend;
    this.#subtle = options.subtle ?? globalThis.crypto.subtle;
  }

  async #wrappingKey(create: boolean): Promise<CryptoKey | null> {
    const existing = await this.#backend.get(WRAPPING_KEY);
    if (isWrappingKey(existing)) return existing;
    if (!create) return null;
    const key = await this.#subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    await this.#backend.put(WRAPPING_KEY, key);
    return key;
  }

  async load(): Promise<StoredPairing | null> {
    const entry = await this.#backend.get(PAIRING);
    if (entry === undefined || entry === null) return null;
    if (!isEntry(entry)) throw new KeyStoreError("corrupt");
    const key = await this.#wrappingKey(false);
    if (!key) throw new KeyStoreError("corrupt");
    let plaintext: Uint8Array;
    try {
      plaintext = new Uint8Array(
        await this.#subtle.decrypt(
          { name: "AES-GCM", iv: entry.iv as BufferSource, additionalData: AAD },
          key,
          entry.ciphertext as BufferSource,
        ),
      );
    } catch {
      throw new KeyStoreError("corrupt");
    }
    const pairing = deserialize(plaintext);
    plaintext.fill(0);
    if (!pairing) throw new KeyStoreError("corrupt");
    return pairing;
  }

  async save(pairing: StoredPairing): Promise<void> {
    if (!isValidRelayUrl(pairing.relayUrl)) throw new RangeError("relay URL");
    const key = await this.#wrappingKey(true);
    if (!key) throw new KeyStoreError("unavailable");
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const plaintext = serialize(pairing);
    let ciphertext: ArrayBuffer;
    try {
      ciphertext = await this.#subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: AAD },
        key,
        plaintext as BufferSource,
      );
    } finally {
      plaintext.fill(0);
    }
    const entry: EncryptedEntry = { version: FORMAT, iv, ciphertext: new Uint8Array(ciphertext) };
    await this.#backend.put(PAIRING, entry);
  }

  /** Forgets the pairing and the key, so even a leftover copy of the ciphertext is useless. */
  async clear(): Promise<void> {
    await this.#backend.delete(PAIRING);
    await this.#backend.delete(WRAPPING_KEY);
  }
}

/** Every call fails with `unavailable`. What a native shell gets when it has no secure store. */
export class UnavailableKeyStore implements DeviceKeyStore {
  async load(): Promise<StoredPairing | null> {
    throw new KeyStoreError("unavailable");
  }

  async save(_pairing: StoredPairing): Promise<void> {
    throw new KeyStoreError("unavailable");
  }

  async clear(): Promise<void> {
    throw new KeyStoreError("unavailable");
  }
}

/**
 * Where the pairing lives: a registered native store first; in a native shell without one, nowhere
 * (fail closed, never IndexedDB or web storage); otherwise the browser store.
 */
export function chooseDeviceKeyStore(options: {
  registered: DeviceKeyStore | null;
  nativeShell: boolean;
  browser: () => DeviceKeyStore;
}): DeviceKeyStore {
  if (options.registered) return options.registered;
  if (options.nativeShell) return new UnavailableKeyStore();
  return options.browser();
}

/** `chooseDeviceKeyStore` for this page: what `remoteSession.keyStore()` uses. */
export function deviceKeyStoreFor(win: RuntimeWindow, browser: () => DeviceKeyStore): DeviceKeyStore {
  return chooseDeviceKeyStore({ registered: registeredDeviceKeyStore(), nativeShell: isNativeShell(win), browser });
}
