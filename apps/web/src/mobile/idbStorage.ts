/**
 * `KeyValueFileStorage` over IndexedDB, so the phone's sealed outbox entries and sealed health sync
 * state survive the app being killed. It only ever receives ciphertext: `PersistentOutboxStorage`
 * and `EncryptedHealthStateStore` seal everything under the Keychain/Keystore outbox key before it
 * gets here. This stores bytes under names and refuses anything that is not bytes.
 *
 * Its own database (named after the brand's slug by the caller), separate from the pairing key
 * store, so an unpair `clear()` here can never touch anything else.
 */

import type { KeyValueFileStorage } from "../../../../packages/mobile-bridge/src/durableState.ts";

/** Fixed codes only; nothing about what was stored. */
export class IdbStorageError extends Error {
  readonly code: "unavailable" | "invalid";

  constructor(code: "unavailable" | "invalid") {
    super(code === "unavailable" ? "Storage on this phone is not available." : "A stored record is not valid.");
    this.name = "IdbStorageError";
    this.code = code;
  }
}

/** Records by name: IndexedDB on the phone, a `Map` in tests. */
export interface RecordBackend {
  get(name: string): Promise<unknown>;
  put(name: string, value: Uint8Array): Promise<void>;
  delete(name: string): Promise<void>;
  keys(): Promise<unknown[]>;
  clear(): Promise<void>;
}

/** Names as `durableState.ts` makes them (`outbox/<id>`, `state/health`): short ASCII only. */
const NAME = /^[A-Za-z0-9._:/-]{1,200}$/;

function checkName(name: string): string {
  if (typeof name !== "string" || !NAME.test(name)) throw new IdbStorageError("invalid");
  return name;
}

export class IdbKeyValueFileStorage implements KeyValueFileStorage {
  readonly #backend: RecordBackend;

  constructor(backend: RecordBackend) {
    this.#backend = backend;
  }

  async get(name: string): Promise<Uint8Array | undefined> {
    const value = await this.#backend.get(checkName(name));
    if (value === undefined) return undefined;
    // Only bytes are ever written; anything else was not put here by this code.
    if (!(value instanceof Uint8Array)) throw new IdbStorageError("invalid");
    return value.slice();
  }

  async set(name: string, value: Uint8Array): Promise<void> {
    checkName(name);
    if (!(value instanceof Uint8Array)) throw new IdbStorageError("invalid");
    // A copy: the caller may zero its buffer as soon as this resolves.
    await this.#backend.put(name, value.slice());
  }

  async delete(name: string): Promise<void> {
    await this.#backend.delete(checkName(name));
  }

  async list(prefix: string): Promise<string[]> {
    if (typeof prefix !== "string") throw new IdbStorageError("invalid");
    const keys = await this.#backend.keys();
    return keys.filter((key): key is string => typeof key === "string" && key.startsWith(prefix)).sort();
  }

  async clear(): Promise<void> {
    await this.#backend.clear();
  }
}

const OBJECT_STORE = "records";

/** The parts of `IDBFactory` this uses. */
export type IdbFactoryLike = Pick<IDBFactory, "open">;

/** One IndexedDB database with one object store. Every failure is `IdbStorageError("unavailable")`. */
export function indexedDbRecordBackend(dbName: string, factory: IdbFactoryLike): RecordBackend {
  let opened: Promise<IDBDatabase> | null = null;
  const db = () =>
    (opened ??= new Promise<IDBDatabase>((resolve, reject) => {
      let request: IDBOpenDBRequest;
      try {
        request = factory.open(dbName, 1);
      } catch {
        opened = null;
        reject(new IdbStorageError("unavailable"));
        return;
      }
      request.onupgradeneeded = () => request.result.createObjectStore(OBJECT_STORE);
      request.onsuccess = () => {
        const database = request.result;
        database.onclose = database.onversionchange = () => {
          opened = null;
        };
        resolve(database);
      };
      request.onerror = request.onblocked = () => {
        opened = null;
        reject(new IdbStorageError("unavailable"));
      };
    }));
  const run = async <T>(mode: IDBTransactionMode, act: (store: IDBObjectStore) => IDBRequest<T>) => {
    let transaction: IDBTransaction;
    let request: IDBRequest<T>;
    try {
      transaction = (await db()).transaction(OBJECT_STORE, mode);
      request = act(transaction.objectStore(OBJECT_STORE));
    } catch {
      opened = null;
      throw new IdbStorageError("unavailable");
    }
    // Resolved on commit, so a write is durable before the outbox counts it as queued.
    return new Promise<T>((resolve, reject) => {
      transaction.oncomplete = () => resolve(request.result);
      transaction.onerror = transaction.onabort = () => reject(new IdbStorageError("unavailable"));
    });
  };
  return {
    get: (name) => run("readonly", (store) => store.get(name)),
    put: async (name, value) => void (await run("readwrite", (store) => store.put(value, name))),
    delete: async (name) => void (await run("readwrite", (store) => store.delete(name))),
    keys: () => run("readonly", (store) => store.getAllKeys()),
    clear: async () => void (await run("readwrite", (store) => store.clear())),
  };
}

/** IndexedDB storage, or `null` when this WebView has none (the companion then keeps it in memory). */
export function openIdbStorage(dbName: string, factory?: unknown): KeyValueFileStorage | null {
  try {
    const resolved = arguments.length >= 2 ? factory : (globalThis as { indexedDB?: unknown }).indexedDB;
    if (typeof resolved !== "object" || resolved === null) return null;
    if (typeof (resolved as { open?: unknown }).open !== "function") return null;
    return new IdbKeyValueFileStorage(indexedDbRecordBackend(dbName, resolved as IdbFactoryLike));
  } catch {
    return null;
  }
}
