/**
 * Durable, encrypted phone-side state: the offline outbox and the health sync position survive an
 * app restart without anything readable ever reaching the disk.
 *
 * - `KeyValueFileStorage` is the one thing a platform must supply: opaque bytes under short ASCII
 *   names (Capacitor Filesystem files, IndexedDB, SQLite rows; memory in tests). It never sees
 *   plaintext: outbox entries are already sealed by `EncryptedOfflineOutbox`, and the health state
 *   is sealed here.
 * - `PersistentOutboxStorage` is an `OutboxStorage` over it (`outbox/<id>`): metadata (id, kind,
 *   order, times, attempts, the content hash used for dedup) plus IV and ciphertext. A record that
 *   does not parse is deleted and skipped; one whose ciphertext was altered fails to decrypt in
 *   `drain` and is dropped as `corrupt`.
 * - `EncryptedHealthStateStore` keeps `HealthDeltaTracker` watermarks and the forget-recent cutoff
 *   (`state/health`) under the same non-extractable AES-GCM-256 key as the outbox, with its own AAD
 *   `mobile-state/v1:health`, so an outbox entry can never be passed off as health state or the
 *   other way round. Anything that fails to decrypt or validate fails closed: the record is deleted,
 *   watermarks restart from zero, and the forget cutoff moves to the load time, so nothing dated
 *   before the damage was noticed is sent again.
 */

import type { OutboxKind, OutboxStorage, StoredOutboxEntry } from "./outbox.ts";
import { HealthDeltaTracker, type HealthWatermark } from "./healthBridge.ts";

/** Opaque byte records under names like `outbox/<id>`. Implementations copy what they are given. */
export interface KeyValueFileStorage {
  get(name: string): Promise<Uint8Array | undefined>;
  set(name: string, value: Uint8Array): Promise<void>;
  delete(name: string): Promise<void>;
  /** Names starting with `prefix`. */
  list(prefix: string): Promise<string[]>;
  /** Deletes every record (unpairing). */
  clear(): Promise<void>;
}

/**
 * A `KeyValueFileStorage` in memory. The same instance handed to a second outbox stands in for the
 * disk across an app restart in tests. Copies on the way in and out; zeroes what it lets go of.
 */
export class InMemoryKeyValueFileStorage implements KeyValueFileStorage {
  readonly #records = new Map<string, Uint8Array>();

  async get(name: string): Promise<Uint8Array | undefined> {
    return this.#records.get(name)?.slice();
  }

  async set(name: string, value: Uint8Array): Promise<void> {
    this.#records.get(name)?.fill(0);
    this.#records.set(name, value.slice());
  }

  async delete(name: string): Promise<void> {
    this.#records.get(name)?.fill(0);
    this.#records.delete(name);
  }

  async list(prefix: string): Promise<string[]> {
    return [...this.#records.keys()].filter((name) => name.startsWith(prefix));
  }

  async clear(): Promise<void> {
    for (const value of this.#records.values()) value.fill(0);
    this.#records.clear();
  }

  /** Every record's bytes, for tests that look for plaintext on "disk". */
  snapshot(): Map<string, Uint8Array> {
    return new Map([...this.#records].map(([name, value]) => [name, value.slice()]));
  }
}

const OUTBOX_PREFIX = "outbox/";
const RECORD_VERSION = 1;
const ID = /^[0-9a-f]{32}$/;
const DEDUP = /^[0-9a-f]{64}$/;
const KINDS: ReadonlySet<string> = new Set<OutboxKind>(["companion_ingest", "voice_memo"]);
/** A sealed 2 MiB memo plus its header fits well inside this. */
const MAX_RECORD_BYTES = 4 * 1024 * 1024;
const MAX_META_BYTES = 1024;
const IV_BYTES = 12;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

interface EntryMeta {
  id: string;
  kind: OutboxKind;
  seq: number;
  createdAt: number;
  dedupKey: string;
  attempts: number;
}

/** `version(1) | meta length(u16 BE) | meta JSON | iv(12) | ciphertext`. */
function encodeEntry(entry: StoredOutboxEntry): Uint8Array {
  const meta: EntryMeta = {
    id: entry.id,
    kind: entry.kind,
    seq: entry.seq,
    createdAt: entry.createdAt,
    dedupKey: entry.dedupKey,
    attempts: entry.attempts,
  };
  const head = encoder.encode(JSON.stringify(meta));
  if (head.byteLength > MAX_META_BYTES || entry.iv.byteLength !== IV_BYTES) throw new RangeError("outbox entry");
  const out = new Uint8Array(3 + head.byteLength + IV_BYTES + entry.ciphertext.byteLength);
  out[0] = RECORD_VERSION;
  new DataView(out.buffer).setUint16(1, head.byteLength);
  out.set(head, 3);
  out.set(entry.iv, 3 + head.byteLength);
  out.set(entry.ciphertext, 3 + head.byteLength + IV_BYTES);
  return out;
}

const isCount = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;

/** The entry, or `null` for anything `encodeEntry` could not have written under `name`. */
function decodeEntry(name: string, bytes: Uint8Array): StoredOutboxEntry | null {
  if (bytes.byteLength < 3 || bytes.byteLength > MAX_RECORD_BYTES || bytes[0] !== RECORD_VERSION) return null;
  const length = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint16(1);
  if (length > MAX_META_BYTES || 3 + length + IV_BYTES + 16 > bytes.byteLength) return null;
  let meta: Partial<EntryMeta>;
  try {
    meta = JSON.parse(decoder.decode(bytes.subarray(3, 3 + length))) as Partial<EntryMeta>;
  } catch {
    return null;
  }
  if (typeof meta !== "object" || meta === null) return null;
  const { id, kind, seq, createdAt, dedupKey, attempts } = meta;
  if (typeof id !== "string" || !ID.test(id) || name !== OUTBOX_PREFIX + id) return null;
  if (typeof kind !== "string" || !KINDS.has(kind)) return null;
  if (typeof dedupKey !== "string" || !DEDUP.test(dedupKey)) return null;
  if (!isCount(seq) || !isCount(attempts) || typeof createdAt !== "number" || !Number.isFinite(createdAt)) return null;
  return {
    id,
    kind: kind as OutboxKind,
    seq,
    createdAt,
    dedupKey,
    attempts,
    iv: bytes.slice(3 + length, 3 + length + IV_BYTES),
    ciphertext: bytes.slice(3 + length + IV_BYTES),
  };
}

/**
 * `OutboxStorage` over a `KeyValueFileStorage`, one record per entry under `outbox/<id>`.
 * Records that do not parse are deleted (fail closed) and never returned.
 */
export class PersistentOutboxStorage implements OutboxStorage {
  readonly #files: KeyValueFileStorage;

  constructor(files: KeyValueFileStorage) {
    this.#files = files;
  }

  async #read(name: string): Promise<StoredOutboxEntry | undefined> {
    const bytes = await this.#files.get(name);
    if (!bytes) return undefined;
    try {
      const entry = decodeEntry(name, bytes);
      if (entry) return entry;
    } finally {
      bytes.fill(0);
    }
    await this.#files.delete(name);
    return undefined;
  }

  async list(): Promise<StoredOutboxEntry[]> {
    const entries: StoredOutboxEntry[] = [];
    for (const name of await this.#files.list(OUTBOX_PREFIX)) {
      const entry = await this.#read(name);
      if (entry) entries.push(entry);
    }
    return entries;
  }

  async get(id: string): Promise<StoredOutboxEntry | undefined> {
    if (!ID.test(id)) return undefined;
    return this.#read(OUTBOX_PREFIX + id);
  }

  async put(entry: StoredOutboxEntry): Promise<void> {
    if (!ID.test(entry.id)) throw new RangeError("outbox entry id");
    const bytes = encodeEntry(entry);
    try {
      await this.#files.set(OUTBOX_PREFIX + entry.id, bytes);
    } finally {
      bytes.fill(0);
    }
  }

  async delete(id: string): Promise<void> {
    if (!ID.test(id)) return;
    await this.#files.delete(OUTBOX_PREFIX + id);
  }

  /** Deletes the outbox records only; other state in the same storage is left alone. */
  async clear(): Promise<void> {
    for (const name of await this.#files.list(OUTBOX_PREFIX)) await this.#files.delete(name);
  }
}

/** Where the sealed health state lives in the `KeyValueFileStorage`. */
export const HEALTH_STATE_NAME = "state/health";
/** Binds the sealed health state to its purpose: no outbox entry decrypts under it. */
export const HEALTH_STATE_AAD = "mobile-state/v1:health";
const HEALTH_STATE_VERSION = 1;
const MAX_HEALTH_STATE_BYTES = 256 * 1024;

/** What `EncryptedHealthStateStore` keeps. */
export interface HealthState {
  watermarks: Record<string, HealthWatermark>;
  /** Health records dated at or before this are never sent; `-Infinity` if no forget ran yet. */
  forgetUntilMs: number;
}

export type HealthStateLoad =
  | { status: "empty" | "loaded"; tracker: HealthDeltaTracker; forgetUntilMs: number }
  /** The record was missing when it should exist, or failed to decrypt or validate; it is deleted. */
  | { status: "corrupt"; tracker: HealthDeltaTracker; forgetUntilMs: number };

export interface HealthStateOptions {
  storage: KeyValueFileStorage;
  /** The outbox key: AES-GCM-256, non-extractable. */
  key: CryptoKey;
  overlapMs?: number;
}

/** Sealed plaintext: `{ v, watermarks, forgetUntilMs: number | null }`. */
interface SealedHealthState {
  v: number;
  watermarks: unknown;
  forgetUntilMs: number | null;
}

/**
 * Sealed `HealthDeltaTracker` watermarks and forget cutoff. Record: `iv(12) | AES-GCM ciphertext`,
 * AAD `HEALTH_STATE_AAD`. Saves run one at a time in call order; a save that was called before a
 * `wipe` is dropped instead of bringing the state back.
 */
export class EncryptedHealthStateStore {
  readonly #files: KeyValueFileStorage;
  readonly #key: CryptoKey;
  readonly #overlapMs: number | undefined;
  #lock: Promise<unknown> = Promise.resolve();
  #wipes = 0;

  constructor(options: HealthStateOptions) {
    this.#files = options.storage;
    this.#key = options.key;
    this.#overlapMs = options.overlapMs;
  }

  #exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.#lock.then(fn, fn);
    this.#lock = run.catch(() => undefined);
    return run;
  }

  #fresh(): HealthDeltaTracker {
    return new HealthDeltaTracker(this.#overlapMs);
  }

  /**
   * Reads the state. `expectExisting`: the outbox key was already there, so a missing record means
   * it was deleted behind the app's back and is treated as `corrupt`. On `corrupt` the cutoff is
   * `now`: nothing dated before the damage was noticed is sent again.
   */
  load(options: { now: number; expectExisting: boolean }): Promise<HealthStateLoad> {
    return this.#exclusive(async () => {
      const bytes = await this.#files.get(HEALTH_STATE_NAME);
      if (!bytes) {
        if (!options.expectExisting) return { status: "empty", tracker: this.#fresh(), forgetUntilMs: Number.NEGATIVE_INFINITY };
        return { status: "corrupt", tracker: this.#fresh(), forgetUntilMs: options.now };
      }
      const state = await this.#open(bytes);
      bytes.fill(0);
      if (!state) {
        await this.#files.delete(HEALTH_STATE_NAME);
        return { status: "corrupt", tracker: this.#fresh(), forgetUntilMs: options.now };
      }
      return {
        status: "loaded",
        tracker: HealthDeltaTracker.fromJSON(state.watermarks, this.#overlapMs),
        forgetUntilMs: state.forgetUntilMs,
      };
    });
  }

  async #open(bytes: Uint8Array): Promise<HealthState | null> {
    if (bytes.byteLength <= IV_BYTES + 16 || bytes.byteLength > MAX_HEALTH_STATE_BYTES) return null;
    let plain: Uint8Array;
    try {
      plain = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: bytes.slice(0, IV_BYTES), additionalData: encoder.encode(HEALTH_STATE_AAD), tagLength: 128 },
          this.#key,
          bytes.slice(IV_BYTES),
        ),
      );
    } catch {
      return null;
    }
    try {
      const parsed = JSON.parse(decoder.decode(plain)) as Partial<SealedHealthState> | null;
      if (typeof parsed !== "object" || parsed === null || parsed.v !== HEALTH_STATE_VERSION) return null;
      const { watermarks, forgetUntilMs } = parsed;
      if (typeof watermarks !== "object" || watermarks === null || Array.isArray(watermarks)) return null;
      if (forgetUntilMs !== null && !(typeof forgetUntilMs === "number" && Number.isFinite(forgetUntilMs))) return null;
      return {
        watermarks: watermarks as Record<string, HealthWatermark>,
        forgetUntilMs: forgetUntilMs ?? Number.NEGATIVE_INFINITY,
      };
    } catch {
      return null;
    } finally {
      plain.fill(0);
    }
  }

  /** Seals and writes the state as it is at the time of the call. */
  save(state: HealthState): Promise<void> {
    const wipes = this.#wipes;
    const sealed: SealedHealthState = {
      v: HEALTH_STATE_VERSION,
      watermarks: structuredClone(state.watermarks),
      forgetUntilMs: Number.isFinite(state.forgetUntilMs) ? state.forgetUntilMs : null,
    };
    return this.#exclusive(async () => {
      if (wipes !== this.#wipes) return;
      const plain = encoder.encode(JSON.stringify(sealed));
      const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
      let ciphertext: Uint8Array;
      try {
        ciphertext = new Uint8Array(
          await crypto.subtle.encrypt(
            { name: "AES-GCM", iv, additionalData: encoder.encode(HEALTH_STATE_AAD), tagLength: 128 },
            this.#key,
            plain,
          ),
        );
      } finally {
        plain.fill(0);
      }
      if (wipes !== this.#wipes) return;
      const record = new Uint8Array(IV_BYTES + ciphertext.byteLength);
      record.set(iv, 0);
      record.set(ciphertext, IV_BYTES);
      try {
        await this.#files.set(HEALTH_STATE_NAME, record);
      } finally {
        record.fill(0);
      }
    });
  }

  /** Deletes the state; saves called before this never land. */
  wipe(): Promise<void> {
    this.#wipes += 1;
    return this.#exclusive(() => this.#files.delete(HEALTH_STATE_NAME));
  }
}
