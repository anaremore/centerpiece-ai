/**
 * Encrypted offline outbox: companion ingest batches and voice memos captured while the phone
 * cannot reach the daemon wait here, sealed with AES-GCM-256, until `drain` delivers them.
 *
 * - Every entry is encrypted with a non-extractable `CryptoKey` (the native shell derives it from
 *   the Keychain / Keystore), a fresh random 96-bit IV and AAD `mobile-outbox/v1:<id>:<kind>`, so
 *   an entry cannot be read, altered, or moved to another id or kind without failing to decrypt.
 *   Nothing in plaintext reaches `OutboxStorage`, and plaintext buffers are zeroed after use.
 * - Bounded: at most `MAX_OUTBOX_ITEMS` entries and `MAX_OUTBOX_BYTES` of ciphertext; the oldest
 *   are evicted first. Entries expire after `DEFAULT_TTL_MS`, checked against the creation time
 *   sealed inside the ciphertext as well as the one stored beside it.
 * - `drain` delivers oldest first. Transient failures (`relay_unreachable`, `connection_lost`,
 *   `408`/`425`/`429`/`5xx`) stop the drain and back off exponentially; other `4xx` answers drop
 *   the entry. Logs carry the entry id, kind and status only, never content.
 * - `wipeRecent` (for `POST /api/v1/privacy/forget-recent`) and `wipeAll` (for unpairing) delete
 *   entries at once and abort a delivery of a wiped entry that is in flight.
 */

import type { AudioSourceHeader, CompanionBatch } from "./wire.ts";
import { MAX_AUDIO_MEMO_BYTES, sha256Hex, validateCompanionBatch } from "./wire.ts";

export const MAX_OUTBOX_ITEMS = 100;
export const MAX_OUTBOX_BYTES = 16 * 1024 * 1024;
export const DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
/** First retry delay after a transient failure; doubles per consecutive failure. */
export const BACKOFF_BASE_MS = 5_000;
/** Longest retry delay. */
export const BACKOFF_MAX_MS = 15 * 60 * 1000;

const IV_BYTES = 12;
const AAD_PREFIX = "mobile-outbox/v1";
const FORMAT_VERSION = 1;
/** An entry stamped further ahead than this is treated as tampered with and dropped. */
const MAX_CREATED_AHEAD_MS = 24 * 60 * 60 * 1000;

export type OutboxKind = "companion_ingest" | "voice_memo";

/** Where a voice memo was captured. Kept with the memo; never sent as `X-Audio-Source`. */
export type VoiceMemoOrigin = "mobile_action_button" | "mobile_voice_note";

/** One sealed entry as it sits in storage. Only `ciphertext` holds content. */
export interface StoredOutboxEntry {
  /** 32 lowercase hex digits, random. */
  id: string;
  kind: OutboxKind;
  /** Enqueue order, for FIFO among entries created in the same millisecond. */
  seq: number;
  /** Epoch ms. Also sealed inside the ciphertext, which is what TTL checks trust. */
  createdAt: number;
  /** SHA-256 hex of the content's identity (external ids, or the audio), to skip repeats. */
  dedupKey: string;
  /** Delivery attempts that failed transiently. */
  attempts: number;
  iv: Uint8Array;
  ciphertext: Uint8Array;
}

/**
 * Where sealed entries persist: SQLite, files or IndexedDB on the phone, memory in tests.
 * Implementations should overwrite or securely delete what `delete` and `clear` remove.
 */
export interface OutboxStorage {
  list(): Promise<StoredOutboxEntry[]>;
  get(id: string): Promise<StoredOutboxEntry | undefined>;
  put(entry: StoredOutboxEntry): Promise<void>;
  delete(id: string): Promise<void>;
  clear(): Promise<void>;
}

function copyEntry(entry: StoredOutboxEntry): StoredOutboxEntry {
  return { ...entry, iv: entry.iv.slice(), ciphertext: entry.ciphertext.slice() };
}

/** Storage in memory. Copies on the way in and out, and zeroes ciphertext it lets go of. */
export class InMemoryOutboxStorage implements OutboxStorage {
  readonly #entries = new Map<string, StoredOutboxEntry>();

  async list(): Promise<StoredOutboxEntry[]> {
    return [...this.#entries.values()].map(copyEntry);
  }

  async get(id: string): Promise<StoredOutboxEntry | undefined> {
    const entry = this.#entries.get(id);
    return entry ? copyEntry(entry) : undefined;
  }

  async put(entry: StoredOutboxEntry): Promise<void> {
    const old = this.#entries.get(entry.id);
    if (old) old.ciphertext.fill(0);
    this.#entries.set(entry.id, copyEntry(entry));
  }

  async delete(id: string): Promise<void> {
    this.#entries.get(id)?.ciphertext.fill(0);
    this.#entries.delete(id);
  }

  async clear(): Promise<void> {
    for (const entry of this.#entries.values()) entry.ciphertext.fill(0);
    this.#entries.clear();
  }
}

/** A voice memo as queued: audio plus what the upload needs. */
export interface QueuedVoiceMemo {
  audio: Uint8Array;
  /** The normalized `Content-Type` to upload with. */
  contentType: string;
  /** The `X-Audio-Source` header value. */
  source: AudioSourceHeader;
  origin: VoiceMemoOrigin;
  capturedAt: number;
}

export type OutboxPayload =
  | { kind: "companion_ingest"; batch: CompanionBatch }
  | ({ kind: "voice_memo" } & QueuedVoiceMemo);

/** What `drain` hands the sender: one decrypted entry. Its audio is zeroed after the send. */
export interface OutboxDelivery {
  id: string;
  createdAt: number;
  payload: OutboxPayload;
  /** Aborted when the entry is wiped while it is being sent. */
  signal: AbortSignal;
}

export type TransportError = "relay_unreachable" | "connection_lost" | "timeout" | "aborted" | "http";

export type SendOutcome =
  | { ok: true }
  | { ok: false; error: TransportError; status?: number };

export type OutboxSender = (delivery: OutboxDelivery) => Promise<SendOutcome>;

/** Metadata-only events. Never content, never error messages from the daemon. */
export type OutboxLogEvent =
  | { type: "enqueued" | "evicted" | "expired" | "corrupt" | "sent" | "duplicate" | "wiped"; id: string; kind: OutboxKind }
  | { type: "rejected"; id: string; kind: OutboxKind; status: number }
  | { type: "transient"; id: string; kind: OutboxKind; error: TransportError; status?: number; retryAt: number };

export interface OutboxOptions {
  storage: OutboxStorage;
  /** AES-GCM, 256-bit, non-extractable, usable to encrypt and decrypt. */
  key: CryptoKey;
  ttlMs?: number;
  log?: (event: OutboxLogEvent) => void;
}

export interface EnqueueResult {
  id: string;
  /** `true` when an entry with the same content was already waiting; nothing new was queued. */
  duplicate: boolean;
  /** Ids evicted to stay within the caps. */
  evicted: string[];
  /**
   * `true` when a `wipeAll`, or a `wipeRecent` covering this entry, ran while it was being sealed:
   * the entry was dropped and never stored.
   */
  wiped?: true;
}

/** Wipes started since an enqueue began, so its entry can be dropped instead of resurrected. */
interface WipeMark {
  all: number;
  recent: number;
}

/** How many `wipeRecent` calls are remembered for enqueues still sealing. Older ones drop the entry. */
const MAX_REMEMBERED_FORGETS = 64;

export interface DrainResult {
  sent: number;
  rejected: number;
  duplicates: number;
  expired: number;
  corrupt: number;
  remaining: number;
  stopped: "empty" | "backoff" | "transient" | "busy";
  /** When the next drain may try again, after a transient failure. */
  retryAt?: number;
}

export class OutboxError extends Error {
  readonly code: "invalid_key" | "invalid_batch" | "invalid_memo" | "too_large";

  constructor(code: OutboxError["code"], message: string) {
    super(message);
    this.code = code;
  }
}

/** A fresh outbox key: AES-GCM-256, non-extractable. The native shell persists a wrapped one. */
export function generateOutboxKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

function assertOutboxKey(key: CryptoKey): void {
  const algorithm = key.algorithm as Partial<AesKeyAlgorithm>;
  const ok =
    key.type === "secret" &&
    algorithm.name === "AES-GCM" &&
    algorithm.length === 256 &&
    !key.extractable &&
    key.usages.includes("encrypt") &&
    key.usages.includes("decrypt");
  if (!ok) {
    throw new OutboxError("invalid_key", "the outbox key must be a non-extractable AES-GCM-256 key");
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function randomHex(bytes: number): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (b) => b.toString(16).padStart(2, "0")).join("");
}

function aad(id: string, kind: OutboxKind): Uint8Array<ArrayBuffer> {
  return encoder.encode(`${AAD_PREFIX}:${id}:${kind}`);
}

/** The sealed plaintext: `u32 header length | header JSON | audio`. */
interface SealedHeader {
  v: number;
  kind: OutboxKind;
  createdAt: number;
  batch?: CompanionBatch;
  memo?: Omit<QueuedVoiceMemo, "audio">;
}

function encodePlaintext(header: SealedHeader, audio?: Uint8Array): Uint8Array<ArrayBuffer> {
  const head = encoder.encode(JSON.stringify(header));
  const out = new Uint8Array(4 + head.byteLength + (audio?.byteLength ?? 0));
  new DataView(out.buffer).setUint32(0, head.byteLength);
  out.set(head, 4);
  if (audio) out.set(audio, 4 + head.byteLength);
  head.fill(0);
  return out;
}

function decodePlaintext(plain: Uint8Array): { header: SealedHeader; audio: Uint8Array } {
  if (plain.byteLength < 4) throw new Error("short");
  const length = new DataView(plain.buffer, plain.byteOffset, plain.byteLength).getUint32(0);
  if (4 + length > plain.byteLength) throw new Error("short");
  const header = JSON.parse(decoder.decode(plain.subarray(4, 4 + length))) as SealedHeader;
  return { header, audio: plain.slice(4 + length) };
}

function compareAge(a: StoredOutboxEntry, b: StoredOutboxEntry): number {
  return a.createdAt - b.createdAt || a.seq - b.seq;
}

function entryBytes(entry: StoredOutboxEntry): number {
  return entry.iv.byteLength + entry.ciphertext.byteLength;
}

/** Whether a failed delivery should be retried later rather than dropped. */
export function isTransient(outcome: Exclude<SendOutcome, { ok: true }>): boolean {
  if (outcome.error !== "http") return true;
  const status = outcome.status ?? 0;
  if (status >= 400 && status < 500) return status === 408 || status === 425 || status === 429;
  return true;
}

/** `POST /api/v1/privacy/forget-recent` windows (`core-api::forget::ForgetWindow`). */
export const FORGET_WINDOWS_MS = { "15m": 15 * 60 * 1000, "1h": 60 * 60 * 1000 } as const;
export type ForgetWindow = keyof typeof FORGET_WINDOWS_MS;

export class EncryptedOfflineOutbox {
  readonly #storage: OutboxStorage;
  readonly #key: CryptoKey;
  readonly #ttlMs: number;
  readonly #log: (event: OutboxLogEvent) => void;
  #lock: Promise<unknown> = Promise.resolve();
  #nextSeq = 0;
  #seqLoaded = false;
  #draining = false;
  #failures = 0;
  #retryAt = 0;
  /** Bumped synchronously by every `wipeAll`. */
  #wipeAllCount = 0;
  /** `wipeRecent` calls in order: `[since, now]` of each; `#forgetsBase` is the index of `#forgets[0]`. */
  #forgets: Array<{ since: number; now: number }> = [];
  #forgetsBase = 0;
  /** The entry being sent right now, so a wipe can abort it. */
  #inFlight: { id: string; createdAt: number; controller: AbortController } | null = null;

  constructor(options: OutboxOptions) {
    assertOutboxKey(options.key);
    this.#storage = options.storage;
    this.#key = options.key;
    this.#ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    if (!(this.#ttlMs > 0)) throw new RangeError("ttlMs must be positive");
    this.#log = options.log ?? (() => {});
  }

  /** When a drain may next try after transient failures (0 if not backing off). */
  get retryAt(): number {
    return this.#retryAt;
  }

  /** Runs `fn` after every earlier storage operation of this outbox has finished. */
  #exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.#lock.then(fn, fn);
    this.#lock = run.catch(() => undefined);
    return run;
  }

  async #ensureSeq(): Promise<void> {
    if (this.#seqLoaded) return;
    const entries = await this.#storage.list();
    this.#nextSeq = entries.reduce((max, e) => Math.max(max, e.seq + 1), 0);
    this.#seqLoaded = true;
  }

  #isExpired(createdAt: number, now: number): boolean {
    return !Number.isFinite(createdAt) || createdAt + this.#ttlMs <= now || createdAt > now + MAX_CREATED_AHEAD_MS;
  }

  /** Drops expired entries. Call once at app start; `drain` and `enqueue*` also do it. */
  load(now: number): Promise<number> {
    return this.#exclusive(() => this.#pruneLocked(now));
  }

  async #pruneLocked(now: number): Promise<number> {
    await this.#ensureSeq();
    let expired = 0;
    for (const entry of await this.#storage.list()) {
      if (this.#isExpired(entry.createdAt, now)) {
        await this.#storage.delete(entry.id);
        expired += 1;
        this.#log({ type: "expired", id: entry.id, kind: entry.kind });
      }
    }
    return expired;
  }

  /** Entries waiting, oldest first (metadata only). */
  async pending(): Promise<Array<Pick<StoredOutboxEntry, "id" | "kind" | "createdAt" | "attempts">>> {
    const entries = await this.#exclusive(() => this.#storage.list());
    return entries.sort(compareAge).map(({ id, kind, createdAt, attempts }) => ({ id, kind, createdAt, attempts }));
  }

  /** Queues a companion ingest batch. It must already pass the daemon's checks. */
  async enqueueIngestBatch(batch: CompanionBatch, now: number): Promise<EnqueueResult> {
    const mark = this.#wipeMark();
    const errors = validateCompanionBatch(batch, now);
    if (errors.length > 0) throw new OutboxError("invalid_batch", `the batch would be refused: ${errors[0]}`);
    const identity = batch.items.map((item) => `${item.kind}:${item.external_id}`).sort();
    const dedupKey = await sha256Hex("companion_ingest", ...identity);
    const plain = encodePlaintext({ v: FORMAT_VERSION, kind: "companion_ingest", createdAt: now, batch });
    return this.#seal("companion_ingest", plain, dedupKey, now, mark);
  }

  /**
   * Queues a voice memo. The caller's `audio` is left alone; the copy made for sealing is zeroed.
   */
  async enqueueVoiceMemo(memo: QueuedVoiceMemo, now: number): Promise<EnqueueResult> {
    const mark = this.#wipeMark();
    if (memo.audio.byteLength === 0 || memo.audio.byteLength > MAX_AUDIO_MEMO_BYTES) {
      throw new OutboxError("invalid_memo", "a voice memo is 1 byte to 2 MiB");
    }
    const audioCopy = memo.audio.slice();
    let digest: ArrayBuffer;
    try {
      digest = await crypto.subtle.digest("SHA-256", audioCopy);
    } finally {
      audioCopy.fill(0);
    }
    const dedupKey = await sha256Hex(
      "voice_memo",
      Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join(""),
    );
    const { audio, ...meta } = memo;
    const plain = encodePlaintext({ v: FORMAT_VERSION, kind: "voice_memo", createdAt: now, memo: meta }, audio);
    return this.#seal("voice_memo", plain, dedupKey, now, mark);
  }

  #wipeMark(): WipeMark {
    return { all: this.#wipeAllCount, recent: this.#forgetsBase + this.#forgets.length };
  }

  /** Whether a wipe since `mark` would have deleted an entry created at `createdAt`. */
  #wipedSince(mark: WipeMark, createdAt: number): boolean {
    if (this.#wipeAllCount !== mark.all) return true;
    // Forgotten forgets: assume the worst and drop.
    if (mark.recent < this.#forgetsBase) return true;
    for (let i = mark.recent - this.#forgetsBase; i < this.#forgets.length; i++) {
      const forget = this.#forgets[i]!;
      if (createdAt >= forget.since || createdAt > forget.now || !Number.isFinite(createdAt)) return true;
    }
    return false;
  }

  async #seal(
    kind: OutboxKind,
    plain: Uint8Array<ArrayBuffer>,
    dedupKey: string,
    now: number,
    mark: WipeMark,
  ): Promise<EnqueueResult> {
    const id = randomHex(16);
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    let ciphertext: Uint8Array;
    try {
      ciphertext = new Uint8Array(
        await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(id, kind), tagLength: 128 }, this.#key, plain),
      );
    } finally {
      plain.fill(0);
    }
    if (IV_BYTES + ciphertext.byteLength > MAX_OUTBOX_BYTES) {
      throw new OutboxError("too_large", "the entry is larger than the whole outbox");
    }
    return this.#exclusive(async () => {
      // A wipe that ran while this was sealed must not be undone by storing it now.
      if (this.#wipedSince(mark, now)) {
        ciphertext.fill(0);
        this.#log({ type: "wiped", id, kind });
        return { id, duplicate: false, evicted: [], wiped: true };
      }
      await this.#pruneLocked(now);
      const existing = (await this.#storage.list()).find((e) => e.dedupKey === dedupKey && e.kind === kind);
      if (existing) return { id: existing.id, duplicate: true, evicted: [] };
      const entry: StoredOutboxEntry = { id, kind, seq: this.#nextSeq++, createdAt: now, dedupKey, attempts: 0, iv, ciphertext };
      await this.#storage.put(entry);
      this.#log({ type: "enqueued", id, kind });
      const evicted = await this.#enforceCapsLocked();
      return { id, duplicate: false, evicted };
    });
  }

  async #enforceCapsLocked(): Promise<string[]> {
    const entries = (await this.#storage.list()).sort(compareAge);
    let bytes = entries.reduce((sum, e) => sum + entryBytes(e), 0);
    let count = entries.length;
    const evicted: string[] = [];
    for (const entry of entries) {
      if (count <= MAX_OUTBOX_ITEMS && bytes <= MAX_OUTBOX_BYTES) break;
      await this.#storage.delete(entry.id);
      this.#abortIfInFlight(entry.id);
      count -= 1;
      bytes -= entryBytes(entry);
      evicted.push(entry.id);
      this.#log({ type: "evicted", id: entry.id, kind: entry.kind });
    }
    return evicted;
  }

  async #open(entry: StoredOutboxEntry): Promise<{ header: SealedHeader; audio: Uint8Array } | null> {
    if (entry.iv.byteLength !== IV_BYTES || !/^[0-9a-f]{32}$/.test(entry.id)) return null;
    let plain: Uint8Array;
    try {
      plain = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: entry.iv.slice(), additionalData: aad(entry.id, entry.kind), tagLength: 128 },
          this.#key,
          entry.ciphertext.slice(),
        ),
      );
    } catch {
      return null;
    }
    try {
      const opened = decodePlaintext(plain);
      if (opened.header.v !== FORMAT_VERSION || opened.header.kind !== entry.kind) return null;
      return opened;
    } catch {
      return null;
    } finally {
      plain.fill(0);
    }
  }

  #abortIfInFlight(id: string): void {
    if (this.#inFlight?.id === id) this.#inFlight.controller.abort();
  }

  /**
   * Delivers waiting entries oldest first through `send`. Stops at the first transient failure
   * and backs off; does nothing while backing off or while another drain runs.
   */
  async drain(send: OutboxSender, now: number): Promise<DrainResult> {
    const result: DrainResult = { sent: 0, rejected: 0, duplicates: 0, expired: 0, corrupt: 0, remaining: 0, stopped: "empty" };
    if (this.#draining) return { ...result, stopped: "busy", remaining: (await this.pending()).length };
    if (now < this.#retryAt) {
      return { ...result, stopped: "backoff", retryAt: this.#retryAt, remaining: (await this.pending()).length };
    }
    this.#draining = true;
    const delivered = new Set<string>();
    const tried = new Set<string>();
    try {
      result.expired += await this.#exclusive(() => this.#pruneLocked(now));
      for (;;) {
        const entry = await this.#exclusive(async () =>
          (await this.#storage.list()).filter((e) => !tried.has(e.id)).sort(compareAge)[0],
        );
        if (!entry) break;
        tried.add(entry.id);
        const opened = await this.#open(entry);
        if (!opened) {
          await this.#exclusive(() => this.#storage.delete(entry.id));
          result.corrupt += 1;
          this.#log({ type: "corrupt", id: entry.id, kind: entry.kind });
          continue;
        }
        const { header, audio } = opened;
        // The sealed creation time is the one that counts; the stored one may have been edited.
        if (this.#isExpired(header.createdAt, now)) {
          audio.fill(0);
          await this.#exclusive(() => this.#storage.delete(entry.id));
          result.expired += 1;
          this.#log({ type: "expired", id: entry.id, kind: entry.kind });
          continue;
        }
        if (delivered.has(entry.dedupKey)) {
          audio.fill(0);
          await this.#exclusive(() => this.#storage.delete(entry.id));
          result.duplicates += 1;
          this.#log({ type: "duplicate", id: entry.id, kind: entry.kind });
          continue;
        }
        const payload: OutboxPayload =
          entry.kind === "companion_ingest"
            ? { kind: "companion_ingest", batch: header.batch as CompanionBatch }
            : { kind: "voice_memo", ...(header.memo as Omit<QueuedVoiceMemo, "audio">), audio };
        const controller = new AbortController();
        // Claim the entry under the lock: a wipe that ran since it was read leaves nothing to send,
        // and a wipe that runs from here on sees it in flight and aborts it.
        const stillQueued = await this.#exclusive(async () => {
          if (!(await this.#storage.get(entry.id))) return false;
          this.#inFlight = { id: entry.id, createdAt: header.createdAt, controller };
          return true;
        });
        if (!stillQueued) {
          audio.fill(0);
          continue;
        }
        let outcome: SendOutcome;
        try {
          outcome = await send({ id: entry.id, createdAt: header.createdAt, payload, signal: controller.signal });
        } catch {
          outcome = { ok: false, error: controller.signal.aborted ? "aborted" : "connection_lost" };
        } finally {
          this.#inFlight = null;
          audio.fill(0);
        }
        if (outcome.ok) {
          await this.#exclusive(() => this.#storage.delete(entry.id));
          delivered.add(entry.dedupKey);
          result.sent += 1;
          this.#failures = 0;
          this.#retryAt = 0;
          this.#log({ type: "sent", id: entry.id, kind: entry.kind });
          continue;
        }
        if (controller.signal.aborted) continue; // wiped mid-send: already gone
        if (!isTransient(outcome)) {
          await this.#exclusive(() => this.#storage.delete(entry.id));
          // The daemon answered, so the link is up: no reason to keep backing off.
          this.#failures = 0;
          this.#retryAt = 0;
          result.rejected += 1;
          this.#log({ type: "rejected", id: entry.id, kind: entry.kind, status: outcome.status ?? 0 });
          continue;
        }
        this.#failures += 1;
        const delay = Math.min(BACKOFF_BASE_MS * 2 ** Math.min(this.#failures - 1, 30), BACKOFF_MAX_MS);
        this.#retryAt = now + delay;
        await this.#exclusive(async () => {
          // Never bring back an entry a wipe removed while it was being sent.
          const current = await this.#storage.get(entry.id);
          if (current) await this.#storage.put({ ...current, attempts: current.attempts + 1 });
        });
        const event: OutboxLogEvent = { type: "transient", id: entry.id, kind: entry.kind, error: outcome.error, retryAt: this.#retryAt };
        if (outcome.status !== undefined) event.status = outcome.status;
        this.#log(event);
        result.stopped = "transient";
        result.retryAt = this.#retryAt;
        break;
      }
    } finally {
      this.#draining = false;
    }
    result.remaining = (await this.pending()).length;
    return result;
  }

  /**
   * Deletes every entry created in the last `windowMs` (and any stamped in the future), and
   * aborts the delivery in flight if it is one of them. Returns how many were deleted.
   */
  wipeRecent(windowMs: number, now: number): Promise<number> {
    if (!(windowMs >= 0)) throw new RangeError("windowMs must be a non-negative number");
    const since = now - windowMs;
    this.#forgets.push({ since, now });
    if (this.#forgets.length > MAX_REMEMBERED_FORGETS) {
      this.#forgets.shift();
      this.#forgetsBase += 1;
    }
    const inFlight = this.#inFlight;
    if (inFlight && (inFlight.createdAt >= since || inFlight.createdAt > now)) inFlight.controller.abort();
    return this.#exclusive(async () => {
      let wiped = 0;
      for (const entry of await this.#storage.list()) {
        if (entry.createdAt >= since || entry.createdAt > now || !Number.isFinite(entry.createdAt)) {
          await this.#storage.delete(entry.id);
          this.#abortIfInFlight(entry.id);
          wiped += 1;
          this.#log({ type: "wiped", id: entry.id, kind: entry.kind });
        }
      }
      return wiped;
    });
  }

  /** `wipeRecent` for a `forget-recent` window (`"15m"` or `"1h"`). */
  wipeForgetWindow(window: ForgetWindow, now: number): Promise<number> {
    return this.wipeRecent(FORGET_WINDOWS_MS[window], now);
  }

  /** Deletes everything (unpairing, panic forget) and aborts any delivery in flight. */
  wipeAll(): Promise<void> {
    this.#wipeAllCount += 1;
    this.#inFlight?.controller.abort();
    return this.#exclusive(async () => {
      this.#inFlight?.controller.abort();
      await this.#storage.clear();
      this.#failures = 0;
      this.#retryAt = 0;
    });
  }
}
