/**
 * The phone companion's entry point: `startMobileCompanion` wires the native plugins, the
 * encrypted offline outbox and the ingest bridges together, then starts the web app.
 *
 * Order matters and is fixed here:
 * 1. `installMobileRuntime` registers the Keychain/Keystore `DeviceKeyStore` (`setDeviceKeyStore`)
 *    **before** the web app is imported, so `remoteSession.keyStore()` can never pick anything else.
 * 2. The `EncryptedOfflineOutbox` is created and subscribed to privacy events: forget-recent wipes
 *    `windowMs` of queued entries (`wipeRecent`), unpairing wipes everything (`wipeAll`) and clears
 *    the device key.
 *    With `persistentStorage`, the outbox key comes from the Keychain/Keystore (`outboxKey.ts`),
 *    queued entries live in that storage (sealed), and the health watermarks and forget cutoff are
 *    sealed beside them, so all of it survives an app restart. Unpairing deletes the records and the
 *    outbox key (cryptographic erasure of anything a failed delete leaves behind).
 * 3. The web app starts.
 *
 * Two lanes stay apart: **background sync** (`syncInBackground`: health, shares, notifications →
 * outbox → `drain`) never asks the `BiometricGate` anything and never prompts; the gate guards only
 * what is shown and approved in the foreground.
 *
 * Nothing here logs content. Errors are fixed codes.
 */

import type { LanTransport } from "../../web/src/relay/dualPathConnector.ts";
import type { DeviceKeyStore } from "../../web/src/relay/keyStore.ts";
import {
  type AndroidNotification,
  type CompanionItem,
  EncryptedOfflineOutbox,
  type HealthConnectRecord,
  HealthDeltaTracker,
  type HealthKitSample,
  InMemoryOutboxStorage,
  type OutboxSender,
  type OutboxStorage,
  type SharedContent,
  type AudioUploader,
  VoiceMemoBridge,
  type DrainResult,
  EncryptedHealthStateStore,
  generateOutboxKey,
  type KeyValueFileStorage,
  mapNotification,
  PersistentOutboxStorage,
  mapShare,
  splitIntoBatches,
  type HealthConnectNutritionRecord,
  type LocalDays,
  NUTRITION_CATCH_UP_DAYS,
  NUTRITION_DAY_SOURCE_PREFIX,
  NUTRITION_RECORD_TYPE,
  nutritionReadStart,
  planNutritionDays,
} from "../../../packages/mobile-bridge/src/index.ts";
import type { AppLifecycle } from "./biometricGate.ts";
import { deleteOutboxKey, loadOrCreateOutboxKey } from "./outboxKey.ts";
import { capacitorLanTransport } from "./lanTransport.ts";
import { pairingQrScanner } from "./qrScanner.ts";
import { type CapacitorBridge, type MobileRuntime, installMobileRuntime } from "./runtime.ts";

/** Names the ingest shims register under. Generic: no brand in plugin names. */
export const BRIDGE_PLUGIN_NAMES = {
  healthKit: "HealthKitBridge",
  healthConnect: "HealthConnect",
  share: "ShareBridge",
  notifications: "NotificationIngest",
} as const;

export const HEALTHKIT_TYPES: readonly HealthKitSample["type"][] = ["steps", "sleep", "resting_heart_rate", "workout"];
export const HEALTH_CONNECT_TYPES: readonly HealthConnectRecord["recordType"][] = [
  "StepsRecord",
  "SleepSessionRecord",
  "RestingHeartRateRecord",
  "ExerciseSessionRecord",
  "WeightRecord",
];

/** Every Health Connect type the Android shim reads (and asks read permission for). */
export type HealthConnectRecordType = HealthConnectRecord["recordType"] | typeof NUTRITION_RECORD_TYPE;
export const HEALTH_CONNECT_READ_TYPES: readonly HealthConnectRecordType[] = [...HEALTH_CONNECT_TYPES, NUTRITION_RECORD_TYPE];

/** The first Health Connect sync reads this far back; later ones continue from the watermarks. */
export const HEALTH_CONNECT_CATCH_UP_MS = NUTRITION_CATCH_UP_DAYS * 24 * 60 * 60 * 1000;
/**
 * Most records one `readDelta` returns per type. The watermark moves to the last one read, so a
 * long catch-up continues on the next sync instead of overflowing the outbox (100 entries).
 */
export const HEALTH_CONNECT_READ_LIMIT = 250;
/** Diary apps write a few records per meal; a day is summed whole, so this is generous. */
export const HEALTH_CONNECT_NUTRITION_READ_LIMIT = 2000;

/** A staged record's time, as the delta tracker reads it: `time` for point records, else `endTime`. */
function stagedTime(record: HealthConnectRecord): number {
  const r = record as { time?: unknown; endTime?: unknown };
  const at = record.recordType === "RestingHeartRateRecord" || record.recordType === "WeightRecord" ? r.time : r.endTime;
  return typeof at === "number" ? at : Number.NaN;
}

/** iOS `HealthKitBridgePlugin.swift`. Read-only. */
export interface NativeHealthKitPlugin {
  isAvailable(): Promise<{ available: boolean }>;
  /** Samples of one type whose end is at or after `since` (epoch ms), shaped as `HealthKitSample`. */
  querySamples(options: { type: HealthKitSample["type"]; since: number }): Promise<{ samples: HealthKitSample[] }>;
}

/** Android `HealthConnectPlugin.kt`. Read-only: it never writes to Health Connect. */
export interface NativeHealthConnectPlugin {
  /** `needsUpdate`: Health Connect is installed but must be updated first (Android 13 and older). */
  isAvailable(): Promise<{ available: boolean; needsUpdate?: boolean }>;
  /** The record types whose read permission is granted. */
  checkPermissions(): Promise<{ granted: string[] }>;
  /** Shows Health Connect's own permission sheet for every type this app reads. */
  requestPermissions(): Promise<{ granted: string[] }>;
  /**
   * Records of the granted `recordTypes` whose time is at or after `sinceIso`, oldest first, at most
   * `limit` (`hasMore` when more were there). Types not granted are skipped, not an error.
   */
  readDelta(options: {
    sinceIso: string;
    recordTypes: HealthConnectRecordType[];
    limit: number;
  }): Promise<{ records: unknown[]; hasMore: boolean }>;
  // Issue #89, optional (older shims lack them; then there is no background toggle):
  /** `supported`: Health Connect offers background reads here; `permitted`: the user allowed them; `enabled`: work scheduled. */
  backgroundSyncStatus?(): Promise<Partial<HealthConnectBackgroundStatus>>;
  /** Asks for `READ_HEALTH_DATA_IN_BACKGROUND` if needed, then schedules the 4-hourly worker only if granted. */
  enableBackgroundSync?(): Promise<Partial<HealthConnectBackgroundStatus>>;
  /** Cancels the worker and deletes what it staged. */
  disableBackgroundSync?(): Promise<void>;
  /** Returns and deletes the records the worker staged (per-record types, same shapes as `readDelta`). */
  consumeBackgroundRecords?(): Promise<{ records: unknown[] }>;
  /** Deletes the staged records without returning them. */
  clearBackgroundRecords?(): Promise<void>;
}

/** The Issue #89 methods; a shim has background sync only when it has every one of them. */
export const HEALTH_CONNECT_BACKGROUND_METHODS = [
  "backgroundSyncStatus",
  "enableBackgroundSync",
  "disableBackgroundSync",
  "consumeBackgroundRecords",
  "clearBackgroundRecords",
] as const;

/** Most staged records one sync takes in (the native buffer holds at most 2000). */
export const HEALTH_CONNECT_STAGED_LIMIT = 2000;

export interface HealthConnectBackgroundStatus {
  /** Health Connect on this phone offers reading in the background. */
  supported: boolean;
  /** `READ_HEALTH_DATA_IN_BACKGROUND` is granted. */
  permitted: boolean;
  /** The periodic check is scheduled. */
  enabled: boolean;
}

/** What Settings shows for Health Connect (Android only). */
export interface HealthConnectStatus {
  available: boolean;
  needsUpdate: boolean;
  /** Read permissions granted, as record types. */
  granted: HealthConnectRecordType[];
  /** All types granted: nothing more to ask for. */
  connected: boolean;
  /** The last sync that read Health Connect, epoch ms (this run only). */
  lastSyncAt: number | null;
  /** Issue #89: `null` when the shim has no background sync (older build). */
  background: HealthConnectBackgroundStatus | null;
}

/** Health Connect controls for the Settings screen. Foreground only; sync stays in the background lane. */
export interface HealthConnectControl {
  status(): Promise<HealthConnectStatus>;
  /** Opens the permission sheet, then reports the new status. */
  connect(): Promise<HealthConnectStatus>;
  /**
   * Issue #89: turns the 4-hourly background check on (asking Health Connect for background reads
   * if needed) or off (cancelled, staged records deleted). Without shim support: just the status.
   */
  setBackgroundSync(enabled: boolean): Promise<HealthConnectStatus>;
}

/** iOS `ShareExtensionBridge.swift` (App Group handoff) / Android `ShareIntentHandler.kt`. */
export interface NativeSharePlugin {
  /** Returns and deletes the shares waiting since the last call. */
  consumePending(): Promise<{ shares: SharedContent[] }>;
  /** Deletes waiting shares without returning them (forget-recent, unpair). */
  clearPending(): Promise<void>;
}

/** Android `NotificationIngestService.kt`. Buffers in memory only, for allowlisted packages only. */
export interface NativeNotificationPlugin {
  /** The packages the service may forward. The service starts with an empty set (forward nothing). */
  setAllowedPackages(options: { packages: string[] }): Promise<void>;
  /** Returns and deletes the buffered notifications. */
  drain(): Promise<{ notifications: AndroidNotification[] }>;
  /** Deletes the buffer without returning it. */
  clear(): Promise<void>;
}

/** Privacy events from the web app. */
export type PrivacyEvent =
  /** `POST /api/v1/privacy/forget-recent` (panic forget): `windowMs` is 15 min or 1 h. */
  | { type: "forget_recent"; windowMs: number }
  /** The device was unpaired or revoked. */
  | { type: "unpair" };

export interface PrivacyEvents {
  subscribe(listener: (event: PrivacyEvent) => void): () => void;
}

export interface MobileCompanionOptions {
  bridge: CapacitorBridge;
  lifecycle: AppLifecycle;
  /** `setDeviceKeyStore` from `apps/web/src/relay/runtime.ts`. */
  register: (store: DeviceKeyStore) => void;
  /**
   * `setPairingQrScanner` from `apps/web/src/relay/runtime.ts`. Called before `startWebApp`, and
   * only when the native QR scanner plugin is present, so the Pair view can offer "Scan QR code".
   */
  registerQrScanner?: (scan: () => Promise<string | null>) => void;
  /**
   * `setLanTransport` from `apps/web/src/relay/runtime.ts` (Issue #86). Called before `startWebApp`,
   * and only when the native LAN plugin is present; without it the phone always uses the relay.
   */
  registerLanTransport?: (transport: LanTransport) => void;
  /** From `brand.generated.json`; never hardcoded. */
  brand: { display_name: string; bundle_id: string };
  privacyEvents: PrivacyEvents;
  /** Imports and starts the web app. Called once the key store is registered. */
  startWebApp: () => void | Promise<void>;
  /**
   * Durable storage on the phone (files, IndexedDB, SQLite). When given, the outbox and the health
   * sync state persist in it, sealed under the Keychain/Keystore outbox key (`loadOrCreateOutboxKey`).
   * Without it, everything is in memory and lost when the process dies (unit tests, no native shell).
   * Nothing unencrypted is written either way.
   */
  persistentStorage?: KeyValueFileStorage;
  /** Where sealed outbox entries live without `persistentStorage`. Default: memory. */
  outboxStorage?: OutboxStorage;
  /**
   * A non-extractable AES-GCM-256 key. Default: with `persistentStorage`, the Keychain/Keystore
   * outbox key; without it, a fresh key per process (`generateOutboxKey`).
   */
  outboxKey?: () => Promise<CryptoKey>;
  /** Packages whose notifications may be ingested. Default: none. */
  notificationAllowlist?: readonly string[];
  /** For voice memos: uploads now if online, else they are sealed into the outbox. */
  voice?: { upload: AudioUploader; isOnline: () => boolean };
  now?: () => number;
  /** Local calendar days for nutrition totals. Default: the phone's time zone. */
  localDays?: LocalDays;
}

export type SyncStepError = "unavailable" | "outbox_unavailable";

export interface BackgroundSyncResult {
  queued: number;
  /** `null` if the outbox could not be created. */
  drain: DrainResult | null;
  errors: Partial<Record<"health" | "share" | "notifications" | "drain", SyncStepError>>;
  /** A forget-recent or unpair ran during this sync: it stopped, and nothing was drained. */
  interrupted?: true;
}

export interface MobileCompanion {
  readonly runtime: MobileRuntime;
  /** `null` if the outbox key could not be obtained; ingest then queues nothing. */
  readonly outbox: EncryptedOfflineOutbox | null;
  readonly voiceMemos: VoiceMemoBridge | null;
  /** Present on Android when the Health Connect shim is installed. */
  readonly healthConnect: HealthConnectControl | null;
  /** Ingests what the native side has waiting, then drains the outbox. Never touches the gate. */
  syncInBackground(send: OutboxSender): Promise<BackgroundSyncResult>;
  setNotificationAllowlist(packages: readonly string[]): Promise<void>;
  /** Also run on a `forget_recent` event. */
  forgetRecent(windowMs: number): Promise<void>;
  /** Also run on an `unpair` event. */
  unpair(): Promise<void>;
  /** Resolves once every wipe started by a privacy event has finished (successfully or not). */
  wipesSettled(): Promise<void>;
  dispose(): void;
}

function plugin<T>(bridge: CapacitorBridge, name: string, methods: readonly string[]): T | null {
  const plugins: unknown = bridge.Plugins;
  if (typeof plugins !== "object" || plugins === null) return null;
  const candidate = (plugins as Record<string, unknown>)[name];
  if (typeof candidate !== "object" || candidate === null) return null;
  const methodsOf = candidate as Record<string, unknown>;
  return methods.every((method) => typeof methodsOf[method] === "function") ? (candidate as T) : null;
}

/** Package names as Android allows them; anything else is refused. */
const PACKAGE_NAME = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;
const MAX_ALLOWLIST = 200;

function checkAllowlist(packages: readonly string[]): string[] {
  if (!Array.isArray(packages) || packages.length > MAX_ALLOWLIST) throw new RangeError("notification allowlist");
  const out = new Set<string>();
  for (const name of packages) {
    if (typeof name !== "string" || name.length > 255 || !PACKAGE_NAME.test(name)) {
      throw new RangeError("notification allowlist");
    }
    out.add(name);
  }
  return [...out];
}

async function settle(steps: ReadonlyArray<() => Promise<unknown>>): Promise<boolean> {
  let ok = true;
  for (const step of steps) {
    try {
      await step();
    } catch {
      ok = false;
    }
  }
  return ok;
}

export class CompanionError extends Error {
  readonly code: "wipe_failed";

  constructor(code: "wipe_failed") {
    super("Not everything on this phone could be wiped.");
    this.name = "CompanionError";
    this.code = code;
  }
}

/**
 * Starts the companion. Outside a native shell it only starts the web app (no outbox, no bridges).
 */
export async function startMobileCompanion(options: MobileCompanionOptions): Promise<MobileCompanion> {
  const now = options.now ?? (() => Date.now());
  // 1. Key store first: synchronous, before anything of the web app runs.
  const runtime = installMobileRuntime({
    bridge: options.bridge,
    lifecycle: options.lifecycle,
    register: options.register,
    unlockReason: options.brand.display_name,
  });
  const native = runtime.gate !== null;
  if (runtime.qrScanner && options.registerQrScanner) options.registerQrScanner(pairingQrScanner(runtime.qrScanner));
  if (runtime.lanTransport && options.registerLanTransport) {
    options.registerLanTransport(capacitorLanTransport(runtime.lanTransport));
  }

  // 2. Outbox. Without a usable key nothing is queued, but the app still opens.
  const files = options.persistentStorage ?? null;
  let outbox: EncryptedOfflineOutbox | null = null;
  let healthState: EncryptedHealthStateStore | null = null;
  let tracker = new HealthDeltaTracker();
  /**
   * The latest forget-recent time: health records dated at or before it are never sent again, so a
   * delta re-read (overlap window, late samples) cannot bring back what the daemon just deleted.
   */
  let forgetUntilMs = Number.NEGATIVE_INFINITY;
  if (native) {
    try {
      let key: CryptoKey;
      let created = false;
      if (options.outboxKey) key = await options.outboxKey();
      else if (files) ({ key, created } = await loadOrCreateOutboxKey(runtime.secureStorage));
      else key = await generateOutboxKey();
      // A new key cannot open anything already on disk: it is from a deleted key, so it goes.
      if (files && created) await files.clear();
      const storage = files ? new PersistentOutboxStorage(files) : (options.outboxStorage ?? new InMemoryOutboxStorage());
      outbox = new EncryptedOfflineOutbox({ storage, key });
      await outbox.load(now());
      if (files) {
        healthState = new EncryptedHealthStateStore({ storage: files, key });
        // An existing key with no state beside it means the state was removed: fail closed.
        const loaded = await healthState.load({ now: now(), expectExisting: !created });
        tracker = loaded.tracker;
        forgetUntilMs = loaded.forgetUntilMs;
        // Written at once, so from here on a missing state is always noticed.
        if (loaded.status !== "loaded") await healthState.save({ watermarks: tracker.toJSON(), forgetUntilMs });
      }
    } catch {
      outbox = null;
      healthState = null;
      tracker = new HealthDeltaTracker();
      forgetUntilMs = Number.NEGATIVE_INFINITY;
    }
  }

  /** Seals the current watermarks and cutoff to disk (no-op in memory mode). */
  async function persistHealthState(): Promise<void> {
    if (healthState) await healthState.save({ watermarks: tracker.toJSON(), forgetUntilMs });
  }

  const bridge = options.bridge;
  const healthKit = native
    ? plugin<NativeHealthKitPlugin>(bridge, BRIDGE_PLUGIN_NAMES.healthKit, ["isAvailable", "querySamples"])
    : null;
  const healthConnect = native
    ? plugin<NativeHealthConnectPlugin>(bridge, BRIDGE_PLUGIN_NAMES.healthConnect, [
        "isAvailable",
        "checkPermissions",
        "requestPermissions",
        "readDelta",
      ])
    : null;
  const healthConnectBackground =
    healthConnect && HEALTH_CONNECT_BACKGROUND_METHODS.every((m) => typeof healthConnect[m] === "function")
      ? (healthConnect as Required<NativeHealthConnectPlugin>)
      : null;
  let healthConnectSyncedAt: number | null = null;
  const share = native ? plugin<NativeSharePlugin>(bridge, BRIDGE_PLUGIN_NAMES.share, ["consumePending", "clearPending"]) : null;
  const notifications = native
    ? plugin<NativeNotificationPlugin>(bridge, BRIDGE_PLUGIN_NAMES.notifications, ["setAllowedPackages", "drain", "clear"])
    : null;

  let allowlist = new Set<string>(checkAllowlist(options.notificationAllowlist ?? []));
  let syncing: Promise<BackgroundSyncResult> | null = null;
  /** Bumped by every wipe, so ingest that began before it queues nothing. */
  let epoch = 0;
  let disposed = false;

  const voiceMemos = outbox && options.voice ? new VoiceMemoBridge({ outbox, ...options.voice }) : null;

  async function enqueue(items: CompanionItem[], startEpoch: number): Promise<number> {
    if (!outbox || items.length === 0 || startEpoch !== epoch) return 0;
    const { batches } = splitIntoBatches(items);
    let queued = 0;
    for (const batch of batches) {
      if (startEpoch !== epoch) break;
      const result = await outbox.enqueueIngestBatch(batch, now());
      if (!result.duplicate && !result.wiped) queued += batch.items.length;
    }
    return queued;
  }

  /** Health items dated after the last forget-recent only. */
  function notForgotten(items: CompanionItem[]): CompanionItem[] {
    return items.filter((item) => {
      if (item.kind !== "health_metric") return true;
      const at = Date.parse(item.recorded_at);
      return Number.isFinite(at) && at > forgetUntilMs;
    });
  }

  async function syncHealth(startEpoch: number): Promise<number> {
    if (healthKit && (await healthKit.isAvailable())?.available === true) {
      const samples: HealthKitSample[] = [];
      for (const type of HEALTHKIT_TYPES) {
        const got = (await healthKit.querySamples({ type, since: tracker.since(`healthkit:${type}`) }))?.samples;
        if (!Array.isArray(got)) throw new Error("unavailable");
        // Only the type asked for: a shim that answers with something else does not move other watermarks.
        for (const sample of got) if (sample?.type === type) samples.push(sample);
      }
      const plan = await tracker.planHealthKit(samples, now());
      const queued = await enqueue(notForgotten(plan.batches.flatMap((b) => b.items)), startEpoch);
      if (startEpoch === epoch) {
        tracker.commit(plan);
        await persistHealthState();
      }
      return queued;
    }
    if (healthConnect && (await healthConnect.isAvailable())?.available === true) {
      return syncHealthConnect(healthConnect, startEpoch);
    }
    return 0;
  }

  /** One `readDelta` of one type; anything not of that type is ignored (it moves no watermark). */
  async function readType(
    hc: NativeHealthConnectPlugin,
    recordType: HealthConnectRecordType,
    sinceMs: number,
    limit: number,
  ): Promise<{ records: unknown[]; hasMore: boolean }> {
    const got = await hc.readDelta({ sinceIso: new Date(sinceMs).toISOString(), recordTypes: [recordType], limit });
    if (!got || !Array.isArray(got.records)) throw new Error("unavailable");
    const records = got.records.filter(
      (r) => typeof r === "object" && r !== null && (r as { recordType?: unknown }).recordType === recordType,
    );
    return { records, hasMore: got.hasMore === true };
  }

  /**
   * Issue #89: what the background worker staged, by type. Taken (and so deleted natively) once per
   * sync, after every foreground read succeeded; anything not of a per-record type is ignored. A
   * failing take only loses the gap fill: the foreground reads are used exactly as without
   * background sync.
   */
  async function takeStaged(): Promise<Map<string, HealthConnectRecord[]>> {
    const byType = new Map<string, HealthConnectRecord[]>();
    if (!healthConnectBackground) return byType;
    let got: { records: unknown[] } | undefined;
    try {
      got = await healthConnectBackground.consumeBackgroundRecords();
    } catch {
      return byType;
    }
    if (!got || !Array.isArray(got.records)) return byType;
    for (const record of got.records.slice(0, HEALTH_CONNECT_STAGED_LIMIT)) {
      if (typeof record !== "object" || record === null) continue;
      const type = (record as { recordType?: unknown }).recordType;
      if (typeof type !== "string" || !(HEALTH_CONNECT_TYPES as readonly string[]).includes(type)) continue;
      const list = byType.get(type) ?? [];
      list.push(record as HealthConnectRecord);
      byType.set(type, list);
    }
    return byType;
  }

  async function syncHealthConnect(hc: NativeHealthConnectPlugin, startEpoch: number): Promise<number> {
    // Nothing shared (not connected yet, or every type revoked): no reads, no "last synced", and
    // anything the worker staged stays for when sharing is back.
    if (grantedTypes((await hc.checkPermissions())?.granted).length === 0) return 0;
    const at = now();
    // Per-record types: from each watermark (minus the overlap), never more than the catch-up window back.
    const reads: Array<{ recordType: HealthConnectRecordType; since: number; read: HealthConnectRecord[] }> = [];
    for (const recordType of HEALTH_CONNECT_TYPES) {
      const since = Math.max(tracker.since(`health_connect:${recordType}`), at - HEALTH_CONNECT_CATCH_UP_MS);
      const got = await readType(hc, recordType, since, HEALTH_CONNECT_READ_LIMIT);
      reads.push({ recordType, since, read: got.records as HealthConnectRecord[] });
    }
    // Nutrition: whole local days, re-summed, sent only when a day's figure changed. Read before
    // `takeStaged()` so a transient nutrition IPC error never loses staged gap records.
    const readStartMs = nutritionReadStart(tracker, at, options.localDays);
    const meals = await readType(hc, NUTRITION_RECORD_TYPE, readStartMs, HEALTH_CONNECT_NUTRITION_READ_LIMIT);
    // Taken (deleted natively) only once all 6 foreground reads above succeeded: a read error must
    // not cost the staged gap records.
    const staged = await takeStaged();
    const records: HealthConnectRecord[] = [];
    for (const { recordType, since, read } of reads) {
      records.push(...read, ...stagedGap(staged.get(recordType) ?? [], since, read));
    }
    const plan = await tracker.planHealthConnect(records, at);
    const nutrition = await planNutritionDays(meals.records as HealthConnectNutritionRecord[], {
      tracker,
      now: at,
      readStartMs,
      truncated: meals.hasMore,
      forgetUntilMs,
      days: options.localDays,
    });
    const items = [...plan.batches.flatMap((b) => b.items), ...nutrition.items];
    const queued = await enqueue(notForgotten(items), startEpoch);
    if (startEpoch === epoch) {
      tracker.commit(plan);
      tracker.commit(nutrition);
      // Day figures older than the re-read window are never compared again.
      tracker.prune(NUTRITION_DAY_SOURCE_PREFIX, at - HEALTH_CONNECT_CATCH_UP_MS - 2 * 24 * 60 * 60 * 1000);
      await persistHealthState();
      healthConnectSyncedAt = at;
    }
    return queued;
  }

  /**
   * Staged records the read above could not reach: dated before its start (`since`), i.e. older than
   * the catch-up window after a long absence. Anything at or after `since` is read fresh instead, so
   * a staged copy can never move a watermark past records a capped read has not returned yet. The
   * tracker still drops what is before the watermark (already sent), and ids already read are skipped.
   */
  function stagedGap(staged: HealthConnectRecord[], since: number, read: HealthConnectRecord[]): HealthConnectRecord[] {
    const seen = new Set(read.map((r) => r.metadata?.id));
    const out: HealthConnectRecord[] = [];
    for (const record of staged) {
      const at = stagedTime(record);
      const id = record.metadata?.id;
      if (!(Number.isFinite(at) && at < since) || typeof id !== "string" || seen.has(id)) continue;
      seen.add(id);
      out.push(record);
    }
    return out;
  }

  function grantedTypes(granted: unknown): HealthConnectRecordType[] {
    const list = Array.isArray(granted) ? granted : [];
    return HEALTH_CONNECT_READ_TYPES.filter((type) => list.includes(type));
  }

  async function healthConnectStatus(hc: NativeHealthConnectPlugin, granted?: unknown): Promise<HealthConnectStatus> {
    const availability = await hc.isAvailable();
    const available = availability?.available === true;
    const types = available ? grantedTypes(granted ?? (await hc.checkPermissions())?.granted) : [];
    return {
      available,
      needsUpdate: availability?.needsUpdate === true,
      granted: types,
      connected: available && types.length === HEALTH_CONNECT_READ_TYPES.length,
      lastSyncAt: healthConnectSyncedAt,
      background: available ? await backgroundStatus() : null,
    };
  }

  /** `null` without shim support; a failing status call reads as "not supported" (no toggle). */
  async function backgroundStatus(
    answer?: Partial<HealthConnectBackgroundStatus> | null,
  ): Promise<HealthConnectBackgroundStatus | null> {
    if (!healthConnectBackground) return null;
    let got = answer;
    if (got === undefined) {
      try {
        got = await healthConnectBackground.backgroundSyncStatus();
      } catch {
        got = null;
      }
    }
    const supported = got?.supported === true;
    return { supported, permitted: supported && got?.permitted === true, enabled: supported && got?.enabled === true };
  }

  const healthConnectControl: HealthConnectControl | null = healthConnect
    ? {
        status: () => healthConnectStatus(healthConnect),
        async connect() {
          const before = await healthConnectStatus(healthConnect);
          if (!before.available) return before;
          const result = await healthConnect.requestPermissions();
          return healthConnectStatus(healthConnect, result?.granted);
        },
        async setBackgroundSync(enabled) {
          const before = await healthConnectStatus(healthConnect);
          if (!healthConnectBackground || !before.available || !before.background?.supported) return before;
          // Only for a phone that already shares something; turning off always works.
          if (enabled && before.granted.length === 0) return before;
          if (enabled) await healthConnectBackground.enableBackgroundSync();
          else await healthConnectBackground.disableBackgroundSync();
          return healthConnectStatus(healthConnect);
        },
      }
    : null;

  async function ingestShares(startEpoch: number): Promise<number> {
    if (!share) return 0;
    const shares = (await share.consumePending())?.shares;
    if (!Array.isArray(shares)) throw new Error("unavailable");
    const items: CompanionItem[] = [];
    for (const shared of shares) {
      const result = await mapShare(shared, now());
      if (result.ok) items.push(result.item);
    }
    return enqueue(items, startEpoch);
  }

  async function ingestNotifications(startEpoch: number): Promise<number> {
    if (!notifications) return 0;
    const posted = (await notifications.drain())?.notifications;
    if (!Array.isArray(posted)) throw new Error("unavailable");
    // Default deny, checked again here: the native allowlist is not trusted alone.
    if (allowlist.size === 0) return 0;
    const items: CompanionItem[] = [];
    const mapOptions = { allowedPackages: allowlist, selfPackage: options.brand.bundle_id };
    for (const n of posted) {
      const result = await mapNotification(n, mapOptions, now());
      if (result.ok) items.push(result.item);
    }
    return enqueue(items, startEpoch);
  }

  async function runSync(send: OutboxSender): Promise<BackgroundSyncResult> {
    const result: BackgroundSyncResult = { queued: 0, drain: null, errors: {} };
    const startEpoch = epoch;
    const steps = [
      ["health", syncHealth],
      ["share", ingestShares],
      ["notifications", ingestNotifications],
    ] as const;
    for (const [name, step] of steps) {
      if (startEpoch !== epoch) {
        result.interrupted = true;
        return result;
      }
      if (!outbox) {
        result.errors[name] = "outbox_unavailable";
        continue;
      }
      try {
        result.queued += await step(startEpoch);
      } catch {
        result.errors[name] = "unavailable";
      }
    }
    if (!outbox) {
      result.errors.drain = "outbox_unavailable";
      return result;
    }
    // A wipe during ingest: do not deliver on behalf of a sync the user just interrupted.
    if (startEpoch !== epoch) {
      result.interrupted = true;
      return result;
    }
    try {
      result.drain = await outbox.drain(send, now());
    } catch {
      result.errors.drain = "unavailable";
    }
    return result;
  }

  async function forgetRecent(windowMs: number): Promise<void> {
    if (!(Number.isFinite(windowMs) && windowMs >= 0)) throw new RangeError("windowMs");
    epoch++;
    forgetUntilMs = Math.max(forgetUntilMs, now());
    const ok = await settle([
      // The cutoff first: it must hold after a restart even if the app dies mid-wipe.
      persistHealthState,
      async () => {
        if (outbox) await outbox.wipeRecent(windowMs, now());
      },
      // What the native side holds has not been seen yet, so it is all recent.
      async () => {
        if (share) await share.clearPending();
      },
      async () => {
        if (notifications) await notifications.clear();
      },
      async () => {
        if (healthConnectBackground) await healthConnectBackground.clearBackgroundRecords();
      },
    ]);
    if (!ok) throw new CompanionError("wipe_failed");
  }

  async function setNotificationAllowlist(packages: readonly string[]): Promise<void> {
    const checked = checkAllowlist(packages);
    allowlist = new Set(checked);
    if (notifications) await notifications.setAllowedPackages({ packages: checked });
  }

  async function unpair(): Promise<void> {
    epoch++;
    runtime.gate?.lock();
    allowlist = new Set();
    tracker = new HealthDeltaTracker();
    healthConnectSyncedAt = null;
    const ok = await settle([
      async () => {
        if (outbox) await outbox.wipeAll();
      },
      async () => {
        if (share) await share.clearPending();
      },
      // Separate steps: one failing never skips the other.
      async () => {
        if (notifications) await notifications.setAllowedPackages({ packages: [] });
      },
      async () => {
        if (notifications) await notifications.clear();
      },
      // Issue #89: no more background reads for a phone that is no longer paired; staged records,
      // changes token and buffer key deleted.
      async () => {
        if (healthConnectBackground) await healthConnectBackground.disableBackgroundSync();
      },
      async () => {
        if (runtime.keyStore) await runtime.keyStore.clear();
      },
      // Persisted state: the health record, then every record left, then the key that sealed them.
      async () => {
        if (healthState) await healthState.wipe();
      },
      async () => {
        if (files) await files.clear();
      },
      async () => {
        if (files && runtime.secureStorage) await deleteOutboxKey(runtime.secureStorage);
      },
    ]);
    if (!ok) throw new CompanionError("wipe_failed");
  }

  const pendingWipes = new Set<Promise<void>>();
  const unsubscribe = native
    ? options.privacyEvents.subscribe((event) => {
        if (disposed) return;
        const wipe =
          event?.type === "forget_recent"
            ? forgetRecent(event.windowMs)
            : event?.type === "unpair"
              ? unpair()
              : null;
        if (!wipe) return;
        // Errors are codes for the UI to show; an event listener has nowhere to throw them.
        const tracked = wipe.catch(() => undefined);
        pendingWipes.add(tracked);
        void tracked.finally(() => pendingWipes.delete(tracked));
      })
    : () => {};

  // The native side starts with an empty allowlist; push the configured one (default: empty).
  if (notifications) {
    try {
      await notifications.setAllowedPackages({ packages: [...allowlist] });
    } catch {
      // The native side then forwards nothing, which is the safe side.
    }
  }

  // 3. The web app, now that the key store is in place.
  await options.startWebApp();

  return {
    runtime,
    outbox,
    voiceMemos,
    healthConnect: healthConnectControl,
    syncInBackground(send) {
      if (disposed) return Promise.resolve({ queued: 0, drain: null, errors: { drain: "unavailable" } });
      syncing ??= runSync(send).finally(() => {
        syncing = null;
      });
      return syncing;
    },
    setNotificationAllowlist,
    forgetRecent,
    unpair,
    async wipesSettled() {
      while (pendingWipes.size > 0) await Promise.all([...pendingWipes]);
    },
    dispose() {
      disposed = true;
      unsubscribe();
      runtime.gate?.dispose();
    },
  };
}
