/**
 * HealthKit (iOS) and Health Connect (Android) delta sync: native records in, `health_metric`
 * companion items out, split into batches the daemon accepts.
 *
 * The native shims hand over plain JSON records (shapes below). Each record becomes one or more
 * metrics with a deterministic `external_id` (`hk:<type>:<uuid>` / `hc:<type>:<id>`, hashed when
 * the native id has other characters), so a resent record is a duplicate, never a second row.
 * Values that are NaN, negative or outside a plausible range are dropped, never clamped.
 *
 * Delta sync: `HealthDeltaTracker` keeps a per-source watermark (the latest record time seen).
 * A sync reads records from `watermark - overlapMs`, so late-arriving samples near the edge are
 * picked up again and deduplicated by the daemon. The native shim may also keep its own anchor
 * (HealthKit `HKQueryAnchor`, Health Connect changes token) here; the tracker stores it opaquely.
 * Watermarks move only after `commit`, once the batches are sent or safely queued.
 */

import type { CompanionBatch, HealthMetricItem } from "./wire.ts";
import { isEmittableTime, makeExternalId, splitIntoBatches, toEpochMs, toRfc3339 } from "./wire.ts";

type Instant = string | number;

/** A HealthKit sample as the iOS shim reports it. */
export type HealthKitSample =
  | { type: "steps"; uuid: string; startDate: Instant; endDate: Instant; count: number }
  | {
      type: "sleep";
      uuid: string;
      startDate: Instant;
      endDate: Instant;
      /** `HKCategoryValueSleepAnalysis`, by name. */
      value: "inBed" | "asleep" | "asleepUnspecified" | "asleepCore" | "asleepDeep" | "asleepREM" | "awake";
    }
  | { type: "resting_heart_rate"; uuid: string; startDate: Instant; endDate: Instant; bpm: number }
  | {
      type: "workout";
      uuid: string;
      startDate: Instant;
      endDate: Instant;
      /** Kilocalories. */
      totalEnergyBurned?: number;
      /** Meters. */
      totalDistance?: number;
    };

/** A Health Connect record as the Android shim reports it (`androidx.health.connect.client`). */
export type HealthConnectRecord =
  | { recordType: "StepsRecord"; metadata: { id: string }; startTime: Instant; endTime: Instant; count: number }
  | {
      recordType: "SleepSessionRecord";
      metadata: { id: string };
      startTime: Instant;
      endTime: Instant;
      /** `SleepSessionRecord.Stage`: `stage` is the `STAGE_TYPE_*` integer. */
      stages?: Array<{ startTime: Instant; endTime: Instant; stage: number }>;
    }
  | { recordType: "RestingHeartRateRecord"; metadata: { id: string }; time: Instant; beatsPerMinute: number }
  | {
      recordType: "ExerciseSessionRecord";
      metadata: { id: string };
      startTime: Instant;
      endTime: Instant;
      exerciseType?: number;
    }
  /** `WeightRecord`: `weight.inKilograms`. */
  | { recordType: "WeightRecord"; metadata: { id: string }; time: Instant; weightKg: number };

/** Ranges outside which a reading is treated as a sensor or shim error and dropped. */
export const HEALTH_LIMITS = {
  /** Steps in one sample. */
  steps: { min: 0, max: 200_000 },
  /** Minutes in one sleep sample or session. */
  sleepMinutes: { min: 0, max: 24 * 60 },
  restingHeartRate: { min: 20, max: 250 },
  /** Minutes in one workout. */
  workoutMinutes: { min: 0, max: 24 * 60 },
  workoutEnergyKcal: { min: 0, max: 20_000 },
  workoutDistanceM: { min: 0, max: 1_000_000 },
  /** Body weight, kilograms. */
  weightKg: { min: 20, max: 500 },
} as const;

/** Health Connect `STAGE_TYPE_*` values that count as asleep: SLEEPING, LIGHT, DEEP, REM. */
const HC_ASLEEP_STAGES: ReadonlySet<number> = new Set([2, 4, 5, 6]);
const HK_ASLEEP: ReadonlySet<string> = new Set(["asleep", "asleepUnspecified", "asleepCore", "asleepDeep", "asleepREM"]);

/** Why a record produced nothing. Counts only; records are never logged. */
export type HealthDropReason = "bad_time" | "out_of_window" | "out_of_range" | "unknown_type" | "bad_id";

export interface NormalizeResult {
  items: HealthMetricItem[];
  dropped: Partial<Record<HealthDropReason, number>>;
}

function inRange(value: unknown, range: { min: number; max: number }): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= range.min && value <= range.max;
}

/** Rounds to 3 decimals so float noise does not make a resent value look different. */
function round(value: number): number {
  return Math.round(value * 1000) / 1000;
}

interface Metric {
  /** External id `type` segment, e.g. `steps` or `workout`. */
  idType: string;
  /** Suffix for records that yield several metrics, e.g. `energy`. */
  idSuffix?: string;
  metricType: string;
  value: number;
  unit: string;
  range: { min: number; max: number };
}

class Normalizer {
  readonly items: HealthMetricItem[] = [];
  readonly dropped: Partial<Record<HealthDropReason, number>> = {};
  readonly #now: number;
  readonly #prefix: "hk" | "hc";

  constructor(prefix: "hk" | "hc", now: number) {
    this.#prefix = prefix;
    this.#now = now;
  }

  drop(reason: HealthDropReason): void {
    this.dropped[reason] = (this.dropped[reason] ?? 0) + 1;
  }

  /** The record's time if usable, else `null` (and the drop counted). */
  time(at: unknown): number | null {
    const ms = toEpochMs(at as Instant);
    if (!Number.isFinite(ms)) {
      this.drop("bad_time");
      return null;
    }
    if (!isEmittableTime(ms, this.#now)) {
      this.drop("out_of_window");
      return null;
    }
    return ms;
  }

  /** Minutes between two instants, or `null` when the span is not a usable one. */
  minutes(start: unknown, end: unknown): number | null {
    const s = toEpochMs(start as Instant);
    const e = toEpochMs(end as Instant);
    if (!Number.isFinite(s) || !Number.isFinite(e) || e < s) {
      this.drop("bad_time");
      return null;
    }
    return (e - s) / 60_000;
  }

  async emit(nativeId: unknown, recordedAt: number, metrics: Metric[]): Promise<void> {
    if (typeof nativeId !== "string" || nativeId.length === 0 || nativeId.length > 512) {
      this.drop("bad_id");
      return;
    }
    const at = toRfc3339(recordedAt);
    if (at === null) {
      this.drop("bad_time");
      return;
    }
    for (const metric of metrics) {
      if (!inRange(metric.value, metric.range)) {
        this.drop("out_of_range");
        continue;
      }
      const external_id = await makeExternalId(this.#prefix, metric.idType, nativeId, metric.idSuffix);
      this.items.push({
        kind: "health_metric",
        external_id,
        metric_type: metric.metricType,
        value: round(metric.value),
        unit: metric.unit,
        recorded_at: at,
      });
    }
  }
}

/** HealthKit samples to `health_metric` items. Unusable samples are counted in `dropped`. */
export async function normalizeHealthKit(samples: readonly HealthKitSample[], now: number): Promise<NormalizeResult> {
  const n = new Normalizer("hk", now);
  for (const sample of samples) {
    switch (sample.type) {
      case "steps": {
        const at = n.time(sample.endDate);
        if (at === null) break;
        await n.emit(sample.uuid, at, [
          { idType: "steps", metricType: "steps", value: sample.count, unit: "count", range: HEALTH_LIMITS.steps },
        ]);
        break;
      }
      case "sleep": {
        if (sample.value === "awake") break; // not sleep; nothing to record
        const at = n.time(sample.endDate);
        if (at === null) break;
        const minutes = n.minutes(sample.startDate, sample.endDate);
        if (minutes === null) break;
        const asleep = HK_ASLEEP.has(sample.value);
        if (!asleep && sample.value !== "inBed") {
          n.drop("unknown_type");
          break;
        }
        await n.emit(sample.uuid, at, [
          {
            idType: "sleep",
            metricType: asleep ? "sleep_minutes" : "in_bed_minutes",
            value: minutes,
            unit: "min",
            range: HEALTH_LIMITS.sleepMinutes,
          },
        ]);
        break;
      }
      case "resting_heart_rate": {
        const at = n.time(sample.endDate);
        if (at === null) break;
        await n.emit(sample.uuid, at, [
          {
            idType: "resting_heart_rate",
            metricType: "resting_heart_rate",
            value: sample.bpm,
            unit: "bpm",
            range: HEALTH_LIMITS.restingHeartRate,
          },
        ]);
        break;
      }
      case "workout": {
        const at = n.time(sample.endDate);
        if (at === null) break;
        const minutes = n.minutes(sample.startDate, sample.endDate);
        if (minutes === null) break;
        await n.emit(sample.uuid, at, workoutMetrics(minutes, sample.totalEnergyBurned, sample.totalDistance));
        break;
      }
      default:
        n.drop("unknown_type");
    }
  }
  return { items: n.items, dropped: n.dropped };
}

function workoutMetrics(minutes: number, energy?: number, distance?: number): Metric[] {
  const metrics: Metric[] = [
    { idType: "workout", metricType: "workout_minutes", value: minutes, unit: "min", range: HEALTH_LIMITS.workoutMinutes },
  ];
  if (energy !== undefined) {
    metrics.push({
      idType: "workout",
      idSuffix: "energy",
      metricType: "workout_energy_kcal",
      value: energy,
      unit: "kcal",
      range: HEALTH_LIMITS.workoutEnergyKcal,
    });
  }
  if (distance !== undefined) {
    metrics.push({
      idType: "workout",
      idSuffix: "distance",
      metricType: "workout_distance_m",
      value: distance,
      unit: "m",
      range: HEALTH_LIMITS.workoutDistanceM,
    });
  }
  return metrics;
}

/** Health Connect records to `health_metric` items. Unusable records are counted in `dropped`. */
export async function normalizeHealthConnect(records: readonly HealthConnectRecord[], now: number): Promise<NormalizeResult> {
  const n = new Normalizer("hc", now);
  for (const record of records) {
    const id = record.metadata?.id;
    switch (record.recordType) {
      case "StepsRecord": {
        const at = n.time(record.endTime);
        if (at === null) break;
        await n.emit(id, at, [
          { idType: "steps", metricType: "steps", value: record.count, unit: "count", range: HEALTH_LIMITS.steps },
        ]);
        break;
      }
      case "SleepSessionRecord": {
        const at = n.time(record.endTime);
        if (at === null) break;
        const session = n.minutes(record.startTime, record.endTime);
        if (session === null) break;
        let asleep = session;
        if (record.stages && record.stages.length > 0) {
          asleep = 0;
          for (const stage of record.stages) {
            if (!HC_ASLEEP_STAGES.has(stage.stage)) continue;
            const s = toEpochMs(stage.startTime);
            const e = toEpochMs(stage.endTime);
            if (Number.isFinite(s) && Number.isFinite(e) && e >= s) asleep += (e - s) / 60_000;
          }
          // Overlapping or stray stages cannot make sleep longer than the session.
          asleep = Math.min(asleep, session);
        }
        await n.emit(id, at, [
          { idType: "sleep", metricType: "sleep_minutes", value: asleep, unit: "min", range: HEALTH_LIMITS.sleepMinutes },
          {
            idType: "sleep",
            idSuffix: "in_bed",
            metricType: "in_bed_minutes",
            value: session,
            unit: "min",
            range: HEALTH_LIMITS.sleepMinutes,
          },
        ]);
        break;
      }
      case "RestingHeartRateRecord": {
        const at = n.time(record.time);
        if (at === null) break;
        await n.emit(id, at, [
          {
            idType: "resting_heart_rate",
            metricType: "resting_heart_rate",
            value: record.beatsPerMinute,
            unit: "bpm",
            range: HEALTH_LIMITS.restingHeartRate,
          },
        ]);
        break;
      }
      case "ExerciseSessionRecord": {
        const at = n.time(record.endTime);
        if (at === null) break;
        const minutes = n.minutes(record.startTime, record.endTime);
        if (minutes === null) break;
        await n.emit(id, at, workoutMetrics(minutes));
        break;
      }
      case "WeightRecord": {
        const at = n.time(record.time);
        if (at === null) break;
        await n.emit(id, at, [
          { idType: "weight", metricType: "weight", value: record.weightKg, unit: "kg", range: HEALTH_LIMITS.weightKg },
        ]);
        break;
      }
      default:
        n.drop("unknown_type");
    }
  }
  return { items: n.items, dropped: n.dropped };
}

/** One source's sync position. */
export interface HealthWatermark {
  /** Latest record time seen, epoch ms. */
  latestMs: number;
  /** The native shim's own opaque anchor or changes token, if it keeps one. */
  anchor?: string;
}

export type HealthSource = `healthkit:${HealthKitSample["type"]}` | `health_connect:${HealthConnectRecord["recordType"]}`;

/** Re-read this far behind the watermark: late samples near the edge are deduplicated by id. */
export const DEFAULT_OVERLAP_MS = 60 * 60 * 1000;

/** A sync whose watermarks move on `commit`. */
export interface HealthSyncPlan {
  batches: CompanionBatch[];
  /** External ids too large for any batch (cannot happen for health items; kept for symmetry). */
  oversized: string[];
  dropped: Partial<Record<HealthDropReason, number>>;
  /** The watermarks to store once the batches are delivered or queued. */
  next: Record<string, HealthWatermark>;
}

function recordTime(source: "healthkit" | "health_connect", record: HealthKitSample | HealthConnectRecord): number {
  if (source === "healthkit") return toEpochMs((record as HealthKitSample).endDate);
  const r = record as HealthConnectRecord;
  return toEpochMs(r.recordType === "RestingHeartRateRecord" || r.recordType === "WeightRecord" ? r.time : r.endTime);
}

/** Per-source delta watermarks. Persist with `toJSON` / `fromJSON` (timestamps and anchors only). */
export class HealthDeltaTracker {
  readonly #marks = new Map<string, HealthWatermark>();
  readonly #overlapMs: number;

  constructor(overlapMs = DEFAULT_OVERLAP_MS) {
    if (!(overlapMs >= 0)) throw new RangeError("overlapMs must be non-negative");
    this.#overlapMs = overlapMs;
  }

  static fromJSON(json: unknown, overlapMs = DEFAULT_OVERLAP_MS): HealthDeltaTracker {
    const tracker = new HealthDeltaTracker(overlapMs);
    if (typeof json === "object" && json !== null) {
      for (const [source, mark] of Object.entries(json as Record<string, unknown>)) {
        const m = mark as Partial<HealthWatermark> | null;
        if (m && typeof m.latestMs === "number" && Number.isFinite(m.latestMs)) {
          const clean: HealthWatermark = { latestMs: m.latestMs };
          if (typeof m.anchor === "string" && m.anchor.length <= 4096) clean.anchor = m.anchor;
          tracker.#marks.set(source, clean);
        }
      }
    }
    return tracker;
  }

  toJSON(): Record<string, HealthWatermark> {
    return Object.fromEntries(this.#marks);
  }

  get(source: string): HealthWatermark | undefined {
    const mark = this.#marks.get(source);
    return mark ? { ...mark } : undefined;
  }

  /** The earliest record time a sync of `source` should ask the platform for. */
  since(source: string): number {
    const mark = this.#marks.get(source);
    return mark ? Math.max(0, mark.latestMs - this.#overlapMs) : 0;
  }

  /** Records at or after `since(source)`. */
  #fresh<T extends HealthKitSample | HealthConnectRecord>(
    platform: "healthkit" | "health_connect",
    records: readonly T[],
    sourceOf: (record: T) => string,
    next: Record<string, HealthWatermark>,
  ): T[] {
    const fresh: T[] = [];
    for (const record of records) {
      const source = sourceOf(record);
      const at = recordTime(platform, record);
      if (Number.isFinite(at) && at < this.since(source)) continue;
      fresh.push(record);
      if (Number.isFinite(at)) {
        const current = next[source]?.latestMs ?? this.#marks.get(source)?.latestMs ?? 0;
        if (at > current) next[source] = { ...(this.#marks.get(source) ?? {}), ...next[source], latestMs: at };
      }
    }
    return fresh;
  }

  async planHealthKit(
    samples: readonly HealthKitSample[],
    now: number,
    anchors: Partial<Record<HealthSource, string>> = {},
  ): Promise<HealthSyncPlan> {
    const next: Record<string, HealthWatermark> = {};
    const fresh = this.#fresh("healthkit", samples, (s) => `healthkit:${s.type}`, next);
    const { items, dropped } = await normalizeHealthKit(fresh, now);
    return this.#plan(items, dropped, next, anchors, now);
  }

  async planHealthConnect(
    records: readonly HealthConnectRecord[],
    now: number,
    anchors: Partial<Record<HealthSource, string>> = {},
  ): Promise<HealthSyncPlan> {
    const next: Record<string, HealthWatermark> = {};
    const fresh = this.#fresh("health_connect", records, (r) => `health_connect:${r.recordType}`, next);
    const { items, dropped } = await normalizeHealthConnect(fresh, now);
    return this.#plan(items, dropped, next, anchors, now);
  }

  #plan(
    items: HealthMetricItem[],
    dropped: NormalizeResult["dropped"],
    next: Record<string, HealthWatermark>,
    anchors: Partial<Record<string, string>>,
    now: number,
  ): HealthSyncPlan {
    for (const [source, anchor] of Object.entries(anchors)) {
      if (anchor === undefined) continue;
      const base = next[source] ?? this.#marks.get(source) ?? { latestMs: 0 };
      next[source] = { ...base, anchor };
    }
    // A record stamped in the future must not push the watermark past now.
    for (const mark of Object.values(next)) mark.latestMs = Math.min(mark.latestMs, now);
    const { batches, oversized } = splitIntoBatches(items);
    return { batches, oversized, dropped, next };
  }

  /** Removes the sources starting with `prefix` whose watermark is before `beforeMs` (old day entries). */
  prune(prefix: string, beforeMs: number): void {
    for (const [source, mark] of [...this.#marks]) {
      if (source.startsWith(prefix) && mark.latestMs < beforeMs) this.#marks.delete(source);
    }
  }

  /** Moves the watermarks once a plan's batches are delivered or queued. Never moves backwards. */
  commit(plan: Pick<HealthSyncPlan, "next">): void {
    for (const [source, mark] of Object.entries(plan.next)) {
      const current = this.#marks.get(source);
      const merged: HealthWatermark = { latestMs: Math.max(current?.latestMs ?? 0, mark.latestMs) };
      const anchor = mark.anchor ?? current?.anchor;
      if (anchor !== undefined) merged.anchor = anchor;
      this.#marks.set(source, merged);
    }
  }
}
