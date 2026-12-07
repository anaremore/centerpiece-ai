/**
 * Health Connect nutrition (meals logged in a food diary app such as MyFitnessPal, which writes
 * `NutritionRecord`s once the user enables it in Health Connect) as **per-day totals**.
 *
 * Why totals and not one metric per record: diary apps keep one record per meal and overwrite it
 * in place as foods are added or removed (same record id, new values). The daemon deduplicates by
 * `external_id`, so a per-record metric would freeze a meal at the first value ever synced. The
 * phone instead re-reads every day it may have to correct (the last two local days on each sync,
 * up to [`NUTRITION_CATCH_UP_DAYS`] on the first one), sums what Health Connect holds *now*, and
 * emits a day's figure only when it differs from the one last sent. Each emission has its own
 * `external_id` (`hc:nutrition_day:<day>:<metric>:<emit ms>`) and is stamped `now` for today, or
 * the last millisecond of a past day, so the daemon's newest reading of a metric is the latest total.
 *
 * Metrics (daemon `metric_type` / unit): `calories_eaten` kcal, `protein_eaten` g, `carbs_eaten` g,
 * `fat_eaten` g, and the calories of each meal: `breakfast`, `lunch`, `dinner`, `snacks` (kcal).
 *
 * Privacy: records dated at or before the last forget-recent are left out of every total, as for
 * every other health record (`notForgotten` in `apps/mobile/src/bootstrap.ts`). Nothing is logged.
 *
 * Known limits (documented in `docs/ARCHITECTURE.md`): a day whose every record was deleted is not
 * re-sent as zero; two corrections of a past day after it ended carry the same timestamp.
 */

import type { HealthDeltaTracker, HealthDropReason, HealthWatermark } from "./healthBridge.ts";
import type { HealthMetricItem } from "./wire.ts";
import { isEmittableTime, makeExternalId, toEpochMs, toRfc3339 } from "./wire.ts";

type Instant = string | number;

/** A Health Connect `NutritionRecord` as the Android shim reports it. */
export interface HealthConnectNutritionRecord {
  recordType: "NutritionRecord";
  metadata: { id: string; lastModifiedTime?: Instant };
  startTime: Instant;
  endTime: Instant;
  /** `MealType.MEAL_TYPE_*`: 0 unknown, 1 breakfast, 2 lunch, 3 dinner, 4 snack. */
  mealType?: number;
  energyKcal?: number;
  proteinG?: number;
  carbsG?: number;
  fatG?: number;
}

export const NUTRITION_RECORD_TYPE = "NutritionRecord" as const;
/** The tracker source of the raw records' watermark (latest record end read). */
export const NUTRITION_SOURCE = `health_connect:${NUTRITION_RECORD_TYPE}` as const;
/** Tracker sources `<prefix><YYYY-MM-DD>` hold the figures last sent for that day (as `anchor`). */
export const NUTRITION_DAY_SOURCE_PREFIX = "health_connect:nutrition_day:";
/** How far back the first sync reads, in local days before today. */
export const NUTRITION_CATCH_UP_DAYS = 30;
/** Every later sync re-reads at least this many local days before today (late diary edits). */
export const NUTRITION_REREAD_DAYS = 1;

export const NUTRITION_METRICS = {
  calories_eaten: "kcal",
  protein_eaten: "g",
  carbs_eaten: "g",
  fat_eaten: "g",
  breakfast: "kcal",
  lunch: "kcal",
  dinner: "kcal",
  snacks: "kcal",
} as const;
export type NutritionMetric = keyof typeof NUTRITION_METRICS;

const MEALS: Readonly<Record<number, NutritionMetric>> = { 1: "breakfast", 2: "lunch", 3: "dinner", 4: "snacks" };

/** One record's values outside these are dropped (a shim or app error), never clamped. */
export const NUTRITION_LIMITS = {
  recordEnergyKcal: { min: 0, max: 10_000 },
  recordMacroG: { min: 0, max: 2_000 },
  /** A whole day's total, per metric. */
  dayEnergyKcal: { min: 0, max: 50_000 },
  dayMacroG: { min: 0, max: 10_000 },
} as const;

/** A local calendar day: `key` is `YYYY-MM-DD`, `[startMs, endMs)`. */
export interface LocalDay {
  key: string;
  startMs: number;
  endMs: number;
}

/** Maps an instant to its local day. Injected in tests; the default is the phone's time zone. */
export type LocalDays = (ms: number) => LocalDay;

const pad = (n: number) => String(n).padStart(2, "0");

/** The phone's own time zone, DST included (a local day may be 23 or 25 hours long). */
export const deviceLocalDays: LocalDays = (ms) => {
  const d = new Date(ms);
  const start = new Date(d.getFullYear(), d.getMonth(), d.getDate());
  const end = new Date(d.getFullYear(), d.getMonth(), d.getDate() + 1);
  return { key: `${start.getFullYear()}-${pad(start.getMonth() + 1)}-${pad(start.getDate())}`, startMs: start.getTime(), endMs: end.getTime() };
};

/** UTC days, for tests and for a phone without a time zone. */
export const utcDays: LocalDays = (ms) => {
  const d = new Date(ms);
  const startMs = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
  return { key: new Date(startMs).toISOString().slice(0, 10), startMs, endMs: startMs + 86_400_000 };
};

/** The start of the local day `n` days before the one holding `ms` (DST-safe). */
function daysBefore(days: LocalDays, ms: number, n: number): LocalDay {
  let day = days(ms);
  for (let i = 0; i < n; i++) day = days(day.startMs - 1);
  return day;
}

/**
 * The earliest record start the next nutrition read must ask for: the start of a local day, so a
 * day is always summed whole. First sync: [`NUTRITION_CATCH_UP_DAYS`] back. Later: the day of the
 * last record read or [`NUTRITION_REREAD_DAYS`] before today, whichever is earlier, never more
 * than the catch-up window back.
 */
export function nutritionReadStart(tracker: HealthDeltaTracker, now: number, days: LocalDays = deviceLocalDays): number {
  const floor = daysBefore(days, now, NUTRITION_CATCH_UP_DAYS).startMs;
  const mark = tracker.get(NUTRITION_SOURCE);
  if (!mark) return floor;
  const reread = daysBefore(days, now, NUTRITION_REREAD_DAYS).startMs;
  const last = days(Math.min(mark.latestMs, now)).startMs;
  return Math.max(floor, Math.min(reread, last));
}

export interface NutritionPlanOptions {
  tracker: HealthDeltaTracker;
  now: number;
  /** What [`nutritionReadStart`] returned for this read. */
  readStartMs: number;
  /** The native read stopped at its page limit: days after the last record read are incomplete. */
  truncated?: boolean;
  /** Records ending at or before this instant (the last forget-recent) are left out. */
  forgetUntilMs?: number;
  days?: LocalDays;
}

export interface NutritionPlan {
  items: HealthMetricItem[];
  dropped: Partial<Record<HealthDropReason, number>>;
  /** Watermarks to `commit` once `items` are queued: the record watermark and the days sent. */
  next: Record<string, HealthWatermark>;
}

type Totals = Partial<Record<NutritionMetric, number>>;

function inRange(value: unknown, range: { min: number; max: number }): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= range.min && value <= range.max;
}

/** One decimal: diary apps show whole kcal and grams; float noise must not look like an edit. */
function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

function parseSent(anchor: string | undefined): Totals {
  if (!anchor) return {};
  try {
    const parsed = JSON.parse(anchor) as Record<string, unknown>;
    const out: Totals = {};
    for (const metric of Object.keys(NUTRITION_METRICS) as NutritionMetric[]) {
      const value = parsed?.[metric];
      if (typeof value === "number" && Number.isFinite(value)) out[metric] = value;
    }
    return out;
  } catch {
    return {};
  }
}

/**
 * Sums `records` per local day and returns the day figures that changed since they were last
 * sent. Pure apart from hashing ids; the tracker only moves on `tracker.commit(plan)`.
 */
export async function planNutritionDays(
  records: readonly HealthConnectNutritionRecord[],
  options: NutritionPlanOptions,
): Promise<NutritionPlan> {
  const days = options.days ?? deviceLocalDays;
  const { now, readStartMs, tracker } = options;
  const forgetUntil = options.forgetUntilMs ?? Number.NEGATIVE_INFINITY;
  const dropped: Partial<Record<HealthDropReason, number>> = {};
  const drop = (reason: HealthDropReason) => {
    dropped[reason] = (dropped[reason] ?? 0) + 1;
  };

  // The newest version of each record: overlapping reads and edits in place share an id.
  const latest = new Map<string, { record: HealthConnectNutritionRecord; start: number; end: number; modified: number }>();
  let lastStart = Number.NEGATIVE_INFINITY;
  let lastEnd = Number.NEGATIVE_INFINITY;
  for (const record of records) {
    if (record?.recordType !== NUTRITION_RECORD_TYPE) {
      drop("unknown_type");
      continue;
    }
    const id = record.metadata?.id;
    if (typeof id !== "string" || id.length === 0 || id.length > 512) {
      drop("bad_id");
      continue;
    }
    const start = toEpochMs(record.startTime);
    const end = toEpochMs(record.endTime);
    if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) {
      drop("bad_time");
      continue;
    }
    lastStart = Math.max(lastStart, start);
    lastEnd = Math.max(lastEnd, end);
    if (start < readStartMs || start > now + 5 * 60_000) {
      drop("out_of_window");
      continue;
    }
    const modified = toEpochMs(record.metadata.lastModifiedTime ?? Number.NaN);
    const seen = latest.get(id);
    const m = Number.isFinite(modified) ? modified : Number.NEGATIVE_INFINITY;
    if (!seen || m >= seen.modified) latest.set(id, { record, start, end, modified: m });
  }

  // A truncated read is complete only up to the day of its last record (exclusive).
  const completeBefore = options.truncated && Number.isFinite(lastStart) ? days(lastStart).startMs : Number.POSITIVE_INFINITY;

  const perDay = new Map<string, { day: LocalDay; totals: Totals }>();
  for (const { record, start, end } of latest.values()) {
    if (end <= forgetUntil) continue;
    const day = days(start);
    if (day.startMs >= completeBefore) continue;
    const entry = perDay.get(day.key) ?? { day, totals: {} };
    perDay.set(day.key, entry);
    const add = (metric: NutritionMetric, value: unknown, range: { min: number; max: number }) => {
      if (value === undefined || value === null) return;
      if (!inRange(value, range)) {
        drop("out_of_range");
        return;
      }
      entry.totals[metric] = (entry.totals[metric] ?? 0) + value;
    };
    add("calories_eaten", record.energyKcal, NUTRITION_LIMITS.recordEnergyKcal);
    add("protein_eaten", record.proteinG, NUTRITION_LIMITS.recordMacroG);
    add("carbs_eaten", record.carbsG, NUTRITION_LIMITS.recordMacroG);
    add("fat_eaten", record.fatG, NUTRITION_LIMITS.recordMacroG);
    const meal = typeof record.mealType === "number" ? MEALS[record.mealType] : undefined;
    if (meal) add(meal, record.energyKcal, NUTRITION_LIMITS.recordEnergyKcal);
  }

  const items: HealthMetricItem[] = [];
  const next: Record<string, HealthWatermark> = {};
  const today = days(now).key;
  const ordered = [...perDay.values()].sort((a, b) => a.day.startMs - b.day.startMs);
  for (const { day, totals } of ordered) {
    const source = `${NUTRITION_DAY_SOURCE_PREFIX}${day.key}`;
    const sent = parseSent(tracker.get(source)?.anchor);
    const at = day.key === today ? now : Math.min(now, day.endMs - 1);
    const recordedAt = toRfc3339(at);
    if (recordedAt === null || !isEmittableTime(at, now)) {
      drop("out_of_window");
      continue;
    }
    const figures: Totals = { ...sent };
    let changed = false;
    // Metrics sent before but absent now (every snack removed): their figure is now 0.
    const metrics = new Set<NutritionMetric>([...(Object.keys(totals) as NutritionMetric[]), ...(Object.keys(sent) as NutritionMetric[])]);
    for (const metric of Object.keys(NUTRITION_METRICS) as NutritionMetric[]) {
      if (!metrics.has(metric)) continue;
      const value = round1(totals[metric] ?? 0);
      const unit = NUTRITION_METRICS[metric];
      const range = unit === "kcal" ? NUTRITION_LIMITS.dayEnergyKcal : NUTRITION_LIMITS.dayMacroG;
      if (!inRange(value, range)) {
        drop("out_of_range");
        continue;
      }
      if (sent[metric] === value) continue;
      items.push({
        kind: "health_metric",
        external_id: await makeExternalId("hc", "nutrition_day", `${day.key}:${metric}:${Math.trunc(now)}`),
        metric_type: metric,
        value,
        unit,
        recorded_at: recordedAt,
      });
      figures[metric] = value;
      changed = true;
    }
    if (changed) next[source] = { latestMs: day.startMs, anchor: JSON.stringify(figures) };
  }

  // The record watermark: the next read restarts at the last day read in full.
  if (Number.isFinite(lastEnd)) {
    const mark = options.truncated && Number.isFinite(completeBefore) ? completeBefore : Math.min(lastEnd, now);
    next[NUTRITION_SOURCE] = { latestMs: Math.max(mark, tracker.get(NUTRITION_SOURCE)?.latestMs ?? 0) };
  }
  return { items, dropped, next };
}
