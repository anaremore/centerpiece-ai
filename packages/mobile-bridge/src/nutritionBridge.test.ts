import assert from "node:assert/strict";
import { test } from "node:test";

import { HealthDeltaTracker, normalizeHealthConnect, type HealthConnectRecord } from "./healthBridge.ts";
import {
  type HealthConnectNutritionRecord,
  NUTRITION_DAY_SOURCE_PREFIX,
  NUTRITION_SOURCE,
  nutritionReadStart,
  planNutritionDays,
  utcDays,
} from "./nutritionBridge.ts";
import { validateCompanionBatch, splitIntoBatches, MAX_COMPANION_ITEMS, MAX_COMPANION_BODY_BYTES, utf8Length } from "./wire.ts";

const H = 3_600_000;
const DAY = 24 * H;
/** 2026-12-07 18:00 UTC. */
const NOW = Date.parse("2026-12-07T18:00:00Z");
const TODAY = Date.parse("2026-12-07T00:00:00Z");

function meal(
  id: string,
  start: number,
  mealType: number,
  values: Partial<Pick<HealthConnectNutritionRecord, "energyKcal" | "proteinG" | "carbsG" | "fatG">>,
  modified = start,
): HealthConnectNutritionRecord {
  return {
    recordType: "NutritionRecord",
    metadata: { id, lastModifiedTime: modified },
    startTime: start,
    endTime: start + 60_000,
    mealType,
    ...values,
  };
}

const byMetric = (items: { metric_type: string; value: number }[]) =>
  Object.fromEntries(items.map((i) => [i.metric_type, i.value]));

test("weight records become `weight` kg metrics; impossible weights are dropped", async () => {
  const records: HealthConnectRecord[] = [
    { recordType: "WeightRecord", metadata: { id: "w-1" }, time: NOW - H, weightKg: 72.456 },
    { recordType: "WeightRecord", metadata: { id: "w-2" }, time: NOW - H, weightKg: 4000 },
    { recordType: "WeightRecord", metadata: { id: "w-3" }, time: NOW - H, weightKg: Number.NaN },
  ];
  const { items, dropped } = await normalizeHealthConnect(records, NOW);
  assert.deepEqual(items, [
    {
      kind: "health_metric",
      external_id: "hc:weight:w-1",
      metric_type: "weight",
      value: 72.456,
      unit: "kg",
      recorded_at: new Date(NOW - H).toISOString(),
    },
  ]);
  assert.deepEqual(dropped, { out_of_range: 2 });
});

test("weight moves its own watermark from its `time`", async () => {
  const tracker = new HealthDeltaTracker();
  const plan = await tracker.planHealthConnect(
    [{ recordType: "WeightRecord", metadata: { id: "w-1" }, time: NOW - 2 * H, weightKg: 70 }],
    NOW,
  );
  tracker.commit(plan);
  assert.equal(tracker.get("health_connect:WeightRecord")?.latestMs, NOW - 2 * H);
});

test("nutrition is summed per local day with meal breakdown, on the exact wire schema", async () => {
  const tracker = new HealthDeltaTracker();
  const records = [
    meal("b", TODAY + 8 * H, 1, { energyKcal: 420.4, proteinG: 25, carbsG: 50, fatG: 12 }),
    meal("l", TODAY + 12 * H, 2, { energyKcal: 650, proteinG: 40, carbsG: 70, fatG: 20 }),
    meal("s", TODAY + 15 * H, 4, { energyKcal: 150, proteinG: 3 }),
    meal("x", TODAY + 16 * H, 0, { energyKcal: 100 }),
  ];
  const plan = await planNutritionDays(records, { tracker, now: NOW, readStartMs: TODAY - DAY, days: utcDays });
  assert.deepEqual(plan.dropped, {});
  assert.deepEqual(byMetric(plan.items), {
    calories_eaten: 1320.4,
    protein_eaten: 68,
    carbs_eaten: 120,
    fat_eaten: 32,
    breakfast: 420.4,
    lunch: 650,
    snacks: 150,
  });
  for (const item of plan.items) {
    assert.equal(item.recorded_at, new Date(NOW).toISOString(), "today's totals are stamped now");
    assert.match(item.external_id, /^hc:nutrition_day:2026-12-07:[a-z_]+:\d+$/);
    assert.equal(item.unit, ["protein_eaten", "carbs_eaten", "fat_eaten"].includes(item.metric_type) ? "g" : "kcal");
  }
  assert.deepEqual(validateCompanionBatch({ items: plan.items }, NOW), []);
});

test("an edit in place (same record id) re-sends the new day total; unchanged figures are not re-sent", async () => {
  const tracker = new HealthDeltaTracker();
  const first = await planNutritionDays([meal("b", TODAY + 8 * H, 1, { energyKcal: 300, proteinG: 10 })], {
    tracker,
    now: NOW,
    readStartMs: TODAY,
    days: utcDays,
  });
  tracker.commit(first);
  assert.equal(byMetric(first.items).calories_eaten, 300);

  // The diary app overwrote breakfast with a second food added: same id, newer lastModifiedTime.
  // Both versions in one read (overlap): only the newest counts.
  const later = NOW + H;
  const second = await planNutritionDays(
    [
      meal("b", TODAY + 8 * H, 1, { energyKcal: 300, proteinG: 10 }, TODAY + 8 * H),
      meal("b", TODAY + 8 * H, 1, { energyKcal: 520, proteinG: 10 }, TODAY + 17 * H),
    ],
    { tracker, now: later, readStartMs: TODAY, days: utcDays },
  );
  assert.deepEqual(byMetric(second.items), { calories_eaten: 520, breakfast: 520 }, "protein did not change");
  const firstIds = new Set(first.items.map((i) => i.external_id));
  for (const item of second.items) {
    assert.ok(!firstIds.has(item.external_id), "a corrected total is a new row, never a daemon duplicate");
    assert.equal(item.recorded_at, new Date(later).toISOString(), "newer than the total it corrects");
  }
  tracker.commit(second);

  const third = await planNutritionDays([meal("b", TODAY + 8 * H, 1, { energyKcal: 520, proteinG: 10 }, TODAY + 17 * H)], {
    tracker,
    now: later + H,
    readStartMs: TODAY,
    days: utcDays,
  });
  assert.deepEqual(third.items, [], "nothing changed");
});

test("a meal removed from a day sends its figure as 0", async () => {
  const tracker = new HealthDeltaTracker();
  tracker.commit(
    await planNutritionDays(
      [meal("b", TODAY + 8 * H, 1, { energyKcal: 300 }), meal("s", TODAY + 15 * H, 4, { energyKcal: 200 })],
      { tracker, now: NOW, readStartMs: TODAY, days: utcDays },
    ),
  );
  const plan = await planNutritionDays([meal("b", TODAY + 8 * H, 1, { energyKcal: 300 })], {
    tracker,
    now: NOW + H,
    readStartMs: TODAY,
    days: utcDays,
  });
  assert.deepEqual(byMetric(plan.items), { calories_eaten: 300, snacks: 0 });
});

test("past days are stamped at their last millisecond, after anything sent during the day", async () => {
  const tracker = new HealthDeltaTracker();
  const yesterday = TODAY - DAY;
  const plan = await planNutritionDays([meal("d", yesterday + 19 * H, 3, { energyKcal: 800 })], {
    tracker,
    now: NOW,
    readStartMs: yesterday,
    days: utcDays,
  });
  assert.ok(plan.items.length > 0);
  for (const item of plan.items) assert.equal(item.recorded_at, new Date(TODAY - 1).toISOString());
  assert.equal(plan.next[`${NUTRITION_DAY_SOURCE_PREFIX}2026-12-06`]?.latestMs, yesterday);
});

test("days partly before the read start, out-of-range values and forgotten records stay out of every total", async () => {
  const tracker = new HealthDeltaTracker();
  const forgetUntilMs = TODAY + 13 * H;
  const plan = await planNutritionDays(
    [
      meal("old", TODAY - 2 * H, 3, { energyKcal: 900 }),
      meal("b", TODAY + 8 * H, 1, { energyKcal: 400 }),
      meal("l", TODAY + 12 * H, 2, { energyKcal: 600 }),
      meal("d", TODAY + 17 * H, 3, { energyKcal: 700, proteinG: 99_999 }),
    ],
    { tracker, now: NOW, readStartMs: TODAY, forgetUntilMs, days: utcDays },
  );
  assert.deepEqual(byMetric(plan.items), { calories_eaten: 700, dinner: 700 });
  assert.deepEqual(plan.dropped, { out_of_window: 1, out_of_range: 1 });
});

test("a truncated read sums only the days before its last record's day and restarts there", async () => {
  const tracker = new HealthDeltaTracker();
  const plan = await planNutritionDays(
    [meal("a", TODAY - DAY + 9 * H, 1, { energyKcal: 300 }), meal("b", TODAY + 9 * H, 1, { energyKcal: 400 })],
    { tracker, now: NOW, readStartMs: TODAY - DAY, truncated: true, days: utcDays },
  );
  assert.deepEqual(byMetric(plan.items), { calories_eaten: 300, breakfast: 300 });
  assert.ok(plan.items.every((i) => i.external_id.includes("2026-12-06")));
  assert.equal(plan.next[NUTRITION_SOURCE]?.latestMs, TODAY);
});

test("read start: 30 days back first, then the earlier of yesterday and the last day read", async () => {
  const tracker = new HealthDeltaTracker();
  assert.equal(nutritionReadStart(tracker, NOW, utcDays), TODAY - 30 * DAY);
  tracker.commit({ next: { [NUTRITION_SOURCE]: { latestMs: NOW - H } } });
  assert.equal(nutritionReadStart(tracker, NOW, utcDays), TODAY - DAY);
  const stale = new HealthDeltaTracker();
  stale.commit({ next: { [NUTRITION_SOURCE]: { latestMs: NOW - 5 * DAY } } });
  assert.equal(nutritionReadStart(stale, NOW, utcDays), TODAY - 5 * DAY);
  const ancient = new HealthDeltaTracker();
  ancient.commit({ next: { [NUTRITION_SOURCE]: { latestMs: NOW - 90 * DAY } } });
  assert.equal(nutritionReadStart(ancient, NOW, utcDays), TODAY - 30 * DAY);
});

test("a 30-day catch-up fits the daemon's batch limits", async () => {
  const tracker = new HealthDeltaTracker();
  const records: HealthConnectNutritionRecord[] = [];
  for (let d = 0; d < 30; d++) {
    for (const [i, type] of [1, 2, 3, 4].entries()) {
      records.push(meal(`m-${d}-${i}`, TODAY - d * DAY + (8 + i * 3) * H, type, { energyKcal: 500, proteinG: 20, carbsG: 60, fatG: 15 }));
    }
  }
  const plan = await planNutritionDays(records, { tracker, now: NOW, readStartMs: TODAY - 30 * DAY, days: utcDays });
  assert.equal(plan.items.length, 30 * 8);
  const { batches, oversized } = splitIntoBatches(plan.items);
  assert.deepEqual(oversized, []);
  for (const batch of batches) {
    assert.ok(batch.items.length <= MAX_COMPANION_ITEMS);
    assert.ok(utf8Length(JSON.stringify(batch)) <= MAX_COMPANION_BODY_BYTES);
    assert.deepEqual(validateCompanionBatch(batch, NOW), []);
  }
  tracker.commit(plan);
  tracker.prune(NUTRITION_DAY_SOURCE_PREFIX, TODAY - 10 * DAY);
  const days = Object.keys(tracker.toJSON()).filter((k) => k.startsWith(NUTRITION_DAY_SOURCE_PREFIX));
  assert.equal(days.length, 11, "old day figures are pruned");
  assert.ok(tracker.get(NUTRITION_SOURCE), "the record watermark is never pruned");
});
