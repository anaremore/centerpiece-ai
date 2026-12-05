import assert from "node:assert/strict";
import { test } from "node:test";

import {
  HealthDeltaTracker,
  normalizeHealthConnect,
  normalizeHealthKit,
  type HealthConnectRecord,
  type HealthKitSample,
} from "./healthBridge.ts";
import { MAX_COMPANION_BODY_BYTES, MAX_COMPANION_ITEMS, utf8Length, validateCompanionBatch } from "./wire.ts";

const NOW = Date.parse("2026-12-05T12:00:00Z");
const iso = (ms: number) => new Date(ms).toISOString();
const H = 3_600_000;

test("HealthKit samples map to the exact health_metric schema", async () => {
  const samples: HealthKitSample[] = [
    { type: "steps", uuid: "A1B2C3D4-0000-4000-8000-000000000001", startDate: iso(NOW - 2 * H), endDate: iso(NOW - H), count: 1234 },
    { type: "sleep", uuid: "S-1", startDate: NOW - 9 * H, endDate: NOW - H, value: "asleepCore" },
    { type: "sleep", uuid: "S-2", startDate: NOW - 9 * H, endDate: NOW - H, value: "inBed" },
    { type: "sleep", uuid: "S-3", startDate: NOW - 2 * H, endDate: NOW - H, value: "awake" },
    { type: "resting_heart_rate", uuid: "R-1", startDate: NOW - H, endDate: NOW - H, bpm: 58.4 },
    { type: "workout", uuid: "W-1", startDate: NOW - 2 * H, endDate: NOW - H, totalEnergyBurned: 450.5, totalDistance: 5000 },
  ];
  const { items, dropped } = await normalizeHealthKit(samples, NOW);
  assert.deepEqual(dropped, {});
  assert.deepEqual(items[0], {
    kind: "health_metric",
    external_id: "hk:steps:A1B2C3D4-0000-4000-8000-000000000001",
    metric_type: "steps",
    value: 1234,
    unit: "count",
    recorded_at: iso(NOW - H),
  });
  assert.deepEqual(
    items.map((i) => [i.external_id, i.metric_type, i.value, i.unit]),
    [
      ["hk:steps:A1B2C3D4-0000-4000-8000-000000000001", "steps", 1234, "count"],
      ["hk:sleep:S-1", "sleep_minutes", 480, "min"],
      ["hk:sleep:S-2", "in_bed_minutes", 480, "min"],
      ["hk:resting_heart_rate:R-1", "resting_heart_rate", 58.4, "bpm"],
      ["hk:workout:W-1", "workout_minutes", 60, "min"],
      ["hk:workout:W-1:energy", "workout_energy_kcal", 450.5, "kcal"],
      ["hk:workout:W-1:distance", "workout_distance_m", 5000, "m"],
    ],
  );
  for (const item of items) assert.deepEqual(Object.keys(item).sort(), ["external_id", "kind", "metric_type", "recorded_at", "unit", "value"]);
  assert.deepEqual(validateCompanionBatch({ items }, NOW), []);
});

test("Health Connect records map to the exact schema, sleep from stages", async () => {
  const records: HealthConnectRecord[] = [
    { recordType: "StepsRecord", metadata: { id: "c0ffee-1" }, startTime: NOW - 2 * H, endTime: NOW - H, count: 900 },
    {
      recordType: "SleepSessionRecord",
      metadata: { id: "sleep-1" },
      startTime: NOW - 9 * H,
      endTime: NOW - H,
      stages: [
        { startTime: NOW - 9 * H, endTime: NOW - 8 * H, stage: 1 }, // awake
        { startTime: NOW - 8 * H, endTime: NOW - 5 * H, stage: 4 }, // light
        { startTime: NOW - 5 * H, endTime: NOW - 3 * H, stage: 5 }, // deep
        { startTime: NOW - 3 * H, endTime: NOW - H, stage: 6 }, // rem
      ],
    },
    { recordType: "RestingHeartRateRecord", metadata: { id: "rhr/1 with space" }, time: NOW - H, beatsPerMinute: 61 },
    { recordType: "ExerciseSessionRecord", metadata: { id: "ex-1" }, startTime: NOW - 2 * H, endTime: NOW - H - 30 * 60_000, exerciseType: 56 },
  ];
  const { items, dropped } = await normalizeHealthConnect(records, NOW);
  assert.deepEqual(dropped, {});
  const byId = Object.fromEntries(items.map((i) => [i.external_id, i]));
  assert.equal(byId["hc:steps:c0ffee-1"]!.value, 900);
  assert.equal(byId["hc:sleep:sleep-1"]!.value, 420, "7 h asleep");
  assert.equal(byId["hc:sleep:sleep-1:in_bed"]!.value, 480);
  assert.equal(byId["hc:workout:ex-1"]!.value, 30);
  const rhr = items.find((i) => i.metric_type === "resting_heart_rate")!;
  assert.match(rhr.external_id, /^hc:resting_heart_rate:[0-9a-f]{32}$/, "unsafe native id is hashed");
  assert.deepEqual(validateCompanionBatch({ items }, NOW), []);
});

test("adversarial: NaN, negative, out-of-range and out-of-window values are dropped", async () => {
  const samples = [
    { type: "steps", uuid: "a", startDate: NOW - H, endDate: NOW - H, count: Number.NaN },
    { type: "steps", uuid: "b", startDate: NOW - H, endDate: NOW - H, count: -5 },
    { type: "steps", uuid: "c", startDate: NOW - H, endDate: NOW - H, count: 1e12 },
    { type: "steps", uuid: "d", startDate: NOW - H, endDate: NOW - H, count: Number.POSITIVE_INFINITY },
    { type: "steps", uuid: "e", startDate: NOW - H, endDate: NOW - H, count: "12" },
    { type: "resting_heart_rate", uuid: "f", startDate: NOW - H, endDate: NOW - H, bpm: 900 },
    { type: "steps", uuid: "g", startDate: NOW - H, endDate: NOW + H, count: 10 },
    { type: "steps", uuid: "h", startDate: 0, endDate: NOW - 399 * 24 * H, count: 10 },
    { type: "steps", uuid: "i", startDate: "nope", endDate: "not a date", count: 10 },
    { type: "sleep", uuid: "j", startDate: NOW - H, endDate: NOW - 2 * H, value: "asleep" },
    { type: "sleep", uuid: "k", startDate: NOW - 30 * H, endDate: NOW - H, value: "asleep" },
    { type: "heart_rate_variability", uuid: "l", startDate: NOW - H, endDate: NOW - H },
    { type: "steps", uuid: "", startDate: NOW - H, endDate: NOW - H, count: 1 },
    { type: "steps", uuid: "ok", startDate: NOW - H, endDate: NOW - H, count: 10 },
  ] as unknown as HealthKitSample[];
  const { items, dropped } = await normalizeHealthKit(samples, NOW);
  assert.deepEqual(items.map((i) => i.external_id), ["hk:steps:ok"]);
  assert.deepEqual(dropped, { out_of_range: 7, out_of_window: 2, bad_time: 2, unknown_type: 1, bad_id: 1 });
});

test("adversarial: batches never exceed 50 items or 64 KiB, and every batch validates", async () => {
  const samples: HealthKitSample[] = Array.from({ length: 237 }, (_, i) => ({
    type: "workout",
    uuid: `W-${i}`,
    startDate: NOW - 3 * H,
    endDate: NOW - H,
    totalEnergyBurned: 100,
    totalDistance: 1000,
  }));
  const tracker = new HealthDeltaTracker();
  const plan = await tracker.planHealthKit(samples, NOW);
  const total = plan.batches.reduce((n, b) => n + b.items.length, 0);
  assert.equal(total, 237 * 3);
  for (const batch of plan.batches) {
    assert.ok(batch.items.length <= MAX_COMPANION_ITEMS);
    assert.ok(utf8Length(JSON.stringify(batch)) <= MAX_COMPANION_BODY_BYTES);
    assert.deepEqual(validateCompanionBatch(batch, NOW), []);
  }
  assert.equal(plan.batches.length, Math.ceil((237 * 3) / 50));
});

test("delta sync: watermarks move only on commit, with an overlap for late samples", async () => {
  const tracker = new HealthDeltaTracker(H);
  const s = (uuid: string, end: number): HealthKitSample => ({ type: "steps", uuid, startDate: end - 60_000, endDate: end, count: 5 });
  const plan1 = await tracker.planHealthKit([s("a", NOW - 5 * H), s("b", NOW - 3 * H)], NOW, { "healthkit:steps": "anchor-1" });
  assert.equal(plan1.batches[0]!.items.length, 2);
  assert.equal(tracker.get("healthkit:steps"), undefined, "not moved before commit");
  tracker.commit(plan1);
  assert.deepEqual(tracker.get("healthkit:steps"), { latestMs: NOW - 3 * H, anchor: "anchor-1" });
  assert.equal(tracker.since("healthkit:steps"), NOW - 4 * H);

  // Next sync: "a" is behind the overlap and skipped; "late" is inside it and kept.
  const plan2 = await tracker.planHealthKit([s("a", NOW - 5 * H), s("late", NOW - 3.5 * H), s("c", NOW - H)], NOW);
  assert.deepEqual(plan2.batches[0]!.items.map((i) => i.external_id), ["hk:steps:late", "hk:steps:c"]);
  tracker.commit(plan2);
  assert.equal(tracker.get("healthkit:steps")!.latestMs, NOW - H);
  assert.equal(tracker.get("healthkit:steps")!.anchor, "anchor-1", "anchor kept");

  // A future-stamped sample cannot push the watermark past now; other sources are separate.
  const plan3 = await tracker.planHealthKit([s("future", NOW + 24 * H)], NOW);
  tracker.commit(plan3);
  assert.equal(tracker.get("healthkit:steps")!.latestMs, NOW);
  assert.equal(tracker.since("healthkit:sleep"), 0);

  // Round-trips through JSON and ignores junk.
  const restored = HealthDeltaTracker.fromJSON(JSON.parse(JSON.stringify(tracker)), H);
  assert.deepEqual(restored.toJSON(), tracker.toJSON());
  const junk = HealthDeltaTracker.fromJSON({ "healthkit:steps": { latestMs: "x" }, other: null });
  assert.deepEqual(junk.toJSON(), {});
});

test("a resent record keeps its external id (daemon deduplicates it)", async () => {
  const sample: HealthKitSample = { type: "steps", uuid: "same", startDate: NOW - 2 * H, endDate: NOW - H, count: 10 };
  const a = await normalizeHealthKit([sample], NOW);
  const b = await normalizeHealthKit([{ ...sample }], NOW + 1000);
  assert.equal(a.items[0]!.external_id, b.items[0]!.external_id);
  const hc: HealthConnectRecord = { recordType: "StepsRecord", metadata: { id: "x/y" }, startTime: NOW - 2 * H, endTime: NOW - H, count: 10 };
  const c = await normalizeHealthConnect([hc], NOW);
  const d = await normalizeHealthConnect([hc], NOW);
  assert.equal(c.items[0]!.external_id, d.items[0]!.external_id);
});

test("long native ids with metric suffixes stay within 128-byte external_id limit", async () => {
  const longId = "a".repeat(117);
  const hk: HealthKitSample = {
    type: "workout",
    uuid: longId,
    startDate: NOW - 2 * H,
    endDate: NOW - H,
    totalEnergyBurned: 320,
    totalDistance: 5000,
  };
  const { items } = await normalizeHealthKit([hk], NOW);
  assert.equal(items.length, 3);
  for (const item of items) {
    assert.ok(item.external_id.length <= 128, `overflow: ${item.external_id.length}`);
  }
  assert.deepEqual(validateCompanionBatch({ items }, NOW), []);
});
