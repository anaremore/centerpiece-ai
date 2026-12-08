import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  backgroundSyncView,
  grantedLabel,
  healthConnectView,
  lastSyncLabel,
  summarizeSync,
  syncResultLabel,
} from "./healthConnectModel.ts";

const ALL = [
  "StepsRecord",
  "SleepSessionRecord",
  "RestingHeartRateRecord",
  "ExerciseSessionRecord",
  "WeightRecord",
  "NutritionRecord",
] as const;
const status = (over: Partial<Parameters<typeof healthConnectView>[0]> = {}) => ({
  available: true,
  needsUpdate: false,
  granted: [] as (typeof ALL)[number][],
  connected: false,
  lastSyncAt: null as number | null,
  background: null as { supported: boolean; permitted: boolean; enabled: boolean } | null,
  ...over,
});

describe("Health Connect card (Issue #75)", () => {
  it("offers Connect until something is granted, then Sync now", () => {
    assert.equal(healthConnectView(status()).action, "connect");
    assert.equal(healthConnectView(status()).badge.label, "Not connected");
    const partial = healthConnectView(status({ granted: ["NutritionRecord", "WeightRecord"] }));
    assert.equal(partial.action, "sync");
    assert.equal(partial.canAskMore, true);
    assert.equal(partial.badge.label, "Partly connected");
    assert.equal(partial.detail, "Reading weight and meals and macros.");
    const full = healthConnectView(status({ granted: [...ALL], connected: true }));
    assert.deepEqual([full.action, full.canAskMore, full.badge.label], ["sync", false, "Connected"]);
  });

  it("offers nothing to tap when Health Connect is missing or must be updated", () => {
    const missing = healthConnectView(status({ available: false }));
    assert.equal(missing.action, null);
    assert.equal(missing.badge.label, "Not available");
    const update = healthConnectView(status({ available: false, needsUpdate: true }));
    assert.equal(update.action, null);
    assert.match(update.detail, /Update Health Connect/);
  });

  it("names granted types in a fixed order", () => {
    assert.equal(grantedLabel([]), "nothing yet");
    assert.equal(grantedLabel(["SleepSessionRecord"]), "sleep");
    assert.equal(grantedLabel(["NutritionRecord", "StepsRecord", "SleepSessionRecord"]), "steps, sleep and meals and macros");
  });

  it("says when it last synced and what a sync did", () => {
    const now = Date.parse("2026-12-07T12:00:00Z");
    const synced = (lastSyncAt: number | null) => status({ granted: ["StepsRecord"], lastSyncAt });
    assert.equal(lastSyncLabel(synced(null), now), null);
    assert.equal(lastSyncLabel(synced(now - 10_000), now), "Last synced just now");
    assert.equal(lastSyncLabel(synced(now - 5 * 60_000), now), "Last synced 5 min ago");
    assert.equal(lastSyncLabel(synced(now - 3 * 3_600_000), now), "Last synced 3 h ago");
    assert.equal(syncResultLabel({ queued: 0, sent: 0, failed: false }), "Up to date.");
    assert.match(syncResultLabel({ queued: 4, sent: 0, failed: false }), /Saved on this phone/);
    assert.equal(syncResultLabel({ queued: 4, sent: 1, failed: false }), "Sent 1 update.");
    assert.match(syncResultLabel({ queued: 0, sent: 0, failed: true }), /Could not sync/);
  });

  it("never says it synced while nothing is shared (#75 live test, Pixel 8)", () => {
    const now = Date.parse("2026-12-07T12:00:00Z");
    // A sync ran a moment ago (shares, notifications), but no Health Connect type is granted.
    assert.equal(lastSyncLabel(status({ granted: [], lastSyncAt: now - 10_000 }), now), null);
    assert.equal(lastSyncLabel(status({ available: false, granted: [], lastSyncAt: now - 10_000 }), now), null);
    assert.equal(lastSyncLabel(status({ granted: ["WeightRecord"], lastSyncAt: now - 10_000 }), now), "Last synced just now");
  });

  it("offers the background switch only when supported and something is shared (Issue #89)", () => {
    const supported = { supported: true, permitted: false, enabled: false };
    assert.equal(backgroundSyncView(status({ granted: ["StepsRecord"] })), null, "older shim: no switch");
    assert.equal(
      backgroundSyncView(status({ granted: ["StepsRecord"], background: { ...supported, supported: false } })),
      null,
      "Health Connect without background reads: no switch",
    );
    assert.equal(backgroundSyncView(status({ background: supported })), null, "nothing shared: no switch");
    assert.equal(backgroundSyncView(status({ available: false, granted: ["StepsRecord"], background: supported })), null);
    const off = backgroundSyncView(status({ granted: ["StepsRecord"], background: supported }))!;
    assert.equal(off.on, false);
    assert.match(off.detail, /asks Health Connect for background access/);
    const on = backgroundSyncView(status({ granted: ["StepsRecord"], background: { supported: true, permitted: true, enabled: true } }))!;
    assert.equal(on.on, true);
    assert.match(on.detail, /every 4 hours/);
    // Scheduled, but the user revoked background reads in Health Connect: shown off, tap asks again.
    const revoked = backgroundSyncView(status({ granted: ["StepsRecord"], background: { supported: true, permitted: false, enabled: true } }))!;
    assert.equal(revoked.on, false);
    assert.match(revoked.detail, /turned off in Health Connect/);
  });

  it("summarizes a background sync, failing on a health or delivery error only", () => {
    assert.deepEqual(summarizeSync({ queued: 3, drain: { sent: 2 }, errors: {} }), { queued: 3, sent: 2, failed: false });
    assert.equal(summarizeSync({ queued: 0, drain: null, errors: { drain: "unavailable" } }).failed, true);
    assert.equal(summarizeSync({ queued: 0, drain: { sent: 0 }, errors: { health: "unavailable" } }).failed, true);
    assert.equal(summarizeSync({ queued: 1, drain: { sent: 1 }, errors: { share: "unavailable" } }).failed, false);
  });
});
