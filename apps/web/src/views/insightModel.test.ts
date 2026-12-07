import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isActiveInsight, MAX_SNOOZE_MINUTES, minutesUntilTomorrowMorning } from "./insightModel.ts";

describe("minutesUntilTomorrowMorning (Issue #69)", () => {
  it("snoozes until 09:00 local time the next day", () => {
    const evening = new Date(2026, 11, 7, 21, 30);
    assert.equal(minutesUntilTomorrowMorning(evening), 11 * 60 + 30);
    const early = new Date(2026, 11, 7, 0, 15);
    assert.equal(minutesUntilTomorrowMorning(early), 32 * 60 + 45, "after midnight, tomorrow is the next date");
  });

  it("crosses month and year ends", () => {
    const newYearsEve = new Date(2026, 11, 31, 23, 0);
    assert.equal(minutesUntilTomorrowMorning(newYearsEve), 10 * 60);
  });

  it("stays within the daemon's 1 minute to 7 days", () => {
    for (let hour = 0; hour < 24; hour += 1) {
      const minutes = minutesUntilTomorrowMorning(new Date(2026, 5, 1, hour, 59, 59));
      assert.ok(minutes >= 1 && minutes <= MAX_SNOOZE_MINUTES, `${hour}: ${minutes}`);
      assert.ok(Number.isInteger(minutes));
    }
  });
});

describe("isActiveInsight (Issue #69)", () => {
  const now = Date.parse("2026-12-07T12:00:00Z");

  it("hides acknowledged and currently snoozed insights", () => {
    assert.equal(isActiveInsight({ acknowledged: true }, now), false);
    assert.equal(isActiveInsight({ acknowledged: false, snoozed_until: "2026-12-07T13:00:00Z" }, now), false);
  });

  it("shows an insight whose snooze has ended, or that was never snoozed", () => {
    assert.equal(isActiveInsight({ acknowledged: false }, now), true);
    assert.equal(isActiveInsight({ acknowledged: false, snoozed_until: null }, now), true);
    assert.equal(isActiveInsight({ acknowledged: false, snoozed_until: "2026-12-07T11:59:59Z" }, now), true);
    assert.equal(isActiveInsight({ acknowledged: false, snoozed_until: "not a date" }, now), true);
  });
});
