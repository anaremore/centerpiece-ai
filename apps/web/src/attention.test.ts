import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { needsAttention } from "./attention.ts";

const now = Date.parse("2026-12-07T12:00:00Z");
const urgent = { severity: "urgent" as const, acknowledged: false, snoozed_until: null };

describe("Pulse attention dot (Issue #94)", () => {
  it("is silent with nothing waiting, and while nothing is known", () => {
    assert.equal(needsAttention({ now }), false);
    assert.equal(needsAttention({ approvals: [], insights: [], now }), false);
  });

  it("shows for a tool call waiting on a decision or a run", () => {
    assert.equal(needsAttention({ approvals: [{ status: "pending" }], now }), true);
    assert.equal(needsAttention({ approvals: [{ status: "approved" }], now }), true);
  });

  it("stays silent for settled approvals", () => {
    for (const status of ["denied", "executed", "expired"] as const) {
      assert.equal(
        needsAttention({ approvals: [{ status }], now }),
        false,
        status,
      );
    }
  });

  it("shows for an active urgent insight only", () => {
    assert.equal(needsAttention({ insights: [urgent], now }), true);
    assert.equal(needsAttention({ insights: [{ ...urgent, severity: "warning" }], now }), false);
    assert.equal(needsAttention({ insights: [{ ...urgent, severity: "info" }], now }), false);
    assert.equal(needsAttention({ insights: [{ ...urgent, acknowledged: true }], now }), false);
    assert.equal(
      needsAttention({ insights: [{ ...urgent, snoozed_until: "2026-12-07T13:00:00Z" }], now }),
      false,
      "snoozed",
    );
    assert.equal(
      needsAttention({ insights: [{ ...urgent, snoozed_until: "2026-12-07T11:00:00Z" }], now }),
      true,
      "the snooze ran out",
    );
  });
});
