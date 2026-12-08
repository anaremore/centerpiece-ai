import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  RUBBER_MAX_PX,
  SHEET_DISMISS_PX,
  sheetDismisses,
  sheetOffset,
  STEP_PX,
  swipeAxis,
  swipeOutcome,
  Velocity,
} from "./dragModel.ts";

describe("bottom sheet drag (Issue #94)", () => {
  it("follows the finger down", () => {
    assert.equal(sheetOffset(0), 0);
    assert.equal(sheetOffset(42), 42);
    assert.equal(sheetOffset(300), 300);
  });

  it("rubber-bands upward, resisting more the further it goes and never passing the cap", () => {
    const a = sheetOffset(-20);
    const b = sheetOffset(-80);
    const c = sheetOffset(-10_000);
    assert.ok(a < 0 && a > -20, `${a} resists`);
    assert.ok(b < a, "further up still moves up");
    assert.ok(b - a > -60, "but by less than the finger");
    assert.ok(c > -RUBBER_MAX_PX, `${c} stays under the cap`);
    assert.equal(sheetOffset(Number.NaN), 0);
  });

  it("dismisses past 96px or on a downward flick, never on an upward drag", () => {
    assert.equal(sheetDismisses(SHEET_DISMISS_PX, 0), false, "exactly at the line stays");
    assert.equal(sheetDismisses(SHEET_DISMISS_PX + 1, 0), true);
    assert.equal(sheetDismisses(20, 0.6), true, "a short fast flick");
    assert.equal(sheetDismisses(20, 0.4), false, "a short slow drag snaps back");
    assert.equal(sheetDismisses(-200, 5), false);
    assert.equal(sheetDismisses(0, 5), false);
  });
});

describe("Velocity", () => {
  it("measures the last move in px/ms", () => {
    const v = new Velocity();
    v.add({ x: 0, y: 0, t: 0 });
    v.add({ x: 0, y: 10, t: 16 });
    v.add({ x: 0, y: 26, t: 32 });
    assert.deepEqual(v.at(40), { vx: 0, vy: 1 });
  });

  it("is zero after a pause before letting go, so a held drag is no flick", () => {
    const v = new Velocity();
    v.add({ x: 0, y: 0, t: 0 });
    v.add({ x: 0, y: 30, t: 16 });
    assert.deepEqual(v.at(400), { vx: 0, vy: 0 });
  });

  it("starts afresh when samples are far apart", () => {
    const v = new Velocity();
    v.add({ x: 0, y: 0, t: 0 });
    v.add({ x: 0, y: 100, t: 500 });
    assert.deepEqual(v.at(500), { vx: 0, vy: 0 });
  });

  it("is zero with a single sample", () => {
    const v = new Velocity();
    v.add({ x: 5, y: 5, t: 0 });
    assert.deepEqual(v.at(1), { vx: 0, vy: 0 });
  });
});

describe("lightbox swipe (Issue #94)", () => {
  it("waits for the slop, then locks to the dominant axis", () => {
    assert.equal(swipeAxis(3, 4), "pending");
    assert.equal(swipeAxis(20, 5), "x");
    assert.equal(swipeAxis(-20, 5), "x");
    assert.equal(swipeAxis(5, 20), "y");
  });

  const base = { dx: 0, dy: 0, vx: 0, vy: 0, many: true };

  it("swipes left to the next image and right to the previous", () => {
    assert.equal(swipeOutcome({ ...base, axis: "x", dx: -STEP_PX }), "next");
    assert.equal(swipeOutcome({ ...base, axis: "x", dx: STEP_PX }), "prev");
    assert.equal(swipeOutcome({ ...base, axis: "x", dx: -30 }), "none", "a short slow swipe");
    assert.equal(swipeOutcome({ ...base, axis: "x", dx: -30, vx: -0.8 }), "next", "a flick");
    assert.equal(swipeOutcome({ ...base, axis: "x", dx: 30, vx: 0.8 }), "prev", "a flick");
  });

  it("never steps with a single image", () => {
    assert.equal(swipeOutcome({ ...base, many: false, axis: "x", dx: -200, vx: -2 }), "none");
  });

  it("closes on a swipe down only", () => {
    assert.equal(swipeOutcome({ ...base, axis: "y", dy: 120 }), "close");
    assert.equal(swipeOutcome({ ...base, axis: "y", dy: 20, vy: 0.9 }), "close");
    assert.equal(swipeOutcome({ ...base, axis: "y", dy: -200, vy: -2 }), "none", "up never closes");
    assert.equal(swipeOutcome({ ...base, axis: "y", dy: 40 }), "none");
  });

  it("does nothing for a tap", () => {
    assert.equal(swipeOutcome({ ...base, axis: "pending", dx: 2, dy: 2, vx: 3, vy: 3 }), "none");
  });
});
