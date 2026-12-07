import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ARCHIVE_UNDO_MS, createUndoSlot, type UndoTimers } from "./archiveUndo.ts";

/** A clock the test advances by hand. */
function manualTimers() {
  let now = 0;
  let next = 1;
  const pending = new Map<number, { at: number; callback: () => void }>();
  const timers: UndoTimers = {
    set(callback, ms) {
      const handle = next++;
      pending.set(handle, { at: now + ms, callback });
      return handle;
    },
    clear(handle) {
      pending.delete(handle as number);
    },
  };
  return {
    timers,
    get pending() {
      return pending.size;
    },
    advance(ms: number) {
      now += ms;
      for (const [handle, timer] of [...pending]) {
        if (timer.at <= now) {
          pending.delete(handle);
          timer.callback();
        }
      }
    },
  };
}

function setup() {
  const clock = manualTimers();
  const seen: (string | undefined)[] = [];
  const slot = createUndoSlot<string>((item) => seen.push(item), clock.timers);
  return { clock, seen, slot };
}

/** Issue #70: `Chat archived. [Undo]`. */
describe("archive undo", () => {
  it("is offered for six seconds", () => {
    assert.equal(ARCHIVE_UNDO_MS, 6000);
    const { clock, seen, slot } = setup();
    slot.offer("a");
    clock.advance(ARCHIVE_UNDO_MS - 1);
    assert.equal(slot.current(), "a");
    clock.advance(1);
    assert.equal(slot.current(), undefined);
    assert.deepEqual(seen, ["a", undefined]);
    assert.equal(slot.take(), undefined, "too late to undo");
  });

  it("Undo takes the item once and stops its timer", () => {
    const { clock, seen, slot } = setup();
    slot.offer("a");
    assert.equal(slot.take(), "a");
    assert.equal(clock.pending, 0);
    assert.equal(slot.take(), undefined, "a second click does nothing");
    clock.advance(ARCHIVE_UNDO_MS);
    assert.deepEqual(seen, ["a", undefined]);
  });

  it("a newer archive replaces the offer and restarts the six seconds", () => {
    const { clock, seen, slot } = setup();
    slot.offer("a");
    clock.advance(4000);
    slot.offer("b");
    assert.equal(clock.pending, 1, "the first timer is cleared");
    clock.advance(4000);
    assert.equal(slot.current(), "b", "the first timer must not end the second offer");
    clock.advance(2000);
    assert.equal(slot.current(), undefined);
    assert.deepEqual(seen, ["a", "b", undefined]);
  });

  it("clear (dismiss or unmount) drops the offer and its timer", () => {
    const { clock, seen, slot } = setup();
    slot.offer("a");
    slot.clear();
    assert.equal(clock.pending, 0, "no timer outlives the view");
    slot.clear();
    clock.advance(ARCHIVE_UNDO_MS);
    assert.deepEqual(seen, ["a", undefined]);
    // A remount (React's StrictMode runs effects twice) can offer again.
    slot.offer("b");
    assert.equal(slot.current(), "b");
  });
});
