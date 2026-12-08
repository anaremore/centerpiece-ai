import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  acceptsPointer,
  crossedDeep,
  DEEP_FRACTION,
  EDGE_GUARD_PX,
  FLICK_MIN_PX,
  hapticTick,
  LOCK_SLOP_PX,
  moveSwipe,
  pxOf,
  releaseSwipe,
  restingOffset,
  SNAP_PX,
  type SwipeState,
  startSwipe,
} from "./chatSwipeModel.ts";

/** Issue #93: the phone chat list's progressive left-swipe. */

const WIDTH = 400;
const phone = { innerWidth: 412, safeLeft: 0, safeRight: 0 };
const touch = (clientX: number, clientY = 300) => ({ clientX, clientY, pointerType: "touch" });

/** Drags from (200, 300) through each `[dx, dy, ms]` step (cumulative from the start). */
function drag(steps: [number, number, number][], open = false, width = WIDTH): SwipeState {
  let state = startSwipe(200, 300, 0, width, open);
  for (const [dx, dy, t] of steps) state = moveSwipe(state, 200 + dx, 300 + dy, t);
  return state;
}

describe("edge-back guard", () => {
  it("leaves both bezels' back-gesture zones to the system", () => {
    assert.equal(EDGE_GUARD_PX, 28);
    assert.equal(acceptsPointer(touch(0), phone), false);
    assert.equal(acceptsPointer(touch(27.9), phone), false);
    assert.equal(acceptsPointer(touch(28), phone), true);
    assert.equal(acceptsPointer(touch(412 - 28), phone), true);
    assert.equal(acceptsPointer(touch(412 - 27.9), phone), false);
    assert.equal(acceptsPointer(touch(411), phone), false);
  });

  it("widens each zone by that side's safe-area inset", () => {
    const notched = { innerWidth: 412, safeLeft: 24, safeRight: 16 };
    assert.equal(acceptsPointer(touch(51), notched), false);
    assert.equal(acceptsPointer(touch(52), notched), true);
    assert.equal(acceptsPointer(touch(412 - 44), notched), true);
    assert.equal(acceptsPointer(touch(412 - 43), notched), false);
  });

  it("never swipes for a mouse, but does for a pen", () => {
    assert.equal(acceptsPointer({ ...touch(200), pointerType: "mouse" }, phone), false);
    assert.equal(acceptsPointer({ ...touch(200), pointerType: "pen" }, phone), true);
  });
});

describe("scroll-first angle lock", () => {
  it("waits inside the slop", () => {
    const state = drag([[-9, 9, 16]]);
    assert.equal(state.phase, "pending");
    assert.equal(state.offset, 0);
  });

  it("gives a vertical move to the list, for good", () => {
    const state = drag([[0, LOCK_SLOP_PX + 1, 16]]);
    assert.equal(state.phase, "scroll");
    // A later sideways move cannot take it back.
    assert.equal(moveSwipe(state, 0, 300, 32).phase, "scroll");
    assert.equal(moveSwipe(state, 0, 300, 32).offset, 0);
  });

  it("locks a swipe only when clearly horizontal (|dx| > 1.6 |dy|)", () => {
    assert.equal(drag([[-10, 0, 16]]).phase, "swipe");
    assert.equal(drag([[-16, 9, 16]]).phase, "swipe");
    // 14 / 9 < 1.6: not yet horizontal enough, still inside the vertical slop.
    assert.equal(drag([[-14, 9, 16]]).phase, "pending");
    // Diagonal past the slop: scrolling wins.
    assert.equal(drag([[-15, 12, 16]]).phase, "scroll");
  });

  it("swipes only leftward from rest; an open row may be swiped back right", () => {
    assert.equal(drag([[20, 0, 16]]).phase, "scroll");
    const reopened = drag([[20, 0, 16]], true);
    assert.equal(reopened.phase, "swipe");
    assert.equal(reopened.offset, -SNAP_PX + 20);
  });

  it("tracks the finger and never slides right of rest or past the row", () => {
    assert.equal(drag([[-60, 2, 16]]).offset, -60);
    assert.equal(drag([[-60, 0, 16], [40, 0, 32]]).offset, 0);
    assert.equal(drag([[-60, 0, 16], [-900, 0, 32]]).offset, -WIDTH);
  });
});

describe("release", () => {
  it("does nothing for a tap or a scroll", () => {
    assert.equal(releaseSwipe(drag([[-3, 2, 80]])), "none");
    assert.equal(releaseSwipe(drag([[0, 40, 80]])), "none");
  });

  it("snaps a short swipe open on the two actions, and a shorter one back", () => {
    const opened = drag([[-20, 0, 100], [-80, 0, 400], [-80, 0, 600]]);
    assert.equal(releaseSwipe(opened), "open");
    assert.equal(restingOffset("open", opened), -SNAP_PX);
    const back = drag([[-20, 0, 100], [-50, 0, 400], [-50, 0, 600]]);
    assert.equal(releaseSwipe(back), "close");
    assert.equal(restingOffset("close", back), 0);
  });

  it("commits a deep swipe (52% of the row), with the pill already showing", () => {
    const deepAt = Math.ceil(DEEP_FRACTION * WIDTH);
    const almost = drag([[-20, 0, 100], [-(deepAt - 1), 0, 900], [-(deepAt - 1), 0, 1200]]);
    assert.equal(almost.deep, false);
    assert.equal(releaseSwipe(almost), "open");
    const deep = drag([[-20, 0, 100], [-deepAt, 0, 900], [-deepAt, 0, 1200]]);
    assert.equal(deep.deep, true);
    assert.equal(releaseSwipe(deep), "commit");
    assert.equal(restingOffset("commit", deep), -WIDTH);
  });

  it("commits a fast leftward flick once it has travelled 88px, and only opens a shorter one", () => {
    // ~1 px/ms leftward.
    const flick = drag([[-12, 0, 10], [-50, 0, 50], [-FLICK_MIN_PX, 0, 88]]);
    assert.ok(flick.vx < -0.65);
    assert.equal(flick.deep, false);
    assert.equal(releaseSwipe(flick), "commit");
    const short = drag([[-12, 0, 10], [-40, 0, 40], [-60, 0, 60]]);
    assert.equal(releaseSwipe(short), "open");
  });

  it("closes an open row flicked right", () => {
    const state = drag([[12, 0, 10], [40, 0, 40]], true);
    assert.ok(state.vx > 0.65);
    assert.equal(releaseSwipe(state), "close");
  });

  it("preserves flick velocity across a short pointerup gap, but clears it after a pause", () => {
    const flick = drag([[-12, 0, 10], [-96, 0, 80]]);
    assert.equal(releaseSwipe(flick, 88), "commit");
    assert.equal(releaseSwipe(flick, 250), "open");
    const closeFlick = drag([[12, 0, 10], [48, 0, 40]], true);
    assert.equal(releaseSwipe(closeFlick, 48), "close");
  });

  it("lets a finger that stops before lifting decide by distance, not a stale flick", () => {
    let state = drag([[-12, 0, 10], [-60, 0, 60]]);
    state = moveSwipe(state, 140, 300, 400);
    state = moveSwipe(state, 140, 300, 700);
    assert.ok(Math.abs(state.vx) < 0.65);
    assert.equal(releaseSwipe(state), "close");
  });

  it("never deletes: a release is only none, close, open or commit (archive)", () => {
    const outcomes = new Set<string>();
    for (const dx of [-5, -30, -70, -120, -200, -260, -400]) {
      for (const t of [20, 200, 2000]) {
        // Fast and slow, ending on the move or after resting still.
        outcomes.add(releaseSwipe(drag([[-12, 0, 1], [dx, 0, t]])));
        outcomes.add(releaseSwipe(drag([[-12, 0, 1], [dx, 0, t], [dx, 0, t + 600]])));
      }
    }
    assert.deepEqual([...outcomes].sort(), ["close", "commit", "open"]);
    assert.ok(![...outcomes].includes("delete"));
  });
});

describe("haptic tick", () => {
  it("ticks once, on crossing into the deep state", () => {
    const deepAt = Math.ceil(DEEP_FRACTION * WIDTH);
    const before = drag([[-20, 0, 100], [-(deepAt - 5), 0, 500]]);
    const after = moveSwipe(before, 200 - deepAt, 300, 520);
    assert.equal(crossedDeep(before, after), true);
    assert.equal(crossedDeep(after, moveSwipe(after, 200 - deepAt - 20, 300, 540)), false);
    assert.equal(crossedDeep(after, before), false);
  });

  it("prefers Capacitor Haptics, falls back to an 8ms vibration, and is silent under reduced motion", () => {
    const calls: unknown[] = [];
    const impact = (options: unknown) => {
      calls.push(options);
      return Promise.reject(new Error("not implemented"));
    };
    const vibrate = (ms: number) => calls.push(ms);
    assert.equal(hapticTick({ reducedMotion: false, impact, vibrate }), "impact");
    assert.deepEqual(calls, [{ style: "LIGHT" }]);
    calls.length = 0;
    assert.equal(hapticTick({ reducedMotion: false, vibrate }), "vibrate");
    assert.deepEqual(calls, [8]);
    calls.length = 0;
    assert.equal(hapticTick({ reducedMotion: true, impact, vibrate }), "none");
    assert.equal(hapticTick({ reducedMotion: false }), "none");
    assert.deepEqual(calls, []);
  });

  it("survives a throwing haptics bridge", () => {
    const impact = () => {
      throw new Error("bridge gone");
    };
    assert.equal(hapticTick({ reducedMotion: false, impact }), "impact");
    assert.equal(
      hapticTick({
        reducedMotion: false,
        vibrate: () => {
          throw new Error("blocked");
        },
      }),
      "none",
    );
  });
});

describe("safe-area reading", () => {
  it("reads a resolved px length, and anything else as 0", () => {
    assert.equal(pxOf("24px"), 24);
    assert.equal(pxOf(" 47.5px"), 47.5);
    assert.equal(pxOf(""), 0);
    assert.equal(pxOf(undefined), 0);
    assert.equal(pxOf("env(safe-area-inset-left, 0px)"), 0);
    assert.equal(pxOf("-3px"), 0);
  });
});

describe("ChatListRow wiring", () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/gu, "\n");
  const chat = read("./Chat.tsx");
  const threadRow = read("./chat/ThreadRow.tsx");
  const sidebar = read("./chat/ThreadSidebar.tsx");
  const row = threadRow.slice(threadRow.indexOf("export function ChatListRow("), threadRow.indexOf("const rowAction ="));

  it("lets the list scroll vertically while the row takes horizontal drags", () => {
    assert.match(row, /className="relative flex touch-pan-y /u);
  });

  it("moves the row by transform from refs, never by React state, while dragging", () => {
    assert.ok(!/useState/u.test(row), "no state in the row");
    assert.match(row, /slide\.style\.transform = offset === 0 \? "" : `translate3d\(\$\{offset\}px, 0, 0\)`;/u);
    assert.match(row, /if \(crossedDeep\(held\.state, next\)\) hapticTick\(browserHapticEnv\(\)\);/u);
  });

  it("swallows the click that ends a swipe", () => {
    assert.match(row, /onClickCapture=\{\(event\) => \{\s+if \(!swallowClick\.current\) return;/u);
  });

  it("hides the closed underlay's buttons from screen readers and Tab", () => {
    assert.match(row, /aria-hidden=\{!open\}/u);
    assert.equal(row.match(/tabIndex=\{open \? 0 : -1\}/gu)?.length, 2);
  });

  it("archives on commit, and Delete… only opens the confirmation", () => {
    assert.match(row, /flushSync\(onArchive\);/u);
    assert.ok(!/onDelete\(\)|flushSync\(onDelete\)/u.test(row.slice(row.indexOf("function finish"))));
    assert.match(chat, /onDelete=\{list\.setDeleting\}/u);
    assert.match(chat, /onArchive=\{\(item\) =>\s*void \(item\.archived_at \? list\.unarchiveThread\(item\) : list\.archiveThread\(item\)\)\s*\}/u);
  });

  it("keeps one row open, closed by scrolling, filters, search and taps", () => {
    const list = sidebar.slice(sidebar.indexOf("export function ChatList("), sidebar.indexOf("function SearchHits("));
    assert.match(list, /const \[swipedId, setSwipedId\] = useState<string>\(\);/u);
    assert.match(list, /onScroll=\{\(\) => swipedId !== undefined && closeSwipe\(\)\}/u);
    assert.match(list, /onClick=\{\(\) => \{\s+closeSwipe\(\);\s+setFilter\(choice\.id\);/u);
    assert.match(list, /closeSwipe\(\);\s+setQuery\(event\.target\.value\);/u);
    assert.match(list, /onOpen=\{\(\) => \(swipedId === undefined \? onOpen\(item\) : closeSwipe\(\)\)\}/u);
    assert.match(list, /onSwipeStart=\{\(\) => swipedId !== undefined && swipedId !== item\.id && closeSwipe\(\)\}/u);
  });
});
