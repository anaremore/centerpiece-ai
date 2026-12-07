import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  createStreamStore,
  type FrameScheduler,
  REASONING_TAIL_CHARS,
  statusLabel,
} from "./streamStore.ts";

/** A frame clock the test advances by hand. */
function manualFrames() {
  const pending = new Map<number, () => void>();
  let next = 1;
  const frames: FrameScheduler = {
    request(callback) {
      const handle = next++;
      pending.set(handle, callback);
      return handle;
    },
    cancel(handle) {
      pending.delete(handle);
    },
  };
  return {
    frames,
    get pending() {
      return pending.size;
    },
    tick() {
      const due = [...pending.values()];
      pending.clear();
      for (const callback of due) callback();
    },
  };
}

function setup() {
  const clock = manualFrames();
  const store = createStreamStore(clock.frames);
  let notified = 0;
  store.subscribe(() => notified++);
  return { clock, store, notified: () => notified };
}

describe("streamStore", () => {
  it("coalesces 50 deltas in one frame into a single notification", () => {
    const { clock, store, notified } = setup();
    for (let i = 0; i < 50; i++) store.appendAnswer(`t${i} `);
    assert.equal(notified(), 0, "nothing is committed before the frame");
    assert.equal(store.getSnapshot().answer, "");
    assert.equal(clock.pending, 1, "only one frame is requested");
    clock.tick();
    assert.equal(notified(), 1);
    assert.equal(store.getSnapshot().answer.split(" ").filter(Boolean).length, 50);
    clock.tick();
    assert.equal(notified(), 1, "an idle frame notifies nobody");
  });

  it("keeps the snapshot referentially stable between commits", () => {
    const { clock, store } = setup();
    store.appendAnswer("a");
    clock.tick();
    const first = store.getSnapshot();
    assert.equal(store.getSnapshot(), first);
    store.appendAnswer("b");
    assert.equal(store.getSnapshot(), first, "pending text does not change the snapshot");
    clock.tick();
    const second = store.getSnapshot();
    assert.notEqual(second, first);
    assert.equal(second.answer, "ab");
    assert.equal(second.version, first.version + 1);
  });

  it("flush() commits at once and cancels the pending frame", () => {
    const { clock, store, notified } = setup();
    store.appendAnswer("Hello");
    store.appendReasoning("hmm");
    assert.equal(clock.pending, 1);
    store.flush();
    assert.equal(clock.pending, 0);
    assert.equal(notified(), 1);
    assert.deepEqual(
      { answer: store.getSnapshot().answer, reasoning: store.getSnapshot().reasoning },
      { answer: "Hello", reasoning: "hmm" },
    );
    store.flush();
    assert.equal(notified(), 1, "flushing with nothing pending notifies nobody");
  });

  it("keeps only the last 4,000 characters of reasoning", () => {
    const { store } = setup();
    store.appendReasoning("x".repeat(REASONING_TAIL_CHARS));
    store.appendReasoning("END");
    store.flush();
    const { reasoning } = store.getSnapshot();
    assert.equal(REASONING_TAIL_CHARS, 4000);
    assert.equal(reasoning.length, 4000);
    assert.ok(reasoning.endsWith("END"));
  });

  it("reset() cancels a pending frame and empties the store", () => {
    const { clock, store, notified } = setup();
    store.appendAnswer("old");
    store.flush();
    store.appendAnswer(" stale");
    assert.equal(clock.pending, 1);
    store.reset();
    assert.equal(clock.pending, 0, "the stale frame is cancelled");
    assert.equal(store.getSnapshot().answer, "");
    assert.equal(notified(), 2);
    clock.tick();
    assert.equal(store.getSnapshot().answer, "", "stale text never resurfaces");
    store.appendAnswer("new");
    clock.tick();
    assert.equal(store.getSnapshot().answer, "new");
  });

  it("stops notifying after unsubscribe", () => {
    const clock = manualFrames();
    const store = createStreamStore(clock.frames);
    let calls = 0;
    const off = store.subscribe(() => calls++);
    store.appendAnswer("a");
    clock.tick();
    off();
    store.appendAnswer("b");
    clock.tick();
    assert.equal(calls, 1);
  });

  describe("status (Issue #28)", () => {
    const loading = { phase: "loading_model", model: "qwen3.5:9b" } as const;

    it("shows a status at once, without waiting for a frame", () => {
      const { clock, store, notified } = setup();
      store.setStatus(loading);
      assert.equal(notified(), 1);
      assert.equal(clock.pending, 0);
      assert.deepEqual(store.getSnapshot().status, loading);
      assert.equal(statusLabel(store.getSnapshot().status!), "Loading qwen3.5:9b…");
      assert.equal(statusLabel({ phase: "loading_model" }), "Loading local model…");
    });

    it("is cleared by the first answer chunk", () => {
      const { clock, store } = setup();
      store.setStatus(loading);
      store.appendAnswer("Hi");
      clock.tick();
      assert.equal(store.getSnapshot().status, null);
      assert.equal(store.getSnapshot().answer, "Hi");
    });

    it("is cleared by the first reasoning chunk", () => {
      const { clock, store } = setup();
      store.setStatus(loading);
      store.appendReasoning("Hmm");
      clock.tick();
      assert.equal(store.getSnapshot().status, null);
    });

    it("is cleared by reset", () => {
      const { store, notified } = setup();
      store.setStatus(loading);
      store.reset();
      assert.equal(notified(), 2);
      assert.equal(store.getSnapshot().status, null);
    });

    it("is ignored once the model has started to answer", () => {
      const { clock, store } = setup();
      store.appendReasoning("Hmm");
      store.setStatus(loading);
      clock.tick();
      assert.equal(store.getSnapshot().status, null);
    });
  });

  describe("running_tool status (Issue #70)", () => {
    const running = { phase: "running_tool", label: "Adjusting lights…" } as const;

    it("is labelled with the daemon's words, a fallback, or a cut label", () => {
      assert.equal(statusLabel(running), "Adjusting lights…");
      assert.equal(statusLabel({ phase: "running_tool" }), "Running a tool…");
      assert.equal(statusLabel({ phase: "running_tool", label: "   " }), "Running a tool…");
      assert.equal(statusLabel({ phase: "running_tool", label: "x".repeat(500) }).length, 80);
    });

    // Fails without the fix: every status was dropped once the first round had said anything.
    it("shows after the model's first words, and the next chunk clears it", () => {
      const { clock, store, notified } = setup();
      store.appendAnswer("Sure, ");
      clock.tick();
      const before = notified();
      store.setStatus(running);
      assert.equal(notified(), before + 1);
      assert.deepEqual(store.getSnapshot().status, running);
      assert.equal(store.getSnapshot().answer, "Sure, ");
      store.appendAnswer("done.");
      clock.tick();
      assert.equal(store.getSnapshot().status, null);
      assert.equal(store.getSnapshot().answer, "Sure, done.");
    });

    it("is cleared by the next reasoning chunk and by setStatus(null)", () => {
      const { clock, store } = setup();
      store.appendReasoning("Hmm");
      store.setStatus(running);
      assert.deepEqual(store.getSnapshot().status, running);
      store.appendReasoning(" ok");
      clock.tick();
      assert.equal(store.getSnapshot().status, null);
      store.setStatus(running);
      store.setStatus(null);
      assert.equal(store.getSnapshot().status, null);
    });
  });
});
