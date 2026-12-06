import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { AppLifecycleState } from "../../../mobile/src/biometricGate.ts";
import { capacitorLifecycle, type OnlineSource, type VisibilitySource, wireBackgroundSync } from "./lifecycle.ts";

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

function fakeAppPlugin() {
  const listeners = new Map<string, Set<(data: unknown) => void>>();
  let removed = 0;
  return {
    get removed() {
      return removed;
    },
    emit(event: string, data?: unknown) {
      for (const listener of listeners.get(event) ?? []) listener(data);
    },
    count: () => [...listeners.values()].reduce((n, set) => n + set.size, 0),
    plugin: {
      async addListener(event: string, listener: (data: unknown) => void) {
        const set = listeners.get(event) ?? new Set();
        set.add(listener);
        listeners.set(event, set);
        return {
          remove: async () => {
            removed++;
            set.delete(listener);
          },
        };
      },
    },
  };
}

function fakeDocument() {
  const listeners = new Set<() => void>();
  const doc = {
    visibilityState: "visible",
    addEventListener: (_: "visibilitychange", listener: () => void) => void listeners.add(listener),
    removeEventListener: (_: "visibilitychange", listener: () => void) => void listeners.delete(listener),
    set(state: string) {
      doc.visibilityState = state;
      for (const listener of listeners) listener();
    },
    listeners,
  };
  return doc satisfies VisibilitySource;
}

describe("capacitorLifecycle", () => {
  it("maps the App plugin's events and removes its listeners on unsubscribe", async () => {
    const app = fakeAppPlugin();
    const states: AppLifecycleState[] = [];
    const stop = capacitorLifecycle({ App: app.plugin }, fakeDocument()).subscribe((state) => states.push(state));
    await tick();
    app.emit("appStateChange", { isActive: false });
    app.emit("pause");
    app.emit("resume");
    app.emit("appStateChange", { isActive: true });
    app.emit("appStateChange", { isActive: "yes" });
    app.emit("appStateChange", null);
    assert.deepEqual(states, ["inactive", "background", "active", "active", "inactive", "inactive"]);
    stop();
    assert.equal(app.removed, 3);
    app.emit("resume");
    assert.equal(states.length, 6);
  });

  it("an unsubscribe before the plugin's handles resolve still removes them, and nothing fires", async () => {
    const app = fakeAppPlugin();
    const states: AppLifecycleState[] = [];
    const stop = capacitorLifecycle({ App: app.plugin }, fakeDocument()).subscribe((state) => states.push(state));
    stop();
    app.emit("resume");
    await tick();
    assert.equal(app.count(), 0);
    assert.deepEqual(states, []);
  });

  it("falls back to visibilitychange without the plugin", () => {
    for (const plugins of [undefined, {}, { App: {} }, { App: { addListener: 1 } }]) {
      const doc = fakeDocument();
      const states: AppLifecycleState[] = [];
      const stop = capacitorLifecycle(plugins, doc).subscribe((state) => states.push(state));
      doc.set("hidden");
      doc.set("visible");
      stop();
      doc.set("hidden");
      assert.deepEqual(states, ["background", "active"]);
      assert.equal(doc.listeners.size, 0);
    }
  });
});

function harness(initiallyReady: boolean) {
  const lifecycleListeners = new Set<(state: AppLifecycleState) => void>();
  const onlineListeners = new Set<() => void>();
  const readyListeners = new Set<() => void>();
  const state = { ready: initiallyReady, syncs: 0 };
  const online: OnlineSource = {
    addEventListener: (_, listener) => void onlineListeners.add(listener),
    removeEventListener: (_, listener) => void onlineListeners.delete(listener),
  };
  const stop = wireBackgroundSync({
    lifecycle: {
      subscribe: (listener) => {
        lifecycleListeners.add(listener);
        return () => lifecycleListeners.delete(listener);
      },
    },
    online,
    onReadyChange: (listener) => {
      readyListeners.add(listener);
      return () => readyListeners.delete(listener);
    },
    ready: () => state.ready,
    sync: async () => {
      state.syncs++;
      throw new Error("ignored");
    },
  });
  return {
    state,
    stop,
    lifecycle: (s: AppLifecycleState) => lifecycleListeners.forEach((l) => l(s)),
    online: () => onlineListeners.forEach((l) => l()),
    setReady(ready: boolean) {
      state.ready = ready;
      readyListeners.forEach((l) => l());
    },
    listeners: () => lifecycleListeners.size + onlineListeners.size + readyListeners.size,
  };
}

describe("wireBackgroundSync", () => {
  it("syncs at start, on foreground and on reconnect, only while ready", () => {
    const h = harness(true);
    assert.equal(h.state.syncs, 1);
    h.lifecycle("active");
    h.online();
    assert.equal(h.state.syncs, 3);
    h.lifecycle("background");
    h.lifecycle("inactive");
    assert.equal(h.state.syncs, 3);
    h.setReady(false);
    h.lifecycle("active");
    h.online();
    assert.equal(h.state.syncs, 3);
  });

  it("syncs when the relay session comes up, once per transition", () => {
    const h = harness(false);
    assert.equal(h.state.syncs, 0);
    h.setReady(true);
    h.setReady(true);
    assert.equal(h.state.syncs, 1);
    h.setReady(false);
    h.setReady(true);
    assert.equal(h.state.syncs, 2);
  });

  it("stops listening when disposed", () => {
    const h = harness(true);
    h.stop();
    assert.equal(h.listeners(), 0);
  });
});
