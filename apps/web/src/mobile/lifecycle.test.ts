import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { AppLifecycleState } from "../../../mobile/src/biometricGate.ts";
import {
  backAction,
  type BackButtonHost,
  capacitorLifecycle,
  type OnlineSource,
  type VisibilitySource,
  wireBackButton,
  wireBackgroundSync,
} from "./lifecycle.ts";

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

// Issue #64: Android's system Back and edge-back gesture.
describe("backAction", () => {
  const thread = "/chat/0b7e9a52-3c1d-4f7a-9e2b-6d8c1a4f5e30";

  it("minimizes immediately while LockScreen is active, never mutating inert UI behind it", () => {
    for (const pathname of ["/", "/chat/new", thread, "/pulse"]) {
      assert.equal(
        backAction({ locked: true, dialogOpen: true, pathname, canGoBack: true }),
        "minimize",
        pathname,
      );
    }
  });

  it("closes an open dialog first, wherever the app is", () => {
    for (const pathname of ["/", "/chat", "/chat/new", thread, "/pulse", "/settings"]) {
      for (const canGoBack of [false, true]) {
        assert.equal(backAction({ dialogOpen: true, pathname, canGoBack }), "close-dialog", pathname);
      }
    }
  });

  it("leaves a chat or new chat (Level 2) for what came before, or the list when opened cold", () => {
    for (const pathname of ["/chat/new", thread, `${thread}/`]) {
      assert.equal(backAction({ dialogOpen: false, pathname, canGoBack: true }), "history-back", pathname);
      assert.equal(backAction({ dialogOpen: false, pathname, canGoBack: false }), "chat-list", pathname);
    }
  });

  it("returns from Pulse, Tasks and Settings to the chat list, never out of the app", () => {
    for (const pathname of ["/pulse", "/memory", "/settings", "/privacy"]) {
      for (const canGoBack of [false, true]) {
        assert.equal(backAction({ dialogOpen: false, pathname, canGoBack }), "chat-list", pathname);
      }
    }
  });

  it("minimizes at the root chat list", () => {
    for (const pathname of ["/", "", "/chat", "/chat/"]) {
      for (const canGoBack of [false, true]) {
        assert.equal(backAction({ dialogOpen: false, pathname, canGoBack }), "minimize", pathname);
      }
    }
  });
});

describe("wireBackButton", () => {
  function host(pathname: string, dialogOpen = false) {
    const calls: string[] = [];
    const page: BackButtonHost = {
      openDialog: () => (dialogOpen ? { close: () => void calls.push("close") } : null),
      pathname: () => pathname,
      back: () => void calls.push("back"),
      toChatList: () => void calls.push("list"),
    };
    return { calls, page };
  }

  function plugin() {
    const app = fakeAppPlugin();
    let minimized = 0;
    const withMinimize = {
      ...app.plugin,
      minimizeApp: async () => {
        minimized++;
      },
    };
    return { app, plugin: withMinimize, minimized: () => minimized };
  }

  it("runs the first matching action for each Back press", async () => {
    const cases: Array<[string, boolean, boolean, string[], number]> = [
      ["/chat/new", true, true, ["close"], 0],
      ["/chat/new", false, true, ["back"], 0],
      ["/chat/new", false, false, ["list"], 0],
      ["/pulse", false, true, ["list"], 0],
      ["/chat", false, true, [], 1],
    ];
    for (const [pathname, dialogOpen, canGoBack, expected, minimizes] of cases) {
      const { app, plugin: plugins, minimized } = plugin();
      const { calls, page } = host(pathname, dialogOpen);
      const stop = wireBackButton({ App: plugins }, page);
      await tick();
      app.emit("backButton", { canGoBack });
      await tick();
      assert.deepEqual(calls, expected, pathname);
      assert.equal(minimized(), minimizes, pathname);
      stop();
    }
  });

  it("treats a missing or odd canGoBack as no history", async () => {
    const { app, plugin: plugins } = plugin();
    const { calls, page } = host("/chat/new");
    wireBackButton({ App: plugins }, page);
    await tick();
    app.emit("backButton");
    app.emit("backButton", { canGoBack: "yes" });
    assert.deepEqual(calls, ["list", "list"]);
  });

  it("stops listening on unsubscribe, also before the plugin's handle resolves", async () => {
    const { app, plugin: plugins } = plugin();
    const { calls, page } = host("/pulse");
    const stop = wireBackButton({ App: plugins }, page);
    stop();
    app.emit("backButton", { canGoBack: true });
    await tick();
    assert.equal(app.count(), 0);
    assert.deepEqual(calls, []);
  });

  it("does nothing without the App plugin (iOS, the web)", () => {
    for (const plugins of [undefined, {}, { App: {} }]) {
      const { calls, page } = host("/chat/new");
      const stop = wireBackButton(plugins, page);
      stop();
      assert.deepEqual(calls, []);
    }
  });

  it("survives a plugin without minimizeApp at the root", async () => {
    const app = fakeAppPlugin();
    const { calls, page } = host("/chat");
    wireBackButton({ App: app.plugin }, page);
    await tick();
    assert.doesNotThrow(() => app.emit("backButton", { canGoBack: false }));
    assert.deepEqual(calls, []);
  });
});
