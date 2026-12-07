import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { AppLifecycleState } from "./biometricGate.ts";
import {
  capacitorNotificationSink,
  type InsightMeta,
  type InsightNotice,
  InsightNotifier,
  insightNotice,
  LOCAL_NOTIFICATIONS_PLUGIN,
  PULSE_ROUTE,
  webNotificationSink,
  wireInsightNotifications,
} from "./insightNotifier.ts";

const SECRET_TITLE = "Resting heart rate 112 bpm";
const SECRET_BODY = "Your lithium level is out of range";

/** A Pulse insight as the daemon sends it, sensitive text included. */
function insight(id: string, extra: Record<string, unknown> = {}): InsightMeta {
  return {
    id,
    severity: "info",
    acknowledged: false,
    snoozed_until: null,
    title: SECRET_TITLE,
    body: SECRET_BODY,
    redacted_summary: "Health alert: lithium",
    domain: "health",
    ...extra,
  } as InsightMeta;
}

function recordingSink() {
  const shown: InsightNotice[] = [];
  return { shown, sink: { show: async (notice: InsightNotice) => void shown.push(notice) } };
}

describe("insightNotice (Issue #69): metadata only", () => {
  it("never carries an insight's title, body, summary or domain", () => {
    const notices = [
      insightNotice([insight("a")], "Brand"),
      insightNotice([insight("a", { severity: "urgent" })], "Brand"),
      insightNotice([insight("a"), insight("b", { severity: "urgent", domain: "finance" })], "Brand"),
    ];
    for (const notice of notices) {
      assert.ok(notice);
      const text = JSON.stringify(notice).toLowerCase();
      for (const secret of [SECRET_TITLE, SECRET_BODY, "lithium", "health", "finance", "heart"]) {
        assert.ok(!text.includes(secret.toLowerCase()), `${secret} leaked: ${text}`);
      }
      assert.equal(notice.title, "Brand");
      assert.equal(notice.route, PULSE_ROUTE);
    }
  });

  it("counts new and urgent insights", () => {
    assert.equal(insightNotice([], "Brand"), null);
    assert.equal(insightNotice([insight("a")], "Brand")?.body, "1 item in Pulse needs your attention");
    assert.equal(
      insightNotice([insight("a", { severity: "urgent" })], "Brand")?.body,
      "1 urgent item in Pulse needs your attention",
    );
    assert.equal(
      insightNotice([insight("a"), insight("b", { severity: "urgent" }), insight("c")], "Brand")?.body,
      "3 items in Pulse need your attention (1 urgent)",
    );
  });
});

describe("InsightNotifier (Issue #69): each insight notifies once", () => {
  it("does not repeat an insight it already showed", async () => {
    const { shown, sink } = recordingSink();
    const notifier = new InsightNotifier({ sink, appName: "Brand" });
    await notifier.update([insight("a")]);
    await notifier.update([insight("a")]);
    await notifier.update([insight("a"), insight("b")]);
    assert.deepEqual(
      shown.map((n) => n.body),
      ["1 item in Pulse needs your attention", "1 item in Pulse needs your attention"],
    );
  });

  it("notifies again when a snoozed insight comes back", async () => {
    const { shown, sink } = recordingSink();
    const notifier = new InsightNotifier({ sink, appName: "Brand" });
    await notifier.update([insight("a")]);
    await notifier.update([]); // Snoozed: gone from Pulse.
    await notifier.update([insight("a", { snoozed_until: "2026-12-07T10:00:00Z" })]); // Back.
    assert.equal(shown.length, 2);
  });

  it("skips acknowledged insights and only remembers while quiet", async () => {
    const { shown, sink } = recordingSink();
    const notifier = new InsightNotifier({ sink, appName: "Brand" });
    assert.equal(await notifier.update([insight("a", { acknowledged: true })]), null);
    assert.equal(await notifier.update([insight("b")], true), null);
    assert.equal(await notifier.update([insight("b")]), null, "seen while the app was open");
    assert.equal(shown.length, 0);
  });

  it("does nothing without a sink", async () => {
    const notifier = new InsightNotifier({ sink: null, appName: "Brand" });
    assert.equal(await notifier.update([insight("a")]), null);
  });
});

describe("capacitorNotificationSink (Issue #69)", () => {
  function plugin(display: string) {
    const scheduled: unknown[] = [];
    const listeners: Record<string, (data: unknown) => void> = {};
    let requested = 0;
    return {
      scheduled,
      listeners,
      requested: () => requested,
      api: {
        schedule: async (options: unknown) => void scheduled.push(options),
        checkPermissions: async () => ({ display }),
        requestPermissions: async () => {
          requested += 1;
          return { display: "granted" };
        },
        addListener: (event: string, listener: (data: unknown) => void) => {
          listeners[event] = listener;
        },
      },
    };
  }

  it("is null without the native plugin", () => {
    for (const plugins of [undefined, null, {}, { [LOCAL_NOTIFICATIONS_PLUGIN]: { schedule: () => {} } }]) {
      assert.equal(capacitorNotificationSink(plugins, () => {}), null);
    }
  });

  it("schedules the metadata-only notice and opens Pulse when tapped", async () => {
    const p = plugin("granted");
    const opened: string[] = [];
    const sink = capacitorNotificationSink({ [LOCAL_NOTIFICATIONS_PLUGIN]: p.api }, (route) => opened.push(route));
    assert.ok(sink);
    const notice = insightNotice([insight("a")], "Brand")!;
    await sink.show(notice);
    await sink.show(notice);
    assert.equal(p.scheduled.length, 2);
    const text = JSON.stringify(p.scheduled);
    assert.ok(!text.includes("lithium") && !text.includes("health"), text);
    const ids = p.scheduled.map((s) => (s as { notifications: Array<{ id: number }> }).notifications[0]!.id);
    assert.notEqual(ids[0], ids[1]);
    p.listeners.localNotificationActionPerformed?.({});
    assert.deepEqual(opened, [PULSE_ROUTE]);
  });

  it("asks once when permission is undecided and shows nothing when it is denied", async () => {
    const prompt = plugin("prompt");
    const sink = capacitorNotificationSink({ [LOCAL_NOTIFICATIONS_PLUGIN]: prompt.api }, () => {})!;
    await sink.show(insightNotice([insight("a")], "Brand")!);
    await sink.show(insightNotice([insight("b")], "Brand")!);
    assert.equal(prompt.requested(), 1);
    assert.equal(prompt.scheduled.length, 2);

    const denied = plugin("denied");
    const quiet = capacitorNotificationSink({ [LOCAL_NOTIFICATIONS_PLUGIN]: denied.api }, () => {})!;
    await quiet.show(insightNotice([insight("a")], "Brand")!);
    assert.equal(denied.scheduled.length, 0);
    assert.equal(denied.requested(), 0);
  });
});

describe("webNotificationSink (Issue #69)", () => {
  it("never prompts: null unless permission is already granted", () => {
    class Default {
      static permission = "default";
      onclick = null;
    }
    assert.equal(webNotificationSink(Default as never, () => {}), null);
    assert.equal(webNotificationSink(undefined, () => {}), null);
  });

  it("shows the notice and opens Pulse on click", async () => {
    const made: Array<{ title: string; options: unknown; onclick: (() => void) | null }> = [];
    class Granted {
      static permission = "granted";
      onclick: (() => void) | null = null;
      title: string;
      options: unknown;
      constructor(title: string, options: unknown) {
        this.title = title;
        this.options = options;
        made.push(this as never);
      }
    }
    const opened: string[] = [];
    const sink = webNotificationSink(Granted as never, (route) => opened.push(route))!;
    await sink.show(insightNotice([insight("a")], "Brand")!);
    assert.equal(made[0]!.title, "Brand");
    made[0]!.onclick?.();
    assert.deepEqual(opened, [PULSE_ROUTE]);
  });
});

describe("wireInsightNotifications (Issue #69)", () => {
  function harness(ready = true) {
    let listener: ((state: AppLifecycleState) => void) | undefined;
    let tick: (() => void) | undefined;
    let cleared = false;
    let insights: InsightMeta[] = [insight("a")];
    let fetches = 0;
    const { shown, sink } = recordingSink();
    const stop = wireInsightNotifications({
      lifecycle: {
        subscribe(l) {
          listener = l;
          return () => (listener = undefined);
        },
      },
      ready: () => ready,
      fetchInsights: async () => {
        fetches += 1;
        return insights;
      },
      notifier: new InsightNotifier({ sink, appName: "Brand" }),
      timers: {
        setInterval: (fn) => {
          tick = fn;
          return 1;
        },
        clearInterval: () => (cleared = true),
      },
    });
    const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
    return {
      shown,
      stop,
      settle,
      fetches: () => fetches,
      cleared: () => cleared,
      setInsights: (next: InsightMeta[]) => (insights = next),
      emit: (state: AppLifecycleState) => listener?.(state),
      tick: () => tick?.(),
    };
  }

  it("stays quiet in the foreground and notifies new insights in the background", async () => {
    const h = harness();
    await h.settle();
    assert.equal(h.shown.length, 0, "the open app shows Pulse itself");
    h.emit("background");
    h.setInsights([insight("a"), insight("b")]);
    h.tick();
    await h.settle();
    assert.equal(h.shown.length, 1);
    assert.equal(h.shown[0]!.body, "1 item in Pulse needs your attention");
    h.stop();
    assert.ok(h.cleared());
  });

  it("does not fetch before the relay session is up", async () => {
    const h = harness(false);
    h.tick();
    await h.settle();
    assert.equal(h.fetches(), 0);
    h.stop();
  });
});
