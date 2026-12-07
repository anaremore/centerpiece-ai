/**
 * Issue #69: local notifications for new Pulse insights on the phone.
 *
 * Privacy (non-negotiable): a notification shows on the lock screen and stays in the system's
 * notification history, so it carries metadata only — the app name, how many insights are new and
 * how many of those are urgent. Never an insight's title, body, redacted summary or domain, which
 * may come from a `LocalOnly` domain (health, finance, personal). The desktop tray
 * (`apps/desktop-agent/src/notify.rs`) uses the same copy.
 *
 * Nothing here needs an npm package: the Capacitor `LocalNotifications` plugin is used if the
 * native shell registers it, else the Web Notification API if (and only if) permission was already
 * granted, else nothing. Pure apart from the sinks, so `node --test` covers it with fakes.
 *
 * Issue #72: the daemon decides *when* each insight may notify (`notify_at`: quiet hours, the daily
 * cap, digests, per-rule choices and the fatigue guard). An insight notifies only once its
 * `notify_at` has passed, never when it is `null`, and not at all while this phone is muted
 * (Settings → Notifications → "Mute on this device"). The copy above stays fixed.
 */

import type { AppLifecycle, AppLifecycleState } from "./biometricGate.ts";

/** Where a tapped notification leads. */
export const PULSE_ROUTE = "/pulse";

/** The fields of a Pulse insight this reads. Title and body are deliberately absent. */
export interface InsightMeta {
  id: string;
  severity: string;
  acknowledged?: boolean;
  snoozed_until?: string | null;
  /**
   * Issue #72: when this insight may notify. `null`: never (Pulse only); absent (an older
   * daemon): right away.
   */
  notify_at?: string | null;
}

/** Whether an insight may notify at `now`: `"now"`, not yet (`"later"`) or `"never"`. */
export function notifyDue(insight: InsightMeta, now: number): "now" | "later" | "never" {
  if (insight.notify_at === undefined) return "now";
  if (insight.notify_at === null) return "never";
  const at = Date.parse(insight.notify_at);
  // An unreadable time never notifies: when in doubt, stay quiet.
  if (Number.isNaN(at)) return "never";
  return at <= now ? "now" : "later";
}

export interface InsightNotice {
  title: string;
  body: string;
  route: typeof PULSE_ROUTE;
}

/** Shows one notice; `onOpen` of the sink's factory runs when the user taps it. */
export interface NotificationSink {
  show(notice: InsightNotice): Promise<void>;
  /** Requests runtime permission while the app is foregrounded, at most once per session. */
  primePermission?(): Promise<void>;
  /** Clears delivered OS notifications (e.g. on unpair). */
  clearDelivered?(): Promise<void>;
}

/**
 * The metadata-only notice for `fresh` insights, `null` when there are none. The same words as
 * `apps/desktop-agent/src/notify.rs::notice_for`.
 */
export function insightNotice(fresh: readonly InsightMeta[], appName: string): InsightNotice | null {
  const count = fresh.length;
  if (count === 0) return null;
  const urgent = fresh.filter((insight) => insight.severity === "urgent").length;
  let body: string;
  if (count === 1) {
    body = urgent === 1 ? "1 urgent item in Pulse needs your attention" : "1 item in Pulse needs your attention";
  } else {
    body = `${count} items in Pulse need your attention`;
    if (urgent > 0) body += ` (${urgent} urgent)`;
  }
  return { title: appName, body, route: PULSE_ROUTE };
}

/** One insight as shown once: a snoozed insight that comes back counts as new again. */
function dedupKey(insight: InsightMeta): string {
  return `${insight.id}:${insight.snoozed_until ?? ""}`;
}

/**
 * Remembers which insights it has notified about, so each shows once. Insights that leave Pulse
 * (done, dismissed, snoozed) are forgotten, so a snoozed one notifies again when it comes back.
 */
export class InsightNotifier {
  readonly #seen = new Set<string>();
  readonly #sink: NotificationSink | null;
  readonly #appName: string;
  readonly #isMuted: () => boolean;
  readonly #now: () => number;

  constructor(options: {
    sink: NotificationSink | null;
    appName: string;
    /** Issue #72: this device's own mute. */
    isMuted?: () => boolean;
    now?: () => number;
  }) {
    this.#sink = options.sink;
    this.#appName = options.appName;
    this.#isMuted = options.isMuted ?? (() => false);
    this.#now = options.now ?? Date.now;
  }

  /** Forgets all previously seen insight keys (e.g. on unpair or relay disconnect). */
  clear(): void {
    this.#seen.clear();
  }

  /** Primes OS notification permission while the app is foregrounded, if supported. */
  async primePermission(): Promise<void> {
    await this.#sink?.primePermission?.();
  }

  /**
   * Takes the current Pulse list. With `quiet` (the app is open, so the user sees Pulse anyway)
   * new insights are only remembered. Issue #72: an insight whose `notify_at` is still ahead waits
   * for a later update; one that never notifies, and every insight while the device is muted, is
   * only remembered, so unmuting does not notify a backlog. Returns the notice shown, if any.
   */
  async update(insights: readonly InsightMeta[], quiet = false): Promise<InsightNotice | null> {
    const current = insights.filter((insight) => insight.acknowledged !== true);
    const keys = new Set(current.map(dedupKey));
    for (const key of this.#seen) if (!keys.has(key)) this.#seen.delete(key);
    const silent = quiet || this.#isMuted();
    const now = this.#now();
    const fresh: InsightMeta[] = [];
    for (const insight of current) {
      const key = dedupKey(insight);
      if (this.#seen.has(key)) continue;
      const due = notifyDue(insight, now);
      if (!silent && due === "later") continue;
      this.#seen.add(key);
      if (!silent && due === "now") fresh.push(insight);
    }
    if (silent || !this.#sink) return null;
    const notice = insightNotice(fresh, this.#appName);
    if (notice) await this.#sink.show(notice);
    return notice;
  }
}

/** The part of Capacitor's `LocalNotifications` plugin this uses. */
interface LocalNotificationsPlugin {
  schedule(options: { notifications: Array<{ id: number; title: string; body: string; extra?: unknown }> }): Promise<unknown>;
  checkPermissions(): Promise<{ display?: string }>;
  requestPermissions(): Promise<{ display?: string }>;
  removeAllDeliveredNotifications?(): Promise<unknown>;
  addListener?(event: string, listener: (data: unknown) => void): unknown;
}

/** The registered name of Capacitor's official local notification plugin. */
export const LOCAL_NOTIFICATIONS_PLUGIN = "LocalNotifications";

/**
 * A sink over the native `LocalNotifications` plugin, `null` if the shell does not register it.
 * Primes permission at most once while foregrounded, and checks live permission on `show()`
 * without permanently caching `false` (so enabling notifications in OS Settings works immediately).
 */
export function capacitorNotificationSink(plugins: unknown, onOpen: (route: string) => void): NotificationSink | null {
  if (typeof plugins !== "object" || plugins === null) return null;
  const candidate = (plugins as Record<string, unknown>)[LOCAL_NOTIFICATIONS_PLUGIN];
  if (typeof candidate !== "object" || candidate === null) return null;
  const methods = candidate as Record<string, unknown>;
  if (!["schedule", "checkPermissions", "requestPermissions"].every((m) => typeof methods[m] === "function")) return null;
  const plugin = candidate as LocalNotificationsPlugin;
  try {
    void Promise.resolve(
      plugin.addListener?.("localNotificationActionPerformed", () => onOpen(PULSE_ROUTE)),
    ).catch(() => undefined);
  } catch {
    // Taps then only open the app.
  }
  let primed = false;
  let next = 1;
  return {
    async primePermission() {
      if (primed) return;
      primed = true;
      try {
        const status = await plugin.checkPermissions();
        if (status.display !== "granted" && status.display !== "denied") {
          await plugin.requestPermissions();
        }
      } catch {
        // Ignore transient OS permission errors; user can grant in Settings later.
      }
    },
    async clearDelivered() {
      try {
        await plugin.removeAllDeliveredNotifications?.();
      } catch {
        // Best-effort cleanup.
      }
    },
    async show(notice) {
      let granted = false;
      try {
        granted = (await plugin.checkPermissions()).display === "granted";
      } catch {
        granted = false;
      }
      if (!granted) return;
      // One summary notice replaces nothing: ids only need to be distinct 32-bit integers.
      const id = next;
      next = (next % 0x7fff_ffff) + 1;
      await plugin.schedule({
        notifications: [{ id, title: notice.title, body: notice.body, extra: { route: notice.route } }],
      });
    },
  };
}

/** The part of the Web Notification API this uses. */
export interface WebNotificationApi {
  readonly permission: string;
  new (title: string, options?: { body?: string; tag?: string }): { onclick: ((this: unknown, ev: unknown) => unknown) | null };
}

/**
 * A sink over the Web Notification API, `null` unless permission is already `granted`: this never
 * prompts. Android WebViews have no Web Notifications, so there the native plugin is the way.
 */
export function webNotificationSink(api: WebNotificationApi | undefined, onOpen: (route: string) => void): NotificationSink | null {
  if (typeof api !== "function" || api.permission !== "granted") return null;
  return {
    async show(notice) {
      const shown = new api(notice.title, { body: notice.body, tag: "pulse-insights" });
      shown.onclick = () => onOpen(notice.route);
    },
  };
}

/** How often the open app checks Pulse while the relay session is up. */
export const POLL_INTERVAL_MS = 60_000;

/**
 * Checks Pulse every `intervalMs` while `ready()` (paired, relay session up), plus when the app
 * returns to the foreground. Notices only show while the app is not in the foreground; in it, new
 * insights are just remembered. Errors are swallowed: the next tick tries again.
 */
export function wireInsightNotifications(options: {
  lifecycle: AppLifecycle;
  ready: () => boolean;
  /** Called whenever `ready()` may have changed (e.g. relay session connect/disconnect). */
  onReadyChange?: (listener: () => void) => () => void;
  fetchInsights: () => Promise<readonly InsightMeta[]>;
  notifier: InsightNotifier;
  intervalMs?: number;
  timers?: { setInterval(fn: () => void, ms: number): unknown; clearInterval(handle: unknown): void };
}): () => void {
  const timers = options.timers ?? {
    setInterval: (fn: () => void, ms: number) => globalThis.setInterval(fn, ms),
    clearInterval: (handle: unknown) => globalThis.clearInterval(handle as ReturnType<typeof setInterval>),
  };
  let state: AppLifecycleState = "active";
  let running = false;
  let stopped = false;
  let wasReady = options.ready();
  const tick = async () => {
    if (stopped || running || !options.ready()) return;
    running = true;
    try {
      if (state === "active") void options.notifier.primePermission();
      const loaded = await options.fetchInsights();
      if (stopped || !options.ready()) return;
      await options.notifier.update(loaded, state === "active");
    } catch {
      // Offline or the relay dropped; the next tick tries again.
    } finally {
      running = false;
    }
  };
  const stopLifecycle = options.lifecycle.subscribe((next) => {
    state = next;
    if (next === "active") void tick();
  });
  const stopReady = options.onReadyChange?.(() => {
    const nextReady = options.ready();
    if (nextReady && !wasReady) {
      wasReady = true;
      void tick();
    } else if (!nextReady && wasReady) {
      wasReady = false;
      options.notifier.clear();
    }
  });
  const handle = timers.setInterval(() => void tick(), options.intervalMs ?? POLL_INTERVAL_MS);
  void tick();
  return () => {
    stopped = true;
    stopLifecycle();
    stopReady?.();
    timers.clearInterval(handle);
  };
}
