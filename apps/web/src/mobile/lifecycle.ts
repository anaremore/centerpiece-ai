/**
 * The phone's app lifecycle and when background sync runs. Loaded only in the iOS/Android shell
 * (with `nativeEntry`). No runtime imports, so `node --test` loads it with fakes.
 */

import type { AppLifecycle, AppLifecycleState } from "../../../mobile/src/biometricGate.ts";

/** The `@capacitor/app` plugin as `window.Capacitor.Plugins.App` exposes it. */
interface CapacitorAppPlugin {
  addListener(event: string, listener: (data: unknown) => void): Promise<{ remove(): unknown }> | { remove(): unknown };
}

/** The parts of `document` the fallback uses. */
export interface VisibilitySource {
  readonly visibilityState: string;
  addEventListener(type: "visibilitychange", listener: () => void): void;
  removeEventListener(type: "visibilitychange", listener: () => void): void;
}

function appPlugin(plugins: unknown): CapacitorAppPlugin | null {
  if (typeof plugins !== "object" || plugins === null) return null;
  const app = (plugins as Record<string, unknown>).App;
  if (typeof app !== "object" || app === null) return null;
  return typeof (app as { addListener?: unknown }).addListener === "function" ? (app as CapacitorAppPlugin) : null;
}

/**
 * `AppLifecycle` from Capacitor's `App` plugin: `appStateChange` (`isActive` → `"active"`, else
 * `"inactive"`), `pause` → `"background"`, `resume` → `"active"`. Without the plugin, the page's
 * `visibilitychange`: hidden → `"background"`, visible → `"active"`.
 */
export function capacitorLifecycle(plugins: unknown, doc: VisibilitySource): AppLifecycle {
  const app = appPlugin(plugins);
  if (!app) {
    return {
      subscribe(listener) {
        const onChange = () => listener(doc.visibilityState === "hidden" ? "background" : "active");
        doc.addEventListener("visibilitychange", onChange);
        return () => doc.removeEventListener("visibilitychange", onChange);
      },
    };
  }
  return {
    subscribe(listener) {
      let removed = false;
      const handles: Array<{ remove(): unknown }> = [];
      const listen = (event: string, map: (data: unknown) => AppLifecycleState) => {
        let handle: Promise<{ remove(): unknown }> | { remove(): unknown };
        try {
          handle = app.addListener(event, (data) => {
            if (!removed) listener(map(data));
          });
        } catch {
          return;
        }
        void Promise.resolve(handle).then(
          (h) => (removed ? void h?.remove?.() : void handles.push(h)),
          () => undefined,
        );
      };
      listen("appStateChange", (data) => ((data as { isActive?: unknown })?.isActive === true ? "active" : "inactive"));
      listen("pause", () => "background");
      listen("resume", () => "active");
      return () => {
        removed = true;
        for (const handle of handles.splice(0)) {
          try {
            void handle.remove();
          } catch {
            // Already gone.
          }
        }
      };
    },
  };
}

/** The parts of `window` the online trigger uses. */
export interface OnlineSource {
  addEventListener(type: "online", listener: () => void): void;
  removeEventListener(type: "online", listener: () => void): void;
}

/**
 * Runs `sync` when the app comes to the foreground, when the network comes back, and when `ready`
 * turns true (the relay session started), plus once now. Never touches the `BiometricGate`: sync is
 * the background lane and must work while the UI is locked. `sync` errors are swallowed (it reports
 * fixed codes in its result; a trigger has nowhere to show them).
 */
export function wireBackgroundSync(options: {
  lifecycle: AppLifecycle;
  online: OnlineSource;
  /** Subscribes to changes of whether a sync can deliver (paired, relay session up). */
  onReadyChange: (listener: () => void) => () => void;
  ready: () => boolean;
  sync: () => Promise<unknown>;
}): () => void {
  const run = () => {
    if (!options.ready()) return;
    void options.sync().catch(() => undefined);
  };
  let wasReady = options.ready();
  const stopLifecycle = options.lifecycle.subscribe((state) => {
    if (state === "active") run();
  });
  options.online.addEventListener("online", run);
  const stopReady = options.onReadyChange(() => {
    const ready = options.ready();
    if (ready && !wasReady) run();
    wasReady = ready;
  });
  run();
  return () => {
    stopLifecycle();
    stopReady();
    options.online.removeEventListener("online", run);
  };
}
