/**
 * The phone's app lifecycle, its system Back, and when background sync runs. Loaded only in the
 * iOS/Android shell (with `nativeEntry`). Its one runtime import is the pure route parser, so
 * `node --test` loads it with fakes.
 */

import type { AppLifecycle, AppLifecycleState } from "../../../mobile/src/biometricGate.ts";
import { isChatDetail, routeOf } from "../settingsRoute.ts";

/** The `@capacitor/app` plugin as `window.Capacitor.Plugins.App` exposes it. */
interface CapacitorAppPlugin {
  addListener(event: string, listener: (data: unknown) => void): Promise<{ remove(): unknown }> | { remove(): unknown };
  minimizeApp?: () => unknown;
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

/** What the system Back does (Issue #64), first match wins. */
export type BackAction =
  /** A modal `<dialog>` is open (a bottom sheet, the command palette, an image): close it. */
  | "close-dialog"
  /** A phone's chat or new chat (Level 2) with history behind it: go back (the list, or Pulse). */
  | "history-back"
  /** Level 2 opened cold, or another tab: show the chat list. */
  | "chat-list"
  /** The chat list itself, the app's root: leave the app as Android's Home does. */
  | "minimize";

export function backAction(state: {
  locked?: boolean;
  dialogOpen: boolean;
  pathname: string;
  canGoBack: boolean;
}): BackAction {
  if (state.locked) return "minimize";
  if (state.dialogOpen) return "close-dialog";
  const route = routeOf(state.pathname, "");
  if (route.id === "chat") {
    if (!isChatDetail(route.chat)) return "minimize";
    return state.canGoBack ? "history-back" : "chat-list";
  }
  return "chat-list";
}

/** What the Back handler needs of the page; `nativeEntry` passes the real `document` and `history`. */
export interface BackButtonHost {
  /** True while `LockScreen` covers `#root`; Back minimizes instead of mutating inert UI behind it. */
  locked?(): boolean;
  /** The topmost open modal `<dialog>`, if any. */
  openDialog(): { close(): void } | null;
  pathname(): string;
  back(): void;
  /** Shows `/chat` (the list) in place. */
  toChatList(): void;
}

/**
 * Android's system Back (and edge-back gesture), through the `App` plugin's `backButton` event.
 * Listening replaces the WebView's own Back, which would otherwise walk history out of the app or
 * close it with a sheet still open. Without the plugin (iOS has no Back, the web has its own) it
 * does nothing.
 */
export function wireBackButton(plugins: unknown, host: BackButtonHost): () => void {
  const app = appPlugin(plugins);
  if (!app) return () => undefined;
  let removed = false;
  let handle: { remove(): unknown } | undefined;
  const onBack = (data: unknown) => {
    if (removed) return;
    const locked = host.locked?.() === true;
    const dialog = locked ? null : host.openDialog();
    const action = backAction({
      locked,
      dialogOpen: dialog !== null,
      pathname: host.pathname(),
      canGoBack: (data as { canGoBack?: unknown } | null)?.canGoBack === true,
    });
    if (action === "close-dialog") dialog?.close();
    else if (action === "history-back") host.back();
    else if (action === "chat-list") host.toChatList();
    else void Promise.resolve(app.minimizeApp?.()).catch(() => undefined);
  };
  try {
    void Promise.resolve(app.addListener("backButton", onBack)).then(
      (h) => (removed ? void h?.remove?.() : void (handle = h)),
      () => undefined,
    );
  } catch {
    return () => undefined;
  }
  return () => {
    removed = true;
    try {
      void handle?.remove();
    } catch {
      // Already gone.
    }
  };
}
