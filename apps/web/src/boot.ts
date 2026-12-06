/**
 * How `main.tsx` starts the app. In the main bundle, so no runtime imports: the phone companion
 * (`./mobile/nativeEntry`) is only ever reached through the `loadNative` dynamic import, and only
 * inside the iOS/Android shell.
 *
 * The order that matters: in the native shell the companion registers the Keychain/Keystore key
 * store (`setDeviceKeyStore`) and only then renders the app, so `remoteSession.keyStore()` can never
 * run first. If the companion cannot start, the app still renders and the key store fails closed
 * (`UnavailableKeyStore`), never falling back to browser storage.
 */

/** Whether Capacitor's native bridge (`win.Capacitor`) says this is the iOS/Android app. Never throws. */
export function isNativeCapacitor(win: unknown): boolean {
  try {
    if (typeof win !== "object" || win === null) return false;
    const capacitor = (win as { Capacitor?: unknown }).Capacitor as { isNativePlatform?: unknown } | null | undefined;
    if (typeof capacitor !== "object" || capacitor === null) return false;
    const isNative = capacitor.isNativePlatform;
    return typeof isNative === "function" && isNative.call(capacitor) === true;
  } catch {
    return false;
  }
}

/** What the lazy native entry exports. */
export interface NativeEntryModule {
  /** Starts the companion; calls `render` once the native key store is registered. */
  bootMobileCompanion(options: { render: () => void }): Promise<unknown>;
}

export interface BootOptions {
  /** `window`, or `undefined` outside a browser. */
  win: unknown;
  /** Renders `<App />`. Called exactly once. */
  render: () => void;
  /** `() => import("./mobile/nativeEntry")`. Never called outside the native shell. */
  loadNative: () => Promise<NativeEntryModule>;
}

export async function boot(options: BootOptions): Promise<void> {
  let rendered = false;
  const render = () => {
    if (rendered) return;
    rendered = true;
    options.render();
  };
  if (!isNativeCapacitor(options.win)) {
    render();
    return;
  }
  try {
    const entry = await options.loadNative();
    await entry.bootMobileCompanion({ render });
  } finally {
    // The companion failed (or never rendered): the app still opens, with the key store failing closed.
    render();
  }
}
