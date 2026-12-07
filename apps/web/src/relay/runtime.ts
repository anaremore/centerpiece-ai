/**
 * Which runtime this page is in, and the native key store a mobile shell registers. In the main
 * bundle, so it has no runtime imports (only a type) and stays tiny.
 *
 * The rule that matters (`docs/ARCHITECTURE.md` §3.4): a Capacitor WebView is served from
 * `https://localhost` (Android) or `capacitor://localhost` (iOS). That is the app's own bundle, not
 * the daemon, so it must never be taken for the loopback daemon. The daemon only ever serves the app
 * over plaintext `http://` on a loopback name, so only that counts as local.
 */

import type { LanTransport } from "./dualPathConnector.ts";
import type { DeviceKeyStore } from "./keyStore.ts";

/** The parts of `window` this looks at, so tests can pass fakes. */
export interface RuntimeWindow {
  readonly location: { readonly protocol: string; readonly hostname: string; readonly pathname: string };
  readonly Capacitor?: unknown;
  readonly __TAURI_INTERNALS__?: unknown;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * Whether this is the iOS/Android app: Capacitor's native bridge says so, or the page has the iOS
 * `capacitor:` scheme (which only the app serves), even if the bridge failed to load. Never throws.
 */
export function isNativeShell(win: RuntimeWindow): boolean {
  try {
    if (win.location?.protocol === "capacitor:") return true;
    const capacitor = win.Capacitor as { isNativePlatform?: unknown } | null | undefined;
    if (typeof capacitor !== "object" || capacitor === null) return false;
    const isNative = capacitor.isNativePlatform;
    return typeof isNative === "function" && isNative.call(capacitor) === true;
  } catch {
    return false;
  }
}

/** Served by the daemon on this machine: plaintext `http:` on a loopback name, nothing else. */
export function isLoopbackDaemonOrigin(win: RuntimeWindow): boolean {
  return win.location.protocol === "http:" && LOOPBACK_HOSTS.has(win.location.hostname);
}

export type InitialMode = "local" | "pair" | "checking";

/** The mode a page starts in. A native shell is always a paired device, never local. */
export function initialModeFor(win: RuntimeWindow | undefined, pairing: boolean): InitialMode {
  if (!win) return "local";
  const remote = pairing ? "pair" : "checking";
  if (isNativeShell(win)) return remote;
  if ("__TAURI_INTERNALS__" in win) return "local";
  return isLoopbackDaemonOrigin(win) ? "local" : remote;
}

let registered: DeviceKeyStore | null = null;

/**
 * Called once by the mobile shell, before the app starts, with its Keychain/Keystore store. A
 * second, different store is refused, so nothing that runs later can swap where keys go.
 */
export function setDeviceKeyStore(store: DeviceKeyStore): void {
  if (registered !== null && registered !== store) throw new Error("a device key store is already registered");
  registered = store;
}

export function registeredDeviceKeyStore(): DeviceKeyStore | null {
  return registered;
}

/** Tests only. */
export function resetDeviceKeyStoreForTests(): void {
  registered = null;
}

/**
 * Opens the native camera scanner (registered by the mobile shell only). Resolves a checked pairing
 * URL, or `null` when the user cancelled. Rejects with an `Error` whose message is plain English and
 * never includes any of the scanned text.
 */
export type PairingQrScanner = () => Promise<string | null>;

let qrScanner: PairingQrScanner | null = null;

/** Called once by the mobile shell when its native QR scanner plugin is present. Same swap rule as the key store. */
export function setPairingQrScanner(scan: PairingQrScanner): void {
  if (qrScanner !== null && qrScanner !== scan) throw new Error("a QR scanner is already registered");
  qrScanner = scan;
}

/** The native scanner, or `null` in a browser, the PWA, the desktop app, or without the plugin. */
export function registeredPairingQrScanner(): PairingQrScanner | null {
  return qrScanner;
}

/** Tests only. */
export function resetPairingQrScannerForTests(): void {
  qrScanner = null;
}

let lanTransport: LanTransport | null = null;

/**
 * Called once by the mobile shell when its native LAN plugin (`NsdManager`/`NWBrowser` + pinned
 * WSS) is present (Issue #86). Same swap rule as the key store. Browsers never have one: they stay
 * on the relay.
 */
export function setLanTransport(transport: LanTransport): void {
  if (lanTransport !== null && lanTransport !== transport) throw new Error("a LAN transport is already registered");
  lanTransport = transport;
}

export function registeredLanTransport(): LanTransport | null {
  return lanTransport;
}

/** Tests only. */
export function resetLanTransportForTests(): void {
  lanTransport = null;
}
