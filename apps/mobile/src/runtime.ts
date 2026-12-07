/**
 * Wires the native plugins into the web app. The mobile entry calls `installMobileRuntime` before
 * the web app starts, so `remoteSession.keyStore()` finds the Keychain/Keystore store.
 *
 * If the secure storage plugin is missing, nothing is registered and the web app's key store fails
 * closed (`UnavailableKeyStore`); it never falls back to browser storage.
 */

import type { DeviceKeyStore } from "../../web/src/relay/keyStore.ts";
import { type AppLifecycle, BiometricGate, type NativeBiometricPlugin } from "./biometricGate.ts";
import type { NativeLanTransportPlugin } from "./lanTransport.ts";
import { CapacitorSecureKeyStore, type NativeSecureStoragePlugin } from "./nativeKeyStore.ts";
import type { NativeQrScannerPlugin } from "./qrScanner.ts";

/** Names the native shims register under. Generic on purpose: no brand in plugin names. */
export const PLUGIN_NAMES = {
  secureStorage: "DeviceSecureStorage",
  biometric: "DeviceBiometric",
  qrScanner: "PairingQrScanner",
  /** Issue #86: mDNS + pinned WSS to the daemon on the home network. */
  lanTransport: "LanTransport",
} as const;

/** The part of `window.Capacitor` this uses. */
export interface CapacitorBridge {
  isNativePlatform(): boolean;
  readonly Plugins: Readonly<Record<string, unknown>>;
}

export interface MobileRuntime {
  keyStore: DeviceKeyStore | null;
  /** The Keychain/Keystore plugin itself, for the outbox key (`outboxKey.ts`). */
  secureStorage: NativeSecureStoragePlugin | null;
  /** Without the biometric plugin, a gate that never unlocks. */
  gate: BiometricGate | null;
  qrScanner: NativeQrScannerPlugin | null;
  /** Without it the phone always uses the relay. */
  lanTransport: NativeLanTransportPlugin | null;
}

/** Stands in for a missing biometric plugin: the gate stays locked. */
const NO_BIOMETRICS: NativeBiometricPlugin = {
  isAvailable: async () => ({ available: false }),
  verify: async () => ({ verified: false }),
};

function plugin<T>(bridge: CapacitorBridge, name: string, methods: readonly string[]): T | null {
  const plugins: unknown = bridge.Plugins;
  if (typeof plugins !== "object" || plugins === null) return null;
  const candidate = (plugins as Record<string, unknown>)[name];
  if (typeof candidate !== "object" || candidate === null) return null;
  const methodsOf = candidate as Record<string, unknown>;
  return methods.every((method) => typeof methodsOf[method] === "function") ? (candidate as T) : null;
}

export function installMobileRuntime(options: {
  bridge: CapacitorBridge;
  lifecycle: AppLifecycle;
  /** `setDeviceKeyStore` from `apps/web/src/relay/runtime.ts`. */
  register: (store: DeviceKeyStore) => void;
  /** Biometric prompt text, from `brand.generated.json`. */
  unlockReason: string;
}): MobileRuntime {
  const { bridge } = options;
  if (bridge.isNativePlatform() !== true) {
    return { keyStore: null, secureStorage: null, gate: null, qrScanner: null, lanTransport: null };
  }

  const storage = plugin<NativeSecureStoragePlugin>(bridge, PLUGIN_NAMES.secureStorage, [
    "isAvailable",
    "get",
    "set",
    "remove",
  ]);
  const keyStore = storage ? new CapacitorSecureKeyStore({ plugin: storage }) : null;
  if (keyStore) options.register(keyStore);

  const biometric =
    plugin<NativeBiometricPlugin>(bridge, PLUGIN_NAMES.biometric, ["isAvailable", "verify"]) ?? NO_BIOMETRICS;
  const gate = new BiometricGate({ biometric, lifecycle: options.lifecycle, reason: options.unlockReason });

  const qrScanner = plugin<NativeQrScannerPlugin>(bridge, PLUGIN_NAMES.qrScanner, ["scan"]);
  const lanTransport = plugin<NativeLanTransportPlugin>(bridge, PLUGIN_NAMES.lanTransport, [
    "resolve",
    "open",
    "send",
    "close",
    "addListener",
  ]);
  return { keyStore, secureStorage: storage, gate, qrScanner, lanTransport };
}
