import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { DeviceKeyStore } from "../../web/src/relay/keyStore.ts";
import type { AppLifecycle } from "./biometricGate.ts";
import { CapacitorSecureKeyStore } from "./nativeKeyStore.ts";
import { PLUGIN_NAMES, installMobileRuntime } from "./runtime.ts";

const lifecycle: AppLifecycle = { subscribe: () => () => {} };
const storage = {
  isAvailable: async () => ({ available: true }),
  get: async () => ({ value: null }),
  set: async () => {},
  remove: async () => {},
};

function install(plugins: Record<string, unknown>, native = true) {
  const registered: DeviceKeyStore[] = [];
  const runtime = installMobileRuntime({
    bridge: { isNativePlatform: () => native, Plugins: plugins },
    lifecycle,
    register: (store) => registered.push(store),
    unlockReason: "Unlock",
  });
  return { runtime, registered };
}

describe("installMobileRuntime", () => {
  it("registers the Keychain/Keystore store when the native plugin is there", () => {
    const { runtime, registered } = install({ [PLUGIN_NAMES.secureStorage]: storage });
    assert.ok(runtime.keyStore instanceof CapacitorSecureKeyStore);
    assert.deepEqual(registered, [runtime.keyStore]);
  });

  it("registers nothing without a complete plugin, so the web app fails closed", () => {
    for (const plugins of [{}, { [PLUGIN_NAMES.secureStorage]: { ...storage, remove: undefined } }, { [PLUGIN_NAMES.secureStorage]: "x" }]) {
      const { runtime, registered } = install(plugins);
      assert.equal(runtime.keyStore, null);
      assert.deepEqual(registered, []);
    }
  });

  it("treats a bridge without a usable Plugins object as having no plugins", () => {
    for (const Plugins of [undefined, null, "x"]) {
      const registered: DeviceKeyStore[] = [];
      const runtime = installMobileRuntime({
        bridge: { isNativePlatform: () => true, Plugins: Plugins as never },
        lifecycle,
        register: (store) => registered.push(store),
        unlockReason: "Unlock",
      });
      assert.equal(runtime.keyStore, null);
      assert.equal(runtime.qrScanner, null);
      assert.deepEqual(registered, []);
    }
  });

  it("does nothing outside a native shell", () => {
    const { runtime, registered } = install({ [PLUGIN_NAMES.secureStorage]: storage }, false);
    assert.deepEqual(runtime, { keyStore: null, secureStorage: null, gate: null, qrScanner: null, lanTransport: null });
    assert.deepEqual(registered, []);
  });

  it("gives a gate that never unlocks when the biometric plugin is missing", async () => {
    const { runtime } = install({});
    assert.ok(runtime.gate);
    assert.equal(await runtime.gate.unlock(), false);
    assert.equal(runtime.gate.isUnlocked(), false);
  });
});

describe("brand", () => {
  it("never names the product in apps/mobile sources or config", () => {
    const brand = JSON.parse(readFileSync(new URL("../brand.generated.json", import.meta.url), "utf8")) as Record<string, string>;
    const files = ["nativeKeyStore.ts", "biometricGate.ts", "qrScanner.ts", "runtime.ts", "../capacitor.config.ts", "../package.json"];
    for (const file of files) {
      const text = readFileSync(new URL(file, import.meta.url), "utf8").toLowerCase();
      for (const value of [brand.display_name!, brand.slug!, brand.bundle_id!]) {
        assert.ok(!text.includes(value.toLowerCase()), `${file} hardcodes ${value}`);
      }
    }
  });
});
