import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";
import { InMemoryKeyStore } from "./keyStore.ts";
import {
  type RuntimeWindow,
  initialModeFor,
  isLoopbackDaemonOrigin,
  isNativeShell,
  registeredDeviceKeyStore,
  resetDeviceKeyStoreForTests,
  setDeviceKeyStore,
} from "./runtime.ts";

function page(origin: string, extra: Partial<RuntimeWindow> = {}): RuntimeWindow {
  const url = new URL(origin);
  return { location: { protocol: url.protocol, hostname: url.hostname, pathname: url.pathname }, ...extra };
}

const nativeBridge = { isNativePlatform: () => true };
const webBridge = { isNativePlatform: () => false };

describe("initial mode", () => {
  it("is local for the daemon on plaintext loopback", () => {
    for (const origin of ["http://localhost:8420/", "http://127.0.0.1:5173/", "http://[::1]:8420/"]) {
      assert.equal(initialModeFor(page(origin), false), "local", origin);
    }
  });

  it("is never local inside the Capacitor shell, whose origin is https://localhost", () => {
    // Android serves the bundle from https://localhost, iOS from capacitor://localhost.
    for (const origin of ["https://localhost/", "capacitor://localhost/"]) {
      assert.equal(initialModeFor(page(origin, { Capacitor: nativeBridge }), false), "checking", origin);
      assert.equal(initialModeFor(page(origin, { Capacitor: nativeBridge }), true), "pair", origin);
    }
  });

  it("treats a loopback name over https or capacitor: as remote even without the bridge", () => {
    assert.equal(initialModeFor(page("https://localhost/"), false), "checking");
    assert.equal(initialModeFor(page("https://127.0.0.1/"), false), "checking");
    assert.equal(initialModeFor(page("capacitor://localhost/"), false), "checking");
  });

  it("prefers the native bridge even on a plaintext loopback origin (live reload)", () => {
    assert.equal(initialModeFor(page("http://localhost:5173/", { Capacitor: nativeBridge }), false), "checking");
  });

  it("is remote for any other origin and local in the desktop app", () => {
    assert.equal(initialModeFor(page("https://app.example/"), false), "checking");
    assert.equal(initialModeFor(page("http://localhost.evil.example/"), false), "checking");
    assert.equal(initialModeFor(page("https://tauri.localhost/", { __TAURI_INTERNALS__: {} }), false), "local");
    assert.equal(initialModeFor(undefined, false), "local");
  });

  it("does not trust a Capacitor web build or a hostile bridge object", () => {
    assert.equal(isNativeShell(page("http://localhost/", { Capacitor: webBridge })), false);
    assert.equal(isNativeShell(page("http://localhost/", { Capacitor: { isNativePlatform: () => "yes" } })), false);
    assert.equal(isNativeShell(page("http://localhost/", { Capacitor: { isNativePlatform: true } })), false);
    assert.equal(isNativeShell(page("http://localhost/", { Capacitor: null })), false);
    const throwing = {
      isNativePlatform() {
        throw new Error("boom");
      },
    };
    assert.equal(isNativeShell(page("http://localhost/", { Capacitor: throwing })), false);
    assert.equal(isNativeShell(page("http://localhost/", { Capacitor: nativeBridge })), true);
  });

  it("counts only plaintext loopback as the daemon", () => {
    assert.equal(isLoopbackDaemonOrigin(page("http://localhost/")), true);
    assert.equal(isLoopbackDaemonOrigin(page("https://localhost/")), false);
    assert.equal(isLoopbackDaemonOrigin(page("capacitor://localhost/")), false);
  });
});

describe("native key store registration", () => {
  afterEach(resetDeviceKeyStoreForTests);

  it("keeps the first store and refuses a different one", () => {
    const first = new InMemoryKeyStore();
    setDeviceKeyStore(first);
    setDeviceKeyStore(first);
    assert.throws(() => setDeviceKeyStore(new InMemoryKeyStore()), /already registered/);
    assert.equal(registeredDeviceKeyStore(), first);
  });
});
