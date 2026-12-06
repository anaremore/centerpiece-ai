import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, describe, it } from "node:test";
import { startMobileCompanion } from "../../mobile/src/bootstrap.ts";
import { boot, isNativeCapacitor, type NativeEntryModule } from "./boot.ts";
import { registeredDeviceKeyStore, resetDeviceKeyStoreForTests, setDeviceKeyStore } from "./relay/runtime.ts";

const nativeWindow = (isNative: unknown) => ({ Capacitor: { isNativePlatform: isNative, Plugins: {} } });

describe("isNativeCapacitor", () => {
  it("is true only when the bridge says exactly true", () => {
    assert.equal(isNativeCapacitor(nativeWindow(() => true)), true);
    assert.equal(isNativeCapacitor(nativeWindow(() => false)), false);
    assert.equal(isNativeCapacitor(nativeWindow(() => "true")), false);
    assert.equal(isNativeCapacitor(nativeWindow(true)), false);
    assert.equal(isNativeCapacitor({}), false);
    assert.equal(isNativeCapacitor({ Capacitor: null }), false);
    assert.equal(isNativeCapacitor(undefined), false);
    assert.equal(isNativeCapacitor(null), false);
  });

  it("never throws, even when the bridge does", () => {
    const throwing = nativeWindow(() => {
      throw new Error("bridge");
    });
    assert.equal(isNativeCapacitor(throwing), false);
    const hostile = Object.defineProperty({}, "Capacitor", {
      get() {
        throw new Error("getter");
      },
    });
    assert.equal(isNativeCapacitor(hostile), false);
  });

  it("calls isNativePlatform on the bridge (Capacitor's method needs its `this`)", () => {
    const capacitor = {
      native: true,
      isNativePlatform(this: { native: boolean }) {
        return this.native;
      },
    };
    assert.equal(isNativeCapacitor({ Capacitor: capacitor }), true);
  });
});

describe("boot", () => {
  afterEach(() => resetDeviceKeyStoreForTests());

  it("on the web renders at once and never loads the native entry", async () => {
    let rendered = 0;
    let loaded = 0;
    const done = boot({
      win: { location: { protocol: "https:" } },
      render: () => rendered++,
      loadNative: async () => {
        loaded++;
        throw new Error("must not load");
      },
    });
    // Synchronous: the web app paints with no extra round trip.
    assert.equal(rendered, 1);
    await done;
    assert.equal(rendered, 1);
    assert.equal(loaded, 0);
  });

  it("in the native shell registers the key store before rendering", async () => {
    const order: string[] = [];
    const entry: NativeEntryModule = {
      async bootMobileCompanion({ render }) {
        order.push("register");
        render();
        order.push("after render");
      },
    };
    await boot({
      win: nativeWindow(() => true),
      render: () => order.push("render"),
      loadNative: async () => {
        order.push("load");
        return entry;
      },
    });
    assert.deepEqual(order, ["load", "register", "render", "after render"]);
  });

  it("with the real companion: the Keychain store is registered when the app first renders", async () => {
    const secure = new Map<string, string>();
    const bridge = {
      isNativePlatform: () => true,
      Plugins: {
        DeviceSecureStorage: {
          isAvailable: async () => ({ available: true }),
          get: async ({ key }: { key: string }) => ({ value: secure.get(key) ?? null }),
          set: async ({ key, value }: { key: string; value: string }) => void secure.set(key, value),
          remove: async ({ key }: { key: string }) => void secure.delete(key),
        },
      },
    };
    const seenAtRender: unknown[] = [];
    await boot({
      win: { Capacitor: bridge },
      render: () => seenAtRender.push(registeredDeviceKeyStore()),
      loadNative: async () => ({
        bootMobileCompanion: ({ render }) =>
          startMobileCompanion({
            bridge,
            lifecycle: { subscribe: () => () => {} },
            register: setDeviceKeyStore,
            brand: { display_name: "Example", bundle_id: "org.example.app" },
            privacyEvents: { subscribe: () => () => {} },
            startWebApp: render,
          }),
      }),
    });
    assert.equal(seenAtRender.length, 1);
    assert.notEqual(seenAtRender[0], null);
    assert.equal(seenAtRender[0]?.constructor.name, "CapacitorSecureKeyStore");
  });

  it("still renders once when the native entry fails to load or to start", async () => {
    for (const loadNative of [
      async (): Promise<NativeEntryModule> => {
        throw new Error("chunk");
      },
      async (): Promise<NativeEntryModule> => ({
        bootMobileCompanion: async () => {
          throw new Error("companion");
        },
      }),
    ]) {
      let rendered = 0;
      await assert.rejects(boot({ win: nativeWindow(() => true), render: () => rendered++, loadNative }));
      assert.equal(rendered, 1);
    }
  });

  it("never renders twice when the companion fails after it rendered", async () => {
    let rendered = 0;
    await assert.rejects(
      boot({
        win: nativeWindow(() => true),
        render: () => rendered++,
        loadNative: async () => ({
          async bootMobileCompanion({ render }) {
            render();
            throw new Error("after");
          },
        }),
      }),
    );
    assert.equal(rendered, 1);
  });
});

describe("main.tsx", () => {
  const source = readFileSync(new URL("./main.tsx", import.meta.url), "utf8");
  const staticImports = [...source.matchAll(/^\s*import\s[^;]*?from\s+["']([^"']+)["']|^\s*import\s+["']([^"']+)["']/gm)].map(
    (match) => match[1] ?? match[2],
  );

  it("loads no mobile code statically (it stays out of the core bundle)", () => {
    assert.ok(staticImports.length > 0);
    for (const specifier of staticImports) {
      assert.doesNotMatch(specifier!, /mobile/, `static import ${specifier}`);
    }
  });

  it("starts through boot() with the native entry as a dynamic import", () => {
    assert.match(source, /boot\(\{/);
    assert.match(source, /loadNative:\s*\(\)\s*=>\s*import\(["']\.\/mobile\/nativeEntry["']\)/);
    // Rendering happens only inside the `render` callback boot() controls.
    assert.equal(source.match(/createRoot\(/g)?.length, 1);
    assert.match(source, /render:\s*\(\)\s*=>\s*\n?\s*createRoot\(/);
  });

  it("keeps the fragment scrub first", () => {
    assert.equal(staticImports[0], "./relay/fragment");
  });
});
