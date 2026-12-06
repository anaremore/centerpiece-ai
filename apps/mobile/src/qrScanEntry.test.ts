import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { startMobileCompanion } from "./bootstrap.ts";
import { type NativeQrScannerPlugin, QrScanError, pairingQrScanner } from "./qrScanner.ts";
import { PLUGIN_NAMES } from "./runtime.ts";

/** Issue #43: the in-app "Scan QR code" button's scanner, as the web app's Pair view sees it. */

const B64 = "A".repeat(43);
const PSK = "SECRETPSK".padEnd(42, "x") + "A";
const URL_ = `https://app.example/pair#relay=wss://relay.example&room=${B64}&daemon_pk=${B64}&psk=${PSK}&exp=1800000120`;

const plugin = (answer: unknown): NativeQrScannerPlugin => ({
  async scan() {
    if (answer instanceof Error) throw answer;
    return answer as { value: string };
  },
});

describe("pairingQrScanner", () => {
  it("resolves a checked pairing URL", async () => {
    assert.equal(await pairingQrScanner(plugin({ value: URL_ }))(), URL_);
  });

  it("resolves null when the user cancelled", async () => {
    assert.equal(await pairingQrScanner(plugin({ cancelled: true }))(), null);
  });

  it("rejects anything else with a QrScanError that says nothing about what was read", async () => {
    const cases: Array<[unknown, QrScanError["code"]]> = [
      [{ value: `${URL_}&extra=1` }, "invalid"],
      [{ value: "https://evil.example/?SECRETPSK" }, "invalid"],
      [new Error(`native NATIVE-DETAIL ${URL_}`), "unavailable"],
    ];
    for (const [answer, code] of cases) {
      await assert.rejects(pairingQrScanner(plugin(answer))(), (error: unknown) => {
        assert.ok(error instanceof QrScanError);
        assert.equal(error.code, code);
        assert.doesNotMatch(`${error.message} ${JSON.stringify(error)}`, /SECRETPSK|NATIVE-DETAIL|example/u);
        return true;
      });
    }
  });
});

describe("startMobileCompanion registers the scanner", () => {
  const base = (plugins: Record<string, unknown>, log: string[]) => ({
    bridge: { isNativePlatform: () => true, Plugins: plugins },
    lifecycle: { subscribe: () => () => {} },
    register: () => {},
    brand: { display_name: "App", bundle_id: "app.example" },
    privacyEvents: { subscribe: () => () => {} },
    outboxKey: async () =>
      crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]),
    startWebApp: () => {
      log.push("startWebApp");
    },
  });

  it("before the web app starts, when the native plugin is there", async () => {
    const log: string[] = [];
    let registered: (() => Promise<string | null>) | null = null;
    await startMobileCompanion({
      ...base({ [PLUGIN_NAMES.qrScanner]: plugin({ value: URL_ }) }, log),
      registerQrScanner: (scan) => {
        log.push("registerQrScanner");
        registered = scan;
      },
    });
    assert.deepEqual(log, ["registerQrScanner", "startWebApp"]);
    assert.ok(registered);
    assert.equal(await (registered as () => Promise<string | null>)(), URL_);
  });

  it("not at all without the plugin", async () => {
    const log: string[] = [];
    await startMobileCompanion({
      ...base({}, log),
      registerQrScanner: () => log.push("registerQrScanner"),
    });
    assert.deepEqual(log, ["startWebApp"]);
  });
});
