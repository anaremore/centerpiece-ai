import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, describe, it } from "node:test";
import { SCAN_INVALID, SCAN_UNAVAILABLE, scanForPairing } from "../relay/qrPairing.ts";
import {
  registeredPairingQrScanner,
  resetPairingQrScannerForTests,
  setPairingQrScanner,
} from "../relay/runtime.ts";

/**
 * Issue #43: the in-app "Scan QR code" button of the Pair view. The scanner is the mobile shell's
 * (`setPairingQrScanner`); Pair.tsx is JSX, so its wiring is pinned by source invariants and its
 * logic lives in `relay/qrPairing.ts`.
 */
const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
const URL_WITH_SECRET = "https://app.example/pair#relay=wss://relay.example&room=r&daemon_pk=k&psk=SECRETPSK&exp=1";

afterEach(resetPairingQrScannerForTests);

describe("the pairing QR scanner registry", () => {
  it("is empty in a browser, PWA or desktop app", () => {
    assert.equal(registeredPairingQrScanner(), null);
  });

  it("keeps the scanner the mobile shell registered and refuses a different one", () => {
    const scan = async () => null;
    setPairingQrScanner(scan);
    setPairingQrScanner(scan);
    assert.equal(registeredPairingQrScanner(), scan);
    assert.throws(() => setPairingQrScanner(async () => URL_WITH_SECRET), /already registered/);
    assert.equal(registeredPairingQrScanner(), scan);
  });
});

describe("scanForPairing", () => {
  it("hands back the scanned pairing URL", async () => {
    assert.deepEqual(await scanForPairing(async () => URL_WITH_SECRET), { kind: "url", url: URL_WITH_SECRET });
  });

  it("treats a cancelled scan as nothing to report", async () => {
    assert.deepEqual(await scanForPairing(async () => null), { kind: "cancelled" });
  });

  it("describes an invalid code and a missing camera in plain English, never with the error's text", async () => {
    const leaky = (code: string) => async () => {
      throw Object.assign(new Error(`bad ${URL_WITH_SECRET}`), { name: "QrScanError", code });
    };
    const invalid = await scanForPairing(leaky("invalid"));
    assert.deepEqual(invalid, { kind: "failed", message: SCAN_INVALID });
    for (const code of ["unavailable", "anything"]) {
      const outcome = await scanForPairing(leaky(code));
      assert.deepEqual(outcome, { kind: "failed", message: SCAN_UNAVAILABLE });
    }
    const thrown = await scanForPairing(async () => {
      throw "SECRETPSK";
    });
    assert.deepEqual(thrown, { kind: "failed", message: SCAN_UNAVAILABLE });
    for (const message of [SCAN_INVALID, SCAN_UNAVAILABLE]) assert.doesNotMatch(message, /SECRET|psk/i);
  });

  it("never pairs with an empty or non-string result", async () => {
    for (const value of ["", 42, {}]) {
      const outcome = await scanForPairing(async () => value as unknown as string);
      assert.deepEqual(outcome, { kind: "failed", message: SCAN_INVALID });
    }
  });
});

describe("Pair.tsx wiring", () => {
  const pair = source("./Pair.tsx");

  it("offers the button only when a native scanner is registered, above the typed-code form", () => {
    assert.match(pair, /const \[scanner\] = useState\(registeredPairingQrScanner\);/u);
    const form = pair.indexOf("<form onSubmit={pairTyped}");
    const button = pair.indexOf("Scan QR code");
    const relay = pair.indexOf("Relay address");
    assert.ok(form >= 0 && button > form && button < relay, "the button sits above the relay field");
    assert.match(pair, /\{scanner && \(/u);
  });

  it("pairs the scanned URL through pairWithQr and is silent on cancel", () => {
    const body = pair.slice(pair.indexOf("async function scanAndPair"), pair.indexOf("function pairTyped"));
    assert.match(body, /await scanForPairing\(scanner\)/u);
    assert.match(body, /if \(outcome\.kind === "failed"\) setFailure\(outcome\.message\);/u);
    assert.match(body, /if \(outcome\.kind !== "url"\) return;/u);
    assert.match(body, /pairWithQr\(await loadE2ee\(\), url, browserSocketFactory\)/u);
  });

  it("keeps apps/mobile out of the Pair chunk and the core bundle", () => {
    for (const file of ["./Pair.tsx", "../relay/qrPairing.ts", "../relay/runtime.ts"]) {
      assert.doesNotMatch(source(file), /from\s+["'][^"']*mobile/u, file);
    }
  });

  it("is registered by the native entry", () => {
    const entry = source("../mobile/nativeEntry.ts");
    assert.match(entry, /registerQrScanner: setPairingQrScanner,/u);
  });
});
