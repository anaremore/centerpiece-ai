import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { type NativeQrScannerPlugin, QrScanError, isPairingUrl, scanPairingQr, validatePairingUrl } from "./qrScanner.ts";

const RELAY = "wss://relay.example";
const ROOM = "R".repeat(42) + "A";
const PK = "D".repeat(42) + "A";
const PSK = "SECRETPSKSECRETPSKSECRETPSKSECRETPSKSECRAA";
const PSK43 = PSK.padEnd(43, "A").slice(0, 43);
const URL_ = `https://app.example/pair#relay=${RELAY}&room=${ROOM}&daemon_pk=${PK}&psk=${PSK43}&exp=1800000120`;

function scanner(answer: unknown): NativeQrScannerPlugin & { formats: unknown[] } {
  const formats: unknown[] = [];
  return {
    formats,
    async scan(options) {
      formats.push(options.formats);
      if (answer instanceof Error) throw answer;
      return answer as { value: string };
    },
  };
}

/** No error may echo any part of the secret, the URL or the native error. */
function opaque(code: QrScanError["code"]) {
  return (error: unknown) => {
    assert.ok(error instanceof QrScanError);
    assert.equal(error.code, code);
    const text = `${error.message} ${error.stack ?? ""} ${JSON.stringify(error)}`;
    for (const secret of [PSK43, "SECRETPSK", "relay.example", "app.example", "NATIVE-DETAIL"]) {
      assert.ok(!text.includes(secret), `error leaks ${secret}`);
    }
    return true;
  };
}

describe("pairing QR validation", () => {
  it("accepts the exact QrOffer::url shape", () => {
    assert.equal(isPairingUrl(URL_), true);
    assert.equal(validatePairingUrl(URL_), URL_);
    assert.equal(isPairingUrl(URL_.replace("https://app.example/", "https://app.example:8443/sub/")), true);
    assert.equal(isPairingUrl(URL_.replace(RELAY, "ws://127.0.0.1:9000")), true);
    // Parameters in any order, as QrInvite::parse accepts.
    const [base, fragment] = URL_.split("#") as [string, string];
    assert.equal(isPairingUrl(`${base}#${fragment.split("&").reverse().join("&")}`), true);
  });

  it("rejects every deviation QrInvite::parse rejects, and more", () => {
    const [base, fragment] = URL_.split("#") as [string, string];
    const bad = [
      URL_.replace("#", "?"),
      URL_.replace("#", "?x=1#"),
      `${URL_}?x=1`,
      URL_.replace("/pair#", "/pair?#"),
      URL_.replace(`psk=${PSK43}`, "psk=x") + `?psk=${PSK43}`,
      URL_.replace("https://", "http://"),
      URL_.replace("https://app.example", "http://localhost"),
      URL_.replace("https://", "javascript://"),
      `javascript:alert(1)//pair#${fragment}`,
      URL_.replace("https://", "HTTPS://"),
      URL_.replace("app.example", "app.example@evil.example"),
      URL_.replace("app.example", "app.exa%6Dple"),
      URL_.replace("/pair", "/pair2"),
      URL_.replace("/pair", "/pairing"),
      URL_.replace(RELAY, "ws://relay.example:443"),
      URL_.replace(RELAY, "ws://127.0.0.1.evil.example"),
      URL_.replace(RELAY, "wss://"),
      URL_.replace(RELAY, "wss://relay.example:99999"),
      URL_.replace(RELAY, "https://relay.example"),
      URL_.replace(RELAY, "wss://relay.example%2F@evil"),
      URL_.replace("&exp=", "&exp=+"),
      URL_.replace("&exp=1800000120", "&exp="),
      URL_.replace("&exp=", "&ttl="),
      `${URL_}&psk=${PSK43}`,
      `${URL_}&extra=1`,
      `${URL_}=`,
      `${URL_}&`,
      `${URL_}#`,
      URL_.replace("&psk=", "&psk=A"),
      URL_.replace(`psk=${PSK43}`, `psk=${PSK43.slice(0, 42)}B`),
      URL_.replace(`daemon_pk=${PK}`, "daemon_pk=AAAA"),
      URL_.replace(`room=${ROOM}`, "room=short"),
      URL_.replace(`room=${ROOM}`, `room=${ROOM.slice(0, 42)}B`),
      base,
      `${base}#`,
      `${base}#${fragment.split("&").slice(1).join("&")}`,
      ` ${URL_}`,
      `${URL_} `,
      `${URL_}\n`,
      URL_.replace("pair", "pa\u0000ir"),
      URL_.replace("pair", "pa​ir"),
      URL_.replace("app.example", "аpp.example"),
      URL_ + "A".repeat(3000),
      "",
    ];
    for (const candidate of bad) {
      assert.notEqual(candidate, URL_);
      assert.equal(isPairingUrl(candidate), false, `accepted ${JSON.stringify(candidate)}`);
      assert.throws(() => validatePairingUrl(candidate), opaque("invalid"));
    }
    for (const notText of [null, undefined, 42, {}, [URL_]]) {
      assert.equal(isPairingUrl(notText), false);
    }
  });
});

describe("scanPairingQr", () => {
  it("asks for QR codes only and returns a valid pairing URL", async () => {
    const plugin = scanner({ value: URL_ });
    assert.equal(await scanPairingQr(plugin), URL_);
    assert.deepEqual(plugin.formats, [["QR_CODE"]]);
  });

  it("reports cancel, scanner failure and junk without echoing anything", async () => {
    await assert.rejects(scanPairingQr(scanner({ cancelled: true, value: URL_ })), opaque("cancelled"));
    await assert.rejects(scanPairingQr(scanner(new Error(`NATIVE-DETAIL ${URL_}`))), opaque("unavailable"));
    for (const answer of [null, undefined, "x", {}, { value: null }, { value: 7 }, { value: URL_.replace("https", "http") }]) {
      await assert.rejects(scanPairingQr(scanner(answer)), opaque("invalid"), JSON.stringify(answer));
    }
    await assert.rejects(
      scanPairingQr(scanner({ value: URL_.replace("#", "?") })),
      opaque("invalid"),
      "a psk in the query string",
    );
  });
});
