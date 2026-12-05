/**
 * Runs against the real `wasm-bindgen` output when `npm run build:wasm` has put it in
 * `public/e2ee`; skipped otherwise. Checks the JavaScript-side lifetime rules that native Rust tests
 * cannot see, such as `free()` after a one-shot call (review finding B1).
 */
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";

const dir = new URL("../../public/e2ee/", import.meta.url);
const glueUrl = new URL("core_e2ee_wasm.js", dir);
const wasmUrl = new URL("core_e2ee_wasm_bg.wasm", dir);
const present = existsSync(glueUrl) && existsSync(wasmUrl);

interface Freeable {
  free(): void;
}
interface Glue {
  initSync(options: { module: Uint8Array }): unknown;
  QrPairing: { parse(url: string, now: number): Freeable & { room: string; relayUrl: string; start(now: number): Freeable & { hello: Uint8Array; respond(m: Uint8Array): Uint8Array } } };
  PinPairing: { parse(code: string): Freeable & { rooms(now: number): string[]; start(room: string, now: number): Freeable & { hello: Uint8Array } } };
  PairedDevice: { importRecord(record: Uint8Array): Freeable & { exportRecord(): Uint8Array } };
}

async function glue(): Promise<Glue> {
  const module = (await import(glueUrl.href)) as Glue;
  module.initSync({ module: readFileSync(wasmUrl) });
  return module;
}

const b64 = (n: number) => Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString("base64url");
const code = (run: () => unknown) => {
  try {
    run();
    return "ok";
  } catch (error) {
    return (error as Error).message;
  }
};

describe("real core-e2ee-wasm module", { skip: present ? false : "public/e2ee not built (npm run build:wasm)" }, () => {
  it("keeps a started QR pairing freeable and refuses a second start", async () => {
    const w = await glue();
    const now = Date.now() / 1000;
    const url = `https://app.example/pair#relay=wss://relay.example&room=${b64(32)}&daemon_pk=${b64(32)}&psk=${b64(32)}&exp=${Math.floor(now) + 60}`;
    const pairing = w.QrPairing.parse(url, now);
    const handshake = pairing.start(now);
    assert.equal(handshake.hello.length, 1220);
    assert.equal(code(() => pairing.start(now)), "invalid_state");
    assert.equal(code(() => pairing.room), "invalid_state");
    assert.equal(code(() => pairing.free()), "ok", "free() after start() must not throw");
    // A reply that does not authenticate is refused with a code, never data.
    const reply = new Uint8Array(4 + 32 + 1088 + 112);
    reply.set([1, 1, 2, 1]);
    crypto.getRandomValues(reply.subarray(4, 36));
    crypto.getRandomValues(reply.subarray(1124));
    assert.equal(code(() => handshake.respond(reply)), "authentication_failed");
    assert.equal(code(() => handshake.free()), "ok");
  });

  it("keeps a started PIN pairing freeable and single-use", async () => {
    const w = await glue();
    const now = Date.now() / 1000;
    const pin = w.PinPairing.parse("4821-739204");
    const rooms = pin.rooms(now);
    const handshake = pin.start(rooms[0]!, now);
    assert.equal(handshake.hello.length, 1253);
    assert.equal(code(() => pin.start(rooms[1]!, now)), "invalid_state");
    assert.equal(code(() => pin.free()), "ok");
    handshake.free();
  });

  it("wipes the caller's record on import", async () => {
    const w = await glue();
    const record = new Uint8Array(97);
    record[0] = 1;
    crypto.getRandomValues(record.subarray(1));
    const device = w.PairedDevice.importRecord(record);
    assert.ok(record.every((byte) => byte === 0));
    assert.equal(device.exportRecord().length, 97);
    device.free();
  });
});
