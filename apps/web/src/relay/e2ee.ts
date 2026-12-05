/**
 * Typed boundary to `crates/core-e2ee-wasm`. Everything cryptographic happens inside the WASM
 * module; this file only describes it, loads it, and turns its errors into codes.
 *
 * The interfaces below are all the relay code depends on, so tests substitute fakes for them and
 * a future native (Capacitor) build can substitute a plugin.
 */

/** An established session (`core_e2ee::Session`). Fails closed: after any error every call fails. */
export interface E2eeSession {
  seal(plaintext: Uint8Array, nowSecs: number): Uint8Array;
  /** The decrypted message, or `undefined` for the peer's authenticated close. */
  open(frame: Uint8Array): Uint8Array | undefined;
  close(nowSecs: number): Uint8Array;
  /** Call when the socket ends. Throws unless the peer's close arrived first. */
  transportEof(): void;
  /** Wipes the keys. Calling anything afterwards throws. */
  free(): void;
}

/** One device-side handshake. */
export interface Handshake {
  readonly hello: Uint8Array;
  respond(daemonHello: Uint8Array): Uint8Array;
  finish(accept: Uint8Array, nowSecs: number): E2eeSession;
  /** After a pairing's `finish`: the device to store. */
  takePaired(): PairedDevice | undefined;
  free(): void;
}

/** A paired device: its identity and the daemon it trusts. */
export interface PairedDevice {
  readonly deviceId: string;
  readonly daemonPk: string;
  /** The secret record for the key store. The caller must `fill(0)` it once stored. */
  exportRecord(): Uint8Array;
  /** Rooms to reconnect in, current hour first. */
  rooms(nowSecs: number): string[];
  reconnect(room: string, nowSecs: number): Handshake;
  free(): void;
}

export interface QrPairing {
  readonly relayUrl: string;
  readonly room: string;
  /** Spends the pairing; a second call throws. The object must still be freed. */
  start(nowSecs: number): Handshake;
  free(): void;
}

export interface PinPairing {
  rooms(nowSecs: number): string[];
  /** Spends the PIN, whatever the outcome. */
  start(room: string, nowSecs: number): Handshake;
  free(): void;
}

export interface E2eeModule {
  parseQr(url: string, nowSecs: number): QrPairing;
  parsePin(code: string): PinPairing;
  /** Wipes `record`. */
  importDevice(record: Uint8Array): PairedDevice;
}

/**
 * Frees a WASM object (wiping its keys) without ever throwing. wasm-bindgen's `free()` throws on an
 * object that was already freed or consumed by a by-value call, and cleanup must not replace a
 * result or a more useful error with that.
 */
export function release(object: { free(): void } | null | undefined) {
  try {
    object?.free();
  } catch {
    // Already freed or consumed: its keys are gone either way.
  }
}

/** Errors from the module carry a `snake_case` code and never data. */
export function e2eeCode(error: unknown): string {
  const message = error instanceof Error ? error.message : "";
  return /^[a-z_]{1,40}$/.test(message) ? message : "e2ee_error";
}

/** Handshake outcomes that mean the daemon does not accept this device or is not who we paired with. */
const REJECTED = new Set(["authentication_failed", "device_revoked", "unknown_device"]);

export function isRejection(error: unknown): boolean {
  return REJECTED.has(e2eeCode(error));
}

/** Where `npm run build:wasm` puts the `wasm-bindgen --target web` output (`public/e2ee`). */
const MODULE_URL = "/e2ee/core_e2ee_wasm.js";

interface WasmGlue {
  default(): Promise<unknown>;
  QrPairing: { parse(url: string, now: number): QrPairing };
  PinPairing: { parse(code: string): PinPairing };
  PairedDevice: { importRecord(record: Uint8Array): PairedDevice };
}

export class E2eeUnavailableError extends Error {
  constructor() {
    super("This build of the app has no encryption module, so it cannot connect through a relay.");
    this.name = "E2eeUnavailableError";
  }
}

let loading: Promise<E2eeModule> | null = null;

/** Loads the WASM module once. Rejects with `E2eeUnavailableError` if the build does not ship it. */
export function loadE2ee(): Promise<E2eeModule> {
  loading ??= (async () => {
    let glue: WasmGlue;
    try {
      glue = (await import(/* @vite-ignore */ MODULE_URL)) as WasmGlue;
      await glue.default();
    } catch {
      loading = null;
      throw new E2eeUnavailableError();
    }
    return {
      parseQr: (url, now) => glue.QrPairing.parse(url, now),
      parsePin: (code) => glue.PinPairing.parse(code),
      importDevice: (record) => glue.PairedDevice.importRecord(record),
    };
  })();
  return loading;
}
