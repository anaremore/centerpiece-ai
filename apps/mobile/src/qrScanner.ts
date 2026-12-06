/**
 * Native QR scanner bridge for pairing. The scanned text is checked against the same rules as
 * `QrInvite::parse` (`crates/core-e2ee/src/pairing.rs`) before anything else sees it, and the WASM
 * client checks it again when pairing.
 *
 * The scanned URL carries the pairing secret (`psk`). It is never logged, and no error here ever
 * includes it, any part of it, or the native error's text.
 */

import { isValidRelayUrl } from "../../web/src/relay/relayUrl.ts";

export interface NativeQrScannerPlugin {
  /** Opens the camera scanner for QR codes only. */
  scan(options: { formats: readonly ["QR_CODE"] }): Promise<{ value?: string | null; cancelled?: boolean }>;
}

export class QrScanError extends Error {
  readonly code: "cancelled" | "invalid" | "unavailable";

  constructor(code: "cancelled" | "invalid" | "unavailable") {
    super(
      code === "cancelled"
        ? "Scanning was cancelled."
        : code === "invalid"
          ? "This QR code is not a pairing code."
          : "The camera scanner is not available.",
    );
    this.name = "QrScanError";
    this.code = code;
  }
}

const KEYS = ["relay", "room", "daemon_pk", "psk", "exp"] as const;
type Key = (typeof KEYS)[number];
/** 32 bytes, unpadded base64url. */
const B64_32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const EXP = /^[0-9]{1,20}$/;
/** Printable ASCII, no spaces: no control characters, whitespace or Unicode look-alikes. */
const PRINTABLE = /^[\x21-\x7e]+$/;
const MAX_LENGTH = 2048;

/**
 * `true` if `text` has the exact shape of a pairing URL:
 * `https://host[:port][/path]/pair#relay=…&room=…&daemon_pk=…&psk=…&exp=…`, each parameter once,
 * nothing else, no query, and a relay URL that passes `isValidRelayUrl`.
 *
 * Like `QrInvite::parse`, the app part must be plain `https://` (the daemon would refuse a
 * plaintext app URL anyway). Expiry is checked by the WASM client against its clock.
 */
export function isPairingUrl(text: unknown): text is string {
  if (typeof text !== "string" || text.length > MAX_LENGTH || !PRINTABLE.test(text)) return false;
  if (text.includes("?")) return false;
  const hash = text.indexOf("#");
  if (hash < 0 || text.indexOf("#", hash + 1) >= 0) return false;
  const base = text.slice(0, hash);
  const fragment = text.slice(hash + 1);
  if (!base.endsWith("/pair")) return false;
  const app = base.slice(0, -"/pair".length);
  if (!app.startsWith("https://")) return false;
  // `check_app_url` and `check_relay_url` share one host rule; reuse it with the relay's prefix.
  if (!isValidRelayUrl(`wss://${app.slice("https://".length)}`)) return false;

  const values = new Map<Key, string>();
  for (const part of fragment.split("&")) {
    const eq = part.indexOf("=");
    if (eq < 0) return false;
    const key = part.slice(0, eq) as Key;
    if (!KEYS.includes(key) || values.has(key)) return false;
    values.set(key, part.slice(eq + 1));
  }
  if (values.size !== KEYS.length) return false;
  return (
    isValidRelayUrl(values.get("relay")!) &&
    // `RoomId::from_str` is `decode32` too: canonical base64url of 32 bytes.
    B64_32.test(values.get("room")!) &&
    B64_32.test(values.get("daemon_pk")!) &&
    B64_32.test(values.get("psk")!) &&
    EXP.test(values.get("exp")!)
  );
}

/** Throws `QrScanError("invalid")`, which says nothing about the text, if it is not a pairing URL. */
export function validatePairingUrl(text: unknown): string {
  if (!isPairingUrl(text)) throw new QrScanError("invalid");
  return text;
}

/** Scans one QR code and returns it only if it is a pairing URL. */
export async function scanPairingQr(plugin: NativeQrScannerPlugin): Promise<string> {
  let result: { value?: unknown; cancelled?: unknown } | null | undefined;
  try {
    result = await plugin.scan({ formats: ["QR_CODE"] });
  } catch {
    throw new QrScanError("unavailable");
  }
  if (typeof result !== "object" || result === null) throw new QrScanError("invalid");
  if (result.cancelled === true) throw new QrScanError("cancelled");
  return validatePairingUrl(result.value);
}

/**
 * The scanner the web app's Pair view calls (`setPairingQrScanner`): a checked pairing URL, `null`
 * when the user cancelled, or an `Error` whose message is one of `QrScanError`'s fixed sentences.
 * Nothing scanned ever reaches an error.
 */
export function pairingQrScanner(plugin: NativeQrScannerPlugin): () => Promise<string | null> {
  return async () => {
    try {
      return await scanPairingQr(plugin);
    } catch (error) {
      if (error instanceof QrScanError && error.code === "cancelled") return null;
      throw error instanceof QrScanError ? error : new QrScanError("unavailable");
    }
  };
}
