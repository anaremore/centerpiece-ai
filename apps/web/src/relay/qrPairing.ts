/**
 * The Pair view's "Scan QR code" step, kept free of React so it can be tested. The scanner itself is
 * the mobile shell's (`setPairingQrScanner`); in a browser there is none and the button never shows.
 *
 * The scanned URL carries the pairing secret, so a failure is described from a fixed list of
 * sentences, never from the error's own text.
 */

import type { PairingQrScanner } from "./runtime.ts";

export type ScanOutcome =
  | { kind: "url"; url: string }
  | { kind: "cancelled" }
  | { kind: "failed"; message: string };

export const SCAN_INVALID = "This QR code is not a pairing code. Show the pairing QR code from Settings → Devices and try again.";
export const SCAN_UNAVAILABLE = "The camera scanner is not available. Type the relay address and pairing code instead.";

export async function scanForPairing(scan: PairingQrScanner): Promise<ScanOutcome> {
  let url: string | null;
  try {
    url = await scan();
  } catch (error) {
    const code = typeof error === "object" && error !== null ? (error as { code?: unknown }).code : undefined;
    return { kind: "failed", message: code === "invalid" ? SCAN_INVALID : SCAN_UNAVAILABLE };
  }
  if (url === null) return { kind: "cancelled" };
  if (typeof url !== "string" || url === "") return { kind: "failed", message: SCAN_INVALID };
  return { kind: "url", url };
}
