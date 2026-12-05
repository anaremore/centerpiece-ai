/**
 * Relay URL rules, the same as `check_relay_url` in `crates/core-e2ee/src/pairing.rs`: `wss://` to
 * any host, plaintext `ws://` only to this machine. Checked again here because a relay URL can also
 * be typed or come from storage, and because the browser must never open a plaintext socket to
 * another host, even if the WASM module is missing.
 */

const LOOPBACK = new Set(["127.0.0.1", "[::1]", "localhost"]);
const ALLOWED = /^[A-Za-z0-9\-._~:/[\]]*$/;
const ROOM = /^[A-Za-z0-9_-]{43}$/;

export class RelayUrlError extends Error {
  constructor() {
    super("The relay must be a wss:// address (ws:// only to this machine).");
    this.name = "RelayUrlError";
  }
}

/** Host of `host[:port][/path]`, or `null`. Mirrors `url_host`. */
function urlHost(rest: string): string | null {
  if (!ALLOWED.test(rest)) return null;
  const authority = rest.split("/")[0] ?? "";
  let hostEnd: number;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]", 1);
    if (close < 0) return null;
    hostEnd = close + 1;
  } else {
    const colon = authority.indexOf(":");
    hostEnd = colon < 0 ? authority.length : colon;
  }
  const host = authority.slice(0, hostEnd);
  const port = authority.slice(hostEnd);
  const portOk =
    port === "" ||
    (/^:[0-9]+$/.test(port) && Number(port.slice(1)) > 0 && Number(port.slice(1)) <= 65535);
  return host !== "" && portOk ? host : null;
}

export function isValidRelayUrl(url: string): boolean {
  if (url.startsWith("wss://")) return urlHost(url.slice(6)) !== null;
  if (url.startsWith("ws://")) {
    const host = urlHost(url.slice(5));
    return host !== null && LOOPBACK.has(host);
  }
  return false;
}

/** The URL without trailing slashes. Throws `RelayUrlError` if it breaks the rules. */
export function normalizeRelayUrl(url: string): string {
  const trimmed = url.trim().replace(/\/+$/, "");
  if (!isValidRelayUrl(trimmed)) throw new RelayUrlError();
  return trimmed;
}

/** Where a device meets the daemon. Validates both parts again, right before a socket opens. */
export function clientRoomUrl(relayUrl: string, room: string): string {
  const relay = normalizeRelayUrl(relayUrl);
  if (!ROOM.test(room)) throw new RangeError("room id");
  return `${relay}/v1/room/${room}/client`;
}
