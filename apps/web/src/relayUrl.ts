/**
 * Issue #42: the relay URL typed in Settings → Devices. The daemon checks it again with the rules
 * of `core-e2ee` and is the authority; this only gives an answer before the round trip, and never
 * accepts what the daemon would refuse.
 */

export const MAX_RELAY_URL_LEN = 512;

/** How the relay client is doing, as `GET /setup/status` reports it. */
export type RelayState = "not_configured" | "connected" | "ready" | "stopped";

export type RelayCheck = { ok: true; url: string } | { ok: false; error: string };

/** Hosts a plaintext `ws://` relay may use: this machine only. */
const LOOPBACK = ["127.0.0.1", "[::1]", "localhost"];

/** `host[:port][/path]` in the narrow character set the daemon accepts. */
function host(rest: string): string | undefined {
  if (!/^[A-Za-z0-9\-._~:/[\]]+$/.test(rest)) return undefined;
  const authority = rest.split("/", 1)[0] ?? "";
  const match = /^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._~-]+)(?::(\d{1,5}))?$/.exec(authority);
  if (!match) return undefined;
  const [, name = "", port] = match;
  if (port !== undefined && (Number(port) < 1 || Number(port) > 65535)) return undefined;
  if (name.startsWith(".") || name.endsWith(".") || name.includes("..")) return undefined;
  return name;
}

/**
 * Trims the URL and drops a trailing `/`, like the daemon. `wss://` to any host; `ws://` only to
 * 127.0.0.1, ::1 or localhost. An empty string means "remove the relay" and is checked elsewhere.
 */
export function checkRelayUrl(raw: string): RelayCheck {
  const url = raw.trim().replace(/\/+$/, "");
  if (!url) return { ok: false, error: "Enter the relay's address, such as wss://relay.example.com." };
  if (url.length > MAX_RELAY_URL_LEN) return { ok: false, error: "The address is too long." };
  if (url.startsWith("wss://")) {
    return host(url.slice(6))
      ? { ok: true, url }
      : { ok: false, error: "This is not a valid relay address." };
  }
  if (url.startsWith("ws://")) {
    const name = host(url.slice(5));
    // Exactly as the daemon compares: `ws://LOCALHOST` is refused there too.
    return name !== undefined && LOOPBACK.includes(name)
      ? { ok: true, url }
      : {
          ok: false,
          error:
            "Plain ws:// is only allowed to this machine. Use wss:// so the connection is encrypted.",
        };
  }
  return { ok: false, error: "A relay address starts with wss://." };
}

export interface RelayBadge {
  label: string;
  tone: "neutral" | "local" | "ask" | "danger";
}

/** The status badge of the Remote relay card. */
export function relayBadge(state: RelayState | undefined, pinned: boolean): RelayBadge {
  if (pinned && state !== "not_configured") return { label: "Managed by config", tone: "neutral" };
  switch (state) {
    case "connected":
      return { label: "Connected", tone: "local" };
    case "ready":
      return { label: "Ready", tone: "local" };
    case "stopped":
      return { label: "Not reachable", tone: "danger" };
    default:
      return { label: "Not configured", tone: "ask" };
  }
}
