/**
 * TypeScript side of the native LAN plugin (Issue #86, ADR-052): `NsdManager` + OkHttp on Android,
 * `NWBrowser` + `NWConnection` on iOS. Presents it as the web app's `LanTransport`, so the
 * dual-path connector can reach the daemon straight over the home Wi-Fi.
 *
 * Every value that crosses to the native side is checked here first, and checked again there:
 * - the service type is `_<label>-lan._tcp.local.` and nothing else;
 * - an endpoint is an RFC 1918 / ULA IP literal (never a name, a public, loopback, link-local or
 *   IPv4-mapped address) with a port from 1024;
 * - the path is exactly `/v1/lan/<43 base64url>` and the pin a 43-character base64url SHA-256.
 *
 * The native side opens only `wss://` with the daemon's certificate pinned to `hub_id`; the WebView
 * itself stays `cleartext: false` / `allowMixedContent: false`. What travels is already `core-e2ee`
 * ciphertext. Nothing here logs, and no error carries a value.
 */

import type { LanEndpoint, LanTransport } from "../../web/src/relay/dualPathConnector.ts";
import type { RelaySocket, SocketHandlers } from "../../web/src/relay/transport.ts";

/** `relayd::MAX_FRAME_LEN`, which the daemon's LAN listener enforces too. */
export const MAX_LAN_MESSAGE = 64 * 1024;
/** How long `resolve` waits for the native browse to see the hub. Part of the 200 ms head start. */
export const RESOLVE_WAIT_MS = 150;
const OPEN_TIMEOUT_MS = 3_000;

const B64_32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const SERVICE = /^_[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?\._tcp\.local\.$/;
const LAN_PATH = /^\/v1\/lan\/[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6 = /^[0-9a-f:]{2,39}$/;

/** What the native plugin offers. Events carry base64 frames, tagged with the socket id. */
export interface NativeLanTransportPlugin {
  resolve(options: { service: string; hubId: string; waitMs: number }): Promise<{ host?: unknown; port?: unknown } | null>;
  /** `id` is chosen here (`lan-<n>`), so no event can arrive for a socket the JS side does not know yet. */
  open(options: { id: string; host: string; port: number; path: string; pin: string }): Promise<void>;
  send(options: { id: string; data: string }): Promise<void>;
  close(options: { id: string }): Promise<void>;
  addListener(
    event: "lanMessage" | "lanClosed",
    listener: (data: { id?: unknown; data?: unknown; invalid?: unknown }) => void,
  ): Promise<{ remove(): unknown }> | { remove(): unknown };
}

/** RFC 1918 or ULA (`fc00::/7`), as `lan_guard::is_lan_unicast_ip`; literals only. */
export function isLanIpLiteral(host: unknown): host is string {
  if (typeof host !== "string" || host.length > 45) return false;
  if (IPV4.test(host)) {
    const [a, b] = host.split(".").map(Number) as [number, number];
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  const lower = host.toLowerCase();
  if (!IPV6.test(lower) || !lower.includes(":") || lower.includes(":::")) return false;
  // IPv4 in disguise (`::ffff:a.b.c.d`, `::a.b.c.d`) is refused, as by the daemon.
  if (lower.startsWith("::")) return false;
  const first = Number.parseInt(lower.split(":")[0]!, 16);
  return lower.split(":")[0]!.length <= 4 && (first & 0xfe00) === 0xfc00;
}

export function isLanEndpoint(value: unknown): value is LanEndpoint {
  if (typeof value !== "object" || value === null) return false;
  const { host, port } = value as Record<string, unknown>;
  return isLanIpLiteral(host) && typeof port === "number" && Number.isInteger(port) && port >= 1024 && port <= 65535;
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(text: string): Uint8Array | null {
  // 4/3 of the largest frame, plus padding.
  if (text.length > Math.ceil(MAX_LAN_MESSAGE / 3) * 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) return null;
  try {
    return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

type Event = { kind: "message"; frame: Uint8Array } | { kind: "invalid" } | { kind: "closed" };

/** One native LAN WebSocket as a `RelaySocket`: events are held while nobody listens. */
class NativeLanSocket implements RelaySocket {
  readonly #plugin: NativeLanTransportPlugin;
  readonly #id: string;
  #handlers: SocketHandlers | null = null;
  readonly #held: Event[] = [];
  #closed = false;
  readonly #detach: () => void;

  constructor(plugin: NativeLanTransportPlugin, id: string, detach: () => void) {
    this.#plugin = plugin;
    this.#id = id;
    this.#detach = detach;
  }

  deliver(data: unknown, invalid: unknown) {
    if (this.#closed) return;
    const frame = invalid === true || typeof data !== "string" ? null : fromBase64(data);
    if (!frame || frame.length > MAX_LAN_MESSAGE) this.#emit({ kind: "invalid" });
    else this.#emit({ kind: "message", frame });
  }

  ended() {
    if (this.#closed) return;
    this.#closed = true;
    this.#detach();
    this.#emit({ kind: "closed" });
  }

  #emit(event: Event) {
    const handlers = this.#handlers;
    if (!handlers) {
      this.#held.push(event);
      return;
    }
    if (event.kind === "message") handlers.message(event.frame);
    else if (event.kind === "invalid") handlers.invalid();
    else handlers.closed();
  }

  send(frame: Uint8Array) {
    if (this.#closed || frame.length > MAX_LAN_MESSAGE) throw new Error("connection_lost");
    void this.#plugin.send({ id: this.#id, data: toBase64(frame) }).catch(() => this.close());
  }

  close() {
    if (this.#closed) return;
    void this.#plugin.close({ id: this.#id }).catch(() => {});
    this.ended();
  }

  listen(handlers: SocketHandlers | null) {
    this.#handlers = handlers;
    while (this.#handlers === handlers && handlers && this.#held.length > 0) {
      this.#emit(this.#held.shift()!);
    }
  }
}

/** The web app's `LanTransport` over the native plugin. */
export function capacitorLanTransport(plugin: NativeLanTransportPlugin): LanTransport {
  const sockets = new Map<string, NativeLanSocket>();
  let next = 0;
  let listening: Promise<void> | null = null;
  const listen = () =>
    (listening ??= Promise.all([
      plugin.addListener("lanMessage", (event) => {
        if (typeof event?.id === "string") sockets.get(event.id)?.deliver(event.data, event.invalid);
      }),
      plugin.addListener("lanClosed", (event) => {
        if (typeof event?.id === "string") sockets.get(event.id)?.ended();
      }),
    ]).then(() => {}));

  return {
    async resolve(service, hubId, signal) {
      if (!SERVICE.test(service) || !B64_32.test(hubId)) return null;
      signal.throwIfAborted();
      let found: { host?: unknown; port?: unknown } | null;
      try {
        found = await plugin.resolve({ service, hubId, waitMs: RESOLVE_WAIT_MS });
      } catch {
        return null;
      }
      const endpoint = { host: found?.host, port: found?.port };
      return isLanEndpoint(endpoint) ? endpoint : null;
    },

    async open(endpoint, path, hubId, signal) {
      if (!isLanEndpoint(endpoint) || !LAN_PATH.test(path) || !B64_32.test(hubId)) throw new Error("invalid");
      signal.throwIfAborted();
      await listen();
      const id = `lan-${++next}`;
      const socket = new NativeLanSocket(plugin, id, () => sockets.delete(id));
      sockets.set(id, socket);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const fail = () => {
        // Also tells the native side, so a socket that opens late is not left behind.
        socket.close();
        throw new Error("unavailable");
      };
      try {
        await Promise.race([
          plugin.open({ id, host: endpoint.host, port: endpoint.port, path, pin: hubId }),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error("unavailable")), OPEN_TIMEOUT_MS);
            signal.addEventListener("abort", () => reject(new Error("unavailable")), { once: true });
          }),
        ]);
      } catch {
        fail();
      } finally {
        clearTimeout(timer);
      }
      if (signal.aborted || !sockets.has(id)) fail();
      return socket;
    },
  };
}
