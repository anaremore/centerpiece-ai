/**
 * LAN-direct with relay fallback (Issue #86, ADR-052).
 *
 * At home, a paired phone reaches the daemon straight over the Wi-Fi: the native shell finds it by
 * mDNS (`_<slug>-lan._tcp`, TXT `id` = `hub_id`), opens `wss://<lan ip>:<port>/v1/lan/<tag>` with
 * the daemon's certificate pinned to `hub_id`, and the device then runs **the same `core-e2ee`
 * reconnect handshake** (`runHandshake`) and RPC multiplexer as through the relay. Nothing about the
 * session differs; only the pipe does.
 *
 * `dualPathConnector` gives the LAN a 200 ms head start. If it has not connected by then (or failed
 * sooner: not at home, no hub learned yet, no native LAN plugin), the relay is dialled in parallel
 * and whichever finishes its handshake first wins; the other is closed and its keys wiped. Only the
 * relay's outcome can fail the connection, so a LAN attempt (which a hostile LAN can disrupt) never
 * turns into `rejected`.
 *
 * The `hub_id` (SHA-256 of the daemon's LAN certificate) is learned only inside an E2EE session
 * (`GET /api/v1/devices/lan`), so the pin itself is authenticated by `core-e2ee`. Before that, or
 * in a browser, the device simply uses the relay.
 */

import { runHandshake } from "./connector.ts";
import { type Handshake, type PairedDevice, release } from "./e2ee.ts";
import { type Connect, type Connection, RelayError, type RelaySocket } from "./transport.ts";
import type { TransportPath } from "./transportPath.ts";

/** How long the LAN gets before the relay is dialled too. */
export const LAN_HEAD_START_MS = 200;
/** `crates/core-api/src/lan.rs` `LAN_TAG_LABEL`. */
const LAN_TAG_LABEL = "core-e2ee/v1 lan-tag";
/** `crates/core-api/src/lan.rs` `LAN_PATH_PREFIX`. */
export const LAN_PATH_PREFIX = "/v1/lan/";
/** RFC 6335 §5.1: at most 15 characters in a service name. */
const MAX_SERVICE_LABEL = 15;

/** Canonical unpadded base64url of 32 bytes: a room, a tag, a `hub_id`. */
const B64_32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const SERVICE = /^_[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?\._tcp\.local\.$/;

/** Where the daemon answers on the LAN, as the native browse found it. */
export interface LanEndpoint {
  /** An RFC 1918 or ULA IP literal; the native side refuses anything else. */
  host: string;
  port: number;
}

/** The native shell's LAN plugin (`apps/mobile/src/lanTransport.ts`). Registered once at boot. */
export interface LanTransport {
  /** The endpoint advertising `hubId` under `service`, or `null` if none is on this network. */
  resolve(service: string, hubId: string, signal: AbortSignal): Promise<LanEndpoint | null>;
  /** Opens `wss://host:port{path}`, pinned to `hubId`; resolves once open. */
  open(endpoint: LanEndpoint, path: string, hubId: string, signal: AbortSignal): Promise<RelaySocket>;
}

/** What the device stores about the daemon's LAN listener. Not secret: the beacon shows it. */
export interface LanHub {
  hubId: string;
  service: string;
}

/** `_<label>-lan._tcp.local.`, as `crates/core-api/src/lan.rs` `service_type`. */
export function lanServiceType(slug: string): string {
  const cleaned = [...slug.toLowerCase()].filter((c) => /[a-z0-9-]/.test(c)).join("");
  const label = cleaned.slice(0, MAX_SERVICE_LABEL - "-lan".length).replace(/^-+|-+$/g, "") || "hub";
  return `_${label}-lan._tcp.local.`;
}

export function isLanHub(value: unknown): value is LanHub {
  if (typeof value !== "object" || value === null) return false;
  const { hubId, service } = value as Record<string, unknown>;
  return typeof hubId === "string" && B64_32.test(hubId) && typeof service === "string" && SERVICE.test(service);
}

/** `GET /api/v1/devices/lan` → the hub, or `null` when the daemon has LAN-direct off. Throws on nonsense. */
export function parseLanInfo(body: unknown): LanHub | null {
  if (typeof body !== "object" || body === null) throw new TypeError("lan info");
  const info = body as Record<string, unknown>;
  if (info.enabled !== true) return null;
  const hub = { hubId: info.hub_id, service: info.service };
  if (!isLanHub(hub)) throw new TypeError("lan info");
  return hub;
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * `base64url(SHA-256("core-e2ee/v1 lan-tag" || room))`: the LAN rendezvous for a reconnect room.
 * One-way, so the room (which would let its holder occupy it at the relay) never crosses the LAN.
 */
export async function lanTag(room: string): Promise<string> {
  if (!B64_32.test(room)) throw new RelayError("unreachable");
  const label = new TextEncoder().encode(LAN_TAG_LABEL);
  const bytes = fromBase64Url(room);
  const input = new Uint8Array(label.length + bytes.length);
  input.set(label);
  input.set(bytes, label.length);
  const digest = await crypto.subtle.digest("SHA-256", input);
  return toBase64Url(new Uint8Array(digest));
}

/**
 * Reconnects over the LAN: resolves the hub, then opens this hour's tag (the previous hour's if the
 * daemon's clock is a bucket behind) and runs the ordinary reconnect handshake.
 */
export function lanConnector(options: {
  device: PairedDevice;
  lan: LanTransport;
  /** Read at each attempt: the hub may be learned or forgotten while the app runs. */
  hub: () => LanHub | null;
  now?: () => number;
}): Connect {
  const now = options.now ?? (() => Date.now() / 1000);
  return async (signal) => {
    const hub = options.hub();
    if (!hub || !isLanHub(hub)) throw new RelayError("unreachable");
    const endpoint = await options.lan.resolve(hub.service, hub.hubId, signal).catch(() => null);
    if (!endpoint) throw new RelayError("unreachable");
    for (const room of options.device.rooms(now())) {
      signal.throwIfAborted();
      let socket: RelaySocket;
      try {
        socket = await options.lan.open(endpoint, LAN_PATH_PREFIX + (await lanTag(room)), hub.hubId, signal);
      } catch {
        // Not this hour's room at the daemon (or not reachable): try the next one.
        continue;
      }
      let handshake: Handshake;
      try {
        handshake = options.device.reconnect(room, now());
      } catch {
        socket.close();
        throw new RelayError("unreachable");
      }
      try {
        // The losing path's `signal` aborts the handshake at once: socket closed, keys wiped.
        return { socket, session: await runHandshake(socket, handshake, now, { signal }) };
      } finally {
        release(handshake);
      }
    }
    throw new RelayError("unreachable");
  };
}

/** Closes a connection nobody will use and wipes its keys. */
function discard(connection: Connection) {
  release(connection.session);
  connection.socket.close();
}

export interface Timers {
  setTimeout(callback: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

const realTimers: Timers = {
  setTimeout: (callback, ms) => setTimeout(callback, ms),
  clearTimeout: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
};

/**
 * The LAN first, the relay `headStartMs` later (or as soon as the LAN fails), first handshake wins.
 * Without a LAN connector it is the relay connector unchanged.
 */
export function dualPathConnector(options: {
  relay: Connect;
  lan: Connect | null;
  headStartMs?: number;
  onPath?: (path: TransportPath) => void;
  timers?: Timers;
}): Connect {
  const headStart = options.headStartMs ?? LAN_HEAD_START_MS;
  const timers = options.timers ?? realTimers;
  const onPath = options.onPath ?? (() => {});
  const lan = options.lan;
  if (!lan) {
    return async (signal) => {
      const connection = await options.relay(signal);
      onPath("relay");
      return connection;
    };
  }
  return (signal) =>
    new Promise<Connection>((resolve, reject) => {
      const lanAbort = new AbortController();
      const relayAbort = new AbortController();
      let settled = false;
      let relayStarted = false;
      let lanDone = false;
      let relayDone = false;
      let relayError: unknown = null;
      let timer: unknown = null;

      const finish = () => {
        settled = true;
        if (timer !== null) timers.clearTimeout(timer);
        signal.removeEventListener("abort", aborted);
      };
      const won = (path: TransportPath, connection: Connection) => {
        if (settled) {
          discard(connection);
          return;
        }
        finish();
        (path === "lan" ? relayAbort : lanAbort).abort();
        onPath(path);
        resolve(connection);
      };
      const maybeFail = () => {
        if (settled || !lanDone || !relayDone) return;
        finish();
        reject(relayError instanceof RelayError ? relayError : new RelayError("unreachable"));
      };
      const startRelay = () => {
        if (relayStarted || settled) return;
        relayStarted = true;
        if (timer !== null) timers.clearTimeout(timer);
        timer = null;
        options.relay(relayAbort.signal).then(
          (connection) => won("relay", connection),
          (error: unknown) => {
            relayDone = true;
            relayError = error;
            maybeFail();
          },
        );
      };
      const aborted = () => {
        if (settled) return;
        finish();
        lanAbort.abort();
        relayAbort.abort();
        reject(new RelayError("unreachable"));
      };

      if (signal.aborted) {
        reject(new RelayError("unreachable"));
        return;
      }
      signal.addEventListener("abort", aborted, { once: true });
      timer = timers.setTimeout(() => {
        timer = null;
        startRelay();
      }, headStart);
      lan(lanAbort.signal).then(
        (connection) => won("lan", connection),
        () => {
          lanDone = true;
          // Not at home, or the LAN failed: no reason to wait out the head start.
          startRelay();
          maybeFail();
        },
      );
    });
}
