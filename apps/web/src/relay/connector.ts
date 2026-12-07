/**
 * Dialling the relay and running handshakes: QR pairing, PIN pairing and reconnects.
 *
 * The relay protocol (`crates/relayd`) is `GET {relay}/v1/room/{room}/client` upgraded to a
 * WebSocket that carries binary messages only. A room exists only while the daemon waits in it, so a
 * socket that fails to open means "not here", and the next room is tried.
 */

import { type E2eeModule, type E2eeSession, type Handshake, type PairedDevice, isRejection, release } from "./e2ee.ts";
import { clientRoomUrl, normalizeRelayUrl } from "./relayUrl.ts";
import { type Connect, type Connection, RelayError, type RelaySocket, type SocketHandlers } from "./transport.ts";

/** Opens a socket to `url`; resolves once it is open. */
export type SocketFactory = (url: string, signal: AbortSignal) => Promise<RelaySocket>;

/** `relayd::MAX_FRAME_LEN`. */
const MAX_MESSAGE_LEN = 64 * 1024;
const OPEN_TIMEOUT_MS = 10_000;
/** The daemon allows 10 s from the first handshake message to the last. */
const HANDSHAKE_TIMEOUT_MS = 10_000;

type Event = { kind: "message"; frame: Uint8Array } | { kind: "invalid" } | { kind: "closed" };

/** Holds events while nobody listens, so none is lost between handshake and transport. */
class Buffered implements RelaySocket {
  readonly #ws: WebSocket;
  #handlers: SocketHandlers | null = null;
  readonly #held: Event[] = [];

  constructor(ws: WebSocket) {
    this.#ws = ws;
    ws.onmessage = (event) => {
      if (event.data instanceof ArrayBuffer && event.data.byteLength <= MAX_MESSAGE_LEN) {
        this.#emit({ kind: "message", frame: new Uint8Array(event.data) });
      } else {
        this.#emit({ kind: "invalid" });
      }
    };
    ws.onclose = () => this.#emit({ kind: "closed" });
    ws.onerror = null;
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
    if (this.#ws.readyState !== WebSocket.OPEN) throw new RelayError("connection_lost");
    this.#ws.send(frame as Uint8Array<ArrayBuffer>);
  }

  close() {
    this.#ws.close();
  }

  listen(handlers: SocketHandlers | null) {
    this.#handlers = handlers;
    while (this.#handlers === handlers && handlers && this.#held.length > 0) {
      this.#emit(this.#held.shift()!);
    }
  }
}

/** Real WebSockets. The URL must already have passed `clientRoomUrl`. */
export const browserSocketFactory: SocketFactory = (url, signal) =>
  new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    const fail = () => {
      cleanup();
      ws.onopen = ws.onerror = ws.onclose = null;
      ws.close();
      reject(new RelayError("unreachable"));
    };
    const timer = setTimeout(fail, OPEN_TIMEOUT_MS);
    const cleanup = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", fail);
    };
    signal.addEventListener("abort", fail, { once: true });
    ws.onerror = ws.onclose = fail;
    ws.onopen = () => {
      cleanup();
      ws.onopen = null;
      resolve(new Buffered(ws));
    };
  });

/** Opens the first of `rooms` that the daemon is waiting in, or `null`. */
async function openRoom(
  relayUrl: string,
  rooms: readonly string[],
  sockets: SocketFactory,
  signal: AbortSignal,
): Promise<{ socket: RelaySocket; room: string } | null> {
  for (const room of rooms) {
    const url = clientRoomUrl(relayUrl, room);
    signal.throwIfAborted();
    try {
      return { socket: await sockets(url, signal), room };
    } catch {
      // Not open there.
    }
  }
  return null;
}

/**
 * Runs the four handshake messages over `socket`. On failure the socket is closed and the error is
 * `rejected` if authentication failed, else `unreachable`. Aborting `signal` ends it at once, as a
 * closed socket would: the socket is closed, and the caller wipes the handshake state.
 */
export async function runHandshake(
  socket: RelaySocket,
  handshake: Handshake,
  now: () => number,
  options: { timeoutMs?: number; signal?: AbortSignal } = {},
): Promise<E2eeSession> {
  const timeoutMs = options.timeoutMs ?? HANDSHAKE_TIMEOUT_MS;
  const signal = options.signal;
  const queue: Uint8Array[] = [];
  let wake: (() => void) | null = null;
  let ended = false;
  const aborted = () => {
    ended = true;
    wake?.();
  };
  socket.listen({
    message: (frame) => {
      queue.push(frame);
      wake?.();
    },
    invalid: () => {
      ended = true;
      wake?.();
    },
    closed: () => {
      ended = true;
      wake?.();
    },
  });
  const deadline = Date.now() + timeoutMs;
  const next = async (): Promise<Uint8Array> => {
    while (queue.length === 0) {
      if (ended) throw new RelayError("unreachable");
      const left = deadline - Date.now();
      if (left <= 0) throw new RelayError("unreachable");
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, left);
        wake = () => {
          clearTimeout(timer);
          resolve();
        };
      });
      wake = null;
    }
    return queue.shift()!;
  };
  try {
    if (signal?.aborted) throw new RelayError("unreachable");
    signal?.addEventListener("abort", aborted, { once: true });
    socket.send(handshake.hello);
    socket.send(handshake.respond(await next()));
    const session = handshake.finish(await next(), now());
    // Session frames that arrive from here on wait for the transport. A daemon sends nothing between
    // its accept and the first answer, so anything already queued is a broken peer, and a socket
    // that already ended or broke the rules is no connection to hand over.
    socket.listen(null);
    if (queue.length > 0 || ended) {
      release(session);
      throw new RelayError(queue.length > 0 ? "protocol" : "unreachable");
    }
    return session;
  } catch (error) {
    socket.listen(null);
    socket.close();
    if (error instanceof RelayError) throw error;
    throw new RelayError(isRejection(error) ? "rejected" : "unreachable");
  } finally {
    signal?.removeEventListener("abort", aborted);
  }
}

/** Reconnects a paired device: tries this hour's room, then the previous hour's. */
export function reconnector(options: {
  relayUrl: string;
  device: PairedDevice;
  sockets: SocketFactory;
  now?: () => number;
}): Connect {
  const relayUrl = normalizeRelayUrl(options.relayUrl);
  const now = options.now ?? (() => Date.now() / 1000);
  return async (signal) => {
    const opened = await openRoom(relayUrl, options.device.rooms(now()), options.sockets, signal);
    if (!opened) throw new RelayError("unreachable");
    let handshake: Handshake;
    try {
      handshake = options.device.reconnect(opened.room, now());
    } catch {
      opened.socket.close();
      throw new RelayError("unreachable");
    }
    try {
      return { socket: opened.socket, session: await runHandshake(opened.socket, handshake, now, { signal }) };
    } finally {
      release(handshake);
    }
  };
}

export interface Paired {
  connection: Connection;
  device: PairedDevice;
  relayUrl: string;
}

export class PairingError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "PairingError";
    this.code = code;
  }
}

/** Starts a handshake on an open socket, closing the socket if starting fails. */
function startOrClose(socket: RelaySocket, start: () => Handshake): Handshake {
  try {
    return start();
  } catch (error) {
    socket.close();
    throw error;
  }
}

/** Completes a pairing handshake on `socket`. Anything short of a paired device closes it. */
async function handshakeToPairing(
  socket: RelaySocket,
  handshake: Handshake,
  relayUrl: string,
  now: () => number,
  signal: AbortSignal,
): Promise<Paired> {
  try {
    const session = await runHandshake(socket, handshake, now, { signal });
    const device = handshake.takePaired();
    if (!device) {
      release(session);
      socket.close();
      throw new PairingError("protocol", "The daemon did not complete the pairing.");
    }
    return { connection: { socket, session }, device, relayUrl };
  } finally {
    release(handshake);
  }
}

/** Pairs using a scanned `https://<app>/pair#relay=…` URL. */
export async function pairWithQr(
  e2ee: E2eeModule,
  url: string,
  sockets: SocketFactory,
  now: () => number = () => Date.now() / 1000,
  signal: AbortSignal = new AbortController().signal,
): Promise<Paired> {
  const pairing = e2ee.parseQr(url, now());
  try {
    const relayUrl = normalizeRelayUrl(pairing.relayUrl);
    const opened = await openRoom(relayUrl, [pairing.room], sockets, signal);
    if (!opened) {
      throw new PairingError(
        "unreachable",
        "The daemon is not waiting for this code any more. Show a new QR code and try again.",
      );
    }
    const start = () => pairing.start(now());
    return await handshakeToPairing(opened.socket, startOrClose(opened.socket, start), relayUrl, now, signal);
  } finally {
    // Never lets a failing `free` (wasm-bindgen's throws on an object a by-value call consumed)
    // discard a finished pairing.
    release(pairing);
  }
}

/** Pairs using a typed `<nameplate>-<pin>` code. The PIN is spent only once a room has opened. */
export async function pairWithPin(
  e2ee: E2eeModule,
  relayUrl: string,
  code: string,
  sockets: SocketFactory,
  now: () => number = () => Date.now() / 1000,
  signal: AbortSignal = new AbortController().signal,
): Promise<Paired> {
  const relay = normalizeRelayUrl(relayUrl);
  const pairing = e2ee.parsePin(code);
  try {
    const opened = await openRoom(relay, pairing.rooms(now()), sockets, signal);
    if (!opened) {
      throw new PairingError(
        "unreachable",
        "No daemon is waiting for this code at this relay. Check both and try again.",
      );
    }
    const start = () => pairing.start(opened.room, now());
    return await handshakeToPairing(opened.socket, startOrClose(opened.socket, start), relay, now, signal);
  } finally {
    release(pairing);
  }
}
