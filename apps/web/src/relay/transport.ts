/**
 * API requests to the daemon through the relay, multiplexed over one E2EE session per connection
 * in the frozen format of `crates/core-api/src/rpc.rs` (see `wire.ts`).
 *
 * Fails closed: a frame that does not decrypt, does not follow the format, or arrives where it
 * cannot, ends the connection, wipes its keys and fails every request on it. The next request
 * starts a new connection with a fresh handshake. A handshake that proves the daemon does not accept
 * this device (or is not the daemon this device paired with) stops all further connecting until
 * `retry()`; the transport never forgets the pairing by itself, because a hostile relay can provoke
 * such a failure.
 */

import { type E2eeSession, release } from "./e2ee.ts";
import {
  type Kind,
  KIND_BODY,
  KIND_END,
  KIND_HEAD,
  KIND_RESET,
  MAX_CHUNK_LEN,
  MAX_CONCURRENT_REQUESTS,
  MAX_REQUEST_BODY,
  MAX_REQUEST_ID,
  decodeFrame,
  decodeResponseHead,
  encodeFrame,
  encodeRequestHead,
} from "./wire.ts";

/** One relay WebSocket after it opened. */
export interface RelaySocket {
  send(frame: Uint8Array): void;
  close(): void;
  /**
   * Receives binary messages, a non-binary message (`invalid`) and the end of the socket. Events
   * that arrive while no handler is set are held and delivered, in order, when one is.
   */
  listen(handlers: SocketHandlers | null): void;
}

export interface SocketHandlers {
  message(frame: Uint8Array): void;
  invalid(): void;
  closed(): void;
}

export interface Connection {
  socket: RelaySocket;
  session: E2eeSession;
}

export type RelayErrorCode =
  /** No connection could be made: the daemon is off, the relay is down, or the device is revoked. */
  | "unreachable"
  /** The connection ended while the request was open. It may or may not have been carried out. */
  | "connection_lost"
  /** The daemon (or something posing as it) broke the protocol; the connection was dropped. */
  | "protocol"
  /** A handshake failed authentication. No more connections until `retry()`. */
  | "rejected"
  /** The daemon ended the response before it was complete. */
  | "incomplete"
  | "too_large"
  | "closed";

export class RelayError extends Error {
  readonly code: RelayErrorCode;

  constructor(code: RelayErrorCode) {
    super(MESSAGES[code]);
    this.name = "RelayError";
    this.code = code;
  }
}

const MESSAGES: Record<RelayErrorCode, string> = {
  unreachable: "The daemon cannot be reached through the relay.",
  connection_lost: "The connection to the daemon was lost.",
  protocol: "The connection to the daemon was dropped after an invalid message.",
  rejected: "The daemon did not accept this device. It may have been revoked; pair it again.",
  incomplete: "The daemon ended the answer early.",
  too_large: "The request or answer is too large.",
  closed: "This connection has been closed.",
};

/** Opens a connection: dial the relay and complete the handshake. Rejects with a `RelayError`. */
export type Connect = (signal: AbortSignal) => Promise<Connection>;

export interface RpcRequest {
  method: string;
  /** Full path, starting `/api/v1/`. */
  path: string;
  body?: Uint8Array;
  /** Voice memos only. */
  contentType?: string;
  audioSource?: string;
  signal?: AbortSignal;
}

export interface RpcResponse {
  status: number;
  contentType: string | null;
  /** Errors with a `RelayError` if the answer breaks off. Cancelling it cancels the request. */
  body: ReadableStream<Uint8Array<ArrayBuffer>>;
}

export interface RelayRpcOptions {
  connect: Connect;
  /** Unix seconds. */
  now?: () => number;
  /** Called once when a handshake is rejected. */
  onRejected?: () => void;
  /** Largest answer body held unread, per request. */
  maxResponseBytes?: number;
  /** A connection made elsewhere, such as the one pairing just finished on. */
  initial?: Connection;
}

const ROOM_BUCKET_SECS = 3600;
const DEFAULT_MAX_RESPONSE = 32 * 1024 * 1024;

interface Stream {
  id: number;
  phase: "head" | "body";
  received: number;
  resolve(response: RpcResponse): void;
  reject(error: unknown): void;
  controller: ReadableStreamDefaultController<Uint8Array<ArrayBuffer>> | null;
  /** Ends the request locally; idempotent. */
  finish(): void;
}

/** One connection and the requests on it. */
class Live {
  readonly socket: RelaySocket;
  readonly session: E2eeSession;
  readonly hour: number;
  readonly streams = new Map<number, Stream>();
  readonly waiting: Array<{ grant(): void; fail(error: unknown): void }> = [];
  inUse = 0;
  lastId = 0;
  dead = false;
  /** No new requests: rotating to a new room, or the daemon closed its side. */
  draining = false;

  constructor(connection: Connection, hour: number) {
    this.socket = connection.socket;
    this.session = connection.session;
    this.hour = hour;
  }

  get idle(): boolean {
    return this.streams.size === 0 && this.waiting.length === 0;
  }

  /** Frees a slot. A dead or draining connection hands it to nobody: its waiters fail instead. */
  release() {
    this.inUse -= 1;
    if (!this.dead && !this.draining) this.waiting.shift()?.grant();
  }

  /** Fails every request still waiting for a slot. */
  failWaiting(error: unknown) {
    for (const waiter of this.waiting.splice(0)) waiter.fail(error);
  }
}

/** Errors the body if the consumer has it open; a body that already ended stays as it is. */
function errorBody(stream: Stream, error: unknown) {
  try {
    stream.controller?.error(error);
  } catch {
    // Closed or cancelled already.
  }
}

function abortError(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException("The request was aborted.", "AbortError");
}

export class RelayRpcTransport {
  readonly #connect: Connect;
  readonly #now: () => number;
  readonly #onRejected?: () => void;
  readonly #maxResponse: number;
  #live: Live | null = null;
  #connecting: Promise<Live> | null = null;
  #state: "open" | "rejected" | "closed" = "open";

  constructor(options: RelayRpcOptions) {
    this.#connect = options.connect;
    this.#now = options.now ?? (() => Date.now() / 1000);
    this.#onRejected = options.onRejected;
    this.#maxResponse = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE;
    if (options.initial) this.#adopt(options.initial);
  }

  get state(): "open" | "rejected" | "closed" {
    return this.#state;
  }

  /** Allows connecting again after a rejection. */
  retry() {
    if (this.#state === "rejected") this.#state = "open";
  }

  /** Ends the connection with an authenticated close and refuses further requests. */
  close() {
    this.#state = "closed";
    const live = this.#live;
    if (live) this.#closeGracefully(live);
  }

  async request(request: RpcRequest): Promise<RpcResponse> {
    const { signal } = request;
    signal?.throwIfAborted();
    if (request.body && request.body.length > MAX_REQUEST_BODY) throw new RelayError("too_large");
    const head = encodeRequestHead({
      method: request.method,
      path: request.path,
      content_type: request.contentType,
      audio_source: request.audioSource,
    });
    if (head.length > MAX_CHUNK_LEN) throw new RelayError("too_large");

    for (;;) {
      const live = await this.#connection(signal);
      // The connection may have ended while this request waited for it. Nothing was sent yet, so
      // it is safe to go on with a new one.
      if (live.dead || live.draining) continue;
      await this.#acquire(live, signal);
      if (live.dead || live.draining) {
        live.release();
        continue;
      }
      if (live.lastId >= MAX_REQUEST_ID) {
        // Request ids must increase; a new connection starts them over.
        live.draining = true;
        live.release();
        live.failWaiting(new RelayError("connection_lost"));
        if (live.idle) this.#closeGracefully(live);
        continue;
      }
      return this.#send(live, head, request);
    }
  }

  #send(live: Live, head: Uint8Array, request: RpcRequest): Promise<RpcResponse> {
    const { signal } = request;
    const id = ++live.lastId;
    return new Promise<RpcResponse>((resolve, reject) => {
      let done = false;
      const onAbort = () => {
        if (done) return;
        const reason = abortError(signal!);
        stream.finish();
        // The daemon drops the request, or stops answering it; whatever it already sent is ignored.
        this.#write(live, KIND_RESET, id);
        stream.reject(reason);
        errorBody(stream, reason);
      };
      const stream: Stream = {
        id,
        phase: "head",
        received: 0,
        resolve,
        reject,
        controller: null,
        finish: () => {
          if (done) return;
          done = true;
          signal?.removeEventListener("abort", onAbort);
          live.streams.delete(id);
          live.release();
          if (live.draining && live.idle && !live.dead) this.#closeGracefully(live);
        },
      };
      live.streams.set(id, stream);
      signal?.addEventListener("abort", onAbort, { once: true });

      const body = request.body ?? new Uint8Array();
      let sent = this.#write(live, KIND_HEAD, id, head);
      for (let at = 0; sent && at < body.length; at += MAX_CHUNK_LEN) {
        sent = this.#write(live, KIND_BODY, id, body.subarray(at, at + MAX_CHUNK_LEN));
      }
      if (sent) sent = this.#write(live, KIND_END, id);
      // A failed write normally tears the connection down and fails this request with it; this
      // makes sure the promise settles even if the connection had already ended.
      if (!sent && !done) this.#fail(stream, "connection_lost");
    });
  }

  /** Seals and sends one message. On failure the connection is gone and its requests failed. */
  #write(live: Live, kind: Kind, id: number, payload?: Uint8Array): boolean {
    if (live.dead) return false;
    try {
      live.socket.send(live.session.seal(encodeFrame(kind, id, payload), this.#now()));
      return true;
    } catch {
      this.#teardown(live, "connection_lost");
      return false;
    }
  }

  async #acquire(live: Live, signal?: AbortSignal): Promise<void> {
    if (live.inUse < MAX_CONCURRENT_REQUESTS) {
      live.inUse += 1;
      return;
    }
    await new Promise<void>((resolve, reject) => {
      const onAbort = () => {
        const index = live.waiting.indexOf(waiter);
        if (index >= 0) live.waiting.splice(index, 1);
        reject(abortError(signal!));
      };
      const waiter = {
        grant: () => {
          signal?.removeEventListener("abort", onAbort);
          live.inUse += 1;
          resolve();
        },
        fail: (error: unknown) => {
          signal?.removeEventListener("abort", onAbort);
          reject(error);
        },
      };
      live.waiting.push(waiter);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }

  /** The current connection, or a new one. Concurrent callers share one attempt. */
  async #connection(signal?: AbortSignal): Promise<Live> {
    for (;;) {
      if (this.#state === "rejected") throw new RelayError("rejected");
      if (this.#state === "closed") throw new RelayError("closed");
      const live = this.#live;
      if (live && !live.dead && !live.draining) {
        // Each hour has its own room. An idle connection moves on, so that the relay does not see
        // one room in use for longer than needed; a busy one finishes first.
        if (live.hour === this.#hour() || !live.idle) return live;
        this.#closeGracefully(live);
        continue;
      }
      this.#connecting ??= this.#dial();
      const connecting = this.#connecting;
      if (!signal) return connecting;
      // Abandoning the wait does not abandon the attempt, which other requests may share.
      return await new Promise<Live>((resolve, reject) => {
        const onAbort = () => reject(abortError(signal));
        signal.addEventListener("abort", onAbort, { once: true });
        connecting.then(resolve, reject).finally(() => signal.removeEventListener("abort", onAbort));
      });
    }
  }

  async #dial(): Promise<Live> {
    try {
      const connection = await this.#connect(new AbortController().signal);
      if (this.#state !== "open") {
        release(connection.session);
        connection.socket.close();
        throw new RelayError(this.#state === "closed" ? "closed" : "rejected");
      }
      return this.#adopt(connection);
    } catch (error) {
      const code = error instanceof RelayError ? error.code : "unreachable";
      if (code === "rejected" && this.#state === "open") {
        this.#state = "rejected";
        this.#live = null;
        this.#onRejected?.();
      }
      throw error instanceof RelayError ? error : new RelayError("unreachable");
    } finally {
      this.#connecting = null;
    }
  }

  #hour(): number {
    return Math.floor(this.#now() / ROOM_BUCKET_SECS);
  }

  #adopt(connection: Connection): Live {
    const live = new Live(connection, this.#hour());
    this.#live = live;
    live.socket.listen({
      message: (frame) => this.#receive(live, frame),
      invalid: () => this.#teardown(live, "protocol"),
      closed: () => this.#socketClosed(live),
    });
    return live;
  }

  #receive(live: Live, frame: Uint8Array) {
    if (live.dead) return;
    let message: Uint8Array | undefined;
    try {
      message = live.session.open(frame);
    } catch {
      this.#teardown(live, "protocol");
      return;
    }
    if (message === undefined) {
      // The daemon has finished sending (it is shutting down). Nothing more will come for the
      // requests still open, so they fail, and the next request reconnects.
      live.draining = true;
      live.failWaiting(new RelayError("connection_lost"));
      for (const stream of [...live.streams.values()]) this.#fail(stream, "connection_lost");
      this.#closeGracefully(live);
      return;
    }
    const decoded = decodeFrame(message);
    if (!decoded || decoded.id === 0 || decoded.id > live.lastId) {
      this.#teardown(live, "protocol");
      return;
    }
    const stream = live.streams.get(decoded.id);
    // Cancelled or finished: the daemon may still be sending parts of it.
    if (!stream) return;
    switch (decoded.kind) {
      case KIND_HEAD: {
        const head = stream.phase === "head" ? decodeResponseHead(decoded.payload) : null;
        if (!head) return this.#teardown(live, "protocol");
        stream.phase = "body";
        const body = new ReadableStream<Uint8Array<ArrayBuffer>>({
          start: (controller) => {
            stream.controller = controller;
          },
          cancel: () => {
            if (!live.streams.has(stream.id)) return;
            stream.finish();
            this.#write(live, KIND_RESET, stream.id);
          },
        });
        stream.resolve({ status: head.status, contentType: head.content_type, body });
        return;
      }
      case KIND_BODY: {
        if (stream.phase !== "body") return this.#teardown(live, "protocol");
        stream.received += decoded.payload.length;
        if (stream.received > this.#maxResponse) {
          this.#fail(stream, "too_large");
          this.#write(live, KIND_RESET, stream.id);
          return;
        }
        if (decoded.payload.length > 0) stream.controller?.enqueue(decoded.payload.slice());
        return;
      }
      case KIND_END: {
        if (stream.phase !== "body") return this.#teardown(live, "protocol");
        stream.finish();
        stream.controller?.close();
        return;
      }
      case KIND_RESET:
        this.#fail(stream, "incomplete");
        return;
    }
  }

  #fail(stream: Stream, code: RelayErrorCode) {
    stream.finish();
    const error = new RelayError(code);
    stream.reject(error);
    errorBody(stream, error);
  }

  #socketClosed(live: Live) {
    if (live.dead) return;
    let clean = true;
    try {
      // Throws unless the daemon's authenticated close came first: a relay cannot pass off a cut
      // connection as a finished one.
      live.session.transportEof();
    } catch {
      clean = false;
    }
    this.#teardown(live, clean && live.idle ? "closed" : "connection_lost");
  }

  /** Sends our authenticated close, then hangs up. Open requests fail. */
  #closeGracefully(live: Live) {
    if (live.dead) return;
    try {
      live.socket.send(live.session.close(this.#now()));
    } catch {
      // Already closed or aborted; hanging up is all that is left.
    }
    this.#teardown(live, "connection_lost");
  }

  /** Ends a connection: wipes its keys, hangs up and fails whatever is still open on it. */
  #teardown(live: Live, code: RelayErrorCode) {
    if (live.dead) return;
    live.dead = true;
    if (this.#live === live) this.#live = null;
    live.socket.listen(null);
    try {
      live.socket.close();
    } catch {
      // Nothing to do.
    }
    release(live.session);
    // Waiters first: failing a stream frees a slot, which must not go to a waiter on this
    // connection (`release` refuses anyway once it is dead).
    live.failWaiting(new RelayError(code));
    for (const stream of [...live.streams.values()]) this.#fail(stream, code);
  }
}
