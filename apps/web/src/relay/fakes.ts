/**
 * Test doubles for the relay code: a session pair with `core-e2ee`'s fail-closed rules (strict
 * sequence, direction and session binding, authenticated close, truncation), a socket, and a daemon
 * that speaks the RPC format. Not imported by the app.
 */

import type { E2eeSession } from "./e2ee.ts";
import type { RelaySocket, SocketHandlers } from "./transport.ts";
import { type Frame, decodeFrame, encodeFrame, type Kind, KIND_BODY, KIND_END, KIND_HEAD, KIND_RESET } from "./wire.ts";

const DATA = 0x10;
const CLOSE = 0x11;
let nextSessionId = 1;

class FakeChannel {
  seq = 0;
  closed = false;
}

/** `session id(1) || direction(1) || seq(4) || type(1) || plaintext`. */
export class FakeSession implements E2eeSession {
  readonly id: number;
  readonly direction: number;
  readonly #send = new FakeChannel();
  readonly #recv = new FakeChannel();
  aborted: string | null = null;
  freed = false;

  constructor(id: number, direction: number) {
    this.id = id;
    this.direction = direction;
  }

  static pair(): [device: FakeSession, daemon: FakeSession] {
    const id = nextSessionId++;
    return [new FakeSession(id, 1), new FakeSession(id, 2)];
  }

  #live() {
    if (this.freed) throw new Error("null pointer passed to rust");
    if (this.aborted) throw new Error("session_aborted");
  }

  #frame(type: number, plaintext: Uint8Array): Uint8Array {
    this.#live();
    if (this.#send.closed) throw new Error("session_closed");
    const frame = new Uint8Array(7 + plaintext.length);
    frame[0] = this.id;
    frame[1] = this.direction;
    new DataView(frame.buffer).setUint32(2, this.#send.seq++);
    frame[6] = type;
    frame.set(plaintext, 7);
    return frame;
  }

  seal(plaintext: Uint8Array): Uint8Array {
    return this.#frame(DATA, plaintext);
  }

  close(): Uint8Array {
    const frame = this.#frame(CLOSE, new Uint8Array());
    this.#send.closed = true;
    return frame;
  }

  open(frame: Uint8Array): Uint8Array | undefined {
    this.#live();
    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    const ok =
      frame.length >= 7 &&
      !this.#recv.closed &&
      frame[0] === this.id &&
      frame[1] === 3 - this.direction &&
      view.getUint32(2) === this.#recv.seq &&
      (frame[6] === DATA || (frame[6] === CLOSE && frame.length === 7));
    if (!ok) {
      this.aborted = "unexpected_frame";
      throw new Error("unexpected_frame");
    }
    this.#recv.seq += 1;
    if (frame[6] === CLOSE) {
      this.#recv.closed = true;
      return undefined;
    }
    return frame.slice(7);
  }

  transportEof(): void {
    this.#live();
    if (!this.#recv.closed) {
      this.aborted = "truncated";
      throw new Error("truncated");
    }
  }

  free(): void {
    this.freed = true;
  }
}

/** A socket whose other end is the test. */
export class FakeSocket implements RelaySocket {
  readonly sent: Uint8Array[] = [];
  closed = false;
  #handlers: SocketHandlers | null = null;
  readonly #held: Array<() => void> = [];
  /** Called with every frame the client sends. */
  onSend: ((frame: Uint8Array) => void) | null = null;

  send(frame: Uint8Array) {
    if (this.closed) throw new Error("socket closed");
    this.sent.push(frame);
    this.onSend?.(frame);
  }

  close() {
    this.closed = true;
  }

  listen(handlers: SocketHandlers | null) {
    this.#handlers = handlers;
    while (this.#handlers && this.#held.length > 0) this.#held.shift()!();
  }

  #emit(event: (handlers: SocketHandlers) => void) {
    const handlers = this.#handlers;
    if (handlers) event(handlers);
    else this.#held.push(() => event(this.#handlers!));
  }

  /** The relay delivers a binary message. */
  deliver(frame: Uint8Array) {
    this.#emit((handlers) => handlers.message(frame));
  }

  deliverText() {
    this.#emit((handlers) => handlers.invalid());
  }

  /** The relay hangs up. */
  drop() {
    this.closed = true;
    this.#emit((handlers) => handlers.closed());
  }
}

/** The daemon end of one connection, speaking the RPC format. */
export class FakeDaemon {
  readonly socket = new FakeSocket();
  readonly device: FakeSession;
  readonly session: FakeSession;
  /** RPC frames received from the device, in order. */
  readonly received: Frame[] = [];
  closeReceived = false;

  constructor() {
    [this.device, this.session] = FakeSession.pair();
    this.socket.onSend = (sealed) => {
      const message = this.session.open(sealed);
      if (message === undefined) {
        this.closeReceived = true;
        return;
      }
      const frame = decodeFrame(message);
      if (!frame) throw new Error("device sent a malformed RPC frame");
      this.received.push({ ...frame, payload: frame.payload.slice() });
    };
  }

  get connection() {
    return { socket: this.socket, session: this.device };
  }

  /** Sends an RPC frame to the device. */
  send(kind: Kind, id: number, payload?: Uint8Array) {
    this.raw(encodeFrame(kind, id, payload));
  }

  /** Sends any plaintext, sealed, to the device. */
  raw(message: Uint8Array) {
    this.socket.deliver(this.session.seal(message));
  }

  respond(id: number, status: number, body: string, contentType: string | null = "application/json") {
    const head = JSON.stringify({ status, content_type: contentType });
    this.send(KIND_HEAD, id, new TextEncoder().encode(head));
    if (body) this.send(KIND_BODY, id, new TextEncoder().encode(body));
    this.send(KIND_END, id);
  }

  reset(id: number) {
    this.send(KIND_RESET, id);
  }

  body(id: number, text: string) {
    this.send(KIND_BODY, id, new TextEncoder().encode(text));
  }

  /** The daemon's authenticated close. */
  close() {
    this.socket.deliver(this.session.close());
  }

  heads(): Array<{ id: number; method: string; path: string }> {
    return this.received
      .filter((frame) => frame.kind === KIND_HEAD)
      .map((frame) => ({ id: frame.id, ...JSON.parse(new TextDecoder().decode(frame.payload)) }));
  }

  kinds(id: number): Kind[] {
    return this.received.filter((frame) => frame.id === id).map((frame) => frame.kind);
  }

  bodyOf(id: number): Uint8Array[] {
    return this.received.filter((f) => f.id === id && f.kind === KIND_BODY).map((f) => f.payload);
  }
}

/** Lets queued promise callbacks run. */
export async function settle(rounds = 5) {
  for (let i = 0; i < rounds; i++) await new Promise((resolve) => setImmediate(resolve));
}

export async function text(body: ReadableStream<Uint8Array>): Promise<string> {
  const decoder = new TextDecoder();
  let out = "";
  for await (const chunk of body) out += decoder.decode(chunk, { stream: true });
  return out + decoder.decode();
}
