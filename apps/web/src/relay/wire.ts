/**
 * The frozen RPC message format of `crates/core-api/src/rpc.rs`, carried inside an E2EE session:
 * `kind(1) || request id(4, big-endian) || payload`. Both sides are tested against
 * `fixtures/rpc-wire.json`.
 */

export const KIND_HEAD = 1;
export const KIND_BODY = 2;
export const KIND_END = 3;
export const KIND_RESET = 4;
export type Kind = typeof KIND_HEAD | typeof KIND_BODY | typeof KIND_END | typeof KIND_RESET;

/** Largest payload of one message (`rpc::MAX_CHUNK_LEN`). */
export const MAX_CHUNK_LEN = 48 * 1024;
/** Requests the daemon serves at once per connection (`rpc::MAX_CONCURRENT_REQUESTS`). */
export const MAX_CONCURRENT_REQUESTS = 16;
/** Largest voice memo upload (`MAX_AUDIO_MEMO_BYTES`). */
export const MAX_MEMO_REQUEST_BODY = 2 * 1024 * 1024;
/**
 * Largest `POST /chat` body (`core_api::MAX_CHAT_BODY_BYTES`, Issue #45): 8 MiB of attached files
 * as base64, plus 256 KiB for the rest of the turn.
 */
export const MAX_CHAT_REQUEST_BODY = Math.ceil((8 * 1024 * 1024) / 3) * 4 + 256 * 1024;
/** Largest request body the daemon accepts on any route: a chat turn with attachments. */
export const MAX_REQUEST_BODY = Math.max(MAX_MEMO_REQUEST_BODY, MAX_CHAT_REQUEST_BODY);
export const MAX_REQUEST_ID = 0xffff_ffff;
const PREFIX_LEN = 5;

export interface Frame {
  kind: Kind;
  id: number;
  payload: Uint8Array;
}

export function encodeFrame(kind: Kind, id: number, payload: Uint8Array = new Uint8Array()): Uint8Array {
  if (!Number.isInteger(id) || id < 0 || id > MAX_REQUEST_ID) throw new RangeError("request id");
  const limit = kind === KIND_HEAD || kind === KIND_BODY ? MAX_CHUNK_LEN : 0;
  if (payload.length > limit) throw new RangeError("payload too large");
  const message = new Uint8Array(PREFIX_LEN + payload.length);
  message[0] = kind;
  new DataView(message.buffer).setUint32(1, id, false);
  message.set(payload, PREFIX_LEN);
  return message;
}

/** `null` unless the message is exactly of the specified form, like `Frame::decode`. */
export function decodeFrame(message: Uint8Array): Frame | null {
  if (message.length < PREFIX_LEN) return null;
  const kind = message[0];
  if (kind !== KIND_HEAD && kind !== KIND_BODY && kind !== KIND_END && kind !== KIND_RESET) {
    return null;
  }
  const payload = message.subarray(PREFIX_LEN);
  const limit = kind === KIND_HEAD || kind === KIND_BODY ? MAX_CHUNK_LEN : 0;
  if (payload.length > limit) return null;
  const id = new DataView(message.buffer, message.byteOffset, message.byteLength).getUint32(1, false);
  return { kind, id, payload };
}

/** `rpc::RequestHead`. The daemon refuses unknown fields. */
export interface RequestHead {
  method: string;
  path: string;
  content_type?: string;
  audio_source?: string;
}

export function encodeRequestHead(head: RequestHead): Uint8Array {
  // Same field order as serde, and absent rather than `null` like `skip_serializing_if`.
  const wire: Record<string, string> = { method: head.method, path: head.path };
  if (head.content_type !== undefined) wire.content_type = head.content_type;
  if (head.audio_source !== undefined) wire.audio_source = head.audio_source;
  return new TextEncoder().encode(JSON.stringify(wire));
}

/** `rpc::ResponseHead`. */
export interface ResponseHead {
  status: number;
  content_type: string | null;
}

/** `null` if the payload is not a well-formed response head. */
export function decodeResponseHead(payload: Uint8Array): ResponseHead | null {
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payload));
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const { status, content_type } = value as Record<string, unknown>;
  if (typeof status !== "number" || !Number.isInteger(status) || status < 100 || status > 599) {
    return null;
  }
  if (content_type !== null && content_type !== undefined && typeof content_type !== "string") {
    return null;
  }
  return { status, content_type: content_type ?? null };
}
