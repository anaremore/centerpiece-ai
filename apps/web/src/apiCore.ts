/**
 * The parts of the API client that do not depend on where the app runs: errors, the SSE chat reader
 * and voice memo uploads over any `ApiTransport`. It has no runtime imports (only types), so the
 * relay adapter and its tests can load it without the browser-only session module.
 */

import type { ApiTransport, ChatEvent, ChatRequest, TransportResponse } from "./api.ts";

export class ApiError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

/** The `ApiError` for an answer that is not `2xx`, from its `{ error: { code, message } }` body. */
export async function responseError(response: TransportResponse): Promise<ApiError> {
  const error = await response.json<{ error?: { code?: string; message?: string } }>().then(
    (payload) => payload?.error,
    () => undefined,
  );
  return new ApiError(
    error?.code ?? "http",
    error?.message ?? `The daemon answered with status ${response.status}.`,
  );
}

/** A chat turn over any transport whose responses have a `body`: the answer is server-sent events. */
export async function* streamSseChat(
  transport: Pick<ApiTransport, "request">,
  request: ChatRequest,
  signal: AbortSignal,
): AsyncGenerator<ChatEvent> {
  const response = await transport.request("POST", "/chat", request, signal);
  if (!response.ok) throw await responseError(response);
  // Read `body` once: the relay transport hands its stream out a single time.
  const body = response.body;
  if (!body) return;
  for await (const event of readSse(body)) {
    if (event.data !== null) yield event as ChatEvent;
  }
}

/** One server-sent event: its `event:` name and its `data:` lines parsed as JSON (`null` if none). */
export interface SseEvent {
  type: string;
  data: unknown;
}

/** Parses one blank-line-separated SSE block. Keep-alive comments (no `event:`) give `null`. */
export function parseSseBlock(block: string): SseEvent | null {
  let type = "";
  let data = "";
  for (const line of block.split("\n")) {
    if (line.startsWith("event: ")) type = line.slice(7);
    if (line.startsWith("data: ")) data += line.slice(6);
  }
  return type ? { type, data: data ? JSON.parse(data) : null } : null;
}

/** The events of a `text/event-stream` body, in order. */
export async function* readSse(
  body: ReadableStream<Uint8Array<ArrayBuffer>>,
): AsyncGenerator<SseEvent> {
  let buffer = "";
  for await (const chunk of body.pipeThrough(new TextDecoderStream())) {
    buffer += chunk;
    const blocks = buffer.split("\n\n");
    buffer = blocks.pop() ?? "";
    for (const block of blocks) {
      const event = parseSseBlock(block);
      if (event) yield event;
    }
  }
}

/** Same limit as the daemon's `MAX_AUDIO_MEMO_BYTES`. */
export const MAX_VOICE_MEMO_BYTES = 2 * 1024 * 1024;

export interface VoiceMemoResult {
  decoded_duration_ms: number;
  segments_transcribed: number;
  asr_errors: number;
  captures_persisted: number;
  capture_ids: string[];
  transcript: string;
}

/** `X-Audio-Source`: who is speaking, which sets the trust of the transcript (`core-api::audio`). */
export type AudioSource = "user_mic" | "meeting_feed";

export interface VoiceMemoOptions {
  /** Defaults to the daemon's default, `user_mic`. */
  source?: AudioSource;
  signal?: AbortSignal;
}

/** The memo formats `core-api::audio` decodes, by their `Content-Type` essence. */
const MEMO_TYPES = new Set([
  "audio/wav",
  "audio/wave",
  "audio/x-wav",
  "audio/vnd.wave",
  "audio/l16",
  "audio/ogg",
  "audio/opus",
]);

/**
 * The `Content-Type` to send for `file`: its own type when it names a format the daemon decodes
 * (parameters such as `codecs=opus` or `rate=16000` kept), else `audio/wav`, which the daemon checks
 * against the bytes anyway.
 */
export function memoContentType(file: Pick<Blob, "type">): string {
  const type = file.type.trim().toLowerCase();
  const essence = type.split(";", 1)[0]!.trim();
  // Only header-safe characters, so a strange file type can never break the request head.
  return MEMO_TYPES.has(essence) && /^[a-z0-9/.;=+\- ]{1,128}$/.test(type) ? type : "audio/wav";
}

/**
 * Uploads a voice memo through `transport` to `POST /audio/memo`, with the same size checks and
 * errors whichever way the request travels (loopback `fetch` or the E2EE relay).
 */
export async function uploadVoiceMemoOver(
  transport: Pick<ApiTransport, "uploadAudio">,
  file: Blob,
  options: VoiceMemoOptions = {},
): Promise<VoiceMemoResult> {
  if (file.size === 0) throw new ApiError("invalid_audio", "The file is empty.");
  if (file.size > MAX_VOICE_MEMO_BYTES) {
    throw new ApiError("too_large", "Voice memos can be at most 2 MiB (about a minute of WAV).");
  }
  if (!transport.uploadAudio) {
    throw new ApiError("unsupported", "This connection cannot upload voice memos.");
  }
  options.signal?.throwIfAborted();
  const response = await transport.uploadAudio(
    "/audio/memo",
    file,
    memoContentType(file),
    options.source,
    options.signal,
  );
  if (!response.ok) throw await responseError(response);
  return response.json<VoiceMemoResult>();
}

// ---------------------------------------------------------------------------------------------
// Web images (Issue #39b)
// ---------------------------------------------------------------------------------------------

/** Same limit as the daemon's `MAX_IMAGE_BYTES`: the image proxy never serves more. */
export const MAX_MEDIA_IMAGE_BYTES = 1024 * 1024;

/** An opaque image id as `core_types::is_opaque_id` accepts it: 1 to 64 of `[0-9A-Za-z_-]`. */
const MEDIA_ID = /^[A-Za-z0-9_-]{1,64}$/u;

/** Whether `id` names an image of the daemon's RAM image cache (and is safe in a URL path). */
export function isMediaImageId(id: unknown): id is string {
  return typeof id === "string" && MEDIA_ID.test(id);
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;

/** Whether `id` is a canonical UUID string for `GET /media/vault-photo/:id` (Issue #114). */
export function isVaultPhotoId(id: unknown): id is string {
  return typeof id === "string" && UUID_RE.test(id);
}

/** The raster types the image proxy serves, by their magic bytes; `null` for anything else. */
export function sniffImageType(bytes: Uint8Array): "image/png" | "image/jpeg" | "image/webp" | null {
  const at = (index: number) => bytes[index];
  if (
    bytes.length >= 8 &&
    at(0) === 0x89 &&
    at(1) === 0x50 &&
    at(2) === 0x4e &&
    at(3) === 0x47 &&
    at(4) === 0x0d &&
    at(5) === 0x0a &&
    at(6) === 0x1a &&
    at(7) === 0x0a
  ) {
    return "image/png";
  }
  if (bytes.length >= 3 && at(0) === 0xff && at(1) === 0xd8 && at(2) === 0xff) return "image/jpeg";
  if (
    bytes.length >= 12 &&
    String.fromCharCode(...bytes.subarray(0, 4)) === "RIFF" &&
    String.fromCharCode(...bytes.subarray(8, 12)) === "WEBP"
  ) {
    return "image/webp";
  }
  return null;
}

/** All of `body`, or `null` once it grows past `cap` bytes (the rest is not read). */
async function readCapped(
  body: ReadableStream<Uint8Array>,
  cap: number,
): Promise<Uint8Array<ArrayBuffer> | null> {
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > cap) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

/** A `Blob` of validated raster bytes with their sniffed type, or `null` when they are not one. */
function imageBlob(bytes: Uint8Array<ArrayBuffer> | null): Blob | null {
  if (!bytes || bytes.byteLength === 0 || bytes.byteLength > MAX_MEDIA_IMAGE_BYTES) return null;
  const type = sniffImageType(bytes);
  return type ? new Blob([bytes], { type }) : null;
}

/**
 * `GET /media/image/:id` over `transport`: the image as a `Blob` (for `URL.createObjectURL`), or
 * `null` when the id is malformed, the daemon no longer holds it (`404`: the RAM cache expired) or
 * the bytes are not a PNG, JPEG or WebP of at most [`MAX_MEDIA_IMAGE_BYTES`]. Other failures
 * throw. Only ever the daemon's own same-origin route: there is no third-party image URL to fetch.
 */
export async function fetchMediaBlobOver(
  transport: Pick<ApiTransport, "request" | "mediaImage">,
  id: string,
  signal?: AbortSignal,
): Promise<Blob | null> {
  if (!isMediaImageId(id)) return null;
  signal?.throwIfAborted();
  if (transport.mediaImage) {
    const bytes = await transport.mediaImage(id, signal);
    signal?.throwIfAborted();
    return imageBlob(bytes);
  }
  const response = await transport.request(
    "GET",
    `/media/image/${encodeURIComponent(id)}`,
    undefined,
    signal,
  );
  if (response.status === 404) return null;
  if (!response.ok) throw await responseError(response);
  // Read `body` once: the relay transport hands its stream out a single time.
  const body = response.body;
  if (!body) return null;
  const bytes = await readCapped(body, MAX_MEDIA_IMAGE_BYTES);
  signal?.throwIfAborted();
  return imageBlob(bytes);
}

/**
 * `GET /media/vault-photo/:id` over `transport` (Issue #114, ADR-067): decrypted imported photo
 * thumbnail as a `Blob` for `URL.createObjectURL`, or `null` when the id is not a UUID, the photo
 * was forgotten/disconnected (`404`), or the bytes fail raster magic-byte / 1 MiB validation.
 */
export async function fetchVaultPhotoBlobOver(
  transport: Pick<ApiTransport, "request" | "mediaVaultPhoto">,
  id: string,
  signal?: AbortSignal,
): Promise<Blob | null> {
  if (!isVaultPhotoId(id)) return null;
  signal?.throwIfAborted();
  if (transport.mediaVaultPhoto) {
    const bytes = await transport.mediaVaultPhoto(id, signal);
    signal?.throwIfAborted();
    return imageBlob(bytes);
  }
  const response = await transport.request(
    "GET",
    `/media/vault-photo/${encodeURIComponent(id)}`,
    undefined,
    signal,
  );
  if (response.status === 404) return null;
  if (!response.ok) throw await responseError(response);
  const body = response.body;
  if (!body) return null;
  const bytes = await readCapped(body, MAX_MEDIA_IMAGE_BYTES);
  signal?.throwIfAborted();
  return imageBlob(bytes);
}

// ---------------------------------------------------------------------------------------------
// Spoken replies (Issue #44)
// ---------------------------------------------------------------------------------------------

/** Same limit as the daemon's `MAX_TTS_RESPONSE_BYTES`: a spoken reply is never larger. */
export const MAX_TTS_RESPONSE_BYTES = 24 * 1024 * 1024;

/** Minimum WAV header check (`RIFF....WAVE`, >= 44 bytes) so non-WAV error pages fail cleanly. */
function isWavBytes(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 44 &&
    bytes[0] === 0x52 && // R
    bytes[1] === 0x49 && // I
    bytes[2] === 0x46 && // F
    bytes[3] === 0x46 && // F
    bytes[8] === 0x57 && // W
    bytes[9] === 0x41 && // A
    bytes[10] === 0x56 && // V
    bytes[11] === 0x45 // E
  );
}

/** Optional per-request overrides for `POST /audio/tts` (Issue #108a). */
export interface SpeakReplyOptions {
  voice?: string;
  speed?: number;
}

/**
 * `POST /audio/tts` over any transport whose responses have a `body` (loopback `fetch` or the
 * E2EE relay): the spoken `text` as an `audio/wav` Blob. Nothing is stored on the daemon.
 */
export async function speakReplyOver(
  transport: Pick<ApiTransport, "request">,
  text: string,
  signal?: AbortSignal,
  options?: SpeakReplyOptions,
): Promise<Blob> {
  signal?.throwIfAborted();
  const payload: { text: string; voice?: string; speed?: number } = { text };
  if (options?.voice) payload.voice = options.voice;
  if (options?.speed !== undefined) payload.speed = options.speed;
  const response = await transport.request("POST", "/audio/tts", payload, signal);
  if (!response.ok) throw await responseError(response);
  // Read `body` once: the relay transport hands its stream out a single time.
  const body = response.body;
  if (!body) throw new ApiError("tts_unavailable", "No audio came back.");
  const bytes = await readCapped(body, MAX_TTS_RESPONSE_BYTES);
  signal?.throwIfAborted();
  if (!bytes || !isWavBytes(bytes)) {
    throw new ApiError("tts_failed", "The spoken reply could not be read.");
  }
  return new Blob([bytes], { type: "audio/wav" });
}
