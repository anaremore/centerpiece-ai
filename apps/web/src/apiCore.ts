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
  if (!response.body) return;
  for await (const event of readSse(response.body)) {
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
