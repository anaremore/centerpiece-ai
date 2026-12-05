/**
 * Action Button / lock-screen voice memos: captured audio is checked against what
 * `POST /api/v1/audio/memo` accepts, then uploaded at once or sealed into the offline outbox.
 *
 * `X-Audio-Source` on the wire is always `user_mic`: `core-api::audio::memo_source` accepts only
 * `user_mic` and `meeting_feed`, and the phone owner speaking into their own phone is `user_mic`.
 * Where the memo came from (`mobile_action_button` / `mobile_voice_note`) travels with it as its
 * `origin` and stays on the phone.
 *
 * The capture buffer is zeroed once the memo is uploaded, queued or refused (`wipeInput: false`
 * keeps it for callers that still need it).
 */

import type { EncryptedOfflineOutbox, OutboxSender, SendOutcome, VoiceMemoOrigin } from "./outbox.ts";
import { isTransient } from "./outbox.ts";
import type { AudioSourceHeader, CompanionBatch } from "./wire.ts";
import { MAX_AUDIO_MEMO_BYTES, OGG_TYPES, WAV_TYPES } from "./wire.ts";

/** The `X-Audio-Source` every phone memo is sent with. */
export const MOBILE_MEMO_SOURCE: AudioSourceHeader = "user_mic";

export interface CapturedMemo {
  audio: Uint8Array;
  /** As the recorder reports it: `audio/ogg; codecs=opus`, `audio/opus`, `audio/wav`, ... */
  mimeType: string;
  origin: VoiceMemoOrigin;
  capturedAt: number;
}

export interface MemoUpload {
  audio: Uint8Array;
  contentType: string;
  /** Send as `X-Audio-Source`. */
  source: AudioSourceHeader;
  signal?: AbortSignal;
}

/** Uploads to `POST /api/v1/audio/memo` over loopback or the E2EE relay. */
export type AudioUploader = (upload: MemoUpload) => Promise<SendOutcome>;

export type MemoRejection = "empty" | "too_large" | "unsupported_type" | "not_audio" | "rejected";

export type MemoResult =
  | { status: "uploaded" }
  | { status: "queued"; id: string }
  | { status: "rejected"; reason: MemoRejection; httpStatus?: number };

/**
 * The `Content-Type` to upload `mimeType` with, or `null` when the daemon would refuse it.
 * Ogg/Opus keeps `codecs=opus`; WAV is sent as `audio/wav`.
 */
export function memoContentType(mimeType: string): { contentType: string; container: "ogg" | "wav" } | null {
  if (typeof mimeType !== "string" || mimeType.length > 128) return null;
  const parts = mimeType.split(";").map((p) => p.trim().toLowerCase());
  const essence = parts[0] ?? "";
  const params = new Map<string, string>();
  for (const part of parts.slice(1)) {
    if (part.length === 0) continue;
    const eq = part.indexOf("=");
    if (eq <= 0) return null;
    params.set(part.slice(0, eq).trim(), part.slice(eq + 1).trim().replace(/^"|"$/g, ""));
  }
  if (OGG_TYPES.has(essence)) {
    const codecs = params.get("codecs");
    if (codecs !== undefined && codecs !== "opus") return null;
    return { contentType: "audio/ogg; codecs=opus", container: "ogg" };
  }
  if (WAV_TYPES.has(essence)) return { contentType: "audio/wav", container: "wav" };
  return null;
}

/** Whether the bytes start like the declared container: `OggS`, or `RIFF....WAVE`. */
export function hasContainerMagic(audio: Uint8Array, container: "ogg" | "wav"): boolean {
  const at = (i: number, s: string) => [...s].every((c, k) => audio[i + k] === c.charCodeAt(0));
  return container === "ogg" ? at(0, "OggS") : audio.byteLength >= 12 && at(0, "RIFF") && at(8, "WAVE");
}

/** Checks a capture against the memo route. `null` when it would be accepted. */
export function validateMemo(memo: Pick<CapturedMemo, "audio" | "mimeType">): MemoRejection | { contentType: string } {
  if (!(memo.audio instanceof Uint8Array) || memo.audio.byteLength === 0) return "empty";
  if (memo.audio.byteLength > MAX_AUDIO_MEMO_BYTES) return "too_large";
  const type = memoContentType(memo.mimeType);
  if (type === null) return "unsupported_type";
  if (!hasContainerMagic(memo.audio, type.container)) return "not_audio";
  return { contentType: type.contentType };
}

export interface VoiceMemoBridgeOptions {
  outbox: EncryptedOfflineOutbox;
  upload: AudioUploader;
  /** Whether the daemon is reachable right now. When `false`, memos go straight to the outbox. */
  isOnline: () => boolean;
  /** Zero `audio` once handled (default `true`). */
  wipeInput?: boolean;
}

export class VoiceMemoBridge {
  readonly #options: VoiceMemoBridgeOptions;

  constructor(options: VoiceMemoBridgeOptions) {
    this.#options = options;
  }

  /** Uploads `memo` now, or queues it if offline or the upload fails transiently. */
  async capture(memo: CapturedMemo, now: number): Promise<MemoResult> {
    try {
      return await this.#capture(memo, now);
    } finally {
      if (this.#options.wipeInput !== false && memo.audio instanceof Uint8Array) memo.audio.fill(0);
    }
  }

  async #capture(memo: CapturedMemo, now: number): Promise<MemoResult> {
    const checked = validateMemo(memo);
    if (typeof checked === "string") return { status: "rejected", reason: checked };
    const { contentType } = checked;
    if (this.#options.isOnline()) {
      let outcome: SendOutcome;
      // The uploader gets its own copy, so wiping the capture cannot race a body still streaming.
      const body = memo.audio.slice();
      try {
        outcome = await this.#options.upload({ audio: body, contentType, source: MOBILE_MEMO_SOURCE });
      } catch {
        outcome = { ok: false, error: "connection_lost" };
      } finally {
        body.fill(0);
      }
      if (outcome.ok) return { status: "uploaded" };
      if (!isTransient(outcome)) {
        const rejected: MemoResult = { status: "rejected", reason: "rejected" };
        if (outcome.status !== undefined) rejected.httpStatus = outcome.status;
        return rejected;
      }
    }
    const queued = await this.#options.outbox.enqueueVoiceMemo(
      { audio: memo.audio, contentType, source: MOBILE_MEMO_SOURCE, origin: memo.origin, capturedAt: memo.capturedAt },
      now,
    );
    return { status: "queued", id: queued.id };
  }
}

/**
 * An `OutboxSender` for both kinds of entry: batches to `sendBatch`, memos to `upload`.
 */
export function outboxSender(
  sendBatch: (batch: CompanionBatch, signal: AbortSignal) => Promise<SendOutcome>,
  upload: AudioUploader,
): OutboxSender {
  return (delivery) => {
    const payload = delivery.payload;
    if (payload.kind === "companion_ingest") return sendBatch(payload.batch, delivery.signal);
    return upload({ audio: payload.audio, contentType: payload.contentType, source: payload.source, signal: delivery.signal });
  };
}
