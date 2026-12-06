/**
 * Delivers the phone's outbox over the app's active transport: the E2EE relay session once paired.
 * No transport (not paired, session not up) is a transient failure, so entries stay queued (sealed)
 * and go out on a later sync. Loaded only in the iOS/Android shell; type-only imports, so
 * `node --test` loads it with a fake transport.
 */

import type { ApiTransport } from "../api.ts";
import type { AudioSource } from "../apiCore.ts";
import type {
  AudioUploader,
  MemoUpload,
  OutboxDelivery,
  OutboxSender,
  SendOutcome,
} from "../../../../packages/mobile-bridge/src/index.ts";

export type SendTransport = Pick<ApiTransport, "request" | "uploadAudio">;

/** Returns the transport to send on now, or `null` while there is none. */
export type TransportSource = () => SendTransport | null;

/** A fixed code, never the error's text (which can carry daemon output). */
function failure(signal: AbortSignal | undefined): SendOutcome {
  if (signal?.aborted) return { ok: false, error: "aborted" };
  return { ok: false, error: "connection_lost" };
}

function answered(status: number, ok: boolean): SendOutcome {
  return ok ? { ok: true } : { ok: false, error: "http", status };
}

async function uploadMemo(source: TransportSource, upload: MemoUpload): Promise<SendOutcome> {
  const transport = source();
  if (!transport) return { ok: false, error: "relay_unreachable" };
  if (!transport.uploadAudio) return { ok: false, error: "relay_unreachable" };
  try {
    upload.signal?.throwIfAborted();
    const audio = new Blob([upload.audio.slice()], { type: upload.contentType });
    const response = await transport.uploadAudio(
      "/audio/memo",
      audio,
      upload.contentType,
      upload.source as AudioSource,
      upload.signal,
    );
    return answered(response.status, response.ok);
  } catch {
    return failure(upload.signal);
  }
}

/** `OutboxSender`: companion batches to `POST /companion/ingest`, memos to `POST /audio/memo`. */
export function transportOutboxSender(source: TransportSource): OutboxSender {
  return async (delivery: OutboxDelivery) => {
    const { payload, signal } = delivery;
    if (payload.kind === "voice_memo") {
      return uploadMemo(source, {
        audio: payload.audio,
        contentType: payload.contentType,
        source: payload.source,
        signal,
      });
    }
    const transport = source();
    if (!transport) return { ok: false, error: "relay_unreachable" };
    try {
      const response = await transport.request("POST", "/companion/ingest", payload.batch, signal);
      return answered(response.status, response.ok);
    } catch {
      return failure(signal);
    }
  };
}

/** `AudioUploader` for `VoiceMemoBridge`: the same transport, so a memo recorded online goes now. */
export function transportAudioUploader(source: TransportSource): AudioUploader {
  return (upload) => uploadMemo(source, upload);
}
