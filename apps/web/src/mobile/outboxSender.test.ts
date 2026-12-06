import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { CompanionBatch, OutboxDelivery } from "../../../../packages/mobile-bridge/src/index.ts";
import { type SendTransport, transportAudioUploader, transportOutboxSender } from "./outboxSender.ts";

const batch: CompanionBatch = {
  items: [{ kind: "note", external_id: "n1", text: "hi", captured_at: "2026-12-01T12:00:00Z" }],
};

function ingest(signal = new AbortController().signal): OutboxDelivery {
  return { id: "a".repeat(32), createdAt: 0, payload: { kind: "companion_ingest", batch }, signal };
}

function response(status: number) {
  return { status, ok: status >= 200 && status < 300, json: async <T>() => ({}) as T };
}

describe("transportOutboxSender", () => {
  it("posts a batch to /companion/ingest on the active transport", async () => {
    const calls: unknown[][] = [];
    const transport: SendTransport = {
      request: async (...args) => {
        calls.push(args);
        return response(200);
      },
    };
    const delivery = ingest();
    assert.deepEqual(await transportOutboxSender(() => transport)(delivery), { ok: true });
    assert.deepEqual(calls, [["POST", "/companion/ingest", batch, delivery.signal]]);
  });

  it("maps answers and failures to fixed codes", async () => {
    const send = (request: SendTransport["request"]) => transportOutboxSender(() => ({ request }))(ingest());
    assert.deepEqual(await send(async () => response(422)), { ok: false, error: "http", status: 422 });
    assert.deepEqual(await send(async () => response(503)), { ok: false, error: "http", status: 503 });
    assert.deepEqual(
      await send(async () => {
        throw new Error("relay said something private");
      }),
      { ok: false, error: "connection_lost" },
    );
    const controller = new AbortController();
    controller.abort();
    const aborted = await transportOutboxSender(() => ({
      request: async () => {
        throw new Error("aborted");
      },
    }))(ingest(controller.signal));
    assert.deepEqual(aborted, { ok: false, error: "aborted" });
  });

  it("with no relay session keeps the entry (transient), sending nothing", async () => {
    assert.deepEqual(await transportOutboxSender(() => null)(ingest()), { ok: false, error: "relay_unreachable" });
  });

  it("uploads a queued memo to /audio/memo with its type and source", async () => {
    const seen: { path: string; bytes: number[]; type: string; contentType: string; source: unknown }[] = [];
    const transport: SendTransport = {
      request: async () => response(500),
      uploadAudio: async (path, audio, contentType, source) => {
        seen.push({ path, bytes: [...new Uint8Array(await audio.arrayBuffer())], type: audio.type, contentType, source });
        return response(200);
      },
    };
    const outcome = await transportOutboxSender(() => transport)({
      id: "b".repeat(32),
      createdAt: 0,
      payload: {
        kind: "voice_memo",
        audio: new Uint8Array([1, 2, 3]),
        contentType: "audio/wav",
        source: "user_mic",
        origin: "mobile",
        capturedAt: 0,
      } as never,
      signal: new AbortController().signal,
    });
    assert.deepEqual(outcome, { ok: true });
    assert.deepEqual(seen, [{ path: "/audio/memo", bytes: [1, 2, 3], type: "audio/wav", contentType: "audio/wav", source: "user_mic" }]);
  });

  it("a transport that cannot carry audio, or none, leaves memos queued", async () => {
    const upload = { audio: new Uint8Array([1]), contentType: "audio/wav", source: "user_mic" as const };
    assert.deepEqual(await transportAudioUploader(() => ({ request: async () => response(200) }))(upload), {
      ok: false,
      error: "relay_unreachable",
    });
    assert.deepEqual(await transportAudioUploader(() => null)(upload), { ok: false, error: "relay_unreachable" });
  });
});
