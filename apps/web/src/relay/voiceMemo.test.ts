/**
 * Voice memo uploads over the E2EE relay (Issue #14a): `uploadVoiceMemoOver` through
 * `relayApiTransport` and a real `RelayRpcTransport`, against a fake daemon end.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ApiError, MAX_VOICE_MEMO_BYTES, memoContentType, uploadVoiceMemoOver } from "../apiCore.ts";
import { relayApiTransport } from "./apiAdapter.ts";
import { FakeDaemon, settle } from "./fakes.ts";
import { RelayError, RelayRpcTransport } from "./transport.ts";
import { KIND_BODY, KIND_END, KIND_HEAD, KIND_RESET, MAX_CHUNK_LEN } from "./wire.ts";

const T0 = 1_800_000_000;

function setup(fail?: RelayError) {
  const daemons: FakeDaemon[] = [];
  const rpc = new RelayRpcTransport({
    connect: async () => {
      if (fail) throw fail;
      const daemon = new FakeDaemon();
      daemons.push(daemon);
      return daemon.connection;
    },
    now: () => T0,
  });
  return { api: relayApiTransport(rpc), rpc, daemons, last: () => daemons.at(-1)! };
}

const RESULT = {
  decoded_duration_ms: 1000,
  segments_transcribed: 1,
  asr_errors: 0,
  captures_persisted: 1,
  capture_ids: ["c1"],
  transcript: "hello",
};

function bytes(length: number): Uint8Array<ArrayBuffer> {
  return new Uint8Array(length).map((_, i) => (i * 7) % 256);
}

function joined(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

describe("voice memo over RelayRpcTransport", () => {
  it("sends the memo's content type and source in the head and its bytes in 48 KiB chunks", async () => {
    const { api, last } = setup();
    const audio = bytes(2 * MAX_CHUNK_LEN + 123);
    const file = new Blob([audio], { type: "audio/wav" });
    const pending = uploadVoiceMemoOver(api, file, { source: "meeting_feed" });
    await settle(20);
    const daemon = last();
    assert.deepEqual(daemon.heads(), [
      {
        id: 1,
        method: "POST",
        path: "/api/v1/audio/memo",
        content_type: "audio/wav",
        audio_source: "meeting_feed",
      },
    ]);
    assert.deepEqual(daemon.kinds(1), [KIND_HEAD, KIND_BODY, KIND_BODY, KIND_BODY, KIND_END]);
    const chunks = daemon.bodyOf(1);
    assert.ok(chunks.every((chunk) => chunk.length <= MAX_CHUNK_LEN));
    assert.deepEqual(joined(chunks), audio);
    daemon.respond(1, 200, JSON.stringify(RESULT));
    assert.deepEqual(await pending, RESULT);
  });

  it("keeps an Ogg/Opus type and leaves out the source unless one is given", async () => {
    const { api, last } = setup();
    const file = new Blob([bytes(10)], { type: "audio/ogg; codecs=opus" });
    const pending = uploadVoiceMemoOver(api, file);
    await settle(20);
    assert.deepEqual(last().heads(), [
      { id: 1, method: "POST", path: "/api/v1/audio/memo", content_type: "audio/ogg; codecs=opus" },
    ]);
    last().respond(1, 200, JSON.stringify(RESULT));
    await pending;
  });

  it("turns the daemon's error answer into an ApiError with its code", async () => {
    const { api, last } = setup();
    const pending = uploadVoiceMemoOver(api, new Blob([bytes(10)], { type: "audio/wav" }));
    await settle(20);
    last().respond(1, 503, '{"error":{"code":"audio_unavailable","message":"No speech-to-text."}}');
    await assert.rejects(pending, (error: unknown) => {
      assert.ok(error instanceof ApiError);
      assert.equal(error.code, "audio_unavailable");
      assert.equal(error.message, "No speech-to-text.");
      return true;
    });
  });

  it("reports a connection lost mid-upload as relay_connection_lost", async () => {
    const { api, last } = setup();
    const pending = uploadVoiceMemoOver(api, new Blob([bytes(10)], { type: "audio/wav" }));
    await settle(20);
    last().socket.drop();
    await assert.rejects(pending, (error: unknown) => error instanceof ApiError && error.code === "relay_connection_lost");
  });

  it("reports an unreachable daemon as relay_unreachable", async () => {
    const { api } = setup(new RelayError("unreachable"));
    await assert.rejects(
      uploadVoiceMemoOver(api, new Blob([bytes(10)], { type: "audio/wav" })),
      (error: unknown) => error instanceof ApiError && error.code === "relay_unreachable",
    );
  });

  it("sends a reset when aborted while waiting for the answer", async () => {
    const { api, last } = setup();
    const controller = new AbortController();
    const pending = uploadVoiceMemoOver(api, new Blob([bytes(10)], { type: "audio/wav" }), {
      signal: controller.signal,
    });
    await settle(20);
    controller.abort();
    await assert.rejects(pending, { name: "AbortError" });
    assert.equal(last().kinds(1).at(-1), KIND_RESET);
  });

  it("sends nothing when aborted before it starts", async () => {
    const { api, daemons } = setup();
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(
      uploadVoiceMemoOver(api, new Blob([bytes(10)], { type: "audio/wav" }), { signal: controller.signal }),
      { name: "AbortError" },
    );
    assert.equal(daemons.length, 0);
  });

  it("refuses empty and oversized memos before connecting", async () => {
    const { api, daemons } = setup();
    await assert.rejects(uploadVoiceMemoOver(api, new Blob([])), { code: "invalid_audio" });
    await assert.rejects(uploadVoiceMemoOver(api, new Blob([bytes(MAX_VOICE_MEMO_BYTES + 1)])), {
      code: "too_large",
    });
    assert.equal(daemons.length, 0);
  });

  it("accepts a memo of exactly the daemon's limit", async () => {
    const { api, last } = setup();
    const pending = uploadVoiceMemoOver(api, new Blob([bytes(MAX_VOICE_MEMO_BYTES)], { type: "audio/wav" }));
    await settle(40);
    const daemon = last();
    assert.equal(joined(daemon.bodyOf(1)).length, MAX_VOICE_MEMO_BYTES);
    daemon.respond(1, 200, JSON.stringify(RESULT));
    assert.deepEqual(await pending, RESULT);
  });
});

describe("memoContentType", () => {
  it("keeps the types the daemon decodes and falls back to audio/wav", () => {
    assert.equal(memoContentType({ type: "audio/wav" }), "audio/wav");
    assert.equal(memoContentType({ type: "Audio/X-WAV" }), "audio/x-wav");
    assert.equal(memoContentType({ type: "audio/ogg; codecs=opus" }), "audio/ogg; codecs=opus");
    assert.equal(
      memoContentType({ type: "audio/l16; rate=16000; endianness=little-endian" }),
      "audio/l16; rate=16000; endianness=little-endian",
    );
    assert.equal(memoContentType({ type: "" }), "audio/wav");
    assert.equal(memoContentType({ type: "audio/mpeg" }), "audio/wav");
    assert.equal(memoContentType({ type: "audio/wav\r\nx-evil: 1" }), "audio/wav");
  });
});
