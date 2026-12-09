/**
 * Issue #44: a reply read aloud (`POST /audio/tts`) over the loopback `fetch` shape and over the
 * E2EE relay, whose response `body` is a single-use getter, plus the `api.ts` wiring.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { ApiTransport, TransportResponse } from "../api.ts";
import { ApiError, MAX_TTS_RESPONSE_BYTES, speakReplyOver } from "../apiCore.ts";
import { relayApiTransport } from "./apiAdapter.ts";
import { FakeDaemon, settle } from "./fakes.ts";
import { RelayRpcTransport } from "./transport.ts";
import { KIND_BODY, KIND_END, KIND_HEAD } from "./wire.ts";

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

/** A small 24 kHz mono 16-bit WAV with a ramp, so reordered chunks would show. */
function wav(samples: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(44 + samples * 2);
  const view = new DataView(out.buffer);
  out.set(new TextEncoder().encode("RIFF"), 0);
  view.setUint32(4, 36 + samples * 2, true);
  out.set(new TextEncoder().encode("WAVEfmt "), 8);
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true);
  view.setUint16(22, 1, true);
  view.setUint32(24, 24_000, true);
  view.setUint32(28, 48_000, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  out.set(new TextEncoder().encode("data"), 36);
  view.setUint32(40, samples * 2, true);
  for (let i = 0; i < samples; i += 1) view.setInt16(44 + i * 2, i % 30_000, true);
  return out;
}

function relay() {
  const daemons: FakeDaemon[] = [];
  const rpc = new RelayRpcTransport({
    connect: async () => {
      const daemon = new FakeDaemon();
      daemons.push(daemon);
      return daemon.connection;
    },
    now: () => 1_800_000_000,
  });
  return { api: relayApiTransport(rpc), last: () => daemons.at(-1)! };
}

describe("speakReplyOver (Issue #44)", () => {
  it("reads a spoken reply over the E2EE relay, its single-use body read once", async () => {
    const { api, last } = relay();
    const pending = speakReplyOver(api, "Hello there.");
    await settle(20);
    const daemon = last();
    assert.deepEqual(daemon.heads(), [{ id: 1, method: "POST", path: "/api/v1/audio/tts" }]);
    const sent = JSON.parse(new TextDecoder().decode(daemon.bodyOf(1)[0]));
    assert.deepEqual(sent, { text: "Hello there." });
    const clip = wav(40_000);
    daemon.send(KIND_HEAD, 1, new TextEncoder().encode(JSON.stringify({ status: 200, content_type: "audio/wav" })));
    for (let at = 0; at < clip.length; at += 48 * 1024) {
      daemon.send(KIND_BODY, 1, clip.subarray(at, at + 48 * 1024));
    }
    daemon.send(KIND_END, 1);
    const blob = await pending;
    assert.equal(blob.type, "audio/wav");
    assert.deepEqual(new Uint8Array(await blob.arrayBuffer()), clip);
  });

  it("turns a 503 over the relay into tts_unavailable", async () => {
    const { api, last } = relay();
    const pending = speakReplyOver(api, "Hello.");
    await settle(20);
    last().respond(
      1,
      503,
      '{"error":{"code":"tts_unavailable","message":"This daemon has no local text-to-speech engine configured."}}',
    );
    await assert.rejects(pending, (error: unknown) => {
      assert.ok(error instanceof ApiError);
      assert.equal(error.code, "tts_unavailable");
      return true;
    });
  });

  it("reads a loopback reply from a real Response", async () => {
    const clip = wav(100);
    const sent: unknown[] = [];
    const transport: Pick<ApiTransport, "request"> = {
      async request(method, path, body) {
        sent.push({ method, path, body });
        return new Response(clip, { headers: { "content-type": "audio/wav" } }) as unknown as TransportResponse;
      },
    };
    const blob = await speakReplyOver(transport, "Hi.");
    assert.deepEqual(sent, [{ method: "POST", path: "/audio/tts", body: { text: "Hi." } }]);
    assert.deepEqual(new Uint8Array(await blob.arrayBuffer()), clip);
  });

  it("forwards optional voice and speed overrides without sending them when omitted", async () => {
    const clip = wav(100);
    const sent: unknown[] = [];
    const transport: Pick<ApiTransport, "request"> = {
      async request(method, path, body) {
        sent.push({ method, path, body });
        return new Response(clip, { headers: { "content-type": "audio/wav" } }) as unknown as TransportResponse;
      },
    };
    await speakReplyOver(transport, "Preview.", undefined, { voice: "bf_emma", speed: 1.15 });
    await speakReplyOver(transport, "Default.");
    assert.deepEqual(sent, [
      { method: "POST", path: "/audio/tts", body: { text: "Preview.", voice: "bf_emma", speed: 1.15 } },
      { method: "POST", path: "/audio/tts", body: { text: "Default." } },
    ]);
  });

  it("refuses an empty answer, non-WAV bytes, or one larger than the daemon ever sends", async () => {
    const answer = (body: BodyInit | null): Pick<ApiTransport, "request"> => ({
      request: async () => new Response(body) as unknown as TransportResponse,
    });
    const checkFailed = (error: unknown) => {
      assert.ok(error instanceof ApiError);
      assert.equal(error.code, "tts_failed");
      return true;
    };
    await assert.rejects(speakReplyOver(answer(new Uint8Array()), "Hi."), checkFailed);
    await assert.rejects(
      speakReplyOver(answer(new TextEncoder().encode("<html>502 Bad Gateway</html>")), "Hi."),
      checkFailed,
    );
    await assert.rejects(
      speakReplyOver(answer(new TextEncoder().encode("RIFF1234WAVE")), "Hi."),
      checkFailed,
    );
    await assert.rejects(
      speakReplyOver(answer(new Uint8Array(MAX_TTS_RESPONSE_BYTES + 1)), "Hi."),
      checkFailed,
    );
  });

  it("sends nothing when already aborted", async () => {
    let requests = 0;
    const transport: Pick<ApiTransport, "request"> = {
      async request() {
        requests += 1;
        throw new Error("unreachable");
      },
    };
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(speakReplyOver(transport, "Hi.", controller.signal));
    assert.equal(requests, 0);
  });
});

describe("spoken reply wiring in api.ts (Issue #44)", () => {
  const api = source("../api.ts");

  it("routes both the Settings test and Read aloud through speakReplyOver on the body transport", () => {
    assert.match(api, /return \(await speakReplyOver\(bodyTransport\(\), text, signal, options\)\)\.arrayBuffer\(\);/u);
    assert.match(api, /function speakReply\(text: string, signal\?: AbortSignal\): Promise<Blob> \{\s*return speakReplyOver\(bodyTransport\(\), text, signal\);/u);
    // Never `response.body` twice (once to test, once to read): the relay's body is single-use.
    assert.doesNotMatch(api, /new Response\(response\.body\)/u);
  });
});
