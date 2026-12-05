import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  type Kind,
  KIND_BODY,
  KIND_END,
  KIND_HEAD,
  KIND_RESET,
  MAX_CHUNK_LEN,
  decodeFrame,
  decodeResponseHead,
  encodeFrame,
  encodeRequestHead,
} from "./wire.ts";

/** The same file `crates/core-api/src/rpc.rs` checks its `Frame` against. */
const fixture = JSON.parse(readFileSync(new URL("./fixtures/rpc-wire.json", import.meta.url), "utf8")) as {
  max_chunk_len: number;
  frames: Array<{ kind: string; id: number; payload: string; encoded: string }>;
  malformed: string[];
  request_heads: Array<{ method: string; path: string; content_type?: string; audio_source?: string; json: string }>;
  response_heads: Array<{ status: number; content_type: string | null; json: string }>;
};

const KINDS: Record<string, Kind> = { head: KIND_HEAD, body: KIND_BODY, end: KIND_END, reset: KIND_RESET };
const hex = (text: string) => Uint8Array.from(text.match(/../g) ?? [], (byte) => parseInt(byte, 16));

describe("RPC wire format (fixture shared with core-api)", () => {
  it("has the daemon's chunk limit", () => {
    assert.equal(fixture.max_chunk_len, MAX_CHUNK_LEN);
  });

  for (const frame of fixture.frames) {
    it(`encodes and decodes ${frame.kind} #${frame.id} byte for byte`, () => {
      const kind = KINDS[frame.kind]!;
      const encoded = encodeFrame(kind, frame.id, hex(frame.payload));
      assert.deepEqual(encoded, hex(frame.encoded));
      assert.deepEqual(decodeFrame(hex(frame.encoded)), { kind, id: frame.id, payload: hex(frame.payload) });
    });
  }

  it("refuses every malformed message", () => {
    for (const message of fixture.malformed) {
      assert.equal(decodeFrame(hex(message)), null, message);
    }
  });

  it("allows chunks up to the limit and no further", () => {
    const largest = new Uint8Array(5 + MAX_CHUNK_LEN);
    largest[0] = KIND_BODY;
    assert.ok(decodeFrame(largest));
    const over = new Uint8Array(5 + MAX_CHUNK_LEN + 1);
    over[0] = KIND_BODY;
    assert.equal(decodeFrame(over), null);
    assert.throws(() => encodeFrame(KIND_BODY, 1, new Uint8Array(MAX_CHUNK_LEN + 1)));
    assert.throws(() => encodeFrame(KIND_END, 1, new Uint8Array(1)));
    assert.throws(() => encodeFrame(KIND_HEAD, 2 ** 32));
    assert.throws(() => encodeFrame(KIND_HEAD, -1));
  });

  it("decodes frames that sit inside a larger buffer", () => {
    const buffer = new Uint8Array([9, 9, 2, 0, 0, 1, 0, 0x78]);
    assert.deepEqual(decodeFrame(buffer.subarray(2)), { kind: KIND_BODY, id: 256, payload: new Uint8Array([0x78]) });
  });

  for (const head of fixture.request_heads) {
    it(`writes the request head ${head.path} exactly as serde does`, () => {
      const encoded = encodeRequestHead(head);
      assert.equal(new TextDecoder().decode(encoded), head.json);
    });
  }

  for (const head of fixture.response_heads) {
    it(`reads the response head ${head.json}`, () => {
      assert.deepEqual(decodeResponseHead(new TextEncoder().encode(head.json)), {
        status: head.status,
        content_type: head.content_type,
      });
    });
  }

  it("refuses malformed response heads", () => {
    for (const bad of ["", "null", "[]", '"x"', "{", '{"status":"200"}', '{"status":2.5}', '{"status":600}', '{"status":200,"content_type":5}']) {
      assert.equal(decodeResponseHead(new TextEncoder().encode(bad)), null, bad);
    }
    assert.equal(decodeResponseHead(new Uint8Array([0xff, 0xfe])), null, "invalid UTF-8");
  });
});
