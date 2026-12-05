import assert from "node:assert/strict";
import { test } from "node:test";

import { EncryptedOfflineOutbox, InMemoryOutboxStorage, generateOutboxKey, type SendOutcome } from "./outbox.ts";
import { VoiceMemoBridge, memoContentType, outboxSender, validateMemo, type MemoUpload } from "./voiceMemoBridge.ts";
import { AUDIO_SOURCES, MAX_AUDIO_MEMO_BYTES } from "./wire.ts";

const NOW = Date.parse("2026-12-05T12:00:00Z");
const enc = new TextEncoder();

function wav(size: number): Uint8Array {
  const a = new Uint8Array(size).fill(9);
  a.set(enc.encode("RIFF"), 0);
  a.set(enc.encode("WAVE"), 8);
  return a;
}

function ogg(size: number): Uint8Array {
  const a = new Uint8Array(size).fill(3);
  a.set(enc.encode("OggS"), 0);
  return a;
}

async function setup(online: boolean, outcome: SendOutcome | (() => never) = { ok: true }) {
  const storage = new InMemoryOutboxStorage();
  const outbox = new EncryptedOfflineOutbox({ storage, key: await generateOutboxKey() });
  const uploads: Array<{ contentType: string; source: string; bytes: number; copy: Uint8Array; body: Uint8Array }> = [];
  const upload = async (u: MemoUpload): Promise<SendOutcome> => {
    uploads.push({ contentType: u.contentType, source: u.source, bytes: u.audio.byteLength, copy: u.audio.slice(), body: u.audio });
    if (typeof outcome === "function") outcome();
    return outcome as SendOutcome;
  };
  let isOnline = online;
  const bridge = new VoiceMemoBridge({ outbox, upload, isOnline: () => isOnline });
  return { storage, outbox, uploads, upload, bridge, setOnline: (v: boolean) => (isOnline = v) };
}

test("content types map to what core-api::audio decodes", () => {
  assert.deepEqual(memoContentType("audio/ogg"), { contentType: "audio/ogg; codecs=opus", container: "ogg" });
  assert.deepEqual(memoContentType("audio/ogg; codecs=opus"), { contentType: "audio/ogg; codecs=opus", container: "ogg" });
  assert.deepEqual(memoContentType("AUDIO/OPUS"), { contentType: "audio/ogg; codecs=opus", container: "ogg" });
  assert.deepEqual(memoContentType("audio/wav"), { contentType: "audio/wav", container: "wav" });
  assert.deepEqual(memoContentType("audio/x-wav"), { contentType: "audio/wav", container: "wav" });
  for (const bad of ["audio/ogg; codecs=vorbis", "audio/mpeg", "audio/mp4", "video/ogg", "text/plain", "audio/wav\r\nX-Evil: 1", ""]) {
    assert.equal(memoContentType(bad), null, bad);
  }
});

test("validation: empty, oversized, unsupported and mislabeled audio are refused", () => {
  assert.equal(validateMemo({ audio: new Uint8Array(0), mimeType: "audio/wav" }), "empty");
  assert.equal(validateMemo({ audio: wav(MAX_AUDIO_MEMO_BYTES + 1), mimeType: "audio/wav" }), "too_large");
  assert.deepEqual(validateMemo({ audio: wav(MAX_AUDIO_MEMO_BYTES), mimeType: "audio/wav" }), { contentType: "audio/wav" });
  assert.equal(validateMemo({ audio: wav(100), mimeType: "audio/mpeg" }), "unsupported_type");
  assert.equal(validateMemo({ audio: ogg(100), mimeType: "audio/wav" }), "not_audio");
  assert.equal(validateMemo({ audio: wav(100), mimeType: "audio/ogg" }), "not_audio");
  assert.equal(validateMemo({ audio: enc.encode("<html>not audio</html>"), mimeType: "audio/wav" }), "not_audio");
});

test("online: uploads with user_mic and wipes the capture buffer", async () => {
  const { bridge, uploads, storage } = await setup(true);
  const audio = ogg(5000);
  const expected = audio.slice();
  const r = await bridge.capture({ audio, mimeType: "audio/ogg; codecs=opus", origin: "mobile_action_button", capturedAt: NOW }, NOW);
  assert.deepEqual(r, { status: "uploaded" });
  assert.equal(uploads.length, 1);
  assert.equal(uploads[0]!.contentType, "audio/ogg; codecs=opus");
  assert.equal(uploads[0]!.source, "user_mic");
  assert.ok((AUDIO_SOURCES as readonly string[]).includes(uploads[0]!.source), "only header values the daemon accepts");
  assert.deepEqual(uploads[0]!.copy, expected);
  assert.ok(audio.every((b) => b === 0), "capture buffer wiped");
  assert.ok(uploads[0]!.body.every((b) => b === 0), "upload copy wiped");
  assert.equal((await storage.list()).length, 0);
});

test("offline or transient failure: sealed into the outbox, then drained with the same headers", async () => {
  const { bridge, outbox, uploads, upload, setOnline } = await setup(false);
  const audio = wav(3000);
  const expected = audio.slice();
  const r = await bridge.capture({ audio, mimeType: "audio/wav", origin: "mobile_voice_note", capturedAt: NOW }, NOW);
  assert.equal(r.status, "queued");
  assert.equal(uploads.length, 0);
  assert.ok(audio.every((b) => b === 0), "capture buffer wiped after sealing");

  const flaky = await setup(true, { ok: false, error: "relay_unreachable" });
  const r2 = await flaky.bridge.capture({ audio: wav(3000), mimeType: "audio/wav", origin: "mobile_action_button", capturedAt: NOW }, NOW);
  assert.equal(r2.status, "queued");
  assert.equal((await flaky.outbox.pending()).length, 1);

  setOnline(true);
  const batches: unknown[] = [];
  const drained = await outbox.drain(
    outboxSender(async (b) => (batches.push(b), { ok: true }), upload),
    NOW + 1000,
  );
  assert.equal(drained.sent, 1);
  assert.equal(batches.length, 0);
  assert.equal(uploads.length, 1);
  assert.equal(uploads[0]!.contentType, "audio/wav");
  assert.equal(uploads[0]!.source, "user_mic");
  assert.deepEqual(uploads[0]!.copy, expected, "bit-exact after the encrypted round trip");
});

test("a permanent rejection is reported, not queued; a throwing uploader queues", async () => {
  const refused = await setup(true, { ok: false, error: "http", status: 415 });
  const r = await refused.bridge.capture({ audio: ogg(100), mimeType: "audio/ogg", origin: "mobile_voice_note", capturedAt: NOW }, NOW);
  assert.deepEqual(r, { status: "rejected", reason: "rejected", httpStatus: 415 });
  assert.equal((await refused.outbox.pending()).length, 0);

  const throwing = await setup(true, () => {
    throw new Error("socket closed");
  });
  const r2 = await throwing.bridge.capture({ audio: ogg(100), mimeType: "audio/ogg", origin: "mobile_voice_note", capturedAt: NOW }, NOW);
  assert.equal(r2.status, "queued");
});

test("invalid captures are refused without touching the network or outbox, and still wiped", async () => {
  const { bridge, uploads, storage } = await setup(true);
  const audio = wav(MAX_AUDIO_MEMO_BYTES + 1);
  const r = await bridge.capture({ audio, mimeType: "audio/wav", origin: "mobile_voice_note", capturedAt: NOW }, NOW);
  assert.deepEqual(r, { status: "rejected", reason: "too_large" });
  assert.equal(uploads.length, 0);
  assert.equal((await storage.list()).length, 0);
  assert.ok(audio.every((b) => b === 0));
});
