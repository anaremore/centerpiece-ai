/**
 * Issue #108b (ADR-069): unit tests for the adaptive VAD silence endpointer (`vadEndpoint.ts`).
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  VAD_DEFAULT_FRAME_SAMPLES,
  VAD_SAMPLE_RATE_HZ,
  VadEndpointer,
} from "./vadEndpoint.ts";

function toneFloat32(durationMs: number, amplitude: number, freqHz = 440): Float32Array {
  const samples = Math.floor((durationMs * VAD_SAMPLE_RATE_HZ) / 1000);
  const out = new Float32Array(samples);
  for (let i = 0; i < samples; i += 1) {
    out[i] = Math.sin((2 * Math.PI * freqHz * i) / VAD_SAMPLE_RATE_HZ) * amplitude;
  }
  return out;
}

function silenceFloat32(durationMs: number): Float32Array {
  return new Float32Array(Math.floor((durationMs * VAD_SAMPLE_RATE_HZ) / 1000));
}

function feedFrames(vad: VadEndpointer, pcm: Float32Array): void {
  for (let offset = 0; offset < pcm.length; offset += VAD_DEFAULT_FRAME_SAMPLES) {
    vad.pushFloat32(pcm.subarray(offset, Math.min(pcm.length, offset + VAD_DEFAULT_FRAME_SAMPLES)));
  }
}

describe("VadEndpointer (Issue #108b)", () => {
  it("stays immune to steady background fan/AC hum and times out without speech", () => {
    const vad = new VadEndpointer();
    feedFrames(vad, toneFloat32(7_000, 0.06, 60));
    assert.deepEqual(vad.state, { kind: "waiting_for_speech" });
    assert.equal(vad.speechDetected, false);
    assert.ok(vad.noiseFloorRms > 0.035);

    feedFrames(vad, toneFloat32(1_500, 0.06, 60));
    assert.deepEqual(vad.state, { kind: "no_speech_timeout" });
  });

  it("endpoints cleanly after 850 ms of trailing silence following speech onset", () => {
    const vad = new VadEndpointer();
    feedFrames(vad, toneFloat32(500, 0.35));
    assert.deepEqual(vad.state, { kind: "speaking" });

    feedFrames(vad, silenceFloat32(820));
    assert.deepEqual(vad.state, { kind: "speaking" });

    feedFrames(vad, silenceFloat32(40));
    assert.deepEqual(vad.state, { kind: "endpointed", reason: "silence" });
  });

  it("endpoints back to steady background hum after speech finishes", () => {
    const vad = new VadEndpointer();
    feedFrames(vad, toneFloat32(400, 0.05, 60));
    assert.deepEqual(vad.state, { kind: "waiting_for_speech" });
    feedFrames(vad, toneFloat32(500, 0.35, 440));
    assert.deepEqual(vad.state, { kind: "speaking" });
    feedFrames(vad, toneFloat32(900, 0.05, 60));
    assert.deepEqual(vad.state, { kind: "endpointed", reason: "silence" });
  });

  it("ignores a brief 100 ms cough/click without triggering false speech onset", () => {
    const vad = new VadEndpointer();
    feedFrames(vad, silenceFloat32(200));
    feedFrames(vad, toneFloat32(100, 0.5, 800));
    assert.deepEqual(vad.state, { kind: "waiting_for_speech" });
    feedFrames(vad, silenceFloat32(500));
    assert.deepEqual(vad.state, { kind: "waiting_for_speech" });
    assert.equal(vad.speechDetected, false);

    // Subsequent sustained speech still triggers onset cleanly.
    feedFrames(vad, toneFloat32(300, 0.35));
    assert.deepEqual(vad.state, { kind: "speaking" });
  });

  it("triggers max_duration endpoint at 55 s of continuous speech", () => {
    const vad = new VadEndpointer();
    const frame = toneFloat32(20, 0.3);
    for (let i = 0; i < 2_748; i += 1) vad.pushFloat32(frame);
    assert.deepEqual(vad.state, { kind: "speaking" });
    vad.pushFloat32(frame);
    vad.pushFloat32(frame);
    assert.deepEqual(vad.state, { kind: "endpointed", reason: "max_duration" });
  });

  it("handles NaN, Infinity, clipped Int16, and empty frames safely without corrupting noise floor", () => {
    const vad = new VadEndpointer();
    assert.deepEqual(vad.pushFloat32(new Float32Array(0)), { kind: "waiting_for_speech" });
    assert.deepEqual(vad.pushInt16(new Int16Array(0)), { kind: "waiting_for_speech" });

    vad.pushFloat32(new Float32Array(320).fill(Number.NaN));
    vad.pushFloat32(new Float32Array(320).fill(Number.POSITIVE_INFINITY));
    vad.pushFloat32(new Float32Array(320).fill(Number.NEGATIVE_INFINITY));
    assert.deepEqual(vad.state, { kind: "waiting_for_speech" });
    assert.ok(Number.isFinite(vad.noiseFloorRms));

    const clipped = new Int16Array(320).fill(-32_768);
    for (let i = 0; i < 10; i += 1) vad.pushInt16(clipped);
    assert.deepEqual(vad.state, { kind: "speaking" });
    assert.deepEqual(vad.clientStop(), { kind: "endpointed", reason: "client_stop" });
    vad.reset();
    assert.deepEqual(vad.state, { kind: "waiting_for_speech" });
  });
});
