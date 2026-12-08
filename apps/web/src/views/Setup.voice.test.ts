import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { ManagedVoiceStatus, VoiceStatus } from "../api.ts";
import { parseSseBlock } from "../apiCore.ts";
import {
  downsample,
  encodeMono16kWav,
  encodeWavPcm16,
  externalAudioOptions,
  formatVoiceMb,
  initialAudioChoice,
  MANAGED_VOICE_CHOICE,
  micErrorText,
  trackVoiceFiles,
  voiceCardState,
  voiceFileLabel,
  voiceInstallErrorText,
  voiceProgressView,
  wizardAudioField,
} from "./voiceModel.ts";

/** Issue #35b: the Voice card of Models & Voice, its install progress and its mic check. */

function managed(overrides: Partial<ManagedVoiceStatus> = {}): ManagedVoiceStatus {
  return {
    available: true,
    installed: { runtime: false, stt: false, tts: false },
    managed_installed: false,
    managed_enabled: true,
    managed_running: false,
    managed_by_config: false,
    installable_bytes: { both: 795_123_456, stt: 690_000_000, tts: 120_000_000 },
    install: {
      state: "idle",
      components: null,
      file: null,
      completed_bytes: 0,
      total_bytes: 0,
      error: null,
    },
    ...overrides,
  };
}

function voice(overrides: Partial<VoiceStatus> = {}): VoiceStatus {
  return {
    stt_available: false,
    stt_endpoint: null,
    stt_source: "none",
    tts_available: false,
    tts_endpoint: null,
    tts_source: "none",
    ...overrides,
  };
}

const SIDECAR = "http://127.0.0.1:49152";

describe("voiceCardState", () => {
  it("config.toml wins over everything, from the setup status or the voice status", () => {
    const installing = managed({ install: { ...managed().install, state: "running" } });
    assert.equal(
      voiceCardState({ managedByConfig: true, managed: installing, installing: true }),
      "managed_by_config",
    );
    assert.equal(
      voiceCardState({ managedByConfig: false, managed: managed({ managed_by_config: true }) }),
      "managed_by_config",
    );
  });

  it("offers the download when nothing is installed or in use", () => {
    assert.equal(voiceCardState({ managedByConfig: false, voice: voice(), managed: managed() }), "uninstalled");
  });

  it("is unavailable without pins for this platform, or on an older daemon", () => {
    assert.equal(
      voiceCardState({ managedByConfig: false, voice: voice(), managed: managed({ available: false }) }),
      "unavailable",
    );
    assert.equal(voiceCardState({ managedByConfig: false, voice: voice() }), "unavailable");
  });

  it("shows a running install, also one found after a reload", () => {
    assert.equal(voiceCardState({ managedByConfig: false, managed: managed(), installing: true }), "installing");
    const reloaded = managed({ install: { ...managed().install, state: "running", total_bytes: 1 } });
    assert.equal(voiceCardState({ managedByConfig: false, managed: reloaded }), "installing");
  });

  it("is ready with the built-in voice on, and offers to turn it back on when off", () => {
    const installed = { runtime: true, stt: true, tts: true };
    assert.equal(
      voiceCardState({
        managedByConfig: false,
        voice: voice({ stt_available: true, stt_endpoint: SIDECAR, stt_source: "managed" }),
        managed: managed({ installed, managed_installed: true, managed_running: true }),
      }),
      "ready_managed",
    );
    assert.equal(
      voiceCardState({
        managedByConfig: false,
        managed: managed({ installed, managed_installed: true, managed_enabled: false }),
      }),
      "ready_disabled",
    );
  });

  it("is ready with a server of the user's own, but never counts the sidecar as one", () => {
    assert.equal(
      voiceCardState({
        managedByConfig: false,
        voice: voice({ tts_available: true, tts_endpoint: "http://127.0.0.1:8880", tts_source: "auto_detected" }),
        managed: managed(),
      }),
      "ready_external",
    );
    // The sidecar still in `discovery.voice` while its manifest is gone: download again.
    assert.equal(
      voiceCardState({
        managedByConfig: false,
        voice: voice({ stt_available: true, stt_endpoint: SIDECAR, stt_source: "managed" }),
        managed: managed(),
      }),
      "uninstalled",
    );
  });
});

describe("download size and progress", () => {
  it("formats the exact installable bytes as whole MB", () => {
    assert.equal(formatVoiceMb(795_123_456), "795 MB");
    assert.equal(formatVoiceMb(1_100_000_000), "1100 MB");
    assert.equal(formatVoiceMb(400_000), "1 MB");
    assert.equal(formatVoiceMb(0), "0 MB");
    assert.equal(formatVoiceMb(Number.NaN), "0 MB");
  });

  it("the primary button's size comes from the status, never a constant", () => {
    const source = readFileSync(new URL("./setup/VoiceCard.tsx", import.meta.url), "utf8");
    assert.match(source, /Download & enable voice \(~\$\{formatVoiceMb\(bothBytes\)\}\)/);
    assert.doesNotMatch(source, /Download & enable voice \(~\d/);
  });

  it("counts files as they are first reported", () => {
    let seen = trackVoiceFiles([], null);
    seen = trackVoiceFiles(seen, "onnxruntime.nupkg");
    seen = trackVoiceFiles(seen, "stt/nemo128.onnx");
    seen = trackVoiceFiles(seen, "stt/nemo128.onnx");
    assert.deepEqual(seen, ["onnxruntime.nupkg", "stt/nemo128.onnx"]);
  });

  it("shows the file counter, MB done of total and the current step", () => {
    const view = voiceProgressView(
      { file: "stt/encoder-model.int8.onnx", completed_bytes: 412_400_000, total_bytes: 795_123_456 },
      2,
    );
    assert.equal(view.detail, "File 2 · 412 / 795 MB");
    assert.equal(view.step, "Speech-to-text model (Parakeet)");
    assert.ok(view.fraction !== null && Math.abs(view.fraction - 412_400_000 / 795_123_456) < 1e-9);
  });

  it("has no fraction before the size is known and never runs past 100 %", () => {
    assert.equal(voiceProgressView({ file: null, completed_bytes: 0, total_bytes: 0 }, 0).fraction, null);
    assert.equal(voiceProgressView({ file: null, completed_bytes: 0, total_bytes: 0 }, 0).detail, "Starting");
    assert.equal(voiceProgressView({ file: null, completed_bytes: 900, total_bytes: 800 }, 1).fraction, 1);
  });

  it("names each pinned file", () => {
    assert.equal(voiceFileLabel("tts/kokoro-v1.0.int8.onnx"), "Text-to-speech model (Kokoro)");
    assert.equal(voiceFileLabel("onnxruntime.nupkg"), "Voice runtime");
    assert.equal(voiceFileLabel(null), "Preparing");
  });

  it("says a cancel calmly and passes other errors through", () => {
    assert.match(voiceInstallErrorText("cancelled", "the install was cancelled"), /cancelled/);
    assert.equal(voiceInstallErrorText("digest_mismatch", "A file did not verify."), "A file did not verify.");
    assert.match(voiceInstallErrorText("network"), /network/);
  });

  it("parses the install stream's events, including one without data", () => {
    assert.deepEqual(
      parseSseBlock('event: progress\ndata: {"state":"running","completed_bytes":5,"total_bytes":10}'),
      { type: "progress", data: { state: "running", completed_bytes: 5, total_bytes: 10 } },
    );
    assert.deepEqual(parseSseBlock("event: error"), { type: "error", data: null });
    assert.equal(parseSseBlock(":keep-alive"), null);
  });
});

describe("the existing-server pickers next to the built-in voice", () => {
  it("never preselects, offers or saves the sidecar's ephemeral URL", () => {
    const status = voice({ stt_available: true, stt_endpoint: SIDECAR, stt_source: "managed" });
    assert.equal(initialAudioChoice(SIDECAR, "managed", true, undefined), MANAGED_VOICE_CHOICE);
    assert.equal(initialAudioChoice(SIDECAR, "managed", false, "http://127.0.0.1:8000"), MANAGED_VOICE_CHOICE);
    assert.deepEqual(externalAudioOptions(status, [SIDECAR, "http://127.0.0.1:8000"]), ["http://127.0.0.1:8000"]);
    assert.equal(wizardAudioField(MANAGED_VOICE_CHOICE, false), undefined);
    assert.equal(wizardAudioField(MANAGED_VOICE_CHOICE, true), undefined);
  });

  it("never sends an untouched Off, which would turn off a voice installed meanwhile", () => {
    assert.equal(wizardAudioField("", false), undefined);
    assert.equal(wizardAudioField("", true), "");
    assert.equal(wizardAudioField("http://127.0.0.1:8000", false), "http://127.0.0.1:8000");
  });

  it("keeps the previous preselection for servers of the user's own", () => {
    assert.equal(initialAudioChoice("http://127.0.0.1:8000", "settings", true, "http://x"), "http://127.0.0.1:8000");
    assert.equal(initialAudioChoice(null, "none", true, "http://127.0.0.1:8000"), "");
    assert.equal(initialAudioChoice(null, "none", false, "http://127.0.0.1:8000"), "http://127.0.0.1:8000");
    assert.equal(initialAudioChoice(undefined, undefined, true, "http://127.0.0.1:8000"), "http://127.0.0.1:8000");
  });
});

describe("the 3-second mic check's WAV", () => {
  const text = (bytes: Uint8Array, at: number) => String.fromCharCode(...bytes.slice(at, at + 4));

  it("frames 16 kHz mono 16-bit PCM with RIFF/WAVE/fmt /data headers", () => {
    const samples = new Float32Array([0, 0.5, -0.5, 1, -1, 2, -2]);
    const wav = encodeWavPcm16(samples, 16_000);
    const view = new DataView(wav.buffer);
    assert.equal(wav.length, 44 + samples.length * 2);
    assert.equal(text(wav, 0), "RIFF");
    assert.equal(view.getUint32(4, true), 36 + samples.length * 2);
    assert.equal(text(wav, 8), "WAVE");
    assert.equal(text(wav, 12), "fmt ");
    assert.equal(view.getUint32(16, true), 16);
    assert.equal(view.getUint16(20, true), 1, "PCM");
    assert.equal(view.getUint16(22, true), 1, "mono");
    assert.equal(view.getUint32(24, true), 16_000);
    assert.equal(view.getUint32(28, true), 32_000, "byte rate");
    assert.equal(view.getUint16(32, true), 2, "block align");
    assert.equal(view.getUint16(34, true), 16, "bits per sample");
    assert.equal(text(wav, 36), "data");
    assert.equal(view.getUint32(40, true), samples.length * 2);
    const pcm = (i: number) => view.getInt16(44 + i * 2, true);
    assert.deepEqual([0, 1, 2, 3, 4, 5, 6].map(pcm), [0, 16384, -16384, 32767, -32768, 32767, -32768]);
  });

  it("downsamples 3 s at 48 kHz to exactly 48 000 samples at 16 kHz", () => {
    const rate = 48_000;
    const chunks = Array.from({ length: 36 }, () => new Float32Array(4000).fill(0.25));
    const wav = encodeMono16kWav(chunks, rate);
    const view = new DataView(wav.buffer);
    assert.equal(view.getUint32(24, true), 16_000);
    assert.equal(view.getUint32(40, true) / 2, 48_000);
    assert.equal(view.getInt16(44, true), Math.round(0.25 * 0x7fff));
  });

  it("averages each window and leaves 16 kHz input as it is", () => {
    assert.deepEqual([...downsample(new Float32Array([0, 1, 0.5, 1, 1, 1]), 48_000, 16_000)], [0.5, 1]);
    assert.deepEqual([...downsample(new Float32Array([0.5, -0.5]), 16_000, 16_000)], [0.5, -0.5]);
    const wav = encodeMono16kWav([new Float32Array(160)], 8_000);
    assert.equal(new DataView(wav.buffer).getUint32(24, true), 8_000, "never upsampled");
  });

  it("explains a denied or missing microphone", () => {
    assert.match(micErrorText(new DOMException("denied", "NotAllowedError")), /permission was denied/);
    assert.match(micErrorText(new DOMException("none", "NotFoundError")), /No microphone/);
    assert.equal(micErrorText(new Error("boom")), "boom");
  });
});
