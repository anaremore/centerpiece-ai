import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { KokoroVoiceInfo } from "../api.ts";
import {
  clampTtsSpeed,
  DEFAULT_TTS_SPEED,
  DEFAULT_TTS_VOICE,
  FALLBACK_KOKORO_VOICES,
  formatTtsSpeed,
  MAX_TTS_SPEED,
  MIN_TTS_SPEED,
  resolveVoiceChoice,
  testSpeakerOptions,
  TTS_SPEED_PRESETS,
  voicePrefsPayload,
} from "./voiceModel.ts";

/** Issue #108a (ADR-068): Kokoro multi-voice selector & speaking-rate control helpers. */

describe("Kokoro voice selection and speaking-rate helpers (Issue #108a)", () => {
  it("clamps speaking speed into [0.75, 1.50] and defaults non-finite inputs to 1.0", () => {
    assert.equal(clampTtsSpeed(1.0), 1.0);
    assert.equal(clampTtsSpeed(0.75), MIN_TTS_SPEED);
    assert.equal(clampTtsSpeed(1.5), MAX_TTS_SPEED);
    assert.equal(clampTtsSpeed(1.1500000000000001), 1.15);
    assert.equal(clampTtsSpeed(0.1), MIN_TTS_SPEED);
    assert.equal(clampTtsSpeed(-2), MIN_TTS_SPEED);
    assert.equal(clampTtsSpeed(5.0), MAX_TTS_SPEED);
    assert.equal(clampTtsSpeed(Number.NaN), DEFAULT_TTS_SPEED);
    assert.equal(clampTtsSpeed(Number.POSITIVE_INFINITY), DEFAULT_TTS_SPEED);
    assert.equal(clampTtsSpeed(undefined), DEFAULT_TTS_SPEED);
    assert.equal(clampTtsSpeed(null), DEFAULT_TTS_SPEED);
  });

  it("formats speaking speeds cleanly with × without trailing noise", () => {
    assert.equal(formatTtsSpeed(0.75), "0.75×");
    assert.equal(formatTtsSpeed(0.8), "0.8×");
    assert.equal(formatTtsSpeed(0.85), "0.85×");
    assert.equal(formatTtsSpeed(1.0), "1.0×");
    assert.equal(formatTtsSpeed(1.15), "1.15×");
    assert.equal(formatTtsSpeed(1.3), "1.3×");
    assert.equal(formatTtsSpeed(1.5), "1.5×");
    assert.equal(formatTtsSpeed(9.0), "1.5×");
    assert.equal(formatTtsSpeed(Number.NaN), "1.0×");
    assert.deepEqual(
      TTS_SPEED_PRESETS.map((preset) => formatTtsSpeed(preset)),
      ["0.85×", "1.0×", "1.15×", "1.3×"],
    );
  });

  it("resolves voice selection against the available catalog with clean fallbacks", () => {
    const partial: KokoroVoiceInfo[] = [
      { id: "bf_emma", label: "Emma (UK)", accent: "UK", gender: "female" },
      { id: "bm_george", label: "George (UK)", accent: "UK", gender: "male" },
    ];
    assert.equal(resolveVoiceChoice("bf_emma", FALLBACK_KOKORO_VOICES), "bf_emma");
    assert.equal(resolveVoiceChoice("  bm_george  ", partial), "bm_george");
    // Unknown voice falls back to af_heart if present, else the first available voice.
    assert.equal(resolveVoiceChoice("nonexistent", FALLBACK_KOKORO_VOICES), DEFAULT_TTS_VOICE);
    assert.equal(resolveVoiceChoice("nonexistent", partial), "bf_emma");
    assert.equal(resolveVoiceChoice(undefined, []), DEFAULT_TTS_VOICE);
  });

  it("shapes partial PUT /setup/settings payloads and [Test speaker] preview overrides", () => {
    assert.deepEqual(voicePrefsPayload({ voice: " bf_emma " }), { tts_voice: "bf_emma" });
    assert.deepEqual(voicePrefsPayload({ speed: 1.15 }), { tts_speed: 1.15 });
    assert.deepEqual(voicePrefsPayload({ speed: 9.0 }), { tts_speed: 1.5 });
    assert.deepEqual(voicePrefsPayload({ voice: "am_adam", speed: 0.85 }), {
      tts_voice: "am_adam",
      tts_speed: 0.85,
    });

    assert.deepEqual(testSpeakerOptions("bf_emma", 1.15), { voice: "bf_emma", speed: 1.15 });
    assert.deepEqual(testSpeakerOptions("  ", 0.2), { speed: 0.75 });
    assert.deepEqual(testSpeakerOptions(undefined, undefined), {});
  });

  it("keeps VoiceCard and voiceModel free of raw HTML injection and hardcoded brand names", () => {
    for (const file of ["./setup/VoiceCard.tsx", "./voiceModel.ts"]) {
      const text = readFileSync(new URL(file, import.meta.url), "utf8");
      assert.doesNotMatch(text, /dangerouslySetInnerHTML/u, file);
      assert.doesNotMatch(text, /centerpiece/iu, file);
    }
    const card = readFileSync(new URL("./setup/VoiceCard.tsx", import.meta.url), "utf8");
    assert.match(card, /aria-label="Speaking voice"/u);
    assert.match(card, /aria-label="Speaking speed"/u);
    assert.match(card, /testSpeakerOptions\(/u);
  });
});
