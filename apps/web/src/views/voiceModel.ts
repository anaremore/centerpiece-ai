import type {
  KokoroVoiceInfo,
  ManagedVoiceStatus,
  SetupSettings,
  SpeakReplyOptions,
  VoiceInstallProgress,
  VoiceStatus,
} from "../api.ts";

/**
 * The voice card of Models & Voice (Issue #35b), shared by the first-run wizard and Settings. Kept
 * free of React and the browser so it can be tested on its own.
 */

export type VoiceCardState =
  /** `[daemon.audio]` in `config.toml` decides: read-only. */
  | "managed_by_config"
  /** A managed voice download is running (also after a reload). */
  | "installing"
  /** The built-in voice is installed and turned on. */
  | "ready_managed"
  /** The built-in voice is installed but turned off. */
  | "ready_disabled"
  /** A local speech server of the user's own is in use. */
  | "ready_external"
  /** Nothing in use; the built-in voice can be downloaded. */
  | "uninstalled"
  /** Nothing in use and no built-in voice for this platform or daemon. */
  | "unavailable";

/**
 * Which state the card shows. `installing` is the client's own knowledge of a stream it started,
 * which may run ahead of the last status it fetched.
 */
export function voiceCardState(input: {
  managedByConfig: boolean;
  voice?: VoiceStatus;
  managed?: ManagedVoiceStatus;
  installing?: boolean;
}): VoiceCardState {
  const { managed, voice } = input;
  if (input.managedByConfig || managed?.managed_by_config) return "managed_by_config";
  if (input.installing || managed?.install.state === "running") return "installing";
  if (managed?.managed_installed) return managed.managed_enabled ? "ready_managed" : "ready_disabled";
  const external =
    (voice?.stt_available && voice.stt_source !== "managed") ||
    (voice?.tts_available && voice.tts_source !== "managed");
  if (external) return "ready_external";
  return managed?.available ? "uninstalled" : "unavailable";
}

/** Whole decimal megabytes, as download sizes are usually shown: `795 MB`. Never `0 MB` for data. */
export function formatVoiceMb(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 MB";
  return `${Math.max(1, Math.round(bytes / 1_000_000))} MB`;
}

/** What a pinned file is, in words: `stt/…`, `tts/…`, or the runtime archive. */
export function voiceFileLabel(file: string | null | undefined): string {
  if (!file) return "Preparing";
  if (file.startsWith("stt/")) return "Speech-to-text model (Parakeet)";
  if (file.startsWith("tts/")) return "Text-to-speech model (Kokoro)";
  return "Voice runtime";
}

/** The files seen so far, in order, with `file` added if it is new. */
export function trackVoiceFiles(seen: readonly string[], file: string | null | undefined): string[] {
  return file && !seen.includes(file) ? [...seen, file] : [...seen];
}

export interface VoiceProgressView {
  /** `0..=1`, or `null` while the size is not known yet. */
  fraction: number | null;
  /** `File 2 · 412 / 795 MB`. */
  detail: string;
  /** What is being downloaded now. */
  step: string;
}

/** The progress bar and its two lines. `filesSeen` counts the files reported so far. */
export function voiceProgressView(
  progress: Pick<VoiceInstallProgress, "file" | "completed_bytes" | "total_bytes">,
  filesSeen: number,
): VoiceProgressView {
  const total = progress.total_bytes;
  const done = Math.min(progress.completed_bytes, total || progress.completed_bytes);
  const fraction = total > 0 ? Math.min(1, Math.max(0, done / total)) : null;
  const mb = (bytes: number) => Math.round(bytes / 1_000_000);
  const bytes = total > 0 ? `${mb(done)} / ${mb(total)} MB` : "Starting";
  return {
    fraction,
    detail: filesSeen > 0 ? `File ${filesSeen} · ${bytes}` : bytes,
    step: voiceFileLabel(progress.file),
  };
}

/** The calm line for an install that ended without `ready`. */
export function voiceInstallErrorText(code: string | null | undefined, message?: string): string {
  if (code === "cancelled") return "Download cancelled. Nothing was installed.";
  if (code === "install_running") return "The voice is already being installed.";
  return message || `The voice could not be installed (${code ?? "unknown error"}).`;
}

// ---------------------------------------------------------------------------------------------
// The "existing local server" pickers next to the built-in voice
// ---------------------------------------------------------------------------------------------

/**
 * The picker value for "the built-in voice fills this role". Never saved: the sidecar's URL is an
 * ephemeral loopback port that changes on every start, and saving `""` instead would turn the
 * built-in voice off for that role (`record_choice` marks a cleared, filled role turned off).
 */
export const MANAGED_VOICE_CHOICE = "managed:";

/**
 * The picker's starting value for one role. The built-in voice gets [`MANAGED_VOICE_CHOICE`];
 * otherwise what is in use, or, before setup is completed, the first detected server.
 */
export function initialAudioChoice(
  endpoint: string | null | undefined,
  source: VoiceStatus["stt_source"] | undefined,
  completed: boolean,
  detected: string | undefined,
): string {
  if (source === "managed") return MANAGED_VOICE_CHOICE;
  if (completed && source !== undefined) return endpoint ?? "";
  return endpoint ?? detected ?? "";
}

/**
 * What the wizard saves for one role: nothing for the built-in voice, nothing for an "Off" the
 * user never picked (the built-in voice may have filled the role since), else the choice.
 */
export function wizardAudioField(choice: string, touched: boolean): string | undefined {
  if (choice === MANAGED_VOICE_CHOICE) return undefined;
  if (choice === "" && !touched) return undefined;
  return choice;
}

/** Endpoints that can be picked as a server of the user's own: never the built-in voice's. */
export function externalAudioOptions(
  voice: VoiceStatus | undefined,
  detected: readonly string[],
): string[] {
  const inUse: string[] = [];
  if (voice?.stt_endpoint && voice.stt_source !== "managed") inUse.push(voice.stt_endpoint);
  if (voice?.tts_endpoint && voice.tts_source !== "managed") inUse.push(voice.tts_endpoint);
  const managed = new Set(
    [
      voice?.stt_source === "managed" ? voice.stt_endpoint : null,
      voice?.tts_source === "managed" ? voice.tts_endpoint : null,
    ].filter((url): url is string => !!url),
  );
  return [...new Set([...inUse, ...detected.filter((url) => !managed.has(url))])];
}

// ---------------------------------------------------------------------------------------------
// The 3-second mic check
// ---------------------------------------------------------------------------------------------

/** What `/audio/transcribe` is sent: 16 kHz, mono, 16-bit PCM. */
export const MIC_TEST_RATE_HZ = 16_000;
export const MIC_TEST_SECONDS = 3;

/**
 * Averages `input` (any rate) down to `targetRate` (box filter, no aliasing worth worrying about
 * for speech), or copies it if it already is at or below that rate.
 */
export function downsample(input: Float32Array, inputRate: number, targetRate: number): Float32Array {
  if (!(inputRate > targetRate)) return Float32Array.from(input);
  const ratio = inputRate / targetRate;
  const length = Math.floor(input.length / ratio);
  const out = new Float32Array(length);
  for (let i = 0; i < length; i += 1) {
    const start = Math.floor(i * ratio);
    const end = Math.min(input.length, Math.floor((i + 1) * ratio));
    let sum = 0;
    for (let j = start; j < end; j += 1) sum += input[j]!;
    out[i] = end > start ? sum / (end - start) : 0;
  }
  return out;
}

/** The 44-byte header and little-endian 16-bit PCM of `samples` (`-1..=1`, clamped), mono. */
export function encodeWavPcm16(samples: Float32Array, sampleRate: number): Uint8Array<ArrayBuffer> {
  const dataBytes = samples.length * 2;
  const buffer = new ArrayBuffer(44 + dataBytes);
  const view = new DataView(buffer);
  const ascii = (offset: number, text: string) => {
    for (let i = 0; i < text.length; i += 1) view.setUint8(offset + i, text.charCodeAt(i));
  };
  ascii(0, "RIFF");
  view.setUint32(4, 36 + dataBytes, true);
  ascii(8, "WAVE");
  ascii(12, "fmt ");
  view.setUint32(16, 16, true); // PCM fmt chunk size
  view.setUint16(20, 1, true); // PCM
  view.setUint16(22, 1, true); // mono
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * 2, true); // byte rate
  view.setUint16(32, 2, true); // block align
  view.setUint16(34, 16, true); // bits per sample
  ascii(36, "data");
  view.setUint32(40, dataBytes, true);
  for (let i = 0; i < samples.length; i += 1) {
    const s = Math.max(-1, Math.min(1, samples[i]!));
    view.setInt16(44 + i * 2, s < 0 ? Math.round(s * 0x8000) : Math.round(s * 0x7fff), true);
  }
  return new Uint8Array(buffer);
}

/** Joins captured chunks, downsamples to 16 kHz and frames them as a mono 16-bit PCM WAV. */
export function encodeMono16kWav(
  chunks: readonly Float32Array[],
  inputRate: number,
): Uint8Array<ArrayBuffer> {
  const length = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const joined = new Float32Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.length;
  }
  const pcm = downsample(joined, inputRate, MIC_TEST_RATE_HZ);
  const wav = encodeWavPcm16(pcm, Math.min(inputRate, MIC_TEST_RATE_HZ));
  joined.fill(0);
  pcm.fill(0);
  return wav;
}

/** The calm line for a mic check that could not run. */
export function micErrorText(error: unknown): string {
  const name = error instanceof Error || error instanceof DOMException ? error.name : "";
  if (name === "NotAllowedError" || name === "SecurityError") {
    return "Microphone permission was denied. Allow it in your browser's site settings and try again.";
  }
  if (name === "NotFoundError" || name === "OverconstrainedError") {
    return "No microphone was found.";
  }
  if (error instanceof Error && error.message) return error.message;
  return "The microphone could not be used.";
}

// ---------------------------------------------------------------------------------------------
// Kokoro multi-voice selector & speaking-rate control (Issue #108a, ADR-068)
// ---------------------------------------------------------------------------------------------

export const DEFAULT_TTS_VOICE = "af_heart";
export const DEFAULT_TTS_SPEED = 1.0;
export const MIN_TTS_SPEED = 0.75;
export const MAX_TTS_SPEED = 1.5;
export const TTS_SPEED_STEP = 0.05;
export const TTS_SPEED_PRESETS = [0.85, 1.0, 1.15, 1.3] as const;

/** Fallback curated Kokoro catalog used until `GET /setup/voice/status` responds. */
export const FALLBACK_KOKORO_VOICES: readonly KokoroVoiceInfo[] = [
  { id: "af_heart", label: "Heart (US, warm)", accent: "US", gender: "female" },
  { id: "af_bella", label: "Bella (US)", accent: "US", gender: "female" },
  { id: "af_nicole", label: "Nicole (US, soft)", accent: "US", gender: "female" },
  { id: "af_sarah", label: "Sarah (US)", accent: "US", gender: "female" },
  { id: "af_sky", label: "Sky (US, crisp)", accent: "US", gender: "female" },
  { id: "am_adam", label: "Adam (US)", accent: "US", gender: "male" },
  { id: "am_michael", label: "Michael (US)", accent: "US", gender: "male" },
  { id: "bf_emma", label: "Emma (UK)", accent: "UK", gender: "female" },
  { id: "bf_isabella", label: "Isabella (UK)", accent: "UK", gender: "female" },
  { id: "bm_george", label: "George (UK)", accent: "UK", gender: "male" },
  { id: "bm_lewis", label: "Lewis (UK)", accent: "UK", gender: "male" },
];

/** Clamps a speaking rate into `[0.75, 1.50]` rounded to 2 decimal places (`1.0` for non-finite). */
export function clampTtsSpeed(speed: number | null | undefined): number {
  if (typeof speed !== "number" || !Number.isFinite(speed)) return DEFAULT_TTS_SPEED;
  const clamped = Math.min(MAX_TTS_SPEED, Math.max(MIN_TTS_SPEED, speed));
  return Math.round(clamped * 100) / 100;
}

/** Formats a speaking rate cleanly with `×`, e.g. `1.0×`, `1.15×`, `0.75×`. */
export function formatTtsSpeed(speed: number | null | undefined): string {
  const value = clampTtsSpeed(speed);
  const hundredths = Math.round(value * 100);
  return `${hundredths % 10 === 0 ? value.toFixed(1) : value.toFixed(2)}×`;
}

/** Picks the active voice from `voices`: `selected` if present, else `af_heart`, else first item. */
export function resolveVoiceChoice(
  selected: string | null | undefined,
  voices: readonly KokoroVoiceInfo[],
): string {
  const trimmed = selected?.trim();
  if (trimmed && voices.some((voice) => voice.id === trimmed)) return trimmed;
  if (voices.some((voice) => voice.id === DEFAULT_TTS_VOICE)) return DEFAULT_TTS_VOICE;
  return voices[0]?.id ?? DEFAULT_TTS_VOICE;
}

/** Shapes the partial `PUT /setup/settings` body for voice & speaking-rate preferences. */
export function voicePrefsPayload(patch: {
  voice?: string;
  speed?: number;
}): Pick<SetupSettings, "tts_voice" | "tts_speed"> {
  const body: Pick<SetupSettings, "tts_voice" | "tts_speed"> = {};
  if (patch.voice !== undefined) body.tts_voice = patch.voice.trim();
  if (patch.speed !== undefined) body.tts_speed = clampTtsSpeed(patch.speed);
  return body;
}

/** Shapes the live `[Test speaker]` preview overrides for `POST /audio/tts`. */
export function testSpeakerOptions(
  voice: string | undefined,
  speed: number | undefined,
): SpeakReplyOptions {
  const options: SpeakReplyOptions = {};
  const trimmed = voice?.trim();
  if (trimmed) options.voice = trimmed;
  if (speed !== undefined) options.speed = clampTtsSpeed(speed);
  return options;
}
