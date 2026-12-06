/**
 * Tap-to-speak (Issue #44): records the microphone into RAM and hands back a 16 kHz mono 16-bit
 * PCM WAV for `POST /audio/transcribe`. Nothing is written to disk or kept after `stop`/`cancel`:
 * the tracks are stopped, the audio context is closed and every sample buffer is zeroed.
 *
 * Free of React and of browser globals at import time (they are injected), so it can be tested
 * on its own. Imported only by the lazily loaded Chat view, never by the core entry chunk.
 */

import { ApiError } from "./apiCore.ts";
import { encodeMono16kWav, MIC_TEST_RATE_HZ } from "./views/voiceModel.ts";

/**
 * The longest recording, in seconds. At 16 kHz mono 16-bit that is 1,760,044 bytes of WAV, safely
 * under the daemon's `MAX_AUDIO_MEMO_BYTES` (2 MiB).
 */
export const MIC_MAX_SECONDS = 55;

/** The WAV bytes of a recording that reached [`MIC_MAX_SECONDS`]; tested to stay under 2 MiB. */
export const MIC_MAX_WAV_BYTES = 44 + MIC_MAX_SECONDS * MIC_TEST_RATE_HZ * 2;

/** The parts of a `MediaStreamTrack` the recorder uses. */
export interface TrackLike {
  stop(): void;
}

/** The parts of a `MediaStream` the recorder uses. */
export interface StreamLike {
  getTracks(): TrackLike[];
}

interface NodeLike {
  connect(destination: unknown): unknown;
  disconnect(): void;
}

interface ProcessorLike extends NodeLike {
  onaudioprocess: ((event: { inputBuffer: { getChannelData(channel: number): Float32Array } }) => void) | null;
}

/** The parts of an `AudioContext` the recorder uses. */
export interface ContextLike {
  readonly sampleRate: number;
  readonly state: string;
  readonly destination: unknown;
  resume(): Promise<void>;
  close(): Promise<void>;
  createMediaStreamSource(stream: StreamLike): NodeLike;
  createScriptProcessor(bufferSize: number, inputs: number, outputs: number): ProcessorLike;
  createGain(): NodeLike & { gain: { value: number } };
}

export interface MicDeps {
  getUserMedia?: (constraints: MediaStreamConstraints) => Promise<StreamLike>;
  createContext: () => ContextLike;
  setTimer: (callback: () => void, ms: number) => unknown;
  clearTimer: (timer: unknown) => void;
}

/** The browser's microphone, or `undefined` where there is none (an insecure page). */
export function browserMicDeps(): MicDeps {
  const media = typeof navigator === "undefined" ? undefined : navigator.mediaDevices;
  return {
    getUserMedia: media?.getUserMedia
      ? (constraints) => media.getUserMedia(constraints) as Promise<StreamLike>
      : undefined,
    createContext: () => new AudioContext() as unknown as ContextLike,
    setTimer: (callback, ms) => setTimeout(callback, ms),
    clearTimer: (timer) => clearTimeout(timer as ReturnType<typeof setTimeout>),
  };
}

export interface MicRecording {
  /** Stops recording and returns the WAV. The caller zeroes it (`wav.fill(0)`) once it is sent. */
  stop(): Uint8Array<ArrayBuffer>;
  /** Stops recording and throws the audio away. Safe to call more than once, or after `stop`. */
  cancel(): void;
  /** Whether the microphone is still being captured. */
  readonly active: boolean;
}

export interface MicOptions {
  /** Called once when [`MIC_MAX_SECONDS`] is reached; capture has already stopped by then. */
  onLimit?: () => void;
  maxSeconds?: number;
}

/**
 * Opens the microphone and starts capturing. Fails with the browser's `DOMException` (for
 * example `NotAllowedError`) if the user or the system refuses; nothing is left open then.
 */
export async function startMicRecording(deps: MicDeps, options: MicOptions = {}): Promise<MicRecording> {
  if (!deps.getUserMedia) {
    throw new ApiError("mic_insecure", "The microphone needs a secure page (HTTPS or the app).");
  }
  const stream = await deps.getUserMedia({
    audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true },
  });
  const chunks: Float32Array[] = [];
  let context: ContextLike | undefined;
  let processor: ProcessorLike | undefined;
  let source: NodeLike | undefined;
  let silent: NodeLike | undefined;
  let timer: unknown;
  let active = true;
  let captured = 0;

  /** Releases the microphone and the audio graph. Idempotent; never throws. */
  const release = () => {
    if (!active) return;
    active = false;
    if (timer !== undefined) deps.clearTimer(timer);
    timer = undefined;
    if (processor) processor.onaudioprocess = null;
    for (const node of [source, processor, silent]) {
      try {
        node?.disconnect();
      } catch {
        // Already disconnected.
      }
    }
    for (const track of stream.getTracks()) track.stop();
    void context?.close().catch(() => {});
  };
  const wipe = () => {
    for (const chunk of chunks) chunk.fill(0);
    chunks.length = 0;
  };

  try {
    context = deps.createContext();
    if (context.state === "suspended") await context.resume();
    const limitSamples = Math.floor((options.maxSeconds ?? MIC_MAX_SECONDS) * context.sampleRate);
    source = context.createMediaStreamSource(stream);
    // A ScriptProcessor needs no worklet module, which a strict CSP may refuse to load.
    processor = context.createScriptProcessor(4096, 1, 1);
    const gain = context.createGain();
    gain.gain.value = 0;
    silent = gain;
    const limit = () => {
      if (!active) return;
      release();
      options.onLimit?.();
    };
    processor.onaudioprocess = (event) => {
      if (!active) return;
      const input = event.inputBuffer.getChannelData(0);
      const room = limitSamples - captured;
      const take = Math.min(room, input.length);
      if (take > 0) {
        chunks.push(Float32Array.from(input.subarray(0, take)));
        captured += take;
      }
      if (captured >= limitSamples) limit();
    };
    source.connect(processor);
    processor.connect(silent);
    silent.connect(context.destination);
    // A wall-clock backstop, should the audio callback stall (a backgrounded tab).
    timer = deps.setTimer(limit, (options.maxSeconds ?? MIC_MAX_SECONDS) * 1000 + 250);
  } catch (error) {
    release();
    wipe();
    throw error;
  }

  const sampleRate = context.sampleRate;
  return {
    get active() {
      return active;
    },
    stop() {
      release();
      try {
        return encodeMono16kWav(chunks, sampleRate);
      } finally {
        wipe();
      }
    },
    cancel() {
      release();
      wipe();
    },
  };
}

/** `0:04`, `1:02`: the elapsed time of a recording. */
export function formatElapsed(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  return `${Math.floor(total / 60)}:${String(total % 60).padStart(2, "0")}`;
}

/** The calm line for a recording or transcription that failed. */
export function micRecorderErrorText(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === "audio_unavailable") {
      return "Voice transcription is off on your computer. Turn on built-in local voice in Settings → Models & Voice.";
    }
    if (error.code === "too_many_requests") {
      return "Your computer is busy with other voice clips. Try again in a moment.";
    }
    if (error.code === "unreachable" || error.code.startsWith("relay_")) {
      return "Your computer could not be reached. Check the connection and try again.";
    }
    return error.message || "The recording could not be transcribed.";
  }
  const name = error instanceof Error || error instanceof DOMException ? error.name : "";
  if (name === "NotAllowedError" || name === "SecurityError") {
    return "Microphone access was denied. Allow the microphone for this app or site and try again.";
  }
  if (name === "NotFoundError" || name === "OverconstrainedError") {
    return "No microphone was found.";
  }
  if (name === "NotReadableError" || name === "AbortError") {
    return "The microphone is busy or unavailable. Close other apps using it and try again.";
  }
  return "The microphone could not be used.";
}

/** The calm line for a reply that could not be read aloud. */
export function speakErrorText(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === "tts_unavailable") {
      return "Read aloud is off on your computer. Turn on built-in local voice in Settings → Models & Voice.";
    }
    if (error.code === "too_many_requests") {
      return "Your computer is busy reading other replies. Try again in a moment.";
    }
    if (error.code === "unreachable" || error.code.startsWith("relay_")) {
      return "Your computer could not be reached. Check the connection and try again.";
    }
  }
  return "This reply could not be read aloud.";
}

/** Inserts a transcript into the draft: appended after a space, or the whole draft if empty. */
export function appendTranscript(draft: string, transcript: string): string {
  const text = transcript.trim();
  if (!text) return draft;
  const head = draft.trimEnd();
  return head ? `${head} ${text}` : text;
}

// ---------------------------------------------------------------------------------------------
// Read aloud (spoken replies)
// ---------------------------------------------------------------------------------------------

/** The parts of an `HTMLAudioElement` the player uses. */
export interface AudioLike {
  onended: ((event: Event) => unknown) | null;
  onerror: ((event: Event | string) => unknown) | null;
  play(): Promise<void>;
  pause(): void;
  removeAttribute(name: string): void;
  load(): void;
}

export interface PlayerDeps {
  speak: (text: string, signal: AbortSignal) => Promise<Blob>;
  createUrl: (blob: Blob) => string;
  revokeUrl: (url: string) => void;
  createAudio: (url: string) => AudioLike;
}

export interface PlayerSnapshot {
  /** The reply being fetched or played, by its key. */
  key?: string;
  phase: "idle" | "loading" | "playing";
  /** A calm notice for the reply that failed, by its key. */
  notice?: { key: string; text: string };
}

export interface ReplyPlayer {
  /** Reads `text` aloud, stopping whatever was playing. Tapping the playing reply stops it. */
  toggle(key: string, text: string): Promise<void>;
  /** Stops and releases any clip. Idempotent. */
  stop(): void;
  dismiss(): void;
  subscribe(listener: () => void): () => void;
  getSnapshot(): PlayerSnapshot;
}

const IDLE: PlayerSnapshot = { phase: "idle" };

/** One clip at a time, for the whole view; its object URL is always revoked when it ends. */
export function createReplyPlayer(deps: PlayerDeps): ReplyPlayer {
  let snapshot: PlayerSnapshot = IDLE;
  const listeners = new Set<() => void>();
  let controller: AbortController | undefined;
  let audio: AudioLike | undefined;
  let url: string | undefined;

  const set = (next: PlayerSnapshot) => {
    snapshot = next;
    for (const listener of listeners) listener();
  };
  const release = () => {
    controller?.abort();
    controller = undefined;
    if (audio) {
      audio.onended = null;
      audio.onerror = null;
      audio.pause();
      audio.removeAttribute("src");
      audio.load();
      audio = undefined;
    }
    if (url) deps.revokeUrl(url);
    url = undefined;
  };

  const player: ReplyPlayer = {
    async toggle(key, text) {
      const same = snapshot.key === key && snapshot.phase !== "idle";
      release();
      if (same) {
        set(IDLE);
        return;
      }
      const mine = new AbortController();
      controller = mine;
      set({ key, phase: "loading" });
      try {
        const blob = await deps.speak(text, mine.signal);
        if (controller !== mine) return;
        url = deps.createUrl(blob);
        const clip = deps.createAudio(url);
        audio = clip;
        const finish = () => {
          if (audio !== clip) return;
          release();
          set(IDLE);
        };
        clip.onended = finish;
        clip.onerror = () => {
          if (audio !== clip) return;
          release();
          set({ phase: "idle", notice: { key, text: "This reply could not be played." } });
        };
        set({ key, phase: "playing" });
        await clip.play();
      } catch (error) {
        // Superseded by another reply, or stopped: nothing to report.
        if (controller !== mine) return;
        release();
        set({ phase: "idle", notice: { key, text: speakErrorText(error) } });
      }
    },
    stop() {
      release();
      if (snapshot.phase !== "idle") set(IDLE);
    },
    dismiss() {
      if (snapshot.notice) set({ ...snapshot, notice: undefined });
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    getSnapshot: () => snapshot,
  };
  return player;
}
