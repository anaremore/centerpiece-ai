/**
 * Tap-to-speak (Issue #44): records the microphone into RAM and hands back a 16 kHz mono 16-bit
 * PCM WAV for `POST /audio/transcribe`. Nothing is written to disk or kept after `stop`/`cancel`:
 * the tracks are stopped, the audio context is closed and every sample buffer is zeroed.
 *
 * Free of React and of browser globals at import time (they are injected), so it can be tested
 * on its own. Imported only by the lazily loaded Chat view, never by the core entry chunk.
 */

import { ApiError } from "./apiCore.ts";
import {
  VAD_SAMPLE_RATE_HZ,
  type VadEndpointReason,
  VadEndpointer,
  type VadEndpointerConfig,
} from "./lib/vadEndpoint.ts";
import { downsample, encodeMono16kWav, MIC_TEST_RATE_HZ } from "./views/voiceModel.ts";

/** Maximum bytes per binary PCM16 frame sent to `GET /api/v1/audio/transcribe/stream` (32 KiB). */
export const STREAM_STT_MAX_FRAME_BYTES = 32 * 1024;
/** Maximum queued PCM16 frames held while the loopback WebSocket finishes opening. */
const MAX_PENDING_WS_FRAMES = 64;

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
  /**
   * Issue #108b: when true, runs adaptive [`VadEndpointer`] on 16 kHz frames so tap-to-talk
   * automatically stops after trailing silence (~850 ms after speech onset). Never enabled for
   * hold-Space PTT.
   */
  autoStop?: boolean;
  /** Optional overrides for [`VadEndpointer`] thresholds/timings. */
  vadConfig?: VadEndpointerConfig;
  /** Called once when sustained speech onset is detected. */
  onSpeechStart?: () => void;
  /** Called once when adaptive VAD auto-stops capture (`silence`, `max_duration`, or `no_speech`). */
  onAutoStop?: (reason: VadEndpointReason | "no_speech") => void;
  /**
   * Optional streaming callback invoked with each downsampled 16 kHz mono signed LE PCM16 frame
   * (`<= 32 KiB`). The buffer is zeroed immediately after the callback returns.
   */
  onPcm16Frame?: (pcm16Bytes: Uint8Array) => void;
}

/** Encodes normalized `Float32Array` (`[-1, 1]`) samples into signed little-endian PCM16 bytes. */
export function encodePcm16Le(samples: Float32Array): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(samples.length * 2);
  const view = new DataView(buffer);
  for (let i = 0; i < samples.length; i += 1) {
    const raw = samples[i]!;
    const s = Number.isFinite(raw) ? Math.max(-1, Math.min(1, raw)) : 0;
    view.setInt16(i * 2, s < 0 ? Math.round(s * 0x8000) : Math.round(s * 0x7fff), true);
  }
  return new Uint8Array(buffer);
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
  const maxSeconds = options.maxSeconds ?? MIC_MAX_SECONDS;
  const vad = options.autoStop
    ? new VadEndpointer({
        sampleRateHz: VAD_SAMPLE_RATE_HZ,
        maxUtteranceMs: maxSeconds * 1000,
        ...options.vadConfig,
      })
    : undefined;
  let speechNotified = false;
  let autoStopFired = false;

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
    const inputRate = context.sampleRate;
    const limitSamples = Math.floor(maxSeconds * inputRate);
    source = context.createMediaStreamSource(stream);
    // A ScriptProcessor needs no worklet module, which a strict CSP may refuse to load.
    const bufferSize = options.autoStop || options.onPcm16Frame ? 2048 : 4096;
    processor = context.createScriptProcessor(bufferSize, 1, 1);
    const gain = context.createGain();
    gain.gain.value = 0;
    silent = gain;
    const limit = () => {
      if (!active) return;
      release();
      options.onLimit?.();
    };
    const triggerAutoStop = (reason: VadEndpointReason | "no_speech") => {
      if (!active || autoStopFired) return;
      autoStopFired = true;
      release();
      options.onAutoStop?.(reason);
    };
    processor.onaudioprocess = (event) => {
      if (!active) return;
      const input = event.inputBuffer.getChannelData(0);
      const room = limitSamples - captured;
      const take = Math.min(room, input.length);
      if (take > 0) {
        const slice = input.subarray(0, take);
        chunks.push(Float32Array.from(slice));
        captured += take;

        if (vad || options.onPcm16Frame) {
          const frame16k = downsample(slice, inputRate, MIC_TEST_RATE_HZ);
          try {
            if (options.onPcm16Frame && frame16k.length > 0) {
              const pcmBytes = encodePcm16Le(frame16k);
              try {
                for (let offset = 0; offset < pcmBytes.byteLength; offset += STREAM_STT_MAX_FRAME_BYTES) {
                  const end = Math.min(pcmBytes.byteLength, offset + STREAM_STT_MAX_FRAME_BYTES);
                  options.onPcm16Frame(pcmBytes.subarray(offset, end));
                }
              } finally {
                pcmBytes.fill(0);
              }
            }
            if (vad && frame16k.length > 0) {
              const next = vad.pushFloat32(frame16k);
              if (!speechNotified && (next.kind === "speaking" || next.kind === "endpointed")) {
                speechNotified = true;
                options.onSpeechStart?.();
              }
              if (next.kind === "endpointed") {
                triggerAutoStop(next.reason);
                return;
              }
              if (next.kind === "no_speech_timeout") {
                triggerAutoStop("no_speech");
                return;
              }
            }
          } finally {
            frame16k.fill(0);
          }
        }
      }
      if (captured >= limitSamples) limit();
    };
    source.connect(processor);
    processor.connect(silent);
    silent.connect(context.destination);
    // A wall-clock backstop, should the audio callback stall (a backgrounded tab).
    timer = deps.setTimer(limit, maxSeconds * 1000 + 250);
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

// ---------------------------------------------------------------------------------------------
// Local streaming VAD-endpointed STT WebSocket client (Issue #108b, ADR-069)
// ---------------------------------------------------------------------------------------------

/** Minimal `WebSocket` surface used by [`createStreamingSttClient`], injectable for tests. */
export interface StreamSocketLike {
  readonly readyState: number;
  binaryType: string;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onerror: ((event: unknown) => void) | null;
  onclose: ((event: unknown) => void) | null;
  send(data: string | Uint8Array): void;
  close(): void;
}

const WS_CONNECTING = 0;
const WS_OPEN = 1;

/** Builds the same-origin `/api/v1/audio/transcribe/stream` WebSocket URL, or `null` if unavailable. */
export function localStreamSttUrl(loc?: Pick<Location, "protocol" | "host">): string | null {
  const target = loc ?? (typeof location === "undefined" ? undefined : location);
  if (!target) return null;
  if (target.protocol !== "http:" && target.protocol !== "https:") return null;
  const wsProto = target.protocol === "https:" ? "wss:" : "ws:";
  return `${wsProto}//${target.host}/api/v1/audio/transcribe/stream`;
}

export interface StreamingSttOptions {
  url: string;
  autoStop: boolean;
  createSocket?: (url: string) => StreamSocketLike;
  onSpeechStart?: () => void;
  onServerEndpoint?: (reason: VadEndpointReason | "no_speech") => void;
  onTranscript: (text: string) => void;
  onError: (error: ApiError) => void;
  /** Called if the socket fails/closes before producing a transcript so caller may fall back to HTTP. */
  onFallbackNeeded?: () => void;
}

export interface StreamingSttClient {
  /** Sends a PCM16 little-endian frame (`<= 32 KiB`). Copies while connecting and zeroes after send. */
  pushPcm16(frame: Uint8Array): void;
  /** Sends `{"op": "stop"}` if the socket is live. Returns `true` when streaming will finish the turn. */
  stop(): boolean;
  /** Sends `{"op": "cancel"}`, closes the socket, and zeroes all queued PCM frames. */
  cancel(): void;
  /** Whether the streaming socket is still usable (`connecting` or `open` and not failed). */
  readonly usable: boolean;
}

type ServerStreamEvent =
  | { event: "speech_start" }
  | { event: "endpoint"; reason: VadEndpointReason | "no_speech" }
  | { event: "transcript"; text: string }
  | { event: "error"; code?: string; message?: string };

/**
 * Streams 16 kHz mono PCM16 frames over `/api/v1/audio/transcribe/stream` on loopback.
 * Every queued binary buffer is zeroed on send, cancel, error, or close.
 */
export function createStreamingSttClient(options: StreamingSttOptions): StreamingSttClient {
  const pending: Uint8Array[] = [];
  let opened = false;
  let settled = false;
  let stopped = false;
  let usable = true;
  let socket: StreamSocketLike | undefined;

  const wipePending = () => {
    for (const buf of pending) buf.fill(0);
    pending.length = 0;
  };

  const detach = () => {
    if (!socket) return;
    socket.onopen = null;
    socket.onmessage = null;
    socket.onerror = null;
    socket.onclose = null;
  };

  const safeClose = () => {
    try {
      socket?.close();
    } catch {
      // Already closed.
    }
  };

  const failToFallback = () => {
    if (settled) return;
    usable = false;
    wipePending();
    detach();
    safeClose();
    if (stopped) {
      settled = true;
      options.onFallbackNeeded?.();
    }
  };

  try {
    const factory = options.createSocket ?? ((url: string) => new WebSocket(url) as unknown as StreamSocketLike);
    socket = factory(options.url);
    socket.binaryType = "arraybuffer";
  } catch {
    usable = false;
    return {
      pushPcm16() {},
      stop: () => false,
      cancel() {},
      get usable() {
        return false;
      },
    };
  }

  socket.onopen = () => {
    if (settled || !usable || !socket) {
      safeClose();
      return;
    }
    opened = true;
    try {
      socket.send(JSON.stringify({ op: "config", auto_stop: options.autoStop }));
      for (const frame of pending) {
        socket.send(frame);
        frame.fill(0);
      }
      pending.length = 0;
      if (stopped) {
        socket.send(JSON.stringify({ op: "stop" }));
      }
    } catch {
      failToFallback();
    }
  };

  socket.onmessage = (event) => {
    if (settled || typeof event.data !== "string") return;
    let parsed: ServerStreamEvent;
    try {
      parsed = JSON.parse(event.data) as ServerStreamEvent;
    } catch {
      return;
    }
    if (parsed.event === "speech_start") {
      options.onSpeechStart?.();
    } else if (parsed.event === "endpoint") {
      stopped = true;
      options.onServerEndpoint?.(parsed.reason);
    } else if (parsed.event === "transcript") {
      settled = true;
      usable = false;
      wipePending();
      detach();
      safeClose();
      options.onTranscript(typeof parsed.text === "string" ? parsed.text : "");
    } else if (parsed.event === "error") {
      const code = parsed.code ?? "stream_error";
      const message = parsed.message ?? "The recording could not be transcribed.";
      // Hard daemon errors (unconfigured ASR, busy, oversize) surface directly; transport glitches fall back.
      if (
        code === "audio_unavailable" ||
        code === "too_many_requests" ||
        code === "audio_too_long" ||
        code === "asr_failed"
      ) {
        settled = true;
        usable = false;
        wipePending();
        detach();
        safeClose();
        options.onError(new ApiError(code, message));
      } else {
        failToFallback();
      }
    }
  };

  socket.onerror = () => {
    failToFallback();
  };

  socket.onclose = () => {
    if (!settled) failToFallback();
  };

  return {
    get usable() {
      return usable && !settled;
    },
    pushPcm16(frame: Uint8Array) {
      if (!usable || settled || stopped || !socket || frame.byteLength === 0) return;
      if (opened && socket.readyState === WS_OPEN) {
        try {
          socket.send(frame);
        } catch {
          failToFallback();
        }
        return;
      }
      if (socket.readyState === WS_CONNECTING) {
        if (pending.length >= MAX_PENDING_WS_FRAMES) {
          failToFallback();
          return;
        }
        pending.push(Uint8Array.from(frame));
      }
    },
    stop() {
      if (settled || !usable || !socket) return false;
      if (opened && socket.readyState === WS_OPEN) {
        try {
          socket.send(JSON.stringify({ op: "stop" }));
          stopped = true;
          return true;
        } catch {
          failToFallback();
          return false;
        }
      }
      // Still connecting: onopen will flush pending frames and send `stop`.
      if (socket.readyState === WS_CONNECTING) {
        stopped = true;
        return true;
      }
      return false;
    },
    cancel() {
      if (settled) return;
      settled = true;
      usable = false;
      wipePending();
      if (socket && opened && socket.readyState === WS_OPEN) {
        try {
          socket.send(JSON.stringify({ op: "cancel" }));
        } catch {
          // Best-effort cancel.
        }
      }
      detach();
      safeClose();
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
