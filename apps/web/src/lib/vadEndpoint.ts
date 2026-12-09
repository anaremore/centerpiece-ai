/**
 * Pure TypeScript real-time adaptive speech endpointer (Issue #108b, ADR-069).
 *
 * Mirrors `crates/core-audio/src/endpoint.rs` (`SpeechEndpointer`) so both the local streaming
 * WebSocket path and the E2EE/mobile HTTP fallback share identical silence-after-speech auto-stop
 * behavior and steady background-noise immunity. Zero browser globals, zero external dependencies.
 */

export const VAD_SAMPLE_RATE_HZ = 16_000;
export const VAD_DEFAULT_FRAME_SAMPLES = 320; // 20 ms at 16 kHz
export const VAD_DEFAULT_MIN_SPEECH_MS = 180;
export const VAD_DEFAULT_TRAILING_SILENCE_MS = 850;
export const VAD_DEFAULT_MAX_UTTERANCE_MS = 55_000;
export const VAD_DEFAULT_MAX_INITIAL_SILENCE_MS = 8_000;
export const VAD_DEFAULT_MIN_RMS = 0.015;
export const VAD_DEFAULT_SPEECH_MULTIPLIER = 2.5;

const NOISE_ENTER_MARGIN = 0.008;
const SPEAKING_EXIT_MULTIPLIER = 1.8;
const NOISE_EXIT_MARGIN = 0.004;
const INITIAL_NOISE_CEILING_RMS = 0.08;
const NOISE_ALPHA_DOWN = 0.15;
const NOISE_ALPHA_UP = 0.05;

export type VadEndpointReason = "silence" | "max_duration" | "client_stop";

export type VadEndpointState =
  | { readonly kind: "waiting_for_speech" }
  | { readonly kind: "speaking" }
  | { readonly kind: "endpointed"; readonly reason: VadEndpointReason }
  | { readonly kind: "no_speech_timeout" };

export interface VadEndpointerConfig {
  sampleRateHz?: number;
  minSpeechMs?: number;
  trailingSilenceMs?: number;
  maxUtteranceMs?: number;
  maxInitialSilenceMs?: number;
  minRmsThreshold?: number;
  speechMultiplier?: number;
}

const WAITING: VadEndpointState = { kind: "waiting_for_speech" };
const SPEAKING: VadEndpointState = { kind: "speaking" };
const NO_SPEECH: VadEndpointState = { kind: "no_speech_timeout" };

function durationMsToSamples(ms: number, sampleRateHz: number): number {
  return Math.max(1, Math.floor((ms * sampleRateHz) / 1000));
}

function computeRmsFloat32(frame: Float32Array): number | null {
  let sumSq = 0;
  for (let i = 0; i < frame.length; i += 1) {
    const sample = frame[i]!;
    if (!Number.isFinite(sample)) return null;
    const clamped = Math.max(-1, Math.min(1, sample));
    sumSq += clamped * clamped;
  }
  return Math.sqrt(sumSq / frame.length);
}

function computeRmsInt16(frame: Int16Array): number {
  let sumSq = 0;
  for (let i = 0; i < frame.length; i += 1) {
    const normalized = frame[i]! / 32_768;
    sumSq += normalized * normalized;
  }
  return Math.sqrt(sumSq / frame.length);
}

/**
 * Deterministic streaming voice activity endpointer with adaptive noise-floor RMS tracking.
 *
 * State machine:
 * `waiting_for_speech` -> `speaking` -> `endpointed { reason }` (or `no_speech_timeout`).
 */
export class VadEndpointer {
  readonly sampleRateHz: number;
  private readonly minSpeechSamples: number;
  private readonly trailingSilenceSamplesLimit: number;
  private readonly maxUtteranceSamples: number;
  private readonly maxInitialSilenceSamples: number;
  private readonly minRmsThreshold: number;
  private readonly speechMultiplier: number;

  private currentState: VadEndpointState = WAITING;
  private noiseFloor: number | null = null;
  private onsetSpeechSamples = 0;
  private trailingSilenceSamples = 0;
  private observedSamples = 0;

  constructor(config: VadEndpointerConfig = {}) {
    this.sampleRateHz = config.sampleRateHz ?? VAD_SAMPLE_RATE_HZ;
    const minSpeechMs = config.minSpeechMs ?? VAD_DEFAULT_MIN_SPEECH_MS;
    const trailingSilenceMs = config.trailingSilenceMs ?? VAD_DEFAULT_TRAILING_SILENCE_MS;
    const maxUtteranceMs = config.maxUtteranceMs ?? VAD_DEFAULT_MAX_UTTERANCE_MS;
    const maxInitialSilenceMs = config.maxInitialSilenceMs ?? VAD_DEFAULT_MAX_INITIAL_SILENCE_MS;
    this.minRmsThreshold = config.minRmsThreshold ?? VAD_DEFAULT_MIN_RMS;
    this.speechMultiplier = config.speechMultiplier ?? VAD_DEFAULT_SPEECH_MULTIPLIER;

    this.minSpeechSamples = durationMsToSamples(minSpeechMs, this.sampleRateHz);
    this.trailingSilenceSamplesLimit = durationMsToSamples(trailingSilenceMs, this.sampleRateHz);
    this.maxUtteranceSamples = durationMsToSamples(maxUtteranceMs, this.sampleRateHz);
    this.maxInitialSilenceSamples = durationMsToSamples(maxInitialSilenceMs, this.sampleRateHz);
  }

  get state(): VadEndpointState {
    return this.currentState;
  }

  get noiseFloorRms(): number {
    return this.noiseFloor ?? 0;
  }

  get totalSamples(): number {
    return this.observedSamples;
  }

  get speechDetected(): boolean {
    return this.currentState.kind === "speaking" || this.currentState.kind === "endpointed";
  }

  reset(): void {
    this.currentState = WAITING;
    this.noiseFloor = null;
    this.onsetSpeechSamples = 0;
    this.trailingSilenceSamples = 0;
    this.observedSamples = 0;
  }

  clientStop(): VadEndpointState {
    if (this.currentState.kind === "waiting_for_speech" || this.currentState.kind === "speaking") {
      this.currentState = { kind: "endpointed", reason: "client_stop" };
    }
    return this.currentState;
  }

  pushFloat32(frame: Float32Array): VadEndpointState {
    if (frame.length === 0 || this.isTerminal()) return this.currentState;
    return this.advance(computeRmsFloat32(frame), frame.length);
  }

  pushInt16(frame: Int16Array): VadEndpointState {
    if (frame.length === 0 || this.isTerminal()) return this.currentState;
    return this.advance(computeRmsInt16(frame), frame.length);
  }

  private isTerminal(): boolean {
    return this.currentState.kind === "endpointed" || this.currentState.kind === "no_speech_timeout";
  }

  private enterThreshold(floor: number): number {
    return Math.max(this.minRmsThreshold, floor * this.speechMultiplier + NOISE_ENTER_MARGIN);
  }

  private exitThreshold(floor: number): number {
    const ratio = Math.max(
      1.2,
      this.speechMultiplier * (SPEAKING_EXIT_MULTIPLIER / VAD_DEFAULT_SPEECH_MULTIPLIER),
    );
    return Math.max(this.minRmsThreshold * 0.7, floor * ratio + NOISE_EXIT_MARGIN);
  }

  private updateNoiseFloor(rms: number, allowUpward: boolean): void {
    let next: number;
    if (this.noiseFloor === null) {
      next = rms <= INITIAL_NOISE_CEILING_RMS ? rms : this.minRmsThreshold;
    } else if (rms < this.noiseFloor) {
      next = this.noiseFloor * (1 - NOISE_ALPHA_DOWN) + rms * NOISE_ALPHA_DOWN;
    } else if (allowUpward) {
      next = this.noiseFloor * (1 - NOISE_ALPHA_UP) + rms * NOISE_ALPHA_UP;
    } else {
      next = this.noiseFloor;
    }
    if (Number.isFinite(next)) {
      this.noiseFloor = Math.max(0, Math.min(1, next));
    }
  }

  private advance(rms: number | null, sampleCount: number): VadEndpointState {
    this.observedSamples += sampleCount;

    if (this.noiseFloor === null && rms !== null) {
      this.updateNoiseFloor(rms, true);
    }
    const floor = this.noiseFloor ?? this.minRmsThreshold;

    if (this.currentState.kind === "waiting_for_speech") {
      const isSpeech = rms !== null && rms >= this.enterThreshold(floor);
      if (isSpeech) {
        this.onsetSpeechSamples += sampleCount;
        if (this.onsetSpeechSamples >= this.minSpeechSamples) {
          this.currentState = SPEAKING;
          this.trailingSilenceSamples = 0;
          if (this.observedSamples >= this.maxUtteranceSamples) {
            this.currentState = { kind: "endpointed", reason: "max_duration" };
          }
        }
      } else {
        this.onsetSpeechSamples = 0;
        if (rms !== null) this.updateNoiseFloor(rms, true);
        if (
          this.observedSamples >= this.maxInitialSilenceSamples ||
          this.observedSamples >= this.maxUtteranceSamples
        ) {
          this.currentState = NO_SPEECH;
        }
      }
      return this.currentState;
    }

    if (this.currentState.kind === "speaking") {
      if (this.observedSamples >= this.maxUtteranceSamples) {
        this.currentState = { kind: "endpointed", reason: "max_duration" };
        return this.currentState;
      }
      const isSpeech = rms !== null && rms >= this.exitThreshold(floor);
      if (isSpeech) {
        this.trailingSilenceSamples = 0;
      } else {
        if (rms !== null) this.updateNoiseFloor(rms, false);
        this.trailingSilenceSamples += sampleCount;
        if (this.trailingSilenceSamples >= this.trailingSilenceSamplesLimit) {
          this.currentState = { kind: "endpointed", reason: "silence" };
        }
      }
    }

    return this.currentState;
  }
}
