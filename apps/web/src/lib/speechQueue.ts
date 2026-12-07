/**
 * Issue #56 (`ADR-034`): sentence-pipelined spoken replies in the browser.
 *
 * Each sentence a {@link SentenceStream} completes is pushed here, synthesized by the daemon
 * (`POST /api/v1/audio/tts`, Kokoro, via `api.speakReply`) and played in strict order through an
 * `<audio>` element from an object URL. At most one sentence is fetched ahead of the one playing,
 * so there is never more than one TTS request in flight: playback stays gapless without flooding
 * the daemon's TTS semaphore. Every object URL is revoked when its clip ends, fails, or is
 * cancelled. `cancel()` aborts the request in flight, stops the clip and drops the queue.
 *
 * Imported only by the lazy Quick Chat chunk.
 */
import type { AudioLike } from "../micRecorder.ts";

/** Most sentences waiting for synthesis; more are dropped (a runaway reply is not read out). */
export const MAX_QUEUED_SENTENCES = 64;

export interface SpeechQueueDeps {
  /** `api.speakReply`: the sentence as an `audio/wav` Blob. */
  speak: (text: string, signal: AbortSignal) => Promise<Blob>;
  createUrl: (blob: Blob) => string;
  revokeUrl: (url: string) => void;
  createAudio: (url: string) => AudioLike;
  /** The first failure since the last `cancel()` (synthesis or playback). */
  onError?: (error: unknown) => void;
}

export interface SpeechQueue {
  /** Queues one sentence. Ignored after a failure, until `cancel()`. */
  push(sentence: string): void;
  /** Aborts the request in flight, stops the clip, revokes every URL and drops the queue. */
  cancel(): void;
  /** Nothing queued, fetching, buffered or playing. */
  isIdle(): boolean;
}

export function createSpeechQueue(deps: SpeechQueueDeps): SpeechQueue {
  const waiting: string[] = [];
  /** Object URLs synthesized and not yet playing: at most one. */
  const ready: string[] = [];
  let fetching: AbortController | undefined;
  let playing: { audio: AudioLike; url: string } | undefined;
  /** Bumped by `cancel()`: late results of earlier work are dropped. */
  let generation = 0;
  let failed = false;

  const fail = (error: unknown) => {
    if (failed) return;
    failed = true;
    generation += 1;
    fetching?.abort();
    fetching = undefined;
    waiting.length = 0;
    for (const url of ready.splice(0)) deps.revokeUrl(url);
    deps.onError?.(error);
  };

  const stopClip = () => {
    if (!playing) return;
    const { audio, url } = playing;
    playing = undefined;
    audio.onended = null;
    audio.onerror = null;
    audio.pause();
    audio.removeAttribute("src");
    audio.load();
    deps.revokeUrl(url);
  };

  const play = (url: string) => {
    const audio = deps.createAudio(url);
    playing = { audio, url };
    const next = () => {
      if (playing?.audio !== audio) return;
      stopClip();
      pump();
    };
    audio.onended = next;
    audio.onerror = () => {
      if (playing?.audio !== audio) return;
      fail(new Error("A spoken sentence could not be played."));
      stopClip();
    };
    audio.play().catch((error: unknown) => {
      if (playing?.audio !== audio) return;
      fail(error);
      stopClip();
    });
  };

  const fetchNext = () => {
    const text = waiting.shift();
    if (text === undefined) return;
    const mine = generation;
    const controller = new AbortController();
    fetching = controller;
    deps.speak(text, controller.signal).then(
      (blob) => {
        if (mine !== generation || fetching !== controller) return;
        fetching = undefined;
        ready.push(deps.createUrl(blob));
        pump();
      },
      (error: unknown) => {
        if (mine !== generation || fetching !== controller) return;
        fetching = undefined;
        fail(error);
        pump();
      },
    );
  };

  function pump() {
    if (!playing) {
      const url = ready.shift();
      if (url !== undefined) play(url);
    }
    // One sentence ahead of the one playing: fetched or being fetched.
    if (!fetching && ready.length === 0 && waiting.length > 0) fetchNext();
  }

  return {
    push(sentence) {
      const text = sentence.trim();
      if (!text || failed || waiting.length >= MAX_QUEUED_SENTENCES) return;
      waiting.push(text);
      pump();
    },
    cancel() {
      generation += 1;
      fetching?.abort();
      fetching = undefined;
      waiting.length = 0;
      for (const url of ready.splice(0)) deps.revokeUrl(url);
      stopClip();
      failed = false;
    },
    isIdle: () => !playing && !fetching && ready.length === 0 && waiting.length === 0,
  };
}
