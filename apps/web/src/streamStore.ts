/**
 * Holds the text of the answer that is streaming in, outside React state.
 *
 * SSE tokens arrive up to ~140 times a second. Appending them here costs nothing; subscribers
 * (one leaf component via `useSyncExternalStore`) hear about it at most once per animation frame,
 * so the rest of the chat view never re-renders while an answer streams.
 */

/** What subscribers see. The same object until the next commit, as `useSyncExternalStore` needs. */
export interface StreamSnapshot {
  answer: string;
  /** Only the tail is kept: it is shown as progress, never stored. */
  reasoning: string;
  /** Bumped on every commit. */
  version: number;
}

/** Schedules one callback for the next frame. Injectable so tests need no browser. */
export interface FrameScheduler {
  request(callback: () => void): number;
  cancel(handle: number): void;
}

export interface StreamStore {
  /** Empties the store and drops a pending frame. Subscribers hear about it at once. */
  reset(): void;
  appendAnswer(chunk: string): void;
  appendReasoning(chunk: string): void;
  /** Commits whatever is pending now and drops the pending frame. */
  flush(): void;
  subscribe(listener: () => void): () => void;
  getSnapshot(): StreamSnapshot;
}

/** Only the last this many characters of reasoning are kept. */
export const REASONING_TAIL_CHARS = 4000;

const browserFrames: FrameScheduler = {
  request: (callback) =>
    typeof requestAnimationFrame === "function"
      ? requestAnimationFrame(() => callback())
      : (setTimeout(callback, 16) as unknown as number),
  cancel: (handle) =>
    typeof cancelAnimationFrame === "function" ? cancelAnimationFrame(handle) : clearTimeout(handle),
};

const EMPTY: StreamSnapshot = Object.freeze({ answer: "", reasoning: "", version: 0 });

export function createStreamStore(frames: FrameScheduler = browserFrames): StreamStore {
  const listeners = new Set<() => void>();
  let snapshot: StreamSnapshot = EMPTY;
  // What subscribers will see on the next commit.
  let answer = "";
  let reasoning = "";
  let frame: number | undefined;

  function cancelFrame() {
    if (frame !== undefined) {
      frames.cancel(frame);
      frame = undefined;
    }
  }

  function notify() {
    for (const listener of [...listeners]) listener();
  }

  function commit() {
    cancelFrame();
    if (answer === snapshot.answer && reasoning === snapshot.reasoning) return;
    snapshot = { answer, reasoning, version: snapshot.version + 1 };
    notify();
  }

  function schedule() {
    if (frame !== undefined) return;
    frame = frames.request(() => {
      frame = undefined;
      commit();
    });
  }

  return {
    reset() {
      cancelFrame();
      answer = "";
      reasoning = "";
      if (snapshot.answer === "" && snapshot.reasoning === "") return;
      snapshot = { answer, reasoning, version: snapshot.version + 1 };
      notify();
    },
    appendAnswer(chunk) {
      if (!chunk) return;
      answer += chunk;
      schedule();
    },
    appendReasoning(chunk) {
      if (!chunk) return;
      reasoning = (reasoning + chunk).slice(-REASONING_TAIL_CHARS);
      schedule();
    },
    flush: commit,
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    getSnapshot: () => snapshot,
  };
}
