/**
 * Holds the text of the answer that is streaming in, outside React state.
 *
 * SSE tokens arrive up to ~140 times a second. Appending them here costs nothing; subscribers
 * (one leaf component via `useSyncExternalStore`) hear about it at most once per animation frame,
 * so the rest of the chat view never re-renders while an answer streams.
 */

/**
 * What a turn is doing (`event: status`). Metadata only: a cold local model loading before the
 * first chunk (Issue #28), or one of the model's tool calls running (Issue #70). The daemon builds
 * `label` from the tool's names alone, never from its arguments.
 */
export type TurnStatus =
  | { phase: "loading_model"; model?: string }
  | { phase: "running_tool"; label?: string };

/** What subscribers see. The same object until the next commit, as `useSyncExternalStore` needs. */
export interface StreamSnapshot {
  answer: string;
  /** Only the tail is kept: it is shown as progress, never stored. */
  reasoning: string;
  /** Until the next answer or reasoning chunk, e.g. a cold local model loading or a tool running. */
  status: TurnStatus | null;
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
  /** Shows what the turn is doing now, at once. The next answer or reasoning chunk clears it. */
  setStatus(status: TurnStatus | null): void;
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

const EMPTY: StreamSnapshot = Object.freeze({ answer: "", reasoning: "", status: null, version: 0 });

/** Longest status label shown; a longer one is cut. */
const MAX_STATUS_LABEL_CHARS = 80;

/** The words shown for a status, e.g. `Loading qwen3.5:9b…` or `Adjusting lights…`. */
export function statusLabel(status: TurnStatus): string {
  if (status.phase === "running_tool") {
    return status.label?.trim().slice(0, MAX_STATUS_LABEL_CHARS) || "Running a tool…";
  }
  return `Loading ${status.model?.trim() || "local model"}…`;
}

export function createStreamStore(frames: FrameScheduler = browserFrames): StreamStore {
  const listeners = new Set<() => void>();
  let snapshot: StreamSnapshot = EMPTY;
  // What subscribers will see on the next commit.
  let answer = "";
  let reasoning = "";
  let status: TurnStatus | null = null;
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
    if (answer === snapshot.answer && reasoning === snapshot.reasoning && status === snapshot.status)
      return;
    snapshot = { answer, reasoning, status, version: snapshot.version + 1 };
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
      status = null;
      if (snapshot.answer === "" && snapshot.reasoning === "" && snapshot.status === null) return;
      snapshot = { answer, reasoning, status, version: snapshot.version + 1 };
      notify();
    },
    appendAnswer(chunk) {
      if (!chunk) return;
      answer += chunk;
      status = null;
      schedule();
    },
    appendReasoning(chunk) {
      if (!chunk) return;
      reasoning = (reasoning + chunk).slice(-REASONING_TAIL_CHARS);
      status = null;
      schedule();
    },
    setStatus(next) {
      // A cold model loads only before the answer starts; a tool (Issue #70) runs between the
      // model's rounds, after its first words.
      if (next?.phase === "loading_model" && (answer || reasoning)) return;
      status = next;
      commit();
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
