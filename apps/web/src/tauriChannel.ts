/**
 * Tauri v2 IPC Channel client (`tauri::ipc::Channel<T>`).
 *
 * Tauri 2 delivers channel items wrapped as `{ message: T, index: number }` (starting at 0),
 * where large payloads (>= 8 KiB) are fetched asynchronously and may arrive out of order, and
 * closes the channel with `{ end: true, index: number }`.
 */

export type TauriChannelFrame<T> =
  | { message: T; index: number; end?: false }
  | { end: true; index: number };

export interface TauriChannelInternals {
  invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;
  transformCallback<T = unknown>(callback?: (response: T) => void, once?: boolean): number;
  unregisterCallback?(id: number): void;
}

export type TauriStreamPacket<E> =
  | { kind: "event"; event: E }
  | { kind: "end" }
  | { kind: "error"; code: string; message: string };

/**
 * Buffers Tauri v2 `{ message, index }` frames in strict index order and invokes `onEnd`
 * only after `{ end: true, index }` has arrived AND all preceding indices `0..index` have
 * been delivered.
 */
export function createChannelOrderer<T>(
  onMessage: (message: T) => void,
  onEnd: () => void,
): (frame: TauriChannelFrame<T>) => void {
  let nextIndex = 0;
  let endIndex: number | null = null;
  let ended = false;
  const pending = new Map<number, T>();

  const flush = () => {
    while (pending.has(nextIndex)) {
      const msg = pending.get(nextIndex)!;
      pending.delete(nextIndex);
      nextIndex += 1;
      onMessage(msg);
    }
    if (!ended && endIndex !== null && nextIndex >= endIndex) {
      ended = true;
      onEnd();
    }
  };

  return (frame) => {
    if (ended) return;
    if (typeof frame !== "object" || frame === null || typeof frame.index !== "number") {
      return;
    }
    if ("end" in frame && frame.end === true) {
      endIndex = frame.index;
      flush();
      return;
    }
    if ("message" in frame) {
      pending.set(frame.index, frame.message);
      flush();
    }
  };
}

/**
 * Streams chat SSE events from the Rust `api_chat_stream` command over a Tauri v2 IPC Channel.
 */
export async function* streamTauriChat<Req, E>(
  internals: TauriChannelInternals,
  request: Req,
  signal: AbortSignal,
  makeError: (code: string, message: string) => Error,
): AsyncGenerator<E> {
  const queue: TauriStreamPacket<E>[] = [];
  let wake: (() => void) | null = null;
  const push = (packet: TauriStreamPacket<E>) => {
    queue.push(packet);
    if (wake) {
      const resolve = wake;
      wake = null;
      resolve();
    }
  };

  const handleFrame = createChannelOrderer<TauriStreamPacket<E>>(
    (packet) => push(packet),
    () => push({ kind: "end" }),
  );
  const callbackId = internals.transformCallback<TauriChannelFrame<TauriStreamPacket<E>>>(
    handleFrame,
    false,
  );
  const requestId =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(16).slice(2)}`;

  const onAbort = () => {
    void internals.invoke("api_chat_cancel", { requestId }).catch(() => {});
    push({ kind: "end" });
  };
  if (signal.aborted) {
    onAbort();
  } else {
    signal.addEventListener("abort", onAbort, { once: true });
  }

  const invokePromise = internals
    .invoke("api_chat_stream", {
      requestId,
      request,
      onEvent: `__CHANNEL__:${callbackId}`,
    })
    .catch((cause) => {
      const message =
        typeof cause === "string"
          ? cause
          : cause instanceof Error
            ? cause.message
            : "The connection to the daemon was lost.";
      push({ kind: "error", code: "unreachable", message });
    });

  try {
    while (true) {
      if (queue.length === 0) {
        await new Promise<void>((resolve) => {
          wake = resolve;
        });
      }
      const packet = queue.shift();
      if (!packet) continue;
      if (packet.kind === "end") break;
      if (packet.kind === "error") {
        throw makeError(packet.code, packet.message);
      }
      yield packet.event;
    }
  } finally {
    signal.removeEventListener("abort", onAbort);
    await invokePromise;
    internals.unregisterCallback?.(callbackId);
  }
}

/** A Tauri v2 IPC Channel opened from the WebView side. */
export interface TauriChannelHandle {
  /** The argument value to pass for a `tauri::ipc::Channel<T>` command parameter. */
  readonly arg: string;
  /** Stops delivery and unregisters the callback. Idempotent. */
  close(): void;
}

/**
 * Opens a channel whose ordered messages go to `onMessage` until the Rust side ends it or
 * `close()` is called. Nothing is delivered after `close()`.
 */
export function openTauriChannel<T>(
  internals: TauriChannelInternals,
  onMessage: (message: T) => void,
): TauriChannelHandle {
  let closed = false;
  let callbackId = -1;
  const close = () => {
    if (closed) return;
    closed = true;
    if (callbackId >= 0) internals.unregisterCallback?.(callbackId);
  };
  const handleFrame = createChannelOrderer<T>((message) => {
    if (!closed) onMessage(message);
  }, close);
  callbackId = internals.transformCallback<TauriChannelFrame<T>>(handleFrame, false);
  return { arg: `__CHANNEL__:${callbackId}`, close };
}
