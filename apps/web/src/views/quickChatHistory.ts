// Issue #60: the collapsed-by-default chat history drawer in Quick Chat. Pure logic, so
// `node --test` can check it without a DOM (and without importing the view).

/**
 * From this container width the drawer docks beside the conversation; below it, it slides over
 * the conversation with a backdrop, so the composer is never squeezed at the 420px minimum.
 * Must match the `@[640px]:` classes on the drawer in `QuickChat.tsx`.
 */
export const HISTORY_DOCKED_MIN_PX = 640;

/** What Escape does in Quick Chat: an open history drawer closes before the window hides. */
export function quickChatEscape(historyOpen: boolean): "close-history" | "hide" {
  return historyOpen ? "close-history" : "hide";
}

const MINUTE = 60 * 1000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/**
 * A short age for a history row: `now`, `5m`, `3h`, `2d`, then a short date. An unreadable date
 * is blank, and a date in the future (a skewed clock) is `now`.
 */
export function relativeAge(updatedAt: string, nowMs: number): string {
  const time = Date.parse(updatedAt);
  if (Number.isNaN(time) || !Number.isFinite(nowMs)) return "";
  const age = nowMs - time;
  if (age < MINUTE) return "now";
  if (age < HOUR) return `${Math.floor(age / MINUTE)}m`;
  if (age < DAY) return `${Math.floor(age / HOUR)}h`;
  if (age < 7 * DAY) return `${Math.floor(age / DAY)}d`;
  return new Date(time).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

/** The steps of opening a thread from the drawer, injected so the order can be tested. */
export interface OpenFromHistory<T extends { id: string }> {
  /** The thread on screen, if any. */
  currentId: string | undefined;
  /** Stops speech and any streaming turn; the signal is aborted by the next `leave`. */
  leave: () => AbortSignal;
  /** Shows the picked thread (empty until its messages load). */
  show: (thread: T) => void;
  /** Loads the thread's stored messages, unless `signal` is aborted first. */
  refresh: (id: string, signal: AbortSignal) => Promise<unknown>;
  /** Marks the thread active now, so the idle rotation (Issue #50) does not set it aside. */
  touch: () => void;
  /** Closes the drawer where it covers the conversation. */
  dismiss: () => void;
  /** Puts the caret back in the composer. */
  focus: () => void;
}

/**
 * Opens `thread` from the history drawer. Picking the thread already on screen only dismisses
 * the drawer: it never cuts off the answer streaming into it.
 */
export async function openFromHistory<T extends { id: string }>(
  thread: T,
  steps: OpenFromHistory<T>,
): Promise<void> {
  if (thread.id === steps.currentId) {
    steps.dismiss();
    steps.focus();
    return;
  }
  const signal = steps.leave();
  steps.show(thread);
  steps.touch();
  steps.dismiss();
  steps.focus();
  await steps.refresh(thread.id, signal);
}
