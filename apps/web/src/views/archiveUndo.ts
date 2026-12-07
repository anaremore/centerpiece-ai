/**
 * Issue #70: after a chat is archived, `Chat archived. [Undo]` is offered for a few seconds. Pure
 * and timer-injectable, so the expiry, replacement and cleanup are tested without a browser.
 */

/** How long `[Undo]` is offered. */
export const ARCHIVE_UNDO_MS = 6_000;

export interface UndoTimers {
  set(callback: () => void, ms: number): unknown;
  clear(handle: unknown): void;
}

const browserTimers: UndoTimers = {
  set: (callback, ms) => setTimeout(callback, ms),
  clear: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
};

/** One undo offer at a time: a newer one replaces the older (whose chat stays archived). */
export interface UndoSlot<T> {
  /** Offers `item` for [`ARCHIVE_UNDO_MS`], replacing any earlier offer and its timer. */
  offer(item: T): void;
  /** `[Undo]`: the item on offer, now taken, or `undefined` once it expired. */
  take(): T | undefined;
  /** Dismissed or unmounted: the offer and its timer are dropped. */
  clear(): void;
  current(): T | undefined;
}

/** `onChange` hears the item on offer, or `undefined` when there is none any more. */
export function createUndoSlot<T>(
  onChange: (item: T | undefined) => void,
  timers: UndoTimers = browserTimers,
  ms = ARCHIVE_UNDO_MS,
): UndoSlot<T> {
  let item: T | undefined;
  let timer: unknown;

  function stopTimer() {
    if (timer !== undefined) timers.clear(timer);
    timer = undefined;
  }

  function set(next: T | undefined) {
    item = next;
    onChange(next);
  }

  return {
    offer(next) {
      stopTimer();
      set(next);
      timer = timers.set(() => {
        timer = undefined;
        set(undefined);
      }, ms);
    },
    take() {
      const taken = item;
      stopTimer();
      if (taken !== undefined) set(undefined);
      return taken;
    },
    clear() {
      stopTimer();
      if (item !== undefined) set(undefined);
    },
    current: () => item,
  };
}
