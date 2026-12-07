// Issue #50: Quick Chat starts a fresh thread after a long pause, so a morning's lights and music
// do not crowd an afternoon lookup (and a small local model is not handed a stale history). Pure
// logic, so `node --test` can check it without a DOM.

/** How long Quick Chat may sit idle before the next open or message starts a new chat. */
export const QUICK_CHAT_IDLE_ROTATE_MS = 30 * 60 * 1000;

/**
 * Whether the active Quick Chat thread should be set aside for a fresh one: its last activity (a
 * message sent or an answer finished) is at least {@link QUICK_CHAT_IDLE_ROTATE_MS} before `nowMs`.
 * Never without a known last activity, and never when the clock went backwards.
 */
export function shouldRotateIdleThread(lastActivityMs: number | undefined, nowMs: number): boolean {
  if (lastActivityMs === undefined || !Number.isFinite(lastActivityMs) || !Number.isFinite(nowMs)) {
    return false;
  }
  return nowMs - lastActivityMs >= QUICK_CHAT_IDLE_ROTATE_MS;
}
