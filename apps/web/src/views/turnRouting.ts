import type { RouteTarget, TurnStart } from "../api.ts";

/** What the composer of Chat and Quick Chat shows and sends for the next turn. */
export interface ComposerRoute {
  /** The `target` the next turn is sent with. */
  target: RouteTarget;
  /** Whether the model picker is disabled. */
  pickerDisabled: boolean;
  /** Whether the privacy pill says the current turn is pinned to this machine. */
  pillLocked: boolean;
}

/**
 * Issue #38: the daemon routes every turn on its own (local when the turn touches local-only data,
 * cloud otherwise), and keeps local-only turns out of every later cloud prompt. So a chat never
 * clamps itself to the local model after a local-only turn: the next turn is sent with the user's
 * own choice (normally `auto`), the picker stays usable, and only the turn that really ran pinned
 * to this machine shows the lock.
 */
export function composerRoute(target: RouteTarget, start?: TurnStart): ComposerRoute {
  return {
    target,
    pickerDisabled: false,
    pillLocked: Boolean(start?.pinned_local ?? start?.locked_local),
  };
}
