/**
 * Issue #93: the phone chat list's progressive left-swipe, as a pure state machine. No DOM, no
 * React: `ChatListRow` feeds it pointer samples and writes the offset it returns straight to the
 * row's `transform`, so a drag never re-renders.
 *
 * - A short swipe opens the row on two round actions: Archive (Unarchive under `Archived`) and
 *   Delete… (a tap only, which asks again in its own sheet).
 * - A deep swipe (52% of the row, or a fast flick past 88px) folds Delete… away and grows Archive
 *   into a pill; letting go archives, with the usual Undo toast. Delete never fires from a swipe.
 * - Vertical scrolling wins ties (`touch-action: pan-y`), and a touch that starts in either
 *   screen-edge back-gesture zone (Android 14–16 predictive back on both bezels) is left alone.
 */

/** Width of each screen-edge back-gesture zone, before the safe-area inset. */
export const EDGE_GUARD_PX = 28;
/** Travel before a touch is read as a scroll or a swipe. */
export const LOCK_SLOP_PX = 10;
/** A swipe must be this much more horizontal than vertical. */
export const SWIPE_RATIO = 1.6;
/** How far an opened row rests: the two round actions. */
export const SNAP_PX = 136;
/** A drag this far across the row commits. */
export const DEEP_FRACTION = 0.52;
/** A leftward flick this fast (px/ms) commits too, once it has travelled `FLICK_MIN_PX`. */
export const FLICK_VELOCITY = 0.65;
export const FLICK_MIN_PX = 88;
/** Samples further apart than this are a pause: velocity starts afresh. */
export const VELOCITY_WINDOW_MS = 80;

export interface PointerStart {
  clientX: number;
  clientY: number;
  pointerType: string;
}

export interface Viewport {
  innerWidth: number;
  safeLeft: number;
  safeRight: number;
}

/**
 * Whether a pointerdown may start a swipe: a touch or pen, and not inside either bezel's
 * back-gesture zone. A mouse never swipes (it has the `⋯` menu and hover actions).
 */
export function acceptsPointer(start: PointerStart, viewport: Viewport): boolean {
  if (start.pointerType === "mouse") return false;
  if (start.clientX < EDGE_GUARD_PX + viewport.safeLeft) return false;
  if (start.clientX > viewport.innerWidth - (EDGE_GUARD_PX + viewport.safeRight)) return false;
  return true;
}

/** `pending` until the touch has moved `LOCK_SLOP_PX`; then it belongs to the list or the row. */
export type SwipePhase = "pending" | "scroll" | "swipe";

export interface SwipeState {
  phase: SwipePhase;
  startX: number;
  startY: number;
  /** Where the row rested when the touch began: 0, or `-SNAP_PX` when it was open. */
  base: number;
  /** The row's width, for the deep threshold. */
  width: number;
  /** The row's offset now, from `-width` to 0. */
  offset: number;
  /** Past the deep threshold by distance (the pill shows). */
  deep: boolean;
  lastX: number;
  lastT: number;
  /** Smoothed horizontal velocity, px/ms (negative is leftward). */
  vx: number;
}

export function startSwipe(x: number, y: number, t: number, width: number, open: boolean): SwipeState {
  const base = open ? -SNAP_PX : 0;
  return { phase: "pending", startX: x, startY: y, base, width, offset: base, deep: false, lastX: x, lastT: t, vx: 0 };
}

function deepBy(offset: number, width: number): boolean {
  return width > 0 && -offset >= DEEP_FRACTION * width;
}

/** The next state after a pointermove. A `scroll` state never changes again. */
export function moveSwipe(state: SwipeState, x: number, y: number, t: number): SwipeState {
  if (state.phase === "scroll") return state;
  const dx = x - state.startX;
  const dy = y - state.startY;
  let phase = state.phase;
  if (phase === "pending") {
    const horizontal = Math.abs(dx) >= LOCK_SLOP_PX && Math.abs(dx) > Math.abs(dy) * SWIPE_RATIO;
    // Only leftward from rest: a closed row has nothing to its left. An open one may close.
    const useful = dx < 0 || state.base < 0;
    if (horizontal && useful) phase = "swipe";
    else if (Math.abs(dy) > LOCK_SLOP_PX || (horizontal && !useful)) return { ...state, phase: "scroll" };
    else return state;
  }
  const dt = t - state.lastT;
  const sample = dt > 0 ? (x - state.lastX) / dt : state.vx;
  // Smoothed over quick samples; after a pause the finger's old speed no longer counts.
  const vx = state.vx === 0 || dt > VELOCITY_WINDOW_MS ? sample : state.vx * 0.3 + sample * 0.7;
  const offset = Math.min(0, Math.max(-state.width, state.base + dx));
  return { ...state, phase, offset, deep: deepBy(offset, state.width), lastX: x, lastT: t, vx };
}

/** What letting go does: back to rest, open on the two actions, or archive. */
export type SwipeRelease = "none" | "close" | "open" | "commit";

export function releaseSwipe(state: SwipeState, endTime?: number): SwipeRelease {
  if (state.phase !== "swipe") return "none";
  const travelled = -state.offset;
  if (state.deep) return "commit";
  // A finger that pauses for > VELOCITY_WINDOW_MS before lifting settles by distance, not an old flick.
  const vx = endTime !== undefined && endTime - state.lastT > VELOCITY_WINDOW_MS ? 0 : state.vx;
  if (vx < -FLICK_VELOCITY && travelled >= FLICK_MIN_PX) return "commit";
  if (vx > FLICK_VELOCITY) return "close";
  if (vx < -FLICK_VELOCITY) return "open";
  return travelled >= SNAP_PX / 2 ? "open" : "close";
}

/** Where the row settles after a release. */
export function restingOffset(release: SwipeRelease, state: SwipeState): number {
  if (release === "commit") return -state.width;
  if (release === "open") return -SNAP_PX;
  if (release === "close") return 0;
  return state.base;
}

/** A single tick as the row crosses into the deep (commit) state, never while it stays there. */
export function crossedDeep(previous: SwipeState, next: SwipeState): boolean {
  return !previous.deep && next.deep;
}

export interface HapticEnv {
  reducedMotion: boolean;
  /** Capacitor's Haptics plugin, when the native app has it. */
  impact?: (options: { style: "LIGHT" | "MEDIUM" | "HEAVY" }) => Promise<unknown> | unknown;
  vibrate?: (ms: number) => unknown;
}

/** One crisp tick: Capacitor Haptics, else `navigator.vibrate(8)`; nothing under reduced motion. */
export function hapticTick(env: HapticEnv): "impact" | "vibrate" | "none" {
  if (env.reducedMotion) return "none";
  if (env.impact) {
    try {
      const done = env.impact({ style: "LIGHT" });
      if (done instanceof Promise) done.catch(() => undefined);
    } catch {
      // A missing native implementation is not worth a broken swipe.
    }
    return "impact";
  }
  if (env.vibrate) {
    try {
      env.vibrate(8);
    } catch {
      return "none";
    }
    return "vibrate";
  }
  return "none";
}

/** The browser's haptics, read at the moment of the tick. */
export function browserHapticEnv(): HapticEnv {
  const reducedMotion =
    typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  const cap = (
    globalThis as {
      Capacitor?: { Plugins?: { Haptics?: { impact?: HapticEnv["impact"] } } };
    }
  ).Capacitor;
  const haptics = cap?.Plugins?.Haptics;
  const impact = typeof haptics?.impact === "function" ? haptics.impact.bind(haptics) : undefined;
  const nav = typeof navigator === "undefined" ? undefined : navigator;
  const vibrate = typeof nav?.vibrate === "function" ? (ms: number) => nav.vibrate(ms) : undefined;
  return { reducedMotion, impact, vibrate };
}

/** A CSS length in px (`--safe-left` resolves to e.g. `24px`); anything unreadable is 0. */
export function pxOf(value: string | null | undefined): number {
  const parsed = Number.parseFloat(value ?? "");
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
}
