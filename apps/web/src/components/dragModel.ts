/**
 * Issue #94: the drag physics of the bottom sheet's handle and the lightbox's swipes, as pure
 * functions. No DOM, no React: the components feed pointer samples in and write the offset they
 * get back straight to `style.transform`, so a drag never re-renders.
 */

/** A sheet dragged down this far closes when let go. */
export const SHEET_DISMISS_PX = 96;
/** A downward flick this fast (px/ms) closes the sheet too, however short. */
export const SHEET_DISMISS_VELOCITY = 0.5;
/** The most an upward drag can lift the sheet: it resists, then stops. */
export const RUBBER_MAX_PX = 40;
/** Travel before a lightbox touch is read as a horizontal or a vertical swipe. */
export const SWIPE_SLOP_PX = 10;
/** A horizontal swipe this far steps to the next or previous image. */
export const STEP_PX = 60;
/** A sideways flick this fast (px/ms) steps too, once past the slop. */
export const STEP_VELOCITY = 0.4;
/** Samples further apart than this are a pause: velocity starts afresh. */
export const VELOCITY_WINDOW_MS = 80;

/**
 * Where the sheet sits for a drag of `dy` (down is positive): it follows the finger down, and an
 * upward drag rubber-bands, approaching but never passing `RUBBER_MAX_PX`.
 */
export function sheetOffset(dy: number): number {
  if (!Number.isFinite(dy)) return 0;
  if (dy >= 0) return dy;
  const pull = -dy;
  return -RUBBER_MAX_PX * (1 - 1 / ((pull * 0.55) / RUBBER_MAX_PX + 1));
}

/** Whether letting go of the sheet after a drag of `dy` at velocity `vy` (px/ms) closes it. */
export function sheetDismisses(dy: number, vy: number): boolean {
  if (!(dy > 0)) return false;
  return dy > SHEET_DISMISS_PX || vy > SHEET_DISMISS_VELOCITY;
}

/** One pointer sample. */
export interface Sample {
  x: number;
  y: number;
  t: number;
}

/**
 * Tracks the release velocity from the last two samples, starting afresh after a pause, so a drag
 * that stopped before letting go is no flick.
 */
export class Velocity {
  private prev: Sample | undefined;
  private last: Sample | undefined;
  vx = 0;
  vy = 0;

  add(sample: Sample): void {
    const last = this.last;
    this.prev = last;
    this.last = sample;
    if (!last) return;
    const dt = sample.t - last.t;
    if (dt <= 0) return;
    if (dt > VELOCITY_WINDOW_MS) {
      this.vx = 0;
      this.vy = 0;
      return;
    }
    this.vx = (sample.x - last.x) / dt;
    this.vy = (sample.y - last.y) / dt;
  }

  /** The velocity at a release at time `t`: zero after a pause since the last move. */
  at(t: number): { vx: number; vy: number } {
    if (!this.last || t - this.last.t > VELOCITY_WINDOW_MS || !this.prev) return { vx: 0, vy: 0 };
    return { vx: this.vx, vy: this.vy };
  }
}

export type SwipeAxis = "pending" | "x" | "y";

/** Locks a lightbox touch to one axis once it has moved `SWIPE_SLOP_PX`; until then `pending`. */
export function swipeAxis(dx: number, dy: number): SwipeAxis {
  if (Math.hypot(dx, dy) < SWIPE_SLOP_PX) return "pending";
  return Math.abs(dx) > Math.abs(dy) ? "x" : "y";
}

export type SwipeOutcome = "next" | "prev" | "close" | "none";

/**
 * What a lightbox swipe does when let go: sideways steps (left is next), and only down closes.
 * `many` is false with a single image, which never steps.
 */
export function swipeOutcome({
  axis,
  dx,
  dy,
  vx,
  vy,
  many,
}: {
  axis: SwipeAxis;
  dx: number;
  dy: number;
  vx: number;
  vy: number;
  many: boolean;
}): SwipeOutcome {
  if (axis === "x") {
    if (!many) return "none";
    if (dx <= -STEP_PX || (dx < -SWIPE_SLOP_PX && vx < -STEP_VELOCITY)) return "next";
    if (dx >= STEP_PX || (dx > SWIPE_SLOP_PX && vx > STEP_VELOCITY)) return "prev";
    return "none";
  }
  if (axis === "y") return sheetDismisses(dy, vy) ? "close" : "none";
  return "none";
}
