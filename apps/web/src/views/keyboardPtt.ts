/**
 * Issue #70: hold `Space` to talk in Quick Chat. Pure, so every guard is tested without a browser.
 *
 * Space starts a recording only when it cannot mean anything else: the composer is focused and
 * empty (or nothing is focused), no modifier is held, it is not a key repeat or an IME
 * composition, nothing waits for an answer (a consent question, an approval, a dialog, the
 * history drawer), the microphone is there and no recording runs. Releasing it ends the recording
 * that it started, exactly like releasing the mic button: `Shift` held on release puts the words
 * in the composer instead of sending them.
 */

export type PttPhase = "idle" | "recording" | "transcribing";

/** Where the key went: the composer, nowhere in particular, or another control. */
export type SpacePttFocus = "composer" | "page" | "control";

/** The parts of a `KeyboardEvent` the decision needs. */
export interface SpaceKey {
  key: string;
  repeat?: boolean;
  ctrlKey?: boolean;
  altKey?: boolean;
  metaKey?: boolean;
  shiftKey?: boolean;
  isComposing?: boolean;
}

export interface SpacePttContext {
  focus: SpacePttFocus;
  /** The composer holds no text at all. */
  composerEmpty: boolean;
  /** A consent question, approval, dialog or the history drawer is open. */
  blocked: boolean;
  /** Push-to-Talk can record here (the desktop companion). */
  micAvailable: boolean;
  ptt: PttPhase;
  /** The recording in progress was started by Space and is not released yet. */
  heldBySpace: boolean;
}

/**
 * - `start`: start recording, and keep the space out of the composer.
 * - `swallow`: Space is held for a recording already: keep its repeats out of the composer.
 * - `ignore`: not ours; Space does what it always does.
 */
export type SpaceDownAction = "start" | "swallow" | "ignore";

/** `stop`: end and transcribe (send if auto-send says so); `review`: end into the composer. */
export type SpaceUpAction = "stop" | "review" | "ignore";

export function isSpace(event: SpaceKey): boolean {
  return event.key === " " || event.key === "Spacebar";
}

export function spaceDownAction(event: SpaceKey, context: SpacePttContext): SpaceDownAction {
  if (!isSpace(event)) return "ignore";
  if (context.heldBySpace) return "swallow";
  if (event.repeat || event.isComposing) return "ignore";
  if (event.ctrlKey || event.altKey || event.metaKey) return "ignore";
  if (!context.micAvailable || context.blocked || context.ptt !== "idle") return "ignore";
  if (context.focus === "control") return "ignore";
  if (context.focus === "composer" && !context.composerEmpty) return "ignore";
  return "start";
}

export function spaceUpAction(event: SpaceKey, heldBySpace: boolean): SpaceUpAction {
  if (!isSpace(event) || !heldBySpace) return "ignore";
  return event.shiftKey ? "review" : "stop";
}

/** The parts of the focused element the decision needs. */
export interface FocusTarget {
  tagName?: string;
}

/**
 * The composer itself, the page (nothing focused: `body` or the document), or anything else,
 * where Space already means something (a button, a link, another field) and is never taken.
 */
export function spacePttFocus(target: FocusTarget | null | undefined, composer: unknown): SpacePttFocus {
  if (target && target === composer) return "composer";
  const tag = target?.tagName?.toUpperCase();
  if (!target || tag === "BODY" || tag === "HTML" || tag === undefined) return "page";
  return "control";
}

/** Whether to show the `Hold Space to talk` hint. */
export function showSpaceHint(context: Omit<SpacePttContext, "focus" | "heldBySpace">): boolean {
  return context.micAvailable && context.composerEmpty && !context.blocked && context.ptt === "idle";
}
