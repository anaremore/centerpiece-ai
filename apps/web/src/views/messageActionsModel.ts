/**
 * Issue #94: on a touchscreen (`hover: none`) a message's action row shows by default only under
 * the latest reply; a tap on any other message toggles its row. Pure rules, no DOM.
 */

/** Selector for what a tap acts on itself, so it never also toggles the row. */
export const INTERACTIVE_SELECTOR =
  "a,button,input,select,textarea,summary,details,label,video,audio,[role=button],[contenteditable]";

/** Whether a message's action row is on screen on a touchscreen. */
export function touchActionsShown(latest: boolean, toggled: boolean): boolean {
  return latest || toggled;
}

/**
 * Whether a tap on a message toggles its action row: a finger or pen only (a mouse has hover),
 * not a tap on a control or link inside the message, and not the end of a text selection.
 */
export function tapTogglesActions({
  pointerType,
  onInteractive,
  selecting,
}: {
  /** The `pointerType` of the press that ended in this click. */
  pointerType: string | undefined;
  onInteractive: boolean;
  selecting: boolean;
}): boolean {
  return (pointerType === "touch" || pointerType === "pen") && !onInteractive && !selecting;
}
