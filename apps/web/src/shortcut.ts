/**
 * Turns a key press into the accelerator text the desktop companion registers as the Quick Chat
 * global shortcut (`"Ctrl+Shift+Space"`). The companion validates again and has the last word.
 */

/** The parts of a `KeyboardEvent` this needs, so that tests can pass plain objects. */
export interface KeyPress {
  code: string;
  key: string;
  ctrlKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  metaKey: boolean;
}

export type Captured =
  /** Only modifiers are down so far: keep waiting. */
  | { kind: "pending" }
  | { kind: "cancel" }
  /** A key without Ctrl, Alt or Super would take over normal typing. */
  | { kind: "invalid"; message: string }
  | { kind: "shortcut"; shortcut: string };

const MODIFIER_CODES = new Set([
  "ControlLeft",
  "ControlRight",
  "AltLeft",
  "AltRight",
  "ShiftLeft",
  "ShiftRight",
  "MetaLeft",
  "MetaRight",
  "OSLeft",
  "OSRight",
  "CapsLock",
  "Fn",
]);

const NAMED: Record<string, string> = {
  Space: "Space",
  Enter: "Enter",
  NumpadEnter: "Enter",
  Tab: "Tab",
  Backspace: "Backspace",
  Delete: "Delete",
  Insert: "Insert",
  Home: "Home",
  End: "End",
  PageUp: "PageUp",
  PageDown: "PageDown",
  ArrowUp: "Up",
  ArrowDown: "Down",
  ArrowLeft: "Left",
  ArrowRight: "Right",
  Minus: "-",
  Equal: "=",
  Comma: ",",
  Period: ".",
  Slash: "/",
  Semicolon: ";",
  Quote: "'",
  Backquote: "`",
  BracketLeft: "[",
  BracketRight: "]",
  Backslash: "\\",
};

/** Whether the key types a character, so that Shift alone is not enough to keep typing working. */
function printable(key: string): boolean {
  return key.length === 1 || ["Space", "Enter", "Tab", "Backspace"].includes(key);
}

/** The physical key's label, or `undefined` for a key the shortcut cannot use. */
export function keyLabel(code: string): string | undefined {
  const letter = /^Key([A-Z])$/.exec(code);
  if (letter) return letter[1];
  const digit = /^Digit([0-9])$/.exec(code);
  if (digit) return digit[1];
  if (/^F([1-9]|1[0-9]|2[0-4])$/.test(code)) return code;
  return NAMED[code];
}

export function captureShortcut(press: KeyPress): Captured {
  if (press.key === "Escape" || press.code === "Escape") return { kind: "cancel" };
  if (MODIFIER_CODES.has(press.code)) return { kind: "pending" };
  const key = keyLabel(press.code);
  if (!key) return { kind: "invalid", message: `${press.key || press.code} cannot be used in a shortcut.` };
  const mods = [
    press.ctrlKey && "Ctrl",
    press.altKey && "Alt",
    press.shiftKey && "Shift",
    press.metaKey && "Super",
  ].filter((mod): mod is string => Boolean(mod));
  const strong = press.ctrlKey || press.altKey || press.metaKey;
  if (!strong && (!press.shiftKey || printable(key))) {
    return {
      kind: "invalid",
      message: "Hold Ctrl, Alt or Super with the key, so that normal typing still works.",
    };
  }
  return { kind: "shortcut", shortcut: [...mods, key].join("+") };
}
