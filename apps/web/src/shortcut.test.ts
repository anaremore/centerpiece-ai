import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { captureShortcut, type KeyPress } from "./shortcut.ts";

function press(code: string, mods: Partial<KeyPress> = {}, key = ""): KeyPress {
  return { code, key, ctrlKey: false, altKey: false, shiftKey: false, metaKey: false, ...mods };
}

describe("captureShortcut", () => {
  it("formats modifier and key combinations in canonical order", () => {
    assert.deepEqual(captureShortcut(press("Space", { altKey: true })), {
      kind: "shortcut",
      shortcut: "Alt+Space",
    });
    assert.deepEqual(captureShortcut(press("Space", { shiftKey: true, ctrlKey: true })), {
      kind: "shortcut",
      shortcut: "Ctrl+Shift+Space",
    });
    assert.deepEqual(captureShortcut(press("KeyK", { altKey: true, ctrlKey: true })), {
      kind: "shortcut",
      shortcut: "Ctrl+Alt+K",
    });
    assert.deepEqual(captureShortcut(press("Space", { metaKey: true, shiftKey: true })), {
      kind: "shortcut",
      shortcut: "Shift+Super+Space",
    });
    assert.deepEqual(captureShortcut(press("ArrowUp", { altKey: true })), {
      kind: "shortcut",
      shortcut: "Alt+Up",
    });
    assert.deepEqual(captureShortcut(press("F5", { shiftKey: true })), {
      kind: "shortcut",
      shortcut: "Shift+F5",
    });
  });

  it("waits while only modifiers are held", () => {
    assert.deepEqual(captureShortcut(press("AltLeft", { altKey: true })), { kind: "pending" });
    assert.deepEqual(captureShortcut(press("ShiftRight", { shiftKey: true })), { kind: "pending" });
  });

  it("cancels on Escape, even with modifiers", () => {
    assert.deepEqual(captureShortcut(press("Escape", { ctrlKey: true }, "Escape")), {
      kind: "cancel",
    });
  });

  it("never accepts a key that would take over normal typing", () => {
    for (const code of ["KeyA", "Space", "Digit1", "F5", "Enter"]) {
      assert.equal(captureShortcut(press(code)).kind, "invalid", code);
    }
    for (const code of ["KeyA", "Space", "Digit1", "Slash"]) {
      assert.equal(captureShortcut(press(code, { shiftKey: true })).kind, "invalid", `Shift+${code}`);
    }
  });

  it("rejects keys the companion cannot register", () => {
    assert.equal(captureShortcut(press("MediaPlayPause", { altKey: true })).kind, "invalid");
    assert.equal(captureShortcut(press("Numpad5", { altKey: true })).kind, "invalid");
  });
});
