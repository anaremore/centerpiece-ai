import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { INTERACTIVE_SELECTOR, tapTogglesActions, touchActionsShown } from "./messageActionsModel.ts";

describe("touch message action rows (Issue #94)", () => {
  it("shows the latest reply's row by default and hides older rows until tapped", () => {
    assert.equal(touchActionsShown(true, false), true);
    assert.equal(touchActionsShown(false, false), false);
    assert.equal(touchActionsShown(false, true), true);
  });

  it("toggles only on a plain touch tap", () => {
    const tap = { pointerType: "touch", onInteractive: false, selecting: false };
    assert.equal(tapTogglesActions(tap), true);
    assert.equal(tapTogglesActions({ ...tap, pointerType: "pen" }), true);
    assert.equal(tapTogglesActions({ ...tap, pointerType: "mouse" }), false, "mouse has hover");
    assert.equal(tapTogglesActions({ ...tap, pointerType: undefined }), false, "keyboard Enter");
    assert.equal(tapTogglesActions({ ...tap, onInteractive: true }), false, "a link or button");
    assert.equal(tapTogglesActions({ ...tap, selecting: true }), false, "a text selection");
  });

  it("treats links, buttons and form controls as interactive", () => {
    for (const tag of ["a", "button", "input", "select", "textarea", "summary", "video"]) {
      assert.ok(INTERACTIVE_SELECTOR.split(",").includes(tag), tag);
    }
  });
});
