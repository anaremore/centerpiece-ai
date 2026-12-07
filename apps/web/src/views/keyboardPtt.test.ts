import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  showSpaceHint,
  type SpacePttContext,
  spaceDownAction,
  spacePttFocus,
  spaceUpAction,
} from "./keyboardPtt.ts";

/** Issue #70: hold Space to talk in Quick Chat. */
const ready: SpacePttContext = {
  focus: "composer",
  composerEmpty: true,
  blocked: false,
  micAvailable: true,
  ptt: "idle",
  heldBySpace: false,
};
const space = { key: " " };

describe("spaceDownAction", () => {
  it("starts in an empty composer and with nothing focused", () => {
    assert.equal(spaceDownAction(space, ready), "start");
    assert.equal(spaceDownAction({ key: "Spacebar" }, ready), "start");
    assert.equal(spaceDownAction(space, { ...ready, focus: "page" }), "start");
    // Shift alone is no modifier here: it only decides what the release does.
    assert.equal(spaceDownAction({ ...space, shiftKey: true }, ready), "start");
  });

  it("never takes Space while the composer holds text, even only spaces", () => {
    assert.equal(spaceDownAction(space, { ...ready, composerEmpty: false }), "ignore");
  });

  it("never takes Space from another control (a button, link or field)", () => {
    assert.equal(spaceDownAction(space, { ...ready, focus: "control" }), "ignore");
  });

  it("ignores key repeats, IME compositions and Ctrl, Alt or Meta", () => {
    for (const event of [
      { ...space, repeat: true },
      { ...space, isComposing: true },
      { ...space, ctrlKey: true },
      { ...space, altKey: true },
      { ...space, metaKey: true },
    ]) {
      assert.equal(spaceDownAction(event, ready), "ignore", JSON.stringify(event));
    }
  });

  it("ignores Space while a question, approval or dialog is open", () => {
    assert.equal(spaceDownAction(space, { ...ready, blocked: true }), "ignore");
  });

  it("ignores Space without a microphone or while a recording runs or is transcribed", () => {
    assert.equal(spaceDownAction(space, { ...ready, micAvailable: false }), "ignore");
    assert.equal(spaceDownAction(space, { ...ready, ptt: "recording" }), "ignore");
    assert.equal(spaceDownAction(space, { ...ready, ptt: "transcribing" }), "ignore");
  });

  it("swallows the repeats of a held Space, so no spaces reach the composer", () => {
    const held = { ...ready, ptt: "recording", heldBySpace: true } as const;
    assert.equal(spaceDownAction({ ...space, repeat: true }, held), "swallow");
    assert.equal(spaceDownAction(space, held), "swallow");
  });

  it("ignores every other key", () => {
    for (const key of ["a", "Enter", "Escape", "Shift"]) {
      assert.equal(spaceDownAction({ key }, ready), "ignore", key);
    }
  });
});

describe("spaceUpAction", () => {
  it("stops a recording Space started, or ends it for review with Shift", () => {
    assert.equal(spaceUpAction(space, true), "stop");
    assert.equal(spaceUpAction({ ...space, shiftKey: true }, true), "review");
  });

  it("leaves a recording Space did not start alone (the mic button's)", () => {
    assert.equal(spaceUpAction(space, false), "ignore");
    assert.equal(spaceUpAction({ key: "a" }, true), "ignore");
  });
});

/** The whole press as the window sees it, with the blur and Escape guards. */
describe("a Space press", () => {
  function press() {
    let held = false;
    let ptt: SpacePttContext["ptt"] = "idle";
    const log: string[] = [];
    return {
      log,
      down(event: { key: string; repeat?: boolean }) {
        const action = spaceDownAction(event, { ...ready, ptt, heldBySpace: held });
        if (action === "start") {
          held = true;
          ptt = "recording";
        }
        log.push(action);
      },
      up(event: { key: string; shiftKey?: boolean }) {
        const action = spaceUpAction(event, held);
        if (action !== "ignore") {
          held = false;
          ptt = "idle";
        }
        log.push(action);
      },
      /** The window lost focus, or Escape cancelled: the hold is over whatever the key does. */
      release() {
        held = false;
        ptt = "idle";
      },
    };
  }

  it("starts once, swallows the repeats and stops on release", () => {
    const p = press();
    p.down(space);
    p.down({ ...space, repeat: true });
    p.down({ ...space, repeat: true });
    p.up(space);
    assert.deepEqual(p.log, ["start", "swallow", "swallow", "stop"]);
  });

  it("after a blur or Escape, a late keyup does nothing and the next press starts again", () => {
    const p = press();
    p.down(space);
    p.release();
    p.up(space);
    p.down(space);
    assert.deepEqual(p.log, ["start", "ignore", "start"]);
  });
});

describe("spacePttFocus", () => {
  const composer = { tagName: "TEXTAREA" };
  it("tells the composer, the page and other controls apart", () => {
    assert.equal(spacePttFocus(composer, composer), "composer");
    assert.equal(spacePttFocus(null, composer), "page");
    assert.equal(spacePttFocus({ tagName: "BODY" }, composer), "page");
    assert.equal(spacePttFocus({}, composer), "page");
    for (const tagName of ["BUTTON", "A", "INPUT", "TEXTAREA", "SELECT", "DIV"]) {
      assert.equal(spacePttFocus({ tagName }, composer), "control", tagName);
    }
  });
});

describe("showSpaceHint", () => {
  const base = { composerEmpty: true, blocked: false, micAvailable: true, ptt: "idle" } as const;
  it("shows only with a mic, an empty composer, nothing open and no recording", () => {
    assert.equal(showSpaceHint(base), true);
    assert.equal(showSpaceHint({ ...base, micAvailable: false }), false);
    assert.equal(showSpaceHint({ ...base, composerEmpty: false }), false);
    assert.equal(showSpaceHint({ ...base, blocked: true }), false);
    assert.equal(showSpaceHint({ ...base, ptt: "recording" }), false);
  });
});
