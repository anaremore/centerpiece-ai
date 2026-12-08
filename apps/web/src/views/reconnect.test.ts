import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { Message } from "../api.ts";
import { ApiError } from "../apiCore.ts";
import { isConnectionLoss, reconcile } from "./reconnect.ts";

/** Issue #67: a phone that loses its connection mid-answer never gets a duplicate message. */

let next = 0;
function message(role: Message["role"], content: string): Message {
  next += 1;
  return { id: `m${next}`, role, content, model_used: null, created_at: "2026-12-07T00:00:00Z" };
}

const SENT = "What is on my calendar tomorrow?";
const earlier = [message("user", "Hi"), message("assistant", "Hello!")];

describe("reconcile", () => {
  it("never takes a message back after a lost stream when the history could not be reloaded", () => {
    // Before Issue #67 a failed reload counted as an empty history, and the message went back to
    // the composer although the hub had stored it: sending it again duplicated it.
    for (const expired of [true, false]) {
      assert.equal(reconcile(null, SENT, true, expired), "wait", `expired: ${expired}`);
    }
  });

  it("puts back a message whose turn the hub ended with an error, if the history is gone", () => {
    assert.equal(reconcile(null, SENT, false, false), "take_back");
  });

  it("takes a message back only when the reloaded history confirms it was not stored", () => {
    assert.equal(reconcile([], SENT, true, false), "take_back");
    assert.equal(reconcile(earlier, SENT, true, false), "take_back");
    assert.equal(reconcile(earlier, SENT, false, true), "take_back");
  });

  it("is settled once the answer the hub finished is stored", () => {
    const stored = [...earlier, message("user", SENT), message("assistant", "Two meetings.")];
    assert.equal(reconcile(stored, SENT, true, false), "answered");
    assert.equal(reconcile(stored, SENT, false, false), "answered");
  });

  it("waits while the hub may still be finishing the answer to a lost stream, then gives up", () => {
    const stored = [...earlier, message("user", SENT)];
    assert.equal(reconcile(stored, SENT, true, false), "wait");
    assert.equal(reconcile(stored, SENT, true, true), "stored");
    // The hub ended the turn itself (an error event): nothing more is coming.
    assert.equal(reconcile(stored, SENT, false, false), "stored");
  });

  it("matches a stored message by its typed text, without its attachment badges", () => {
    const stored = [...earlier, message("user", `${SENT}\n[Attached: a.png (image/png, 42 KiB)]`)];
    assert.equal(reconcile(stored, SENT, false, false), "stored");
    assert.equal(reconcile(stored, "Something else", false, false), "take_back");
  });

  it("looks at the last user message only", () => {
    const stored = [message("user", SENT), message("assistant", "Old answer."), message("user", "Thanks")];
    assert.equal(reconcile(stored, SENT, true, false), "take_back");
  });

  it("takes back draft and attachment chips on pre-persist vision_unsupported failure (Issue #95)", () => {
    // Hub rejected the image turn before persisting any user message, then sent event: error.
    assert.equal(reconcile([], "What is in this screenshot?", false, false), "take_back");
    assert.equal(reconcile(earlier, "What is in this screenshot?", false, false), "take_back");
    assert.equal(reconcile(earlier, "Please look at the attached file(s).", false, false), "take_back");
  });
});

describe("isConnectionLoss", () => {
  it("tells a lost connection from a refusal by the hub", () => {
    assert.equal(isConnectionLoss(new TypeError("network error")), true);
    assert.equal(isConnectionLoss(new ApiError("relay_connection_lost", "lost")), true);
    assert.equal(isConnectionLoss(new ApiError("relay_incomplete", "cut")), true);
    assert.equal(isConnectionLoss(new ApiError("unreachable", "off")), true);
    assert.equal(isConnectionLoss(new ApiError("privacy_blocked", "no")), false);
    assert.equal(isConnectionLoss(new ApiError("relay_rejected", "no")), false);
  });
});

describe("Stop", () => {
  for (const [file, streamFile] of [
    ["Chat.tsx", "chat/useTurnStream.ts"],
    ["QuickChat.tsx", "QuickChat.tsx"],
  ] as const) {
    const source = readFileSync(new URL(`./${file}`, import.meta.url), "utf8");
    const streamSource = readFileSync(new URL(`./${streamFile}`, import.meta.url), "utf8");
    it(`${file} asks the hub to stop, as hanging up no longer does`, () => {
      assert.match(source, /async function stop\(id: string\) \{[^}]*api\.cancelThread\(id\)/);
    });
    it(`${file} never takes a message back without a confirmed history`, () => {
      assert.doesNotMatch(source, /stored\.findLast\(/);
      assert.doesNotMatch(streamSource, /stored\.findLast\(/);
      assert.match(streamSource, /reconcile\(stored,/);
    });
  }
});
