import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { ApprovalExecuted } from "../api.ts";
import {
  approvalLabel,
  canDecideInline,
  diffText,
  failureText,
  isExpired,
  mergeDraft,
  parseAutoSend,
  PTT_AUTO_SEND_KEY,
  pttReleaseAction,
  type PttRelease,
  settledText,
} from "./inlineApprovalModel.ts";

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
const component = source("./InlineApproval.tsx");
const quickChat = source("../views/QuickChat.tsx");
const chat = source("../views/chat/ChatTranscript.tsx");

const PROMPT = {
  approval_id: "6b1c3a8e-0f4e-4c55-9b1e-2f8a7f0c9d11",
  expires_at: "2026-12-05T12:15:00.000Z",
  server_id: "personal",
  server_name: "personal",
  tool_name: "create_task",
  human_diff: "Create task: Call the dentist",
};

function executed(is_error: boolean): ApprovalExecuted {
  return {
    kind: "executed",
    status: "executed",
    is_error,
    text: "done",
    structured_content: null,
  } as unknown as ApprovalExecuted;
}

describe("inline approval model", () => {
  it("decides inline only when the daemon named the approval", () => {
    assert.equal(canDecideInline(PROMPT), true);
    const { approval_id: _id, ...older } = PROMPT;
    assert.equal(canDecideInline(older), false);
    assert.equal(canDecideInline({ ...PROMPT, approval_id: "  " }), false);
  });

  it("labels the call from server_id, then the older server_name", () => {
    assert.equal(approvalLabel(PROMPT), "create_task on personal");
    assert.equal(
      approvalLabel({ tool_name: "toggle", server_name: "hue" }),
      "toggle on hue",
    );
    assert.equal(approvalLabel({}), "A tool");
  });

  it("shows the human diff only when there is one", () => {
    assert.equal(diffText(PROMPT), "Create task: Call the dentist");
    assert.equal(diffText({ ...PROMPT, human_diff: "  \n " }), undefined);
    assert.equal(diffText({ tool_name: "x" }), undefined);
  });

  it("reads the expiry as RFC 3339 and never guesses an unknown one", () => {
    const at = Date.parse(PROMPT.expires_at);
    assert.equal(isExpired(PROMPT, at - 1), false);
    assert.equal(isExpired(PROMPT, at), true);
    assert.equal(isExpired({ ...PROMPT, expires_at: "soon" }, at + 1e9), false);
    assert.equal(isExpired({ tool_name: "x" }, at + 1e9), false);
  });

  it("settles to calm, exact text", () => {
    assert.equal(settledText({ kind: "ran", output: executed(false) }), "Approved and ran.");
    assert.equal(
      settledText({ kind: "ran", output: executed(true) }),
      "Approved, but the tool reported an error.",
    );
    assert.equal(settledText({ kind: "rejected" }), "Rejected.");
    assert.equal(settledText({ kind: "cancelled" }), "Not run. Nothing was sent.");
    assert.equal(settledText({ kind: "pending" }), undefined);
    assert.equal(settledText({ kind: "failed", message: "x" }), undefined);
  });

  it("turns daemon errors into clean messages", () => {
    const closed = Object.assign(new Error("raw"), { code: "approval_closed" });
    assert.equal(failureText(closed), "This approval has expired or was already decided.");
    assert.equal(failureText(new Error("The daemon is not answering.")), "The daemon is not answering.");
    assert.equal(failureText(undefined), "Something went wrong. Try again from Pulse.");
  });
});

describe("InlineApproval component source", () => {
  it("never injects HTML", () => {
    assert.doesNotMatch(component, /dangerouslySetInnerHTML|innerHTML/);
    assert.doesNotMatch(quickChat, /dangerouslySetInnerHTML/);
  });

  it("decides through the existing API: approve, then execute, with consent on 409", () => {
    assert.match(component, /api\.decideApproval\(id, "approved"\)/);
    assert.match(component, /api\.decideApproval\(id, "rejected"\)/);
    assert.match(component, /api\.executeApproval\(id, consentToken\)/);
    assert.match(component, /result\.kind === "consent_required"/);
    assert.match(component, /consent_token/);
  });

  it("offers separate, labelled buttons at the 44px touch floor", () => {
    const text = component.replaceAll("&amp;", "&");
    for (const label of ["Approve & Run", "Reject", "Allow & Run", "Cancel"]) {
      assert.ok(text.includes(label), label);
    }
    const buttons = component.match(/<Button\b[^>]*>/g) ?? [];
    assert.ok(buttons.length >= 5);
    for (const button of buttons) assert.match(button, /min-h-11 md:min-h-9/, button);
  });

  it("falls back to Pulse only for unnamed approvals", () => {
    assert.match(component, /approvals\.filter\(canDecideInline\)/);
    assert.match(component, /Open Pending Approvals/);
  });

  it("replaces the read-only notice in both chats", () => {
    for (const view of [chat, quickChat]) {
      assert.match(view, /<InlineApprovals approvals=\{approvals\}/);
      assert.doesNotMatch(view, /ApprovalNotice/);
    }
  });

  it("names no product in the component", () => {
    assert.doesNotMatch(component, /Centerpiece/i);
  });
});

describe("hands-free Push-to-Talk", () => {
  const release = (change: Partial<PttRelease> = {}): PttRelease => ({
    spoken: "turn off the kitchen lights",
    hadDraft: false,
    autoSend: true,
    shiftHeld: false,
    busy: false,
    ...change,
  });

  it("sends at once by default", () => {
    assert.equal(pttReleaseAction(release()), "send");
  });

  it("keeps the words for review when asked to or when sending would lose them", () => {
    assert.equal(pttReleaseAction(release({ shiftHeld: true })), "draft");
    assert.equal(pttReleaseAction(release({ hadDraft: true })), "draft");
    assert.equal(pttReleaseAction(release({ autoSend: false })), "draft");
    assert.equal(pttReleaseAction(release({ busy: true })), "draft");
  });

  it("does nothing when no speech was heard", () => {
    assert.equal(pttReleaseAction(release({ spoken: "" })), "nothing");
    assert.equal(pttReleaseAction(release({ spoken: "", hadDraft: true })), "nothing");
  });

  it("defaults the remembered preference to on", () => {
    assert.equal(PTT_AUTO_SEND_KEY, "cp.pttAutoSend");
    assert.equal(parseAutoSend(null), true);
    assert.equal(parseAutoSend(undefined), true);
    assert.equal(parseAutoSend("on"), true);
    assert.equal(parseAutoSend("garbage"), true);
    assert.equal(parseAutoSend("off"), false);
  });

  it("appends to typed text and fills an empty composer", () => {
    assert.equal(mergeDraft("remind me ", "at five"), "remind me at five");
    assert.equal(mergeDraft("  ", "at five"), "at five");
  });

  it("is wired into QuickChat: Shift on release reviews, an empty composer is remembered", () => {
    assert.match(quickChat, /onPointerUp=\{\(event\) => void stopPtt\(event\.shiftKey\)\}/);
    assert.match(quickChat, /hadDraftAtPtt\.current = draft\.trim\(\) !== ""/);
    assert.match(quickChat, /if \(action === "send"\) setVoiceSend\(spoken\)/);
    assert.match(quickChat, /else void submit\(voiceSend\)/);
  });
});
