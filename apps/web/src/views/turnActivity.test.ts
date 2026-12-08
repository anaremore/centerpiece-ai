import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { Message, PrivacyPolicy, TurnStart } from "../api.ts";
import {
  activityFromMessage,
  activityFromTurn,
  activityRows,
  activitySummary,
  canAskCloud,
  canForget,
  canRetryLocally,
  canRetryOnCloud,
  canStartTurn,
  editableText,
  hasActivity,
  isRetryablePrompt,
  promptBefore,
  recalledItems,
  retryTarget,
  splitActionBreadcrumbs,
  stayedLocal,
  type TurnActivity,
} from "./turnActivity.ts";

/** Issue #46: the turn activity pill and the message actions of Chat. */

function start(overrides: Partial<TurnStart> = {}): TurnStart {
  return {
    backend: "local",
    model: "qwen2.5:7b",
    locked_local: false,
    pinned_local: false,
    omitted_turns: 0,
    domains: ["public"],
    retrieved_count: 0,
    ...overrides,
  };
}

let nextId = 0;
function msg(role: Message["role"], overrides: Partial<Message> = {}): Message {
  nextId += 1;
  return {
    id: `m${nextId}`,
    role,
    content: role === "user" ? "What's the weather like?" : "Sunny.",
    model_used: role === "assistant" ? "claude-sonnet" : null,
    created_at: "2026-12-06T10:00:00Z",
    domains: ["public"],
    trust: "trusted_user",
    pinned_local: false,
    ...overrides,
  };
}

const policy = (overrides: Partial<PrivacyPolicy["domain_policies"]> = {}): PrivacyPolicy => ({
  domain_policies: {
    audio: "local_only",
    health: "local_only",
    finance: "ask_before_cloud",
    email: "ask_before_cloud",
    calendar: "cloud_allowed",
    notes: "ask_before_cloud",
    tasks: "cloud_allowed",
    smart_home: "cloud_allowed",
    activity: "local_only",
    public: "cloud_allowed",
    vision: "local_only",
    media: "cloud_allowed",
    ...overrides,
  },
  background_allow_cloud: false,
  monthly_cloud_budget_usd: 5,
});

describe("splitActionBreadcrumbs (Issue #50)", () => {
  const hue = 'hue__set_room_light(color="purple", room="Office")';
  const reply = `The office is purple now.\n\n[Action run: ${hue}]\n[Action run: spotify__playback()]`;

  it("strips trailing breadcrumbs from the reply text and returns them in order", () => {
    assert.deepEqual(splitActionBreadcrumbs(reply), {
      text: "The office is purple now.",
      actions: [hue, "spotify__playback()"],
    });
  });

  it("leaves plain replies and breadcrumb-like text mid-reply alone", () => {
    assert.deepEqual(splitActionBreadcrumbs("Sunny."), { text: "Sunny.", actions: [] });
    const mid = `I can show you [Action run: x()] later.\n[Action run: x()]\nStill talking.`;
    assert.deepEqual(splitActionBreadcrumbs(mid), { text: mid, actions: [] });
    assert.deepEqual(splitActionBreadcrumbs("[Action run: ]"), { text: "[Action run: ]", actions: [] });
  });

  it("keeps only breadcrumbs when the reply had no text", () => {
    assert.deepEqual(splitActionBreadcrumbs(`[Action run: ${hue}]`), { text: "", actions: [hue] });
  });

  it("surfaces a stored reply's actions in the activity pill, not the bubble", () => {
    const stored = activityFromMessage(msg("assistant", { content: reply, model_used: "qwen2.5:7b" }), []);
    assert.deepEqual(stored.actions, [hue, "spotify__playback()"]);
    assert.ok(hasActivity(stored));
    assert.equal(activitySummary(stored), "2 actions · Local");
    assert.deepEqual(
      activityRows(stored).filter((row) => row.label === "Ran"),
      [
        { label: "Ran", value: hue },
        { label: "Ran", value: "spotify__playback()" },
      ],
    );
    // A live turn gets them from its stored reply.
    const live = activityFromTurn(start(), { actions: splitActionBreadcrumbs(reply).actions });
    assert.equal(activitySummary(live), "2 actions · Local");
    // A user message is never read for actions, and a plain reply has none.
    assert.equal(activityFromMessage(msg("user", { content: reply }), []).actions, undefined);
    assert.equal(activityFromMessage(msg("assistant"), []).actions, undefined);
  });
});

describe("activitySummary", () => {
  it("summarizes memories, tools and a local-only route in one line", () => {
    const activity = activityFromTurn(start({ pinned_local: true, retrieved_count: 2 }), {
      approvals: [{ tool_name: "lights_off", server_name: "hue" }],
    });
    assert.equal(activitySummary(activity), "Recalled 2 memories · 1 tool · Stayed local");
  });

  it("says memory in the singular and tools in the plural", () => {
    const activity = activityFromTurn(start({ backend: "cloud", model: "claude", retrieved_count: 1 }), {
      approvals: [{ tool_name: "a" }, { tool_name: "b" }],
    });
    assert.equal(activitySummary(activity), "Recalled 1 memory · 2 tools · Cloud");
  });

  it("names the cards' topics, as in `Smart home · Stayed local`", () => {
    const activity = activityFromTurn(start({ pinned_local: true }), {
      cards: [
        { domain: "smart_home", trust: "trusted_user", sync: { state: "local_only_store" }, card: {} as never },
        { domain: "smart_home", trust: "trusted_user", sync: { state: "local_only_store" }, card: {} as never },
      ],
    });
    assert.deepEqual(activity.cards, ["smart_home"]);
    assert.equal(activitySummary(activity), "Smart home · Stayed local");
  });

  it("mentions thinking and a mid-turn switch", () => {
    const activity = activityFromTurn(start(), {
      reasoning: "  weighing it up  ",
      failover: {
        from_profile: "max",
        to_profile: "api",
        to_model: "claude-haiku",
        to_backend: "cloud",
        to_provider: "anthropic",
        reason: "unavailable",
        paid: true,
      },
    });
    assert.equal(activity.reasoning, "weighing it up");
    assert.equal(activitySummary(activity), "Thought it over · Switched model · Local");
  });

  it("shows nothing for a plain turn, so simple answers stay clean", () => {
    for (const plain of [
      activityFromTurn(start()),
      activityFromTurn(start({ backend: "cloud", model: "claude" })),
      activityFromTurn(start(), { reasoning: "   " }),
      activityFromMessage(msg("assistant"), ["claude-sonnet"]),
    ]) {
      assert.equal(hasActivity(plain), false);
      assert.equal(activitySummary(plain), undefined);
    }
    assert.equal(activitySummary(undefined), undefined);
  });

  it("keeps a private stored reply's pill even without a trace", () => {
    const activity = activityFromMessage(msg("assistant", { pinned_local: true, model_used: "qwen2.5:7b" }), []);
    assert.equal(activitySummary(activity), "Stayed local");
  });

  it("shows left-out private turns as activity", () => {
    const activity = activityFromTurn(start({ backend: "cloud", model: "claude", omitted_turns: 2 }));
    assert.equal(activitySummary(activity), "Cloud");
    assert.ok(activityRows(activity).some((row) => row.value === "2 earlier private turns kept on this machine"));
  });

  it("reads the older locked_local field from a daemon without pinned_local", () => {
    const old = start({ locked_local: true });
    delete old.pinned_local;
    assert.equal(activityFromTurn(old).pinnedLocal, true);
  });
});

describe("a turn pinned only by the local day summary (Issue #58)", () => {
  /** "hey, thanks!" run locally: the daemon admitted the LifeMap and pinned the turn for it. */
  const casual = (overrides: Partial<TurnStart> = {}) =>
    start({
      pinned_local: true,
      locked_local: true,
      pinned_by_ambient: true,
      domains: ["public", "calendar", "tasks", "smart_home"],
      ...overrides,
    });

  it("shows no pill on a plain casual turn", () => {
    const activity = activityFromTurn(casual());
    assert.equal(activity.pinnedLocal, true, "the pin itself is kept");
    assert.equal(activity.pinnedByAmbient, true);
    assert.equal(stayedLocal(activity), false);
    assert.equal(hasActivity(activity), false);
    assert.equal(activitySummary(activity), undefined);
  });

  it("says Local, not Stayed local, when the turn did something else", () => {
    const activity = activityFromTurn(casual(), { reasoning: "hmm" });
    assert.equal(activitySummary(activity), "Thought it over · Local");
    const privacy = activityRows(activity).find((row) => row.label === "Privacy");
    assert.equal(privacy?.value, "Your day summary was in this turn, so it stayed on this machine");
  });

  it("still says Stayed local when the turn's own data pinned it", () => {
    // Without the daemon's marker (an older daemon, or a turn pinned by its own data).
    for (const own of [casual({ pinned_by_ambient: false }), casual({ pinned_by_ambient: undefined })]) {
      const activity = activityFromTurn(own);
      assert.equal(stayedLocal(activity), true);
      assert.equal(activitySummary(activity), "Stayed local");
    }
    // A marker without a pin means nothing.
    const unpinned = activityFromTurn(start({ pinned_by_ambient: true }));
    assert.equal(unpinned.pinnedByAmbient, undefined);
    assert.equal(hasActivity(unpinned), false);
  });

  it("never opens a cloud retry or the Ask Cloud chip for the quiet turn", () => {
    const activity = activityFromTurn(casual());
    const prompt = msg("user");
    const reply = msg("assistant", { model_used: "qwen3:8b" });
    const base = { cloudModel: "claude-sonnet", prompt, reply, policy: policy(), activity };
    assert.equal(canRetryOnCloud(base), false);
    assert.equal(
      canAskCloud({ ...base, latest: true, threadLocked: false, cloudModels: ["claude-sonnet"] }),
      false,
    );
  });
});

describe("activityFromMessage", () => {
  it("tells cloud from local by the configured cloud models", () => {
    assert.equal(activityFromMessage(msg("assistant"), ["claude-sonnet"]).backend, "cloud");
    assert.equal(activityFromMessage(msg("assistant", { model_used: "qwen2.5:7b" }), ["claude-sonnet"]).backend, "local");
    assert.equal(activityFromMessage(msg("assistant", { model_used: null }), []).backend, null);
  });

  it("never calls a pinned reply cloud", () => {
    const pinned = msg("assistant", { pinned_local: true });
    assert.equal(activityFromMessage(pinned, ["claude-sonnet"]).backend, "local");
  });
});

describe("activityRows", () => {
  it("breaks a turn down into route, privacy, topics, memory and tools", () => {
    const activity = activityFromTurn(
      start({ pinned_local: true, retrieved_count: 3, domains: ["health", "public"], effort: "high", effort_reason: "asked" }),
      { approvals: [{ tool_name: "lights_off", server_id: "hue" }] },
    );
    assert.deepEqual(activityRows(activity), [
      { label: "Route", value: "Local (qwen2.5:7b)" },
      { label: "Privacy", value: "Private data in this turn, so it stayed on this machine" },
      { label: "About", value: "Health" },
      { label: "Memory", value: "Recalled 3 saved memories and records" },
      { label: "Tool", value: "lights_off on hue: Asked for your approval" },
      { label: "Thinking", value: "high (asked)" },
    ]);
  });

  it("labels a cloud turn as cleared on this machine", () => {
    const rows = activityRows(activityFromTurn(start({ backend: "cloud", model: "claude" })));
    assert.deepEqual(rows.slice(0, 2), [
      { label: "Route", value: "Cloud (claude)" },
      { label: "Privacy", value: "Cleared for the cloud on this machine" },
    ]);
  });
});

describe("promptBefore", () => {
  it("finds the prompt an answer replied to, past tool and system messages", () => {
    const prompt = msg("user");
    const list = [msg("user"), msg("assistant"), prompt, msg("tool"), msg("system"), msg("assistant")];
    assert.equal(promptBefore(list, 5), prompt);
  });

  it("finds nothing when another answer sits in between, or at the start", () => {
    const list = [msg("user"), msg("assistant"), msg("assistant")];
    assert.equal(promptBefore(list, 2), undefined);
    assert.equal(promptBefore(list, 0), undefined);
    assert.equal(promptBefore(list, -1), undefined);
    assert.equal(promptBefore([msg("user", { content: "   " }), msg("assistant")], 1), undefined);
  });
});

describe("canRetryOnCloud", () => {
  const clean = () => ({ cloudModel: "claude", prompt: msg("user"), reply: msg("assistant"), policy: policy() });

  it("is offered only for a clean, non-pinned turn with a cloud model", () => {
    assert.equal(canRetryOnCloud(clean()), true);
    const cal = { ...clean(), prompt: msg("user", { domains: ["calendar"] }) };
    assert.equal(canRetryOnCloud(cal), true);
    // Ask-first topics: the daemon asks for consent before anything leaves.
    const fin = { ...clean(), prompt: msg("user", { domains: ["finance"] }) };
    assert.equal(canRetryOnCloud(fin), true);
  });

  it("is never offered without a cloud model", () => {
    assert.equal(canRetryOnCloud({ ...clean(), cloudModel: null }), false);
    assert.equal(canRetryOnCloud({ ...clean(), cloudModel: undefined }), false);
    assert.equal(canRetryOnCloud({ ...clean(), cloudModel: "" }), false);
  });

  it("is never offered for a pinned-local prompt or reply", () => {
    assert.equal(canRetryOnCloud({ ...clean(), prompt: msg("user", { pinned_local: true }) }), false);
    assert.equal(canRetryOnCloud({ ...clean(), reply: msg("assistant", { pinned_local: true }) }), false);
  });

  it("fails closed when the daemon does not say whether a message is pinned", () => {
    const old = msg("assistant");
    delete old.pinned_local;
    assert.equal(canRetryOnCloud({ ...clean(), reply: old }), false);
  });

  it("is never offered when this view saw the turn run pinned", () => {
    const activity: TurnActivity = activityFromTurn(start({ pinned_local: true }));
    assert.equal(canRetryOnCloud({ ...clean(), activity }), false);
  });

  it("is never offered for a topic the policy keeps local", () => {
    assert.equal(canRetryOnCloud({ ...clean(), prompt: msg("user", { domains: ["health"] }) }), false);
    assert.equal(canRetryOnCloud({ ...clean(), reply: msg("assistant", { domains: ["public", "audio"] }) }), false);
    const activity = activityFromTurn(start({ domains: ["vision"] }));
    assert.equal(canRetryOnCloud({ ...clean(), activity }), false);
    // A missing policy entry is local only, as on the daemon.
    const partial = policy();
    delete (partial.domain_policies as Partial<PrivacyPolicy["domain_policies"]>).tasks;
    assert.equal(canRetryOnCloud({ ...clean(), prompt: msg("user", { domains: ["tasks"] }), policy: partial }), false);
  });

  it("allows only public topics while the policy is still loading", () => {
    assert.equal(canRetryOnCloud({ ...clean(), policy: undefined }), true);
    const cal = { ...clean(), prompt: msg("user", { domains: ["calendar"] }), policy: undefined };
    assert.equal(canRetryOnCloud(cal), false);
  });

  it("needs a prompt to resend", () => {
    assert.equal(canRetryOnCloud({ ...clean(), prompt: undefined }), false);
  });
});

describe("canAskCloud (Issue #54)", () => {
  const cloudModels = ["claude-sonnet", "gpt-5"];
  /** A clean public turn answered locally, as the last message of an unlocked chat. */
  const eligible = () => ({
    cloudModel: "claude-sonnet",
    cloudModels,
    prompt: msg("user"),
    reply: msg("assistant", { model_used: "qwen3:8b" }),
    policy: policy(),
    latest: true,
    threadLocked: false,
  });

  it("shows on the latest local reply when a cloud model is configured and the turn is eligible", () => {
    assert.equal(canAskCloud(eligible()), true);
    // Ask-first topics too: the daemon asks for consent before anything leaves (ConsentCard).
    assert.equal(canAskCloud({ ...eligible(), prompt: msg("user", { domains: ["notes"] }) }), true);
    // A live turn this view saw run locally.
    const activity = activityFromTurn(start({ backend: "local", model: "qwen3:8b" }));
    assert.equal(canAskCloud({ ...eligible(), activity }), true);
  });

  it("is hidden without a cloud backend", () => {
    for (const cloudModel of [null, undefined, ""]) {
      assert.equal(canAskCloud({ ...eligible(), cloudModel }), false);
    }
  });

  it("is hidden for a reply already answered on the cloud, or one whose model is unknown", () => {
    assert.equal(canAskCloud({ ...eligible(), reply: msg("assistant", { model_used: "claude-sonnet" }) }), false);
    assert.equal(canAskCloud({ ...eligible(), reply: msg("assistant", { model_used: "gpt-5" }) }), false);
    // The configured cloud model counts as cloud even when the list does not name it.
    assert.equal(canAskCloud({ ...eligible(), cloudModels: [], reply: msg("assistant", { model_used: "claude-sonnet" }) }), false);
    assert.equal(canAskCloud({ ...eligible(), reply: msg("assistant", { model_used: null }) }), false);
    const cloudTurn = activityFromTurn(start({ backend: "cloud", model: "qwen3:8b" }));
    assert.equal(canAskCloud({ ...eligible(), activity: cloudTurn }), false);
  });

  it("is hidden for pinned-local turns, local-only topics and locked chats", () => {
    assert.equal(canAskCloud({ ...eligible(), prompt: msg("user", { pinned_local: true }) }), false);
    assert.equal(
      canAskCloud({ ...eligible(), reply: msg("assistant", { model_used: "qwen3:8b", pinned_local: true }) }),
      false,
    );
    const unknown = msg("assistant", { model_used: "qwen3:8b" });
    delete unknown.pinned_local;
    assert.equal(canAskCloud({ ...eligible(), reply: unknown }), false);
    const pinned = activityFromTurn(start({ pinned_local: true }));
    assert.equal(canAskCloud({ ...eligible(), activity: pinned }), false);
    for (const domain of ["health", "audio", "activity", "vision"] as const) {
      assert.equal(canAskCloud({ ...eligible(), prompt: msg("user", { domains: [domain] }) }), false, domain);
    }
    // Policy still loading: only public topics.
    assert.equal(canAskCloud({ ...eligible(), policy: undefined }), true);
    assert.equal(
      canAskCloud({ ...eligible(), policy: undefined, prompt: msg("user", { domains: ["notes"] }) }),
      false,
    );
    assert.equal(canAskCloud({ ...eligible(), threadLocked: true }), false);
    assert.equal(canAskCloud({ ...eligible(), threadLocked: undefined }), false);
  });

  it("is hidden for a prompt that had files (Issue #45)", () => {
    const prompt = msg("user", { content: "What is in this?\n[Attached: photo.png (image/png, 1.2 MiB)]" });
    assert.equal(canAskCloud({ ...eligible(), prompt }), false);
    assert.equal(canAskCloud({ ...eligible(), prompt: undefined }), false);
  });

  it("is shown only on the latest reply, never on a user message", () => {
    assert.equal(canAskCloud({ ...eligible(), latest: false }), false);
    assert.equal(canAskCloud({ ...eligible(), reply: msg("user", { model_used: "qwen3:8b" }) }), false);
  });
});

describe("action guards", () => {
  it("never starts a turn while another one streams or waits", () => {
    assert.equal(canStartTurn(true, "hi"), false);
    assert.equal(canStartTurn(false, "hi"), true);
    assert.equal(canStartTurn(false, "  "), false);
    assert.equal(canStartTurn(false, undefined), false);
  });

  it("offers Retry locally whenever there is a prompt and nothing streams", () => {
    assert.equal(canRetryLocally(msg("user"), false), true);
    assert.equal(canRetryLocally(msg("user"), true), false);
    assert.equal(canRetryLocally(undefined, false), false);
  });

  it("never offers a retry for a prompt that had files (Issue #45)", () => {
    // Only the badges of the files are stored: a retry would send the text without them.
    const withFile = msg("user", {
      content: "What is in this?\n[Attached: photo.png (image/png, 1.2 MiB)]",
    });
    const filesOnly = msg("user", {
      content:
        "Please look at the attached file(s).\n[Attached: a.txt (text/plain, 12 B)]\n[Attached: b.png (image/png, 3.0 KiB)]",
    });
    // Cloud-eligible in every other way, so only the files can make it refuse.
    const cloud = { cloudModel: "claude", reply: msg("assistant"), policy: policy() };
    for (const prompt of [withFile, filesOnly]) {
      assert.equal(isRetryablePrompt(prompt), false);
      assert.equal(canRetryLocally(prompt, false), false);
      assert.equal(canRetryOnCloud({ ...cloud, prompt }), false);
    }
    // Text that only looks like a badge mid-message is typed text, and retries as usual.
    const typed = msg("user", { content: "[Attached: x.png (image/png, 1 B)]\nis what the log said" });
    assert.equal(isRetryablePrompt(typed), true);
    assert.equal(canRetryLocally(typed, false), true);
    assert.equal(canRetryOnCloud({ ...cloud, prompt: typed }), true);
    assert.equal(isRetryablePrompt(undefined), false);
  });

  it("loads only the typed text for Edit & resend, never the badge lines (Issue #45)", () => {
    const withFile = msg("user", {
      content:
        "Summarize these notes\n[Attached: notes.md (text/markdown, 2.0 KiB)]\n[Attached: shot.png (image/png, 40.0 KiB)]",
    });
    assert.equal(editableText(withFile), "Summarize these notes");
    assert.doesNotMatch(editableText(withFile), /Attached|notes\.md|shot\.png/);
    const plain = msg("user", { content: "Just text\nover two lines" });
    assert.equal(editableText(plain), "Just text\nover two lines");
  });

  it("forces the route of the retried turn only", () => {
    assert.deepEqual(retryTarget, { retry_local: "force_local", retry_cloud: "force_cloud" });
  });
});

describe("Chat wiring", () => {
  // Checkouts with autocrlf have CRLF line endings.
  const read = (path: string) =>
    readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
  const chat = read("./Chat.tsx");
  const transcript = read("./chat/ChatTranscript.tsx");
  const messageList = read("./chat/MessageList.tsx");
  const composer = read("./chat/ComposerBar.tsx");
  const helper = read("./turnActivity.ts");
  const body = (name: string) => {
    const at = chat.indexOf(`function ${name}(`);
    assert.ok(at >= 0, `${name} exists`);
    return chat.slice(at, chat.indexOf("\n  }\n", at));
  };

  it("guards every action that sends against a streaming turn", () => {
    assert.match(body("submit"), /if \(!canStartTurn\(Boolean\(turn\), sending\) \|\| /);
    assert.match(body("retry"), /!canStartTurn\(Boolean\(turn\), prompt\.content\)/);
    assert.match(body("editAndResend"), /^function editAndResend\(message: Message\) \{\n\s+if \(turn\) return;/);
    // The buttons are disabled too, not only guarded.
    const actionButtons = messageList.slice(
      messageList.indexOf("export const HistoryMessage"),
      messageList.indexOf("export function StreamingReply"),
    );
    assert.equal((actionButtons.match(/disabled=\{busy\}/g) ?? []).length, 4);
    assert.match(chat, /const busy = Boolean\(turn\);/);
  });

  it("retries with a forced route without touching the composer's sticky choice", () => {
    const retry = body("retry");
    assert.match(retry, /target: retryTarget\[origin\]/);
    assert.doesNotMatch(retry, /setTarget|setOverride|setEffort|setDraft/);
    // Canceling a consent prompt on a retried turn must pass `turn.origin` so it doesn't clobber the user's draft.
    assert.match(chat, /takeBack\(currentTurn\.request, currentTurn\.origin, currentTurn\.files\)/);
    assert.match(transcript, /onCancel=\{\(\) => onCancelConsent\(turn\)\}/);
  });

  it("keeps the files of a message out of Retry and Edit & resend (Issue #45)", () => {
    assert.match(body("retry"), /if \(!isRetryablePrompt\(prompt\)\) return;/);
    assert.match(body("editAndResend"), /setDraft\(editableText\(message\)\);/);
    assert.match(transcript, /canRetry=\{isRetryablePrompt\(prompt\)\}/);
  });

  it("re-checks cloud eligibility when Retry on cloud fires, and shows it only when allowed", () => {
    assert.match(body("retry"), /origin === "retry_cloud" &&\s+!canRetryOnCloud\(/);
    assert.match(messageList, /canRetryCloud && \(\s+<MessageActionButton\s+label="Retry on cloud"/);
  });

  it("shows Ask Cloud only where canAskCloud allows it, through the Retry on cloud path (Issue #54)", () => {
    assert.match(transcript, /askCloud=\{canAskCloud\(\{\s+\.\.\.cloudRetry,\s+latest: index === messages\.length - 1,\s+threadLocked: thread\?\.locked_local,/);
    assert.match(
      messageList,
      /\{askCloud \? \(\s+<AskCloudChip\s+disabled=\{busy\}\s+onClick=\{\(\) => onAction\(\{ kind: "retry", message, origin: "retry_cloud" \}\)\}/,
    );
    // Never a second, direct send path: the chip only calls onAction.
    const chip = messageList.slice(
      messageList.indexOf("function AskCloudChip("),
      messageList.indexOf("function MessageActionButton("),
    );
    assert.doesNotMatch(chip, /api\.|begin\(|force_cloud|dangerouslySetInnerHTML/);
  });

  it("never rewrites stored history for Edit & resend", () => {
    const edit = body("editAndResend");
    assert.doesNotMatch(edit, /api\.|setMessages/);
    assert.match(composer, /Editing an earlier message\. It sends as a new message; the original stays\./);
  });

  it("makes the activity pill an accessible toggle", () => {
    assert.match(messageList, /<button\s+type="button"\s+aria-expanded=\{open\}\s+aria-controls=\{id\}/);
  });

  it("renders no raw HTML and no hardcoded product name", () => {
    for (const source of [chat, transcript, messageList, composer, helper]) {
      assert.doesNotMatch(source, /dangerouslySetInnerHTML/);
      assert.doesNotMatch(source, /Centerpiece/);
    }
  });

  it("stays in the lazy Chat chunk", () => {
    for (const entry of ["../main.tsx", "../App.tsx"]) {
      const source = read(entry);
      assert.doesNotMatch(source, /turnActivity/);
      assert.doesNotMatch(source, /from "\.\/views\/Chat"/);
    }
  });
});

describe("recalled items on the activity pill (Issue #65)", () => {
  it("keeps the daemon's recalled items, with ids for 1-click Forget on memories only", () => {
    const activity = activityFromTurn(
      start({
        retrieved_count: 2,
        recalled_items: [
          { id: "m-1", kind: "memory", label: "Dentist on Tuesday", domain: "health" },
          { id: "t-1", kind: "task", label: "Book cleaning", domain: "tasks" },
        ],
      }),
    );
    assert.deepEqual(
      activity.recalled?.map((item) => [item.kind, item.label, canForget(item)]),
      [
        ["memory", "Dentist on Tuesday", true],
        ["task", "Book cleaning", false],
      ],
    );
    assert.equal(hasActivity(activity), true);
  });

  it("is absent for older daemons and empty lists", () => {
    assert.equal(activityFromTurn(start()).recalled, undefined);
    assert.equal(activityFromTurn(start({ recalled_items: [] })).recalled, undefined);
  });

  it("drops malformed items, bounds the list to 8 and labels to one line of 80 characters", () => {
    const items = [
      { id: null, kind: "ledger", label: "Recent transactions", domain: "finance" },
      { id: "x", kind: "secret", label: "unknown kind", domain: "notes" },
      { id: "y", kind: "memory", label: "   ", domain: "notes" },
      { id: "z", kind: "memory", label: `${"a".repeat(120)}\nsecond line`, domain: "notes" },
      ...Array.from({ length: 20 }, (_, n) => ({
        id: `m${n}`,
        kind: "memory",
        label: `memory ${n}`,
        domain: "notes",
      })),
    ] as unknown as Parameters<typeof recalledItems>[0];
    const kept = recalledItems(items) ?? [];
    assert.equal(kept.length, 8);
    assert.deepEqual(kept[0], { id: null, kind: "ledger", label: "Recent transactions", domain: "finance" });
    assert.equal(canForget(kept[0]!), false, "no id, nothing to forget");
    assert.equal(kept[1]?.label, "a".repeat(80));
    assert.ok(kept.every((item) => item.kind !== ("secret" as string)));
  });

  it("renders the recalled list as text with an accessible Forget button", () => {
    const read = (path: string) =>
      readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
    const messageList = read("./chat/MessageList.tsx");
    const at = messageList.indexOf("function RecalledList(");
    assert.ok(at >= 0);
    const body = messageList.slice(at, messageList.indexOf("\nfunction ", at + 1));
    assert.match(body, /api\.deleteMemory\(id\)/);
    assert.match(body, /aria-label=\{`Forget the memory \$\{item\.label\}`\}/);
    assert.match(body, /canForget\(item\)/);
    assert.doesNotMatch(body, /dangerouslySetInnerHTML/);
  });
});

describe("sibling vision routing and recovery (Issue #95)", () => {
  it("renders Viewed with <model> · Stayed local when vision_routed is true, unchanged otherwise", () => {
    const routed = activityFromTurn(
      start({
        model: "qwen2.5vl:7b",
        pinned_local: true,
        locked_local: true,
        vision_routed: true,
        domains: ["vision"],
      }),
    );
    assert.equal(routed.visionRouted, true);
    assert.equal(hasActivity(routed), true);
    assert.equal(activitySummary(routed), "Viewed with qwen2.5vl:7b · Stayed local");

    const normal = activityFromTurn(
      start({
        model: "gemma3:4b",
        pinned_local: true,
        locked_local: true,
        domains: ["vision"],
      }),
    );
    assert.equal(normal.visionRouted, undefined);
    assert.equal(activitySummary(normal), "Stayed local");
  });

  it("wires VisionModelRecovery for vision_unsupported with owner-clicked install only", () => {
    const read = (path: string) =>
      readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
    const stream = read("./chat/useTurnStream.ts");
    const transcript = read("./chat/ChatTranscript.tsx");
    const recovery = read("./chat/RecoveryAndStarters.tsx");
    assert.match(stream, /ended\.failureCode === "vision_unsupported"/);
    assert.match(transcript, /<VisionModelRecovery[\s\S]*recommendedModel=\{localModels\?\.recommended_vision_model/);
    const at = recovery.indexOf("export function VisionModelRecovery(");
    assert.ok(at >= 0, "VisionModelRecovery exists");
    const body = recovery.slice(at, recovery.indexOf("\nconst STARTER_ICONS", at));
    assert.match(body, /backend === "ollama"/);
    assert.match(body, /api\.pullModel\(recommendedModel\)/);
    assert.match(body, /openSettings\("models"\)/);
    assert.match(body, /ollama pull \$\{recommendedModel\}/);
    assert.match(body, /Copy command/);
    // Never auto-pulls inside an effect.
    const effect = body.slice(body.indexOf("useEffect("), body.indexOf("const command ="));
    assert.doesNotMatch(effect, /pullModel/);
    assert.doesNotMatch(body, /dangerouslySetInnerHTML|Centerpiece/);
  });
});
