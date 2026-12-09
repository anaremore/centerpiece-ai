import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { AskCloudScan, Message, PrivacyPolicy } from "../../api.ts";
import {
  ASK_CLOUD_DISCLOSURE,
  canApproveAskCloud,
  canAskCloudDeidentified,
  deidentifiedCharCounter,
  hardPiiLabel,
  isStrictLocalPolicy,
  MAX_DEIDENTIFIED_CHARS,
  warningCount,
} from "./askCloudModel.ts";

const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

describe("askCloudModel (Issue #91, ADR-074)", () => {
  const balancedPolicy: PrivacyPolicy = {
    domain_policies: {
      audio: "local_only",
      health: "local_only",
      finance: "local_only",
      email: "ask_before_cloud",
      calendar: "ask_before_cloud",
      notes: "ask_before_cloud",
      tasks: "ask_before_cloud",
      smart_home: "local_only",
      activity: "local_only",
      public: "cloud_allowed",
      vision: "local_only",
      media: "ask_before_cloud",
    },
    background_allow_cloud: false,
    monthly_cloud_budget_usd: 10,
  };

  const strictLocalPolicy: PrivacyPolicy = {
    domain_policies: {
      audio: "local_only",
      health: "local_only",
      finance: "local_only",
      email: "local_only",
      calendar: "local_only",
      notes: "local_only",
      tasks: "local_only",
      smart_home: "local_only",
      activity: "local_only",
      public: "ask_before_cloud",
      vision: "local_only",
      media: "local_only",
    },
    background_allow_cloud: false,
    monthly_cloud_budget_usd: 10,
  };

  const pinnedLocalMessage: Message = {
    id: "m1",
    role: "assistant",
    content: "Your labs stayed local.",
    model_used: "local-7b",
    created_at: "2026-12-09T00:00:00Z",
    domains: ["health"],
    pinned_local: true,
  };

  const publicLocalMessage: Message = {
    id: "m2",
    role: "assistant",
    content: "General answer.",
    model_used: "local-7b",
    created_at: "2026-12-09T00:00:00Z",
    domains: ["public"],
    pinned_local: false,
  };

  it("detects StrictLocal and unknown policies fail-closed", () => {
    assert.equal(isStrictLocalPolicy(undefined), true);
    assert.equal(isStrictLocalPolicy(strictLocalPolicy), true);
    assert.equal(isStrictLocalPolicy(balancedPolicy), false);
    assert.equal(
      isStrictLocalPolicy({
        ...balancedPolicy,
        domain_policies: { ...balancedPolicy.domain_policies, public: "local_only" },
      }),
      true,
    );
  });

  it("shows Ask Cloud (De-identified) only on LocalOnly/pinned replies when cloud is configured and not StrictLocal", () => {
    assert.equal(
      canAskCloudDeidentified({
        cloudModel: "claude-sonnet",
        message: pinnedLocalMessage,
        policy: balancedPolicy,
      }),
      true,
    );
    // Hidden without cloud model
    assert.equal(
      canAskCloudDeidentified({
        cloudModel: null,
        message: pinnedLocalMessage,
        policy: balancedPolicy,
      }),
      false,
    );
    // Hidden under StrictLocal
    assert.equal(
      canAskCloudDeidentified({
        cloudModel: "claude-sonnet",
        message: pinnedLocalMessage,
        policy: strictLocalPolicy,
      }),
      false,
    );
    // Hidden on ordinary unpinned public replies (those use the direct ADR-032 chip)
    assert.equal(
      canAskCloudDeidentified({
        cloudModel: "claude-sonnet",
        message: publicLocalMessage,
        policy: balancedPolicy,
      }),
      false,
    );
    // Hidden on user messages
    assert.equal(
      canAskCloudDeidentified({
        cloudModel: "claude-sonnet",
        message: { ...pinnedLocalMessage, role: "user" },
        policy: balancedPolicy,
      }),
      false,
    );
  });

  it("enforces 600-char limit, hard-PII block, SHA-256 presence, and warning acknowledgement", () => {
    const cleanScan: AskCloudScan = {
      has_hard_pii: false,
      hard_pii_categories: [],
      entity_warnings: [],
      overlap_warnings: [],
    };
    const piiScan: AskCloudScan = {
      has_hard_pii: true,
      hard_pii_categories: ["email", "ssn"],
      entity_warnings: [],
      overlap_warnings: [],
    };
    const warnScan: AskCloudScan = {
      has_hard_pii: false,
      hard_pii_categories: [],
      entity_warnings: ['Matches vault contact (notes): "zephyrine okafor"'],
      overlap_warnings: [],
    };

    assert.equal(warningCount(cleanScan), 0);
    assert.equal(warningCount(warnScan), 1);

    // Clean scan + hash -> approvable
    assert.equal(
      canApproveAskCloud({
        text: "How do index funds work?",
        scan: cleanScan,
        approvedSha256: "a".repeat(64),
        ackWarnings: false,
        scanning: false,
        busy: false,
      }),
      true,
    );
    // Hard PII -> ALWAYS blocked even with ackWarnings = true
    assert.equal(
      canApproveAskCloud({
        text: "Contact alice@example.com",
        scan: piiScan,
        approvedSha256: "a".repeat(64),
        ackWarnings: true,
        scanning: false,
        busy: false,
      }),
      false,
    );
    // Warnings -> blocked until ackWarnings = true
    assert.equal(
      canApproveAskCloud({
        text: "Question mentioning a vault name",
        scan: warnScan,
        approvedSha256: "a".repeat(64),
        ackWarnings: false,
        scanning: false,
        busy: false,
      }),
      false,
    );
    assert.equal(
      canApproveAskCloud({
        text: "Question mentioning a vault name",
        scan: warnScan,
        approvedSha256: "a".repeat(64),
        ackWarnings: true,
        scanning: false,
        busy: false,
      }),
      true,
    );
    // Over 600 chars -> blocked
    const longText = "a".repeat(MAX_DEIDENTIFIED_CHARS + 1);
    assert.equal(deidentifiedCharCounter(longText).over, true);
    assert.equal(
      canApproveAskCloud({
        text: longText,
        scan: cleanScan,
        approvedSha256: "a".repeat(64),
        ackWarnings: true,
        scanning: false,
        busy: false,
      }),
      false,
    );
    // While scanning or missing hash -> blocked
    assert.equal(
      canApproveAskCloud({
        text: "General question?",
        scan: cleanScan,
        approvedSha256: undefined,
        ackWarnings: false,
        scanning: false,
        busy: false,
      }),
      false,
    );
    assert.equal(
      canApproveAskCloud({
        text: "General question?",
        scan: cleanScan,
        approvedSha256: "a".repeat(64),
        ackWarnings: false,
        scanning: true,
        busy: false,
      }),
      false,
    );

    assert.equal(hardPiiLabel("email"), "Email address");
    assert.equal(hardPiiLabel("api_key"), "API key or bearer token");
  });

  it("enforces lazy AskCloudModal loading, honest disclosure copy, zero brand hardcoding, and zero raw HTML injection", () => {
    const chatSrc = read(["..", "Chat.tsx"].join("/"));
    const modalSrc = read("./AskCloudModal.tsx");
    const modelSrc = read("./askCloudModel.ts");
    const listSrc = read("./MessageList.tsx");
    const transcriptSrc = read("./ChatTranscript.tsx");

    // AskCloudModal MUST be lazy-loaded so the core web bundle stays < 120 KiB gzip.
    assert.match(chatSrc, /lazy\(\(\)\s*=>\s*import\(["']\.\/chat\/AskCloudModal["']\)\)/u);
    assert.doesNotMatch(chatSrc, /import\s+.*AskCloudModal\s+from\s+["']\.\/chat\/AskCloudModal/u);

    // Honest disclosure must mention 0 chat history, 0 tools, account linking, and untrusted local join.
    assert.match(ASK_CLOUD_DISCLOSURE, /0 chat history, 0 tools/u);
    assert.match(ASK_CLOUD_DISCLOSURE, /link this request to your account/u);
    assert.match(ASK_CLOUD_DISCLOSURE, /untrusted external input and joined locally/u);

    // Mineral semantic warning tokens (no raw amber Tailwind colors), unmount timer cleanup, and [New Draft] recovery.
    assert.doesNotMatch(modalSrc, /amber-\d+/u, "AskCloudModal must use Mineral semantic tokens");
    assert.match(modalSrc, /border-ask\/40 bg-ask\/10/u);
    assert.match(modalSrc, /clearTimeout/u, "AskCloudModal must clean up debounce timer on unmount");
    assert.match(modalSrc, /New Draft/u, "AskCloudModal must offer in-modal [New Draft] recovery");

    const forbiddenHtml = new RegExp(["dangerously", "SetInnerHTML"].join(""), "u");
    const forbiddenBrand = new RegExp(["center", "piece"].join(""), "iu");
    const targets: readonly (readonly [string, string])[] = [
      ["AskCloudModal.tsx", modalSrc],
      ["askCloudModel.ts", modelSrc],
      ["MessageList.tsx", listSrc],
      ["ChatTranscript.tsx", transcriptSrc],
    ];
    for (const [name, src] of targets) {
      assert.doesNotMatch(src, forbiddenHtml, `${name} must not inject raw HTML`);
      assert.doesNotMatch(src, forbiddenBrand, `${name} must not hardcode working brand title`);
    }
  });
});
