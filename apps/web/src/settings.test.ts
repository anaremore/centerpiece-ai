import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { Discovery, SetupStatus } from "./api.ts";
import {
  cameFromChatList,
  chatBackState,
  chatUrl,
  isChatDetail,
  resolveSettingsTab,
  routeOf,
  settingsTabs,
  settingsUrl,
} from "./settingsRoute.ts";
import {
  CLI_MODEL_CHOICES,
  enabledProfiles,
  modelChoices,
  preselect,
  profileRows,
} from "./views/setupModel.ts";

/** Issue #34: Settings replaces Privacy & Devices and the re-opened wizard. */

function discovery(overrides: Partial<Discovery> = {}): Discovery {
  return {
    local_servers: [
      {
        kind: "ollama",
        label: "Ollama",
        backend: "ollama",
        base_url: "http://127.0.0.1:11434",
        reachable: true,
        models: [
          { name: "qwen3:8b", size_bytes: null },
          { name: "gemma3:12b", size_bytes: null },
        ],
      },
    ],
    audio_servers: [],
    clis: [
      { provider: "claude", installed: true, version: "1" },
      { provider: "codex", installed: true, version: "1" },
    ],
    cli_profiles: [
      { provider: "claude", folder: ".claude", config_dir: null, is_default: true, signed_in: true },
      { provider: "codex", folder: ".codex", config_dir: null, is_default: true, signed_in: true },
      {
        provider: "claude",
        folder: ".claude-work",
        config_dir: "/home/u/.claude-work",
        is_default: false,
        signed_in: true,
      },
    ],
    hardware: { gpu_name: null, memory_gib: null, unified_memory: false },
    recommendation: { models: ["qwen3:8b"], installed_pick: "qwen3:8b", installed_on: "ollama" },
    ...overrides,
  };
}

function status(overrides: Partial<SetupStatus> = {}, saved: SetupStatus["settings"]["cloud_cli_profiles"] | null = null): SetupStatus {
  return {
    completed: true,
    active_preset: "balanced_ask",
    managed_by_config: { local_model: false, cloud: false, privacy: false, audio: false },
    // The daemon sends `null` for a field never saved.
    settings: { completed: true, cloud_cli_profiles: saved as never },
    effective: {
      local_llm_backend: "ollama",
      local_llm_base_url: "http://127.0.0.1:11434",
      local_llm_model: "gemma3:12b",
      cloud_models: [],
      audio_stt: false,
    },
    relay_configured: false,
    ...overrides,
  };
}

describe("Day-2 Settings never silently overwrite what is in use", () => {
  it("shows the model in use, not discovery's pick, once setup is done", () => {
    assert.deepEqual(preselect(discovery(), status()), {
      backend: "ollama",
      base_url: "http://127.0.0.1:11434",
      model: "gemma3:12b",
    });
  });

  it("still starts from discovery's installed pick on first run", () => {
    assert.equal(preselect(discovery(), status({ completed: false }))?.model, "qwen3:8b");
  });

  it("hydrates saved CLI profiles in their order and appends new ones unchecked", () => {
    const rows = profileRows(
      discovery(),
      status({}, [
        { provider: "claude", label: "claude-work", config_dir: "/home/u/.claude-work" },
        { provider: "codex", label: "codex", config_dir: null },
      ]),
    );
    assert.deepEqual(
      rows.map((row) => [row.folder, row.enabled]),
      [
        [".claude-work", true],
        [".codex", true],
        [".claude", false],
      ],
    );
    // Saving them again sends back exactly the saved failover order.
    assert.deepEqual(enabledProfiles(rows), [
      { provider: "claude", label: "claude-work", config_dir: "/home/u/.claude-work" },
      { provider: "codex", label: "codex", config_dir: null },
    ]);
  });

  it("keeps a saved empty list (no cloud model) and a saved profile discovery no longer finds", () => {
    assert.deepEqual(
      profileRows(discovery(), status({}, [])).map((row) => row.enabled),
      [false, false, false],
    );
    const gone = profileRows(discovery(), status({}, [{ provider: "gemini", label: "gemini", config_dir: null }]));
    assert.deepEqual(enabledProfiles(gone), [{ provider: "gemini", label: "gemini", config_dir: null }]);
  });

  it("keeps each profile's model, and sends none for the CLI's default (Issue #96)", () => {
    const rows = profileRows(
      discovery(),
      status({}, [
        { provider: "claude", label: "claude-work", config_dir: "/home/u/.claude-work", model: "opus" },
        { provider: "codex", label: "codex", config_dir: null, model: null },
      ]),
    );
    assert.equal(rows[0]?.model, "opus");
    assert.equal(rows[1]?.model, null);
    assert.deepEqual(enabledProfiles(rows), [
      { provider: "claude", label: "claude-work", config_dir: "/home/u/.claude-work", model: "opus" },
      { provider: "codex", label: "codex", config_dir: null },
    ]);
    // A blank model is the default, never an empty string the daemon would have to refuse.
    const blank = rows.map((row) => ({ ...row, model: "  " }));
    assert.ok(enabledProfiles(blank).every((profile) => !("model" in profile)));
  });

  it("offers the default, each CLI's own models, and a saved model it does not list", () => {
    assert.deepEqual(modelChoices("claude"), ["", "sonnet", "opus", "haiku"]);
    assert.deepEqual(modelChoices("claude", "opus"), ["", "sonnet", "opus", "haiku"]);
    assert.deepEqual(modelChoices("claude", "claude-opus-5-5"), [
      "",
      "sonnet",
      "opus",
      "haiku",
      "claude-opus-5-5",
    ]);
    for (const [provider, models] of Object.entries(CLI_MODEL_CHOICES)) {
      for (const model of models) {
        // Never something a CLI could read as a flag (the daemon checks again).
        assert.match(model, /^[A-Za-z0-9][A-Za-z0-9._:/@\-[\]]*$/u, `${provider}: ${model}`);
      }
    }
  });

  it("puts a model picker on every CLI profile row in Models & Voice", () => {
    const setup = readFileSync(new URL("./views/setup/ModelsVoiceSection.tsx", import.meta.url), "utf8");
    assert.match(setup, /aria-label=\{`Model for \$\{row\.folder\}`\}/u);
    assert.match(setup, /modelChoices\(row\.provider, row\.model\)/u);
    assert.match(setup, /"Default model"/u);
  });

  it("enables every signed-in profile when nothing was saved yet", () => {
    assert.deepEqual(
      profileRows(discovery(), status({ completed: false })).map((row) => row.enabled),
      [true, true, true],
    );
  });
});

describe("Settings tabs and routes", () => {
  it("maps the former /privacy view to Settings → Privacy", () => {
    assert.deepEqual(routeOf("/privacy", ""), { id: "settings", tab: "privacy" });
    assert.deepEqual(routeOf("/settings", "?tab=devices"), { id: "settings", tab: "devices" });
    assert.deepEqual(routeOf("/settings", ""), { id: "settings", tab: undefined });
    assert.deepEqual(routeOf("/pulse", "?tab=devices"), { id: "pulse" });
    assert.equal(settingsUrl("models"), "/settings?tab=models");
  });

  // Issue #64: Chat is the root, and its list / new chat / thread are addresses of their own.
  it("opens Chat at /, and names the list, a new chat and a thread under /chat", () => {
    const id = "0b7e9a52-3c1d-4f7a-9e2b-6d8c1a4f5e30";
    assert.deepEqual(routeOf("/", ""), { id: "chat" });
    assert.deepEqual(routeOf("", ""), { id: "chat" });
    assert.deepEqual(routeOf("/chat", ""), { id: "chat" });
    assert.deepEqual(routeOf("/chat/", ""), { id: "chat" });
    assert.deepEqual(routeOf("/chat/new", ""), { id: "chat", chat: "new" });
    assert.deepEqual(routeOf(`/chat/${id}`, ""), { id: "chat", chat: id });
    assert.deepEqual(routeOf(`/chat/${id}/`, "?tab=x"), { id: "chat", chat: id });
    assert.deepEqual(routeOf("/settings", "?tab=privacy"), { id: "settings", tab: "privacy" });
    assert.deepEqual(routeOf("/memory", ""), { id: "memory" });
  });

  it("never treats a nested or odd path as a thread id or another view", () => {
    for (const path of ["/chat/a/b", "/chat/%2e%2e", "/chat/..", "/chat/a b", `/chat/${"x".repeat(129)}`]) {
      assert.deepEqual(routeOf(path, ""), { id: "chat" }, path);
    }
    // Not a known view: the shell falls back to Chat.
    assert.notEqual(routeOf("/settings/extra", "?tab=privacy").id, "settings");
    assert.notEqual(routeOf("/pulse/x", "").id, "pulse");
  });

  it("builds chat URLs that parse back to the same route", () => {
    for (const chat of [undefined, "new", "0b7e9a52-3c1d-4f7a-9e2b-6d8c1a4f5e30"]) {
      const url = chatUrl(chat);
      assert.deepEqual(routeOf(url, ""), chat === undefined ? { id: "chat" } : { id: "chat", chat });
      assert.equal(isChatDetail(chat), chat !== undefined);
    }
    assert.equal(chatUrl(undefined), "/chat");
    assert.equal(chatUrl("new"), "/chat/new");
  });

  it("marks only entries pushed from the chat list for the header's Back to pop", () => {
    assert.equal(cameFromChatList(chatBackState(true)), true);
    assert.equal(cameFromChatList(chatBackState(false)), false);
    for (const state of [null, undefined, "chatBack", { chatBack: "true" }, { chatBack: 1 }, {}]) {
      assert.equal(cameFromChatList(state), false, JSON.stringify(state));
    }
  });

  it("offers all six tabs on loopback, starting at Connections", () => {
    assert.deepEqual(
      settingsTabs(false).map((tab) => tab.id),
      ["connections", "models", "usage", "notifications", "privacy", "devices"],
    );
    assert.equal(resolveSettingsTab(undefined, false), "connections");
    assert.equal(resolveSettingsTab("models", false), "models");
    assert.equal(resolveSettingsTab("nonsense", false), "connections");
  });

  it("offers a paired device only Privacy (first), Usage, Notifications and Devices, never a loopback-only tab", () => {
    assert.deepEqual(
      settingsTabs(true).map((tab) => tab.id),
      ["privacy", "usage", "notifications", "devices"],
    );
    assert.equal(resolveSettingsTab("usage", true), "usage");
    assert.equal(resolveSettingsTab("usage", false), "usage");
    assert.equal(settingsUrl("usage"), "/settings?tab=usage");
    assert.equal(resolveSettingsTab(undefined, true), "privacy");
    assert.equal(resolveSettingsTab("connections", true), "privacy");
    assert.equal(resolveSettingsTab("models", true), "privacy");
    assert.equal(resolveSettingsTab("devices", true), "devices");
    // Issue #72: Settings → Notifications on this machine and on paired phones alike.
    assert.equal(resolveSettingsTab("notifications", true), "notifications");
    assert.equal(resolveSettingsTab("notifications", false), "notifications");
    assert.equal(settingsUrl("notifications"), "/settings?tab=notifications");
  });
});

describe("Settings source invariants", () => {
  const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

  it("puts Chats first in the tab bar and opens Chat by default (Issue #64)", () => {
    const app = source("./App.tsx");
    const views = app.slice(app.indexOf("const VIEWS = ["), app.indexOf("] as const;"));
    assert.deepEqual(
      [...views.matchAll(/id: "(\w+)"/gu)].map((match) => match[1]),
      ["chat", "pulse", "memory", "settings"],
    );
    assert.match(views, /\{ id: "chat", label: "Chats", short: "Chats"/u);
    assert.match(app, /VIEWS\.find\(\(item\) => item\.id === id\)\?\.id \?\? "chat"/u);
    // Pulse opens a thread by its address, so Chat opens it whether or not it has mounted.
    assert.match(app, /<Pulse open=\{open\} openThread=\{openChat\} \/>/u);
  });

  it("loads Settings lazily and drops the wizard re-open hack", () => {
    const app = source("./App.tsx");
    assert.match(app, /lazy\(\(\) =>\s*import\("\.\/views\/Settings"\)/u);
    assert.doesNotMatch(app, /completed: false/u);
    assert.doesNotMatch(app, /OPEN_SETUP_EVENT/u);
    assert.doesNotMatch(source("./views/Privacy.tsx"), /Run setup wizard/u);
  });

  it("is an accessible, brand-neutral tab list without raw HTML", () => {
    const settings = source("./views/Settings.tsx");
    assert.match(settings, /role="tablist"/u);
    assert.match(settings, /role="tab"/u);
    assert.match(settings, /aria-selected=/u);
    // Issue #94: one row that scrolls sideways (no scrollbar), the selected tab brought into view.
    assert.match(settings, /flex-nowrap gap-1 overflow-x-auto/u);
    assert.match(settings, /"scrollbar-none /u);
    assert.doesNotMatch(settings, /flex-wrap/u);
    assert.match(settings, /scrollIntoView\(\{ inline: "center", block: "nearest"/u);
    assert.match(settings, /prefers-reduced-motion: reduce/u);
    assert.doesNotMatch(settings, /dangerouslySetInnerHTML/u);
    assert.doesNotMatch(settings, /centerpiece/iu);
  });

  it("has a 1-tap web search switch in Privacy, off unless set and only on this machine (Issue #96)", () => {
    const privacy = source("./views/Privacy.tsx");
    assert.match(privacy, /"Web search on public questions"/u);
    assert.match(
      privacy,
      /Off by default\. Allows web search on Public questions only — by cloud CLIs, or by this app for local and API models — never on personal domains\./u,
    );
    assert.match(privacy, /checked=\{current\.allow_cloud_web_search \?\? false\}/u);
    assert.match(privacy, /disabled=\{!onThisMachine \|\| locked \|\| pending\.has\("web_search"\)\}/u);
    assert.match(
      privacy,
      /change\(\["web_search"\], \(prev\) => \(\{ \.\.\.prev, allow_cloud_web_search: allow \}\)\)/u,
    );
    assert.doesNotMatch(privacy, /dangerouslySetInnerHTML/u);
    assert.doesNotMatch(privacy, /centerpiece/iu);
  });

  it("saves Models & Voice field by field through PUT /setup/settings", () => {
    const setup = source("./views/setup/ModelsVoiceSection.tsx");
    const editor = setup.slice(setup.indexOf("function ModelsVoiceEditor"), setup.indexOf("function useSerialSave"));
    assert.ok(editor.length > 0);
    assert.match(setup, /api\.saveSettings\(settings\)/u);
    assert.doesNotMatch(editor, /completeSetup/u);
    for (const field of ["local_llm_model", "cloud_cli_profiles", "audio_stt_base_url", "audio_tts_base_url"]) {
      assert.match(editor, new RegExp(field, "u"));
    }
  });
});
