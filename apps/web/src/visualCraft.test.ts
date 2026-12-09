import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { Message } from "./api.ts";
import { trustBadge, trustLabel } from "./components/badgeModel.ts";
import {
  filterCommands,
  groupCommands,
  OPEN_PALETTE_EVENT,
  PALETTE_GROUPS,
  type PaletteItem,
} from "./components/commandPaletteModel.ts";
import { DOMAIN_INK, INK_FILL, INK_WELL, kindInk } from "./components/domainInk.ts";
import { applyTheme, syncThemeColor, THEME_COLOR } from "./theme.ts";
import { type ComposerKey, lastUserMessage, recallsLastMessage } from "./views/turnActivity.ts";

/**
 * Issue #82: Flagship visual craft & performance spine. Pure helpers are tested directly; the
 * CSS, the Tailwind classes and the JSX wiring are pinned by reading their source, as in
 * `responsive.test.ts`.
 */
const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
const css = source("./index.css");

/** The declarations of the first rule whose selector line is exactly `selector {`. */
function rule(text: string, selector: string): string {
  const start = text.indexOf(`${selector} {`);
  assert.ok(start >= 0, `a "${selector}" rule`);
  const open = text.indexOf("{", start);
  let depth = 0;
  for (let at = open; at < text.length; at++) {
    if (text[at] === "{") depth++;
    else if (text[at] === "}" && --depth === 0) return text.slice(open + 1, at);
  }
  throw new Error(`unclosed "${selector}"`);
}

const token = (block: string, name: string) =>
  block.match(new RegExp(`--${name}:\\s*([^;]+);`, "u"))?.[1]?.trim();

describe("warm obsidian / archival paper tokens", () => {
  const dark = rule(css, ":root");
  const systemLight = rule(rule(css, "@media (prefers-color-scheme: light)"), ':root:not([data-theme="dark"])');
  const explicitLight = rule(css, ':root[data-theme="light"]');

  it("is warm obsidian in the dark and archival paper in the light", () => {
    assert.equal(token(dark, "bg"), "#111110");
    assert.equal(token(systemLight, "bg"), "#f6f5f1");
    assert.equal(token(explicitLight, "bg"), "#f6f5f1");
  });

  it("adds a --float surface to every scheme and exposes it to Tailwind", () => {
    for (const block of [dark, systemLight, explicitLight]) assert.ok(token(block, "float"));
    assert.match(css, /--color-float: var\(--float\);/u);
  });

  it("keeps the three privacy hues exactly as they were", () => {
    const hues = { local: ["#7ed4a6", "#14693f"], cloud: ["#8db7fb", "#1f55b0"], ask: ["#e8b96c", "#80510a"] };
    for (const [name, [inDark, inLight]] of Object.entries(hues)) {
      assert.equal(token(dark, name), inDark, `dark --${name}`);
      assert.equal(token(systemLight, name), inLight, `system light --${name}`);
      assert.equal(token(explicitLight, name), inLight, `explicit light --${name}`);
    }
  });

  it("keeps both light blocks identical, so System and an explicit Light never drift", () => {
    const normalise = (block: string) => block.replace(/\s+/gu, " ").trim();
    assert.equal(normalise(systemLight), normalise(explicitLight));
  });

  it("leaves no cold green-tinted neutral behind", () => {
    for (const cold of ["#0b0d0c", "#121514", "#191d1c", "#f6f7f6", "#eff2f0"]) {
      assert.ok(!css.includes(cold), `index.css still has ${cold}`);
    }
  });
});

describe("theme-color follows the theme", () => {
  function fakeMeta(media: string) {
    const attrs = new Map([
      ["media", media],
      ["content", "unset"],
    ]);
    return {
      attrs,
      getAttribute: (name: string) => attrs.get(name) ?? null,
      setAttribute: (name: string, value: string) => void attrs.set(name, value),
    };
  }
  const metas = () => [fakeMeta("(prefers-color-scheme: dark)"), fakeMeta("(prefers-color-scheme: light)")];
  const contents = (list: ReturnType<typeof metas>) => list.map((meta) => meta.attrs.get("content"));

  it("paints both tags in the chosen scheme's page colour", () => {
    const light = metas();
    syncThemeColor("light", light);
    assert.deepEqual(contents(light), ["#f6f5f1", "#f6f5f1"]);
    const dark = metas();
    syncThemeColor("dark", dark);
    assert.deepEqual(contents(dark), ["#111110", "#111110"]);
  });

  it("gives each tag back its own scheme's colour on System", () => {
    const list = metas();
    syncThemeColor("light", list);
    syncThemeColor("system", list);
    assert.deepEqual(contents(list), ["#111110", "#f6f5f1"]);
  });

  it("is applied together with data-theme", () => {
    const attrs = new Map<string, string>();
    const root = {
      setAttribute: (name: string, value: string) => void attrs.set(name, value),
      removeAttribute: (name: string) => void attrs.delete(name),
    };
    const list = metas();
    applyTheme("light", root, list);
    assert.equal(attrs.get("data-theme"), "light");
    assert.deepEqual(contents(list), ["#f6f5f1", "#f6f5f1"]);
  });

  it("matches index.html, the --bg tokens and the manifest", () => {
    const html = source("../index.html");
    assert.match(html, new RegExp(`content="${THEME_COLOR.dark}" media="\\(prefers-color-scheme: dark\\)"`, "u"));
    assert.match(html, new RegExp(`content="${THEME_COLOR.light}" media="\\(prefers-color-scheme: light\\)"`, "u"));
    assert.equal(token(rule(css, ":root"), "bg"), THEME_COLOR.dark);
    assert.equal(token(rule(css, ':root[data-theme="light"]'), "bg"), THEME_COLOR.light);
    const vite = source("../vite.config.ts");
    assert.match(vite, /background_color: THEME_COLOR\.dark,/u);
    assert.match(vite, /theme_color: THEME_COLOR\.dark,/u);
  });
});

describe("motion spine", () => {
  const motion = rule(css, "@media (prefers-reduced-motion: no-preference)");

  it("lets dialogs and their backdrop rise in with @starting-style, only when motion is welcome", () => {
    const starting = rule(motion, "@starting-style");
    assert.match(rule(starting, "dialog[open]"), /opacity: 0;/u);
    assert.match(rule(starting, "dialog[open]"), /translate: 0 6px;/u);
    assert.match(rule(starting, "dialog[open]"), /scale: 0\.98;/u);
    assert.match(rule(starting, "dialog[open]::backdrop"), /opacity: 0;/u);
    assert.ok(!/@starting-style/u.test(css.replace(motion, "")), "no entry motion outside the media query");
  });

  it("runs for 140 ms on the shared easing", () => {
    const easing = "140ms cubic-bezier(0.2, 0.8, 0.2, 1)";
    const dialog = rule(motion, "dialog[open]");
    for (const property of ["opacity", "translate", "scale"]) {
      assert.ok(dialog.includes(`${property} ${easing}`), `dialog ${property}`);
    }
    assert.ok(rule(motion, "dialog[open]::backdrop").includes(`opacity ${easing}`));
  });

  it("still switches every transition off under prefers-reduced-motion: reduce", () => {
    assert.match(rule(css, "@media (prefers-reduced-motion: reduce)"), /transition: none !important;/u);
  });
});

describe("content-visibility rows", () => {
  it("defines cv-row with a remembered 44px placeholder height", () => {
    const cv = rule(css, "@utility cv-row");
    assert.match(cv, /content-visibility: auto;/u);
    assert.match(cv, /contain-intrinsic-size: auto 44px;/u);
  });

  it("puts it on every timeline row", () => {
    assert.match(source("./components/Timeline.tsx"), /<li key=\{item\.id\} className="cv-row /u);
  });

  it("leaves table rows alone, where CSS containment does not apply", () => {
    const table = source("./components/DataTable.tsx");
    assert.doesNotMatch(table, /<tr[^>]*cv-row/u);
    // Issue #94: the phone's stacked list rows are list items, where it does apply.
    assert.match(table, /<li key=\{rowKey\(row\)\} className="cv-row /u);
  });
});

describe("silence-by-default badges", () => {
  it("says nothing about the user's own content", () => {
    assert.equal(trustBadge("trusted_user"), null);
    assert.equal(trustBadge("trusted_user", true), null);
  });

  it("tags outside content in neutral, and in amber only while it waits on a decision", () => {
    assert.deepEqual(trustBadge("untrusted_external"), { tone: "neutral", label: "External" });
    assert.deepEqual(trustBadge("untrusted_external", true), { tone: "ask", label: "External" });
  });

  it("still names the source in a copied table", () => {
    assert.equal(trustLabel.trusted_user, "From you");
    assert.match(source("./views/TasksMemory.tsx"), /tsv: \(task\) => trustLabel\[task\.trust\],/u);
  });

  it("escalates only on Pulse's pending approval and cloud consent", () => {
    const pulse = source("./views/Pulse.tsx");
    const escalated = pulse.match(/<TrustBadge [^>]*escalate=/gu) ?? [];
    assert.equal(escalated.length, 2);
    assert.match(pulse, /<TrustBadge trust=\{approval\.trust\} escalate=\{!expired\} \/>/u);
    assert.match(pulse, /<TrustBadge trust=\{consent\.trust\} escalate=\{left !== 0\} \/>/u);
  });

  it("keeps green and blue for where data goes, not for status", () => {
    const pulse = source("./views/Pulse.tsx");
    assert.match(pulse, /read_only: "neutral",/u);
    assert.match(pulse, /succeeded: "neutral",/u);
    assert.ok(!/<Badge tone="cloud">\s*\{approval\.server_name\}/u.test(pulse), "a tool is not the cloud");
    assert.ok(!pulse.includes('tone={job.status.enabled ? "local"'), "Active is not a privacy state");
    assert.ok(!pulse.includes('job.allow_cloud ? "cloud" : "local"'), "silence = local");
    assert.match(pulse, /\{job\.allow_cloud && <Badge tone="cloud">Cloud<\/Badge>\}/u);
  });

  it("gives an approval the amber hairline only while it can still be decided", () => {
    assert.match(source("./views/Pulse.tsx"), /\$\{expired \? "border-line" : "border-ask\/40"\}/u);
  });
});

describe("calm Pulse disclosures", () => {
  it("makes Runs a quiet, labelled disclosure", () => {
    const pulse = source("./views/Pulse.tsx");
    assert.match(pulse, /look="ghost"\s+aria-expanded=\{expanded\}\s+aria-controls=\{`runs-\$\{job\.id\}`\}/u);
    assert.ok(!pulse.includes('look={expanded ? "primary" : "secondary"}'));
    assert.match(pulse, /<div id=\{`runs-\$\{job\.id\}`\}/u);
  });
});

describe("Tasks & Memory polish", () => {
  const tasks = source("./views/TasksMemory.tsx");

  it("draws task checkboxes as squircles", () => {
    assert.match(tasks, /type="checkbox"\s+className="squircle-check align-middle"/u);
    assert.ok(!tasks.includes("accent-local"), "done is not a privacy state");
    const box = rule(css, "@utility squircle-check");
    assert.match(box, /appearance: none;/u);
    assert.match(rule(box, "&:checked"), /background-image: var\(--tick\);/u);
    assert.ok(token(rule(css, ":root"), "tick"));
    assert.ok(token(rule(css, ':root[data-theme="light"]'), "tick"));
  });

  it("switches Tasks | Memory on a phone and shows both from md up", () => {
    assert.match(tasks, /role="group"\s+aria-label="Show"\s+className="[^"]*md:hidden"/u);
    assert.match(tasks, /aria-pressed=\{pane === choice\.id\}/u);
    assert.match(tasks, /pane === "tasks" \? "" : "max-md:hidden"/u);
    assert.match(tasks, /pane === "memory" \? "" : "max-md:hidden"/u);
  });
});

describe("grouped command palette", () => {
  const item = (id: string, group?: PaletteItem["group"]): PaletteItem => ({ id, label: id, group });

  it("orders the sections Actions, Navigation, Recent Chats, Chats", () => {
    assert.deepEqual([...PALETTE_GROUPS], ["Actions", "Navigation", "Recent Chats", "Chats"]);
    const sections = groupCommands([
      item("recent", "Recent Chats"),
      item("go", "Navigation"),
      item("new"),
      item("hit", "Chats"),
      item("theme", "Actions"),
    ]);
    assert.deepEqual(
      sections.map((section) => [section.group, section.items.map((entry) => entry.id)]),
      [
        ["Actions", ["new", "theme"]],
        ["Navigation", ["go"]],
        ["Recent Chats", ["recent"]],
        ["Chats", ["hit"]],
      ],
    );
  });

  it("keeps the ranking inside a section and drops empty ones", () => {
    const items = [
      { id: "a", label: "Go to Settings", group: "Navigation" as const },
      { id: "b", label: "Settings: Privacy", group: "Navigation" as const },
      { id: "c", label: "Switch theme" },
    ];
    const ranked = filterCommands(items, "settings");
    const sections = groupCommands(ranked);
    assert.deepEqual(sections.map((section) => section.group), ["Navigation"]);
    assert.deepEqual(
      sections[0]?.items.map((entry) => entry.id),
      ranked.map((entry) => entry.id),
    );
  });

  it("renders each section as a labelled group of the listbox", () => {
    const palette = source("./components/CommandPalette.tsx");
    assert.match(palette, /const sections = groupCommands\(/u);
    assert.match(palette, /const shown = sections\.flatMap\(\(section\) => section\.items\);/u);
    assert.match(palette, /role="group" aria-labelledby=\{`\$\{listId\}-g\$\{index\}`\}/u);
    assert.match(palette, /id=\{`\$\{listId\}-g\$\{index\}`\}/u);
    // An IDREF is split on spaces, so a section's name ("Recent Chats") can never be its id.
    assert.ok(!palette.includes("${listId}-${group}"));
  });

  it("files views and Settings tabs under Navigation", () => {
    const app = source("./App.tsx");
    assert.equal(app.match(/group: "Navigation" as const,/gu)?.length, 6);
  });

  it("lists recent chats before anything is typed", () => {
    const search = source("./components/PaletteChatSearch.tsx");
    assert.match(search, /group: "Recent Chats" as const,/u);
    assert.match(search, /group: "Chats" as const,/u);
  });

  it("can be opened from a phone's header", () => {
    assert.equal(OPEN_PALETTE_EVENT, "cp:open-palette");
    const app = source("./App.tsx");
    assert.match(app, /window\.addEventListener\(OPEN_PALETTE_EVENT, onOpenPalette\);/u);
    assert.match(app, /window\.removeEventListener\(OPEN_PALETTE_EVENT, onOpenPalette\);/u);
    const trigger = /aria-label="Quick actions"\s+aria-haspopup="dialog"\s+className="[^"]*size-11[^"]*"/u;
    assert.match(app, trigger, "the views' phone header");
    assert.match(app.slice(app.indexOf('aria-haspopup="dialog"')), /md:hidden/u);
    const sidebar = source("./views/chat/ThreadSidebar.tsx");
    assert.match(sidebar, /window\.dispatchEvent\(new Event\(OPEN_PALETTE_EVENT\)\)/u);
    assert.match(sidebar, trigger, "the chat list's header");
  });
});

describe("↑ to edit the last message", () => {
  let nextId = 0;
  const message = (role: Message["role"], content = "hi"): Message => ({
    id: `m${++nextId}`,
    role,
    content,
    model_used: null,
    created_at: "2026-12-07T10:00:00Z",
  });
  const up: ComposerKey = {
    key: "ArrowUp",
    altKey: false,
    ctrlKey: false,
    metaKey: false,
    shiftKey: false,
    isComposing: false,
  };
  const idle = { draft: "", files: 0, busy: false, editing: false };

  it("finds the newest message the user sent", () => {
    const first = message("user", "first");
    const last = message("user", "last");
    assert.equal(lastUserMessage([first, message("assistant"), last, message("assistant")]), last);
    assert.equal(lastUserMessage([message("assistant")]), undefined);
    assert.equal(lastUserMessage([]), undefined);
  });

  it("recalls on a bare ↑ in an empty, idle composer", () => {
    assert.equal(recallsLastMessage(up, idle), true);
  });

  it("never replaces what is typed, attached, streaming or already being edited", () => {
    assert.equal(recallsLastMessage(up, { ...idle, draft: "half a thought" }), false);
    assert.equal(recallsLastMessage(up, { ...idle, draft: " " }), false);
    assert.equal(recallsLastMessage(up, { ...idle, files: 1 }), false);
    assert.equal(recallsLastMessage(up, { ...idle, busy: true }), false);
    assert.equal(recallsLastMessage(up, { ...idle, editing: true }), false);
  });

  it("leaves other keys, modified ↑ and IME composition alone", () => {
    assert.equal(recallsLastMessage({ ...up, key: "ArrowDown" }, idle), false);
    for (const modifier of ["altKey", "ctrlKey", "metaKey", "shiftKey", "isComposing"] as const) {
      assert.equal(recallsLastMessage({ ...up, [modifier]: true }, idle), false, modifier);
    }
  });

  it("is wired into the Chat composer through the non-destructive Edit & resend", () => {
    const chat = source("./views/Chat.tsx");
    const composer = source("./views/chat/ComposerBar.tsx");
    assert.match(chat, /const last = lastUserMessage\(messages\);\s+if \(!last\) return false;\s+editAndResend\(last\);/u);
    assert.match(composer, /recallsLastMessage\(\s*\{[\s\S]*?\},\s*\{ draft, files: files\.length, busy: waiting, editing \},\s*\) &&\s*onRecallLast\(\)/u);
    // Edit & resend still keeps the earlier draft for Cancel.
    assert.match(chat, /setEditing\(\(current\) => current \?\? \{ previousDraft: draft \}\);/u);
  });
});

describe("mineral / archival inks (Issue #93)", () => {
  const dark = rule(css, ":root");
  const systemLight = rule(rule(css, "@media (prefers-color-scheme: light)"), ':root:not([data-theme="dark"])');
  const explicitLight = rule(css, ':root[data-theme="light"]');
  const inks: Record<string, [string, string]> = {
    accent: ["#d98a63", "#9e4722"],
    "accent-soft": ["rgba(217, 138, 99, 0.14)", "rgba(158, 71, 34, 0.10)"],
    lamp: ["#eab364", "#94580c"],
    "ink-plum": ["#c497cf", "#6e397a"],
    "ink-indigo": ["#a59ff0", "#4840a3"],
    "ink-rose": ["#e0919c", "#9c3547"],
    "ink-ochre": ["#d6b772", "#7a5c16"],
  };

  it("defines every ink in the dark and both light blocks", () => {
    for (const [name, [inDark, inLight]] of Object.entries(inks)) {
      assert.equal(token(dark, name), inDark, `dark --${name}`);
      assert.equal(token(systemLight, name), inLight, `system light --${name}`);
      assert.equal(token(explicitLight, name), inLight, `explicit light --${name}`);
    }
  });

  it("never reuses a privacy hue as an ink", () => {
    const privacy = new Set(
      ["local", "cloud", "ask"].flatMap((name) => [token(dark, name), token(explicitLight, name)]),
    );
    for (const [name, values] of Object.entries(inks)) {
      for (const value of values) assert.ok(!privacy.has(value), `--${name} copies a privacy hue`);
    }
  });

  it("exposes the inks to Tailwind", () => {
    const theme = rule(css, "@theme inline");
    for (const name of ["accent", "lamp", "ink-plum", "ink-indigo", "ink-rose", "ink-ochre"]) {
      assert.ok(theme.includes(`--color-${name}: var(--${name});`), `--color-${name}`);
    }
  });

  it("selects text in terracotta, not the cloud's blue", () => {
    const selection = rule(rule(css, "@layer base"), "::selection");
    assert.match(selection, /color-mix\(in oklab, var\(--accent\) 26%, transparent\)/u);
    assert.ok(!/--(cloud|local|ask)/u.test(selection));
  });

  it("lights the empty chat with the faintest brass", () => {
    assert.match(
      rule(css, "@utility lamp-wash"),
      /radial-gradient\(\s*560px circle at 50% 0%,\s*color-mix\(in oklab, var\(--lamp\) 4%, transparent\),\s*transparent\s*\)/u,
    );
    assert.match(source("./views/chat/ChatTranscript.tsx"), /className="lamp-wash pointer-events-none absolute inset-x-0 top-0/u);
  });

  it("moves focus, search marks, the Settings tab and the user's bubble off the privacy hues", () => {
    const chat = source("./views/Chat.tsx");
    const composer = source("./views/chat/ComposerBar.tsx");
    const transcript = source("./views/chat/Transcript.tsx");
    const messageList = source("./views/chat/MessageList.tsx");
    assert.match(composer, /focus-within:border-accent\/45/u);
    assert.match(transcript, /const FLASH = \["bg-accent\/12", "ring-1", "ring-accent\/35",/u);
    for (const file of [chat, composer, transcript, messageList]) {
      assert.ok(!/bg-ask\/10|ring-ask\/30/u.test(file), "a found message is not a consent prompt");
    }
    assert.match(messageList, /border-accent\/15 bg-\[color-mix\(in_oklab,var\(--raised\)_94%,var\(--accent\)\)\]/u);
    assert.match(source("./components/PaletteChatSearch.tsx"), /<mark key=\{index\} className="rounded bg-accent\/12 /u);
    assert.match(source("./views/Settings.tsx"), /aria-selected:border-accent /u);
  });

  it("draws token kinds in inks and keeps the privacy hues for the privacy lanes", () => {
    const usage = source("./views/UsagePanel.tsx");
    const series = usage.slice(usage.indexOf("const TOKEN_SERIES"), usage.indexOf("] as const;", usage.indexOf("const TOKEN_SERIES")));
    assert.match(series, /color: "var\(--ink-indigo\)"/u);
    assert.match(series, /color: "color-mix\(in oklab, var\(--ink-indigo\) 42%, var\(--raised\)\)"/u);
    assert.match(series, /color: "var\(--accent\)"/u);
    assert.ok(!/--(local|cloud|ask)/u.test(series));
    const lanes = usage.slice(usage.indexOf("const LANE_COLOR"), usage.indexOf("const TOKEN_SERIES"));
    assert.match(lanes, /local: "var\(--local\)"/u);
    assert.match(lanes, /cloud_cli: "var\(--cloud\)"/u);
    assert.match(lanes, /cloud_api: "var\(--ask\)"/u);
  });

  it("gives each card kind and chat domain its ink, never a privacy hue", () => {
    assert.equal(kindInk("calendar"), "accent");
    assert.equal(kindInk("tasks"), "accent");
    assert.equal(kindInk("finance"), "ochre");
    assert.equal(kindInk("health"), "rose");
    assert.equal(kindInk("smart_home"), "lamp");
    assert.equal(kindInk("media"), "plum");
    assert.equal(kindInk("email"), "indigo");
    assert.equal(kindInk("web_images"), "indigo");
    assert.equal(kindInk("web_search"), "indigo");
    assert.equal(kindInk("weather"), "ochre");
    assert.equal(kindInk("toString"), "neutral", "no prototype keys");
    assert.equal(kindInk("general"), "neutral");
    assert.equal(DOMAIN_INK.public, "neutral");
    assert.equal(DOMAIN_INK.smart_home, "lamp");
    for (const classes of [...Object.values(INK_WELL), ...Object.values(INK_FILL)]) {
      assert.ok(!/-(local|cloud|ask)\b/u.test(classes), classes);
    }
  });

  it("tints card glyphs and the Health and Now Playing bars, and keeps the shells neutral", () => {
    const cards = source("./components/cards.tsx");
    assert.match(cards, /className=\{`grid size-5 shrink-0 place-items-center rounded-md \$\{INK_WELL\[ink\]\}`\}/u);
    assert.match(cards, /<MicroBar value=\{progress\} ink="rose" \/>/u);
    assert.match(cards, /<MicroBar value=\{view\.progress\} ink="plum" \/>/u);
    assert.match(cards, /rounded-xl bg-panel wrap-normal/u);
    assert.match(source("./views/chat/RecoveryAndStarters.tsx"), /INK_WELL\[kindInk\(kind\)\]/u);
  });

  it("puts the phone's current tab in a soft capsule", () => {
    assert.match(
      source("./App.tsx"),
      /<span className="flex h-7 w-14 items-center justify-center rounded-full transition-colors group-aria-\[current\]:bg-raised md:contents">/u,
    );
  });
});
