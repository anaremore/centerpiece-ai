import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  HISTORY_DOCKED_MIN_PX,
  openFromHistory,
  quickChatEscape,
  relativeAge,
} from "./quickChatHistory.ts";

/** Issue #60: the collapsed-by-default chat history drawer in Quick Chat. */
const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
const quick = source("./QuickChat.tsx");

/** The source of one function inside the QuickChat component, up to the next one. */
function fn(name: string): string {
  const start = quick.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} is defined`);
  const rest = quick.slice(start + 1);
  const end = rest.search(/^ {2}(async )?function |^ {2}\/\*\*|^ {2}\/\/|^ {2}const /mu);
  return end < 0 ? quick.slice(start) : quick.slice(start, start + 1 + end);
}

describe("quickChatEscape", () => {
  it("closes an open history drawer before hiding the window", () => {
    assert.equal(quickChatEscape(true), "close-history");
    assert.equal(quickChatEscape(false), "hide");
  });

  it("is what the window's Escape handler asks first", () => {
    const handler = quick.slice(quick.indexOf("const onKeyDown ="), quick.indexOf("addEventListener(\"focus\""));
    const close = handler.indexOf('quickChatEscape(historyOpenRef.current) === "close-history"');
    const hide = handler.indexOf("desktop.hideQuickChat()");
    assert.ok(close >= 0, "Escape consults the drawer");
    assert.ok(hide > close, "the drawer is checked before the window hides");
    assert.match(
      handler.slice(close, hide),
      /closeHistory\(\);\s+inputRef\.current\?\.focus\(\);\s+return;/u,
      "closing the drawer returns before cancelling speech or hiding",
    );
  });
});

describe("relativeAge", () => {
  const now = Date.UTC(2026, 11, 6, 12, 0, 0);
  const ago = (ms: number) => new Date(now - ms).toISOString();
  const minute = 60_000;

  it("counts minutes, hours and days", () => {
    assert.equal(relativeAge(ago(0), now), "now");
    assert.equal(relativeAge(ago(59_999), now), "now");
    assert.equal(relativeAge(ago(minute), now), "1m");
    assert.equal(relativeAge(ago(59 * minute), now), "59m");
    assert.equal(relativeAge(ago(60 * minute), now), "1h");
    assert.equal(relativeAge(ago(23 * 60 * minute + 59 * minute), now), "23h");
    assert.equal(relativeAge(ago(24 * 60 * minute), now), "1d");
    assert.equal(relativeAge(ago(6 * 24 * 60 * minute), now), "6d");
  });

  it("falls back to a short date after a week", () => {
    const age = relativeAge(ago(30 * 24 * 60 * minute), now);
    assert.ok(age.length > 0);
    assert.doesNotMatch(age, /^\d+[mhd]$|^now$/u);
  });

  it("never throws or shows a negative age", () => {
    assert.equal(relativeAge("not a date", now), "");
    assert.equal(relativeAge(ago(0), Number.NaN), "");
    assert.equal(relativeAge(ago(-5 * minute), now), "now");
  });
});

describe("openFromHistory", () => {
  function recorder(currentId?: string) {
    const calls: string[] = [];
    const controller = new AbortController();
    let refreshed: { id: string; signal: AbortSignal } | undefined;
    const steps = {
      currentId,
      leave: () => {
        calls.push("leave");
        return controller.signal;
      },
      show: (thread: { id: string }) => calls.push(`show:${thread.id}`),
      refresh: async (id: string, signal: AbortSignal) => {
        calls.push(`refresh:${id}`);
        refreshed = { id, signal };
      },
      touch: () => calls.push("touch"),
      dismiss: () => calls.push("dismiss"),
      focus: () => calls.push("focus"),
    };
    return { calls, steps, controller, refreshed: () => refreshed };
  }

  it("stops what is playing, then shows and loads the picked thread", async () => {
    const run = recorder("a");
    await openFromHistory({ id: "b" }, run.steps);
    assert.deepEqual(run.calls, ["leave", "show:b", "touch", "dismiss", "focus", "refresh:b"]);
    // The load is tied to the signal `leave` handed out, so the next switch drops it.
    assert.equal(run.refreshed()?.signal, run.controller.signal);
  });

  it("opens a thread when none is on screen", async () => {
    const run = recorder(undefined);
    await openFromHistory({ id: "x" }, run.steps);
    assert.equal(run.calls[0], "leave");
    assert.ok(run.calls.includes("refresh:x"));
  });

  it("never cuts off the thread on screen when it is picked again", async () => {
    const run = recorder("a");
    await openFromHistory({ id: "a" }, run.steps);
    assert.deepEqual(run.calls, ["dismiss", "focus"]);
  });

  it("is wired to leave(), refresh() and the idle clock in Quick Chat", () => {
    const open = fn("openHistoryThread");
    assert.match(open, /openFromHistory\(item, \{/u);
    assert.match(open, /currentId: thread\?\.id,/u);
    assert.match(open, /leave: \(\) => leave\(\),/u);
    assert.match(open, /setThread\(next\);\s+setMessages\(\[\]\);/u);
    assert.match(open, /\brefresh,/u);
    assert.match(open, /lastActivityAt\.current = Date\.now\(\);/u);
    assert.match(open, /dismiss: dismissHistoryIfOverlay,/u);
    assert.match(open, /focus: \(\) => inputRef\.current\?\.focus\(\),/u);
  });
});

describe("Quick Chat history drawer", () => {
  it("starts collapsed and never opens on its own", () => {
    assert.match(quick, /const \[historyOpen, setHistoryOpen\] = useState\(false\);/u);
    assert.match(quick, /const historyOpenRef = useRef\(false\);/u);
    // Only the toggle opens it; hiding the window closes it.
    assert.equal(quick.match(/setHistoryOpen\(true\)/gu)?.length, 1);
    assert.match(fn("toggleHistory"), /historyOpenRef\.current = true;\s+setHistoryOpen\(true\);/u);
    assert.match(quick, /if \(document\.hidden\) closeHistory\(\);/u);
    // Nothing is fetched before it is opened.
    assert.match(quick, /if \(historyOpen\) void loadHistory\(\);/u);
    assert.equal(quick.match(/api\.threads\(/gu)?.length, 1);
  });

  it("has an accessible toggle on the left of the header", () => {
    const header = quick.slice(quick.indexOf("<header"), quick.indexOf("</header>"));
    const toggle = header.indexOf('aria-label="Chat history"');
    assert.ok(toggle >= 0, "the toggle has a name");
    assert.ok(toggle < header.indexOf("{brand.display_name}"), "the toggle comes before the brand");
    assert.match(header, /aria-expanded=\{historyOpen\}/u);
    assert.match(header, /aria-controls="quick-chat-history"/u);
    assert.match(header, /onClick=\{toggleHistory\}/u);
  });

  it("lists chats only while open, with New chat, states and the active one marked", () => {
    const drawer = quick.slice(quick.indexOf("{historyOpen && ("), quick.indexOf("</aside>"));
    assert.match(drawer, /id="quick-chat-history"/u);
    assert.match(drawer, /startClean\(\);\s+dismissHistoryIfOverlay\(\);/u);
    assert.match(drawer, />\s+New chat\s+</u);
    assert.match(drawer, /Loading chats…/u);
    assert.match(drawer, /No chats yet\./u);
    assert.match(drawer, /<ErrorNote>\{historyError\}<\/ErrorNote>/u);
    assert.match(drawer, /aria-current=\{item\.id === thread\?\.id \? "true" : undefined\}/u);
    assert.match(drawer, /onClick=\{\(\) => openHistoryThread\(item\)\}/u);
    assert.match(drawer, /\{relativeAge\(item\.updated_at, now\)\}/u);
    // Titles render as text: never raw HTML.
    assert.match(drawer, /<span className="min-w-0 grow truncate">\{item\.title\}<\/span>/u);
    assert.match(quick, /recencyGroups\(history \?\? \[\]\)/u);
  });

  it("slides over the conversation below the docking width and docks above it", () => {
    assert.equal(HISTORY_DOCKED_MIN_PX, 640);
    const drawer = quick.slice(quick.indexOf("{historyOpen && ("), quick.indexOf("</aside>"));
    const aside = drawer.match(/<aside[\s\S]*?className="([^"]*)"/u)?.[1] ?? "";
    for (const cls of ["absolute", "w-60", "max-w-[85%]", `@[${HISTORY_DOCKED_MIN_PX}px]:static`]) {
      assert.ok(aside.split(/\s+/u).includes(cls), `the drawer lacks ${cls}`);
    }
    assert.match(drawer, new RegExp(`bg-black/30 @\\[${HISTORY_DOCKED_MIN_PX}px\\]:hidden`, "u"));
    assert.match(quick, /matchMedia\(`\(min-width: \$\{HISTORY_DOCKED_MIN_PX\}px\)`\)/u);
  });

  it("drops a late list after the drawer closed or reloaded", () => {
    const load = fn("loadHistory");
    assert.match(load, /const gen = \+\+historyGen\.current;/u);
    assert.match(load, /if \(gen === historyGen\.current\) setHistory\(list\);/u);
    assert.match(fn("closeHistory"), /historyGen\.current \+= 1;/u);
  });

  it("uses no raw HTML and no hardcoded brand name", () => {
    for (const file of ["./QuickChat.tsx", "./quickChatHistory.ts"]) {
      const text = source(file);
      assert.doesNotMatch(text, /dangerouslySetInnerHTML/u, file);
      assert.doesNotMatch(text, /Centerpiece/iu, file);
    }
  });

  it("stays in the lazy Quick Chat chunk", () => {
    const app = source("../App.tsx");
    assert.match(app, /lazy\(\(\) =>\s+import\("\.\/views\/QuickChat"\)/u);
    for (const core of ["../App.tsx", "../main.tsx"]) {
      const text = source(core);
      assert.doesNotMatch(text, /from "\.\/views\/QuickChat"/u, core);
      assert.doesNotMatch(text, /quickChatHistory/u, core);
    }
  });
});
