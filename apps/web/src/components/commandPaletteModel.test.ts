import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  createDebouncedSearch,
  FOCUS_MESSAGE_EVENT,
  highlightParts,
  requestFocusMessage,
  takeFocusMessage,
} from "./chatSearch.ts";
import { filterCommands, fuzzyScore, moveSelection, recencyGroups } from "./commandPaletteModel.ts";

const COMMANDS = [
  { id: "pulse", label: "Go to Pulse" },
  { id: "chat", label: "Go to Chat" },
  { id: "memory", label: "Go to Tasks & Memory" },
  { id: "privacy", label: "Go to Privacy & Devices" },
  { id: "new", label: "New clean chat" },
  { id: "setup", label: "Open Setup & Connectors" },
  { id: "sidebar", label: "Toggle sidebar" },
  { id: "theme", label: "Switch theme", keywords: ["dark", "light", "system", "appearance"] },
  { id: "lock", label: "Lock this browser", keywords: ["sign out"] },
];

const ids = (query: string) => filterCommands(COMMANDS, query).map((item) => item.id);

describe("command palette filtering", () => {
  it("keeps every command, in order, for an empty query", () => {
    assert.deepEqual(ids(""), COMMANDS.map((item) => item.id));
    assert.deepEqual(ids("   "), COMMANDS.map((item) => item.id));
  });

  it("ranks a prefix above a word start above a scattered match", () => {
    assert.ok((fuzzyScore("new", "New clean chat") ?? 0) > (fuzzyScore("new", "Go to New") ?? 0));
    assert.ok((fuzzyScore("chat", "Go to Chat") ?? 0) > (fuzzyScore("chat", "xchatty") ?? 0));
    assert.ok((fuzzyScore("gtc", "Go to Chat") ?? -1) >= 0);
    assert.ok((fuzzyScore("chat", "Go to Chat") ?? 0) > (fuzzyScore("gtc", "Go to Chat") ?? 0));
    const ranked = filterCommands(
      [
        { id: "scattered", label: "Search everything" },
        { id: "inside", label: "Reset view" },
        { id: "prefix", label: "Settings" },
      ],
      "set",
    );
    assert.deepEqual(
      ranked.map((item) => item.id),
      ["prefix", "inside", "scattered"],
    );
    assert.equal(ids("new")[0], "new");
    assert.equal(ids("lock")[0], "lock");
  });

  it("matches across words, case-insensitively, and drops non-matches", () => {
    assert.deepEqual(ids("NEW CHAT"), ["new"]);
    assert.deepEqual(ids("tsk mem"), ["memory"]);
    assert.deepEqual(ids("zzz"), []);
    assert.equal(fuzzyScore("xyz", "Go to Pulse"), null);
  });

  it("finds commands by keyword", () => {
    assert.deepEqual(ids("dark"), ["theme"]);
    assert.deepEqual(ids("sign out"), ["lock"]);
  });

  it("treats regex metacharacters as plain text", () => {
    assert.doesNotThrow(() => ids("(.*"));
    // All three at a word start; the earlier the match, the higher.
    assert.deepEqual(ids("&"), ["setup", "memory", "privacy"]);
  });

  it("wraps selection in both directions and handles an empty list", () => {
    assert.equal(moveSelection(0, -1, 3), 2);
    assert.equal(moveSelection(2, 1, 3), 0);
    assert.equal(moveSelection(1, 1, 3), 2);
    assert.equal(moveSelection(0, 1, 0), -1);
  });
});

describe("thread recency groups", () => {
  // Local wall-clock times, so the test holds in every time zone.
  const now = new Date(2026, 11, 5, 9, 30).getTime();
  const at = (day: number, hour: number) => new Date(2026, 11, day, hour).toISOString();
  const threads = [
    { id: "a", updated_at: at(5, 8) },
    { id: "b", updated_at: at(5, 0) },
    { id: "c", updated_at: at(4, 23) },
    { id: "d", updated_at: at(4, 0) },
    { id: "e", updated_at: at(3, 23) },
    { id: "f", updated_at: "not a date" },
    { id: "g", updated_at: at(1, 12) },
  ];

  it("splits by local calendar day, not by 24-hour windows", () => {
    const groups = recencyGroups(threads, now);
    assert.deepEqual(
      groups.map((group) => [group.label, group.items.map((t) => t.id)]),
      [
        ["Today", ["a", "b", "f"]],
        ["Yesterday", ["c", "d"]],
        ["Earlier", ["e", "g"]],
      ],
    );
  });

  it("leaves out empty groups", () => {
    assert.deepEqual(recencyGroups([], now), []);
    const groups = recencyGroups([{ id: "x", updated_at: at(1, 1) }], now);
    assert.deepEqual(
      groups.map((group) => group.label),
      ["Earlier"],
    );
  });
});

describe("palette source invariants", () => {
  const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
  it("keeps the chat search out of the first paint (Issue #68)", () => {
    const app = source("../App.tsx");
    assert.match(app, /lazy\(\(\) =>\s*import\("\.\/components\/PaletteChatSearch"\)/u);
    assert.doesNotMatch(app, /from "\.\/components\/(PaletteChatSearch|chatSearch)"/u);
    for (const file of ["./CommandPalette.tsx", "./commandPaletteModel.ts"]) {
      assert.doesNotMatch(source(file), /chatSearch|PaletteChatSearch/u, file);
    }
  });

  it("uses the native dialog and no raw HTML or brand name", () => {
    const tsx = source("./CommandPalette.tsx");
    assert.match(tsx, /<dialog/u);
    assert.match(tsx, /showModal\(\)/u);
    for (const file of [
      "./CommandPalette.tsx",
      "./commandPaletteModel.ts",
      "./chatSearch.ts",
      "./PaletteChatSearch.tsx",
      "../theme.ts",
      "../views/Chat.tsx",
      "../views/chatListModel.ts",
    ]) {
      const text = source(file);
      assert.doesNotMatch(text, /dangerouslySetInnerHTML/u, file);
      assert.doesNotMatch(text, /centerpiece/iu, file);
    }
  });
});

/** Issue #68: the palette's chat search. */
describe("debounced chat search", () => {
  const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

  it("searches once, for the last query, after typing pauses", async () => {
    const asked: string[] = [];
    const shown: [string, string[]][] = [];
    const search = createDebouncedSearch(
      async (q: string) => {
        asked.push(q);
        return [`hit for ${q}`];
      },
      (q, results) => shown.push([q, results]),
      20,
    );
    for (const typed of ["l", "li", "lis", "lisb", " lisbon "]) search.update(typed);
    // "l" is too short: cleared at once, nothing asked.
    assert.deepEqual(shown, [["l", []]]);
    await wait(60);
    assert.deepEqual(asked, ["lisbon"]);
    assert.deepEqual(shown.at(-1), ["lisbon", ["hit for lisbon"]]);
  });

  it("drops a slow response to an older query, and failures", async () => {
    const shown: [string, string[]][] = [];
    const pending = new Map<string, (hits: string[]) => void>();
    const search = createDebouncedSearch(
      (q: string) =>
        q === "boom"
          ? Promise.reject(new Error("offline"))
          : new Promise<string[]>((resolve) => pending.set(q, resolve)),
      (q, results) => shown.push([q, results]),
      0,
    );
    search.update("old");
    await wait(5);
    search.update("new");
    await wait(5);
    // The newer answer arrives first, then the stale one: only the newer is shown.
    pending.get("new")?.(["fresh"]);
    pending.get("old")?.(["stale"]);
    await wait(5);
    assert.deepEqual(shown, [["new", ["fresh"]]]);
    search.update("boom");
    await wait(5);
    assert.deepEqual(shown.at(-1), ["boom", []]);
    // A cancelled search shows nothing.
    search.update("later");
    search.cancel();
    await wait(5);
    pending.get("later")?.(["late"]);
    await wait(5);
    assert.deepEqual(shown.at(-1), ["boom", []]);
  });

  it("counts characters, not UTF-16 units, toward the minimum", async () => {
    const asked: string[] = [];
    const search = createDebouncedSearch(
      async (q: string) => {
        asked.push(q);
        return [];
      },
      () => {},
      0,
    );
    search.update("😀");
    search.update("é");
    await wait(5);
    assert.deepEqual(asked, []);
    search.update("日本");
    await wait(5);
    assert.deepEqual(asked, ["日本"]);
  });
});

describe("snippet highlighting", () => {
  const marked = (text: string, query: string) =>
    highlightParts(text, query)
      .map((part) => (part.hit ? `[${part.text}]` : part.text))
      .join("");

  it("marks every word of the query, case-insensitively, as text", () => {
    assert.equal(marked("Renew the Passport in March", "passport march"), "Renew the [Passport] in [March]");
    assert.equal(marked("…ask about the tram tour…", "TRAM"), "…ask about the [tram] tour…");
    assert.equal(marked("no match here", "zzz"), "no match here");
    assert.equal(marked("anything", "  "), "anything");
  });

  it("treats the query as literal text, never a pattern or markup", () => {
    assert.equal(marked("cost (approx.) $5.00?", "(approx.) $5.00?"), "cost [(approx.)] [$5.00?]");
    assert.equal(marked("a.b axb", "a.b"), "[a.b] axb");
    assert.equal(marked("<b>bold</b>", "<b>"), "[<b>]bold</b>");
    // Longer words win where they overlap.
    assert.equal(marked("passports", "pass passports"), "[passports]");
  });
});

describe("jump to a message", () => {
  it("waits for the hit's chat, then focuses its message once", () => {
    const events: string[] = [];
    globalThis.window = { dispatchEvent: (event: Event) => events.push(event.type) } as never;
    try {
      requestFocusMessage("t1", "m2");
      assert.deepEqual(events, [FOCUS_MESSAGE_EVENT]);
      // Another chat on screen, or this one still loading: it waits.
      assert.equal(takeFocusMessage("t0", ["m9"]), undefined);
      assert.equal(takeFocusMessage("t1", []), undefined);
      assert.equal(takeFocusMessage(undefined, ["m2"]), undefined);
      assert.equal(takeFocusMessage("t1", ["m1", "m2"]), "m2");
      assert.equal(takeFocusMessage("t1", ["m1", "m2"]), undefined, "only once");
      // A message older than the history loaded is dropped rather than kept for later.
      requestFocusMessage("t1", "old");
      assert.equal(takeFocusMessage("t1", ["m1", "m2"]), undefined);
      assert.equal(takeFocusMessage("t1", ["old"]), undefined);
    } finally {
      delete (globalThis as { window?: unknown }).window;
    }
  });
});
