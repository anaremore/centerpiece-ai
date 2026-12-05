import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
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
  it("uses the native dialog and no raw HTML or brand name", () => {
    const tsx = source("./CommandPalette.tsx");
    assert.match(tsx, /<dialog/u);
    assert.match(tsx, /showModal\(\)/u);
    for (const file of ["./CommandPalette.tsx", "./commandPaletteModel.ts", "../theme.ts"]) {
      const text = source(file);
      assert.doesNotMatch(text, /dangerouslySetInnerHTML/u, file);
      assert.doesNotMatch(text, /centerpiece/iu, file);
    }
  });
});
