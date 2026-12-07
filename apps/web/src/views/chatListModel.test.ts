import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { CHAT_FILTERS, filterThreads, relativeTime } from "./chatListModel.ts";

/** Issue #64: the phone's chat list (Level 1). */
const thread = (title: string, locked_local = false) => ({ title, locked_local });

const active = [thread("Trip to Lisbon"), thread("Blood test results", true), thread("Weekly groceries")];
const archived = [thread("Old tax return", true), thread("Lisbon hotels")];

describe("chat list filters and search", () => {
  it("offers All, Local and Archived in that order", () => {
    assert.deepEqual(
      CHAT_FILTERS.map((filter) => filter.label),
      ["All", "Local", "Archived"],
    );
  });

  it("shows the active chats, the locked-local ones, or the archived ones", () => {
    assert.deepEqual(filterThreads(active, archived, "all", ""), active);
    assert.deepEqual(filterThreads(active, archived, "local", ""), [active[1]]);
    assert.deepEqual(filterThreads(active, archived, "archived", ""), archived);
    // A locked archived chat is under Archived, not Local.
    assert.ok(!filterThreads(active, archived, "local", "").includes(archived[0]!));
  });

  it("searches within the filter, keeping the newest-first order", () => {
    assert.deepEqual(filterThreads(active, archived, "all", "lisbon"), [active[0]]);
    assert.deepEqual(filterThreads(active, archived, "archived", "LISBON"), [archived[1]]);
    assert.deepEqual(filterThreads(active, archived, "local", "lisbon"), []);
    // Fuzzy, like the command palette: a scattered subsequence still finds the chat.
    assert.deepEqual(filterThreads(active, archived, "all", "wkgroc"), [active[2]]);
    assert.deepEqual(filterThreads(active, archived, "all", "zzz"), []);
    assert.deepEqual(filterThreads(active, archived, "all", "   "), active);
  });

  it("never mutates or returns the caller's arrays", () => {
    const list = [...active];
    const shown = filterThreads(list, archived, "all", "");
    assert.notEqual(shown, list);
    shown.pop();
    assert.equal(list.length, 3);
  });
});

describe("relative time on chat rows", () => {
  const now = Date.parse("2026-12-07T15:00:00Z");
  const ago = (ms: number) => new Date(now - ms).toISOString();

  it("is compact for recent chats", () => {
    assert.equal(relativeTime(ago(0), now), "now");
    assert.equal(relativeTime(ago(59_000), now), "now");
    assert.equal(relativeTime(ago(60_000), now), "1m");
    assert.equal(relativeTime(ago(59 * 60_000), now), "59m");
    assert.equal(relativeTime(ago(60 * 60_000), now), "1h");
    assert.equal(relativeTime(ago(23 * 3_600_000), now), "23h");
    assert.equal(relativeTime(ago(24 * 3_600_000), now), "1d");
    assert.equal(relativeTime(ago(6 * 86_400_000), now), "6d");
  });

  it("falls back to a short date, with the year only when it is not this one", () => {
    assert.equal(relativeTime("2026-03-04T12:00:00Z", now, "en-US"), "Mar 4");
    assert.equal(relativeTime("2025-03-04T12:00:00Z", now, "en-US"), "Mar 4, 2025");
  });

  it("never throws or shows nonsense for a bad or future date", () => {
    assert.equal(relativeTime("", now), "");
    assert.equal(relativeTime("not a date", now), "");
    assert.equal(relativeTime(new Date(now + 3_600_000).toISOString(), now), "now");
  });
});

describe("chat list source invariants", () => {
  const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
  const chat = source("./Chat.tsx");

  it("is brand-neutral and renders no raw HTML", () => {
    for (const file of [chat, source("./chatListModel.ts"), source("../App.tsx"), source("../settingsRoute.ts")]) {
      assert.doesNotMatch(file, /centerpiece/iu);
      assert.doesNotMatch(file, /dangerouslySetInnerHTML/u);
    }
    const list = chat.slice(chat.indexOf("function ChatList("), chat.indexOf("function ChatListRow("));
    assert.match(list, /const brand = useBrand\(\);/u);
    assert.match(list, /\{brand\.display_name\}/u);
  });

  it("replaces the phone's chat dropdown with the list, shown by CSS alone", () => {
    assert.doesNotMatch(chat, /<Select\s+aria-label="Chats"/u);
    assert.match(chat, /<ChatList\s+className=\{onList \? "flex md:hidden" : "hidden"\}/u);
    assert.match(chat, /className=\{`relative flex min-h-0 min-w-0 flex-1 flex-col \$\{onList \? "max-md:hidden" : ""\}`\}/u);
    // No media-query JS: the wide split view never remounts on a resize.
    assert.doesNotMatch(chat, /matchMedia/u);
  });

  it("goes back to the list without leaving the chat, so a reply keeps streaming", () => {
    const back = chat.slice(chat.indexOf("function backToList()"), chat.indexOf("function leftChat("));
    assert.ok(back.length > 0);
    assert.doesNotMatch(back, /leave\(|startClean\(|abort\(/u);
    // A chat already on screen (maybe replying) is shown again, not reloaded.
    assert.match(chat, /if \(item\.id !== shownId\.current\) void openThread\(item\);/u);
    assert.match(chat, /const replyingId = turn && !turn\.question \? thread\?\.id : undefined;/u);
  });

  it("opens the keyboard or the mic inside the tap that asked for it", () => {
    const fn = chat.slice(chat.indexOf("function newChat("), chat.indexOf("function openFromList("));
    assert.match(fn, /flushSync\(\(\) => \{[\s\S]*?onRoute\("new"\);\s*\}\);\s*if \(speak\) micStart\.current\?\.\(\);\s*else composerInput\.current\?\.focus\(\);/u);
  });

  it("rewrites /chat/new to /chat/<id> in place once the chat exists", () => {
    assert.match(chat, /if \(routeRef\.current === "new"\) onRouteRef\.current\(created\.id, true\);/u);
  });
});
