import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  CHAT_FILTERS,
  filterThreads,
  MAX_ROW_TOPICS,
  mergeThreadPages,
  relativeTime,
  threadTopics,
  visibleHits,
  withoutThread,
} from "./chatListModel.ts";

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
  const sidebar = source("./chat/ThreadSidebar.tsx");
  const threadRow = source("./chat/ThreadRow.tsx");

  it("is brand-neutral and renders no raw HTML", () => {
    for (const file of [
      chat,
      sidebar,
      threadRow,
      source("./chatListModel.ts"),
      source("../App.tsx"),
      source("../settingsRoute.ts"),
    ]) {
      assert.doesNotMatch(file, /centerpiece/iu);
      assert.doesNotMatch(file, /dangerouslySetInnerHTML/u);
    }
    const list = sidebar.slice(sidebar.indexOf("export function ChatList("), sidebar.indexOf("function SearchHits("));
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

/** Issue #68: "Load more" pages and the daemon's search hits in the chat lists. */
describe("chat list pages", () => {
  const row = (id: string, updated_at: string, title = id) => ({ id, updated_at, title });

  it("joins pages newest first, each chat once, the freshest copy winning", () => {
    const first = [row("b", "2026-12-07T10:00:00Z", "B renamed"), row("a", "2026-12-07T09:00:00Z")];
    const older = [
      row("b", "2026-12-01T10:00:00Z", "B old"),
      row("c", "2026-12-06T09:00:00Z"),
      row("d", "2026-12-05T09:00:00.5Z"),
    ];
    const merged = mergeThreadPages(first, older);
    assert.deepEqual(
      merged.map((item) => item.id),
      ["b", "a", "c", "d"],
    );
    assert.equal(merged[0]!.title, "B renamed");
  });

  it("orders by time, not by text, and breaks ties by id like the daemon", () => {
    // As text, ".5Z" sorts before "Z"; as time it is later.
    const merged = mergeThreadPages([
      row("x", "2026-12-07T10:00:00Z"),
      row("y", "2026-12-07T10:00:00.5Z"),
      row("b", "2026-12-07T09:00:00Z"),
      row("c", "2026-12-07T09:00:00Z"),
    ]);
    assert.deepEqual(
      merged.map((item) => item.id),
      ["y", "x", "c", "b"],
    );
  });

  it("keeps a chat pushed off the first page by newer ones", () => {
    // Page 1 had a..c; three new chats arrive; the reload's page 1 no longer holds c.
    const before = [row("c", "2026-12-07T08:00:00Z"), row("b", "2026-12-07T07:00:00Z")];
    const olderLoaded = [row("z", "2026-12-01T00:00:00Z")];
    const carried = mergeThreadPages(before, olderLoaded);
    const reloaded = [row("n", "2026-12-07T12:00:00Z"), row("b", "2026-12-07T11:00:00Z")];
    assert.deepEqual(
      mergeThreadPages(reloaded, carried).map((item) => item.id),
      ["n", "b", "c", "z"],
    );
  });

  it("drops a chat from every page", () => {
    assert.deepEqual(withoutThread([row("a", ""), row("b", "")], "a").map((item) => item.id), ["b"]);
  });
});

describe("search hits in the chat list", () => {
  const hit = (thread_id: string, message_id: string | null, archived = false, pinned_local = false) => ({
    thread_id,
    message_id,
    archived,
    pinned_local,
  });
  const hits = [
    hit("t1", null),
    hit("t1", "m1"),
    hit("t2", null),
    hit("t3", "m3", true),
    hit("t4", "m4", false, true),
  ];
  const key = (list: { thread_id: string; message_id: string | null }[]) =>
    list.map((item) => item.message_id ?? item.thread_id);

  it("leaves out title hits of chats already listed", () => {
    assert.deepEqual(key(visibleHits(hits, "all", [{ id: "t1" }])), ["m1", "t2", "m4"]);
  });

  it("follows the filter: active, archived, or local only", () => {
    assert.deepEqual(key(visibleHits(hits, "archived", [])), ["m3"]);
    assert.deepEqual(key(visibleHits(hits, "local", [])), ["m4"]);
    assert.deepEqual(key(visibleHits(hits, undefined, [])), ["t1", "m1", "t2", "m3", "m4"]);
  });
});

describe("threadTopics (Issue #93)", () => {
  // What the owner's Pixel 8 showed: every local turn reads the LifeMap ambient context (steps,
  // unread mail, open tasks), so its domains join the thread's sticky privacy union.
  const ambient = ["activity", "email", "health", "tasks"] as const;

  it("drops ambient domains a chat about the lights never asked about", () => {
    const item = {
      title: "Hey, what can you tell me about my lights?",
      taint_domains: [...ambient, "smart_home"] as const,
    };
    assert.deepEqual(threadTopics({ ...item, taint_domains: [...item.taint_domains] }), ["smart_home"]);
  });

  it("shows nothing for a general question, however tainted its thread", () => {
    assert.deepEqual(
      threadTopics({ title: "I'm trying to understand how heat pumps work", taint_domains: [...ambient, "public"] }),
      [],
    );
  });

  it("names only domains the thread really touched", () => {
    // The title says email, but no turn read any: no chip.
    assert.deepEqual(threadTopics({ title: "Draft an email to my landlord", taint_domains: ["public"] }), []);
    assert.deepEqual(
      threadTopics({ title: "Check my recent emails", taint_domains: ["email", "health", "finance"] }),
      ["email"],
    );
  });

  it("never shows Public, and at most two chips", () => {
    assert.equal(MAX_ROW_TOPICS, 2);
    const busy = threadTopics({
      title: "My spending, my doctor appointment, my emails and my tasks",
      taint_domains: ["finance", "health", "calendar", "email", "tasks", "public"],
    });
    assert.equal(busy.length, 2);
    assert.ok(!busy.includes("public"));
  });

  it("feeds the row's squircle and chips, without the old +N overflow", () => {
    const threadRow = readFileSync(new URL("./chat/ThreadRow.tsx", import.meta.url), "utf8");
    const row = threadRow.slice(
      threadRow.indexOf("export function ChatListRow("),
      threadRow.indexOf("const rowAction ="),
    );
    assert.match(row, /const topics = threadTopics\(item\);/u);
    assert.match(row, /<DomainSquircle domain=\{topics\[0\]\} \/>/u);
    assert.ok(!row.includes("taint_domains"), "the row reads topics, not the raw union");
    assert.ok(!row.includes("topics.length - 2"));
  });
});
