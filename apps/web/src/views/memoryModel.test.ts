import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  conflictRefusal,
  keepRefusal,
  lifecycleNote,
  lifecycleQuery,
  memoriesIn,
  memoryPatch,
  memoryProvenance,
  memoryState,
  taskPatch,
} from "./memoryModel.ts";

/** Issue #65: provenance badges and edit patches of Tasks & Memory. */

describe("memoryProvenance", () => {
  it("names where a memory came from", () => {
    assert.equal(memoryProvenance(undefined), "Note");
    assert.equal(memoryProvenance([]), "Note");
    assert.equal(memoryProvenance(["personal:remember_note"]), "Note");
    assert.equal(
      memoryProvenance(["thread_distill:4b0e", "thread_msg:9", "thread_distill_pinned"]),
      "Chat digest",
    );
    assert.equal(memoryProvenance(["google:me@example.com:contacts:people/c123"]), "Contact");
    assert.equal(memoryProvenance(["raw_capture:1", "raw_capture:2"]), "Consolidated");
    assert.equal(memoryProvenance(["drop_folder:docs:a.md"]), "Imported");
    assert.equal(memoryProvenance(["simplefin:bank:acct"]), "Imported");
  });
});

describe("memoryPatch", () => {
  const before = { title: "Wifi", content: "old", domain: "notes" };
  it("sends only what changed, trimmed", () => {
    assert.deepEqual(memoryPatch(before, { ...before, title: "  Home wifi " }), { title: "Home wifi" });
    assert.deepEqual(memoryPatch(before, { ...before, content: "new", domain: "finance" }), {
      content: "new",
      domain: "finance",
    });
  });
  it("sends nothing for no change or a blank field", () => {
    assert.equal(memoryPatch(before, { ...before, title: " Wifi " }), undefined);
    assert.equal(memoryPatch(before, { ...before, title: "  " }), undefined);
    assert.equal(memoryPatch(before, { ...before, content: " \n" }), undefined);
  });
});

describe("taskPatch", () => {
  it("sends a changed title and clears blank notes with null", () => {
    assert.deepEqual(taskPatch({ title: "Call", notes: "x" }, { title: "Call the plumber ", notes: "  " }), {
      title: "Call the plumber",
      notes: null,
    });
    assert.deepEqual(taskPatch({ title: "Call", notes: null }, { title: "Call", notes: " boiler " }), {
      notes: "boiler",
    });
    assert.equal(taskPatch({ title: "Call", notes: null }, { title: "Call", notes: "" }), undefined);
    assert.equal(taskPatch({ title: "Call", notes: null }, { title: " ", notes: "x" }), undefined);
  });
});

/** Issue #79: Active | Outdated | Archived, restore, and the possible-conflicts card. */
describe("memory lifecycle", () => {
  const active = { id: "a", superseded_by: null, archived_at: null };
  const outdated = { id: "o", superseded_by: "a", superseded_at: "2026-12-01T10:00:00Z" };
  const archived = { id: "r", archived_at: "2026-12-02T10:00:00Z" };
  const both = { id: "b", superseded_by: "a", superseded_at: "2026-12-01T10:00:00Z", archived_at: "2026-12-03T10:00:00Z" };
  const all = [active, outdated, archived, both];

  it("sorts each memory under one pill; archived wins over outdated", () => {
    assert.equal(memoryState(active), "active");
    assert.equal(memoryState(outdated), "outdated");
    assert.equal(memoryState(archived), "archived");
    assert.equal(memoryState(both), "archived");
    assert.equal(memoryState({ superseded_by: null, archived_at: null }), "active");
    assert.deepEqual(memoriesIn(all, "active")?.map((m) => m.id), ["a"]);
    assert.deepEqual(memoriesIn(all, "outdated")?.map((m) => m.id), ["o"]);
    assert.deepEqual(memoriesIn(all, "archived")?.map((m) => m.id), ["r", "b"]);
    assert.equal(memoriesIn(undefined, "active"), undefined, "still loading");
  });

  it("asks the daemon for every state only off the Active pill", () => {
    assert.deepEqual(lifecycleQuery("active"), {});
    for (const state of ["outdated", "archived"] as const) {
      // Both flags: a memory both outdated and archived would otherwise be left out of both.
      assert.deepEqual(lifecycleQuery(state), {
        include_superseded: true,
        include_archived: true,
        limit: 500,
      });
    }
  });

  it("says when a memory left the active list", () => {
    assert.equal(lifecycleNote(active), undefined);
    assert.deepEqual(lifecycleNote(outdated), {
      label: "Replaced by a newer memory",
      at: "2026-12-01T10:00:00Z",
    });
    assert.deepEqual(lifecycleNote(both), { label: "Archived", at: "2026-12-03T10:00:00Z" });
  });

  it("disables the choices the daemon would refuse, never Keep both", () => {
    const mine = { trust: "trusted_user" as const };
    const imported = { trust: "untrusted_external" as const };
    // An imported memory never replaces one the user saved (untrusted_cannot_supersede).
    assert.match(keepRefusal({ old: mine, new: imported }, "new") ?? "", /cannot replace/);
    assert.equal(keepRefusal({ old: mine, new: imported }, "old"), undefined);
    assert.match(keepRefusal({ old: imported, new: mine }, "old") ?? "", /cannot replace/);
    assert.equal(keepRefusal({ old: imported, new: imported }, "new"), undefined);
    assert.equal(keepRefusal({ old: mine, new: mine }, "old"), undefined);
    // The memory to keep must still be active (memory_inactive).
    assert.match(keepRefusal({ old: { ...mine, ...archived }, new: mine }, "old") ?? "", /restore it first/);
    assert.match(keepRefusal({ old: mine, new: { ...mine, ...outdated } }, "new") ?? "", /restore it first/);
    for (const conflict of [
      { old: mine, new: imported },
      { old: { ...mine, ...archived }, new: { ...imported, ...outdated } },
    ]) {
      assert.equal(keepRefusal(conflict, "both"), undefined);
    }
  });

  it("handles each 409 gracefully", () => {
    assert.deepEqual(conflictRefusal("untrusted_cannot_supersede", "No."), {
      drop: false,
      note: "No.",
      reload: false,
    });
    // One side was archived or superseded meanwhile: keep the card, say why, show the new state.
    assert.deepEqual(conflictRefusal("memory_inactive", "Restore it first."), {
      drop: false,
      note: "Restore it first.",
      reload: true,
    });
    // Settled elsewhere or gone: nothing left for the user to do.
    assert.deepEqual(conflictRefusal("conflict_settled", "x"), { drop: true, reload: true });
    assert.deepEqual(conflictRefusal("not_found", "x"), { drop: true, reload: true });
    assert.deepEqual(conflictRefusal("http", "Offline."), { drop: false, note: "Offline.", reload: false });
  });
});

describe("TasksMemory view", () => {
  const read = (path: string) =>
    readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
  const view = read("./TasksMemory.tsx");

  it("hides chat digests by default and can show them", () => {
    assert.match(view, /useState\(true\)/);
    assert.match(view, /include_digests: !hideDigests/);
    assert.match(view, /Hide chat digests/);
  });

  it("offers labelled edit and delete on tasks and memories", () => {
    for (const label of [
      "aria-label={`Edit the task ${task.title}`}",
      ": `Delete the task ${task.title}`",
      "aria-label={`Edit the memory ${memory.title}`}",
      ": `Delete the memory ${memory.title}`",
    ]) {
      assert.ok(view.includes(label), label);
    }
    // A delete asks once more in place, never through a native dialog.
    assert.doesNotMatch(view, /window\.confirm/);
    assert.equal(view.match(/"Confirm delete"/g)?.length, 2);
    assert.match(view, /api\s*\.deleteTask\(/);
    assert.match(view, /api\s*\.deleteMemory\(/);
    assert.match(view, /api\s*\.updateMemory\(/);
  });

  it("wires the Issue #79 lifecycle: pills, 1-click archive and restore, conflicts", () => {
    for (const pill of ['label: "Active"', 'label: "Outdated"', 'label: "Archived"']) {
      assert.ok(read("./memoryModel.ts").includes(pill), pill);
    }
    assert.match(view, /aria-pressed=\{lifecycle === state\.value\}/);
    assert.match(view, /\.\.\.lifecycleQuery\(lifecycle\)/);
    assert.match(view, /memoriesIn\(memories\.data, lifecycle\)/);
    assert.ok(view.includes("aria-label={`Archive the memory ${memory.title}`}"));
    assert.ok(view.includes("aria-label={`Restore the memory ${memory.title}`}"));
    assert.match(view, /moveOut\(memory, api\.archiveMemory\)/);
    assert.match(view, /moveOut\(memory, api\.restoreMemory\)/);
    assert.match(view, /api\.memoryConflicts\(\)/);
    assert.match(view, /\.resolveMemoryConflict\(conflict\.id, keep\)/);
    assert.match(view, /aria-label="Possible conflicts"/);
    for (const label of ['old: "Keep older"', 'new: "Keep newer"', 'both: "Keep both"']) {
      assert.ok(view.includes(label), label);
    }
    assert.match(view, /conflictRefusal\(code, message\(cause\)\)/);
    assert.match(view, /keepRefusal\(conflict, keep\)/);
  });

  it("keeps the conflicts card quiet: no notifications, no push", () => {
    // Comments may say "notification"; no code may raise one.
    assert.doesNotMatch(
      view,
      /new Notification|requestPermission|showNotification|PushManager|serviceWorker|vibrate\(|api\.notif/,
    );
  });

  it("wires the lifecycle endpoints in the API client", () => {
    const client = read("../api.ts");
    for (const route of [
      "`/memory/${encodeURIComponent(id)}/archive`",
      "`/memory/${encodeURIComponent(id)}/restore`",
      "`/memory/conflicts${query({ status })}`",
      "`/memory/conflicts/${encodeURIComponent(id)}/resolve`",
    ]) {
      assert.ok(client.includes(route), route);
    }
    assert.match(client, /include_superseded: include_superseded \? "true" : undefined/);
    assert.match(client, /include_archived: include_archived \? "true" : undefined/);
    assert.match(client, /\{ keep \}/);
  });

  it("renders no raw HTML and no hardcoded product name", () => {
    for (const source of [view, read("./memoryModel.ts")]) {
      assert.doesNotMatch(source, /dangerouslySetInnerHTML/);
      assert.doesNotMatch(source, /Centerpiece/);
    }
  });
});
