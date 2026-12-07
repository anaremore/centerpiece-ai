import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { memoryPatch, memoryProvenance, taskPatch } from "./memoryModel.ts";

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

  it("renders no raw HTML and no hardcoded product name", () => {
    for (const source of [view, read("./memoryModel.ts")]) {
      assert.doesNotMatch(source, /dangerouslySetInnerHTML/);
      assert.doesNotMatch(source, /Centerpiece/);
    }
  });
});
