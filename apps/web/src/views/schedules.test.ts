import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

/** Issue #101 review (Carbon B1): Pulse → Schedules. */

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

/** The body of `function <name>(...) { ... }` in `text`, up to the next top-level function. */
function functionBody(text: string, name: string): string {
  const start = text.indexOf(`function ${name}(`);
  assert.notEqual(start, -1, `${name} exists`);
  const next = text.indexOf("\n  function ", start + 1);
  return text.slice(start, next === -1 ? undefined : next);
}

describe("Schedules in Pulse", () => {
  it("switches a schedule on and off through the pause and resume routes, never a re-save", () => {
    const toggle = functionBody(source("./Pulse.tsx"), "toggleJob");
    assert.match(toggle, /api\.pauseSchedule\(job\.id\)/u);
    assert.match(toggle, /api\.resumeSchedule\(job\.id\)/u);
    assert.doesNotMatch(toggle, /createSchedule/u);
  });

  it("lets the form create only the built-in kinds and custom prompts", () => {
    const pulse = source("./Pulse.tsx");
    const kind = pulse.slice(pulse.indexOf("type ActionKind"), pulse.indexOf(">;", pulse.indexOf("type ActionKind")));
    for (const userKind of ["notify", "run_prompt", "invoke_tool"]) {
      assert.doesNotMatch(kind, new RegExp(`"${userKind}"`, "u"), userKind);
    }
    assert.match(kind, /"custom_prompt"/u);
  });
});
