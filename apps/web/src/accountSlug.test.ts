import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { slugFromLabel, uniqueSlug } from "./accountSlug.ts";

describe("account slugs (Issue #20)", () => {
  it("turns a short label into a valid slug", () => {
    assert.equal(slugFromLabel("  Work "), "work");
    assert.equal(slugFromLabel("Side Project!"), "side-project");
    assert.equal(slugFromLabel("--é--"), "");
    assert.equal(slugFromLabel("x".repeat(40)).length, 32);
    assert.match(slugFromLabel("a b ".repeat(20)), /^[a-z0-9_-]{1,32}$/);
  });

  it("never reuses a taken slug and falls back when the label is empty", () => {
    assert.equal(uniqueSlug("work", "google", ["google"]), "work");
    assert.equal(uniqueSlug("", "gmail", []), "gmail");
    assert.equal(uniqueSlug("", "gmail", ["gmail"]), "gmail-2");
    assert.equal(uniqueSlug("Work", "google", ["work", "work-2"]), "work-3");
    assert.equal(uniqueSlug("status", "google", []), "status-2");
    const long = uniqueSlug("y".repeat(40), "google", ["y".repeat(32)]);
    assert.equal(long, `${"y".repeat(30)}-2`);
  });
});
