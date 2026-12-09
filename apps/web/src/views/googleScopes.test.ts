import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_GOOGLE_SCOPES,
  GOOGLE_READ_SCOPES,
  GOOGLE_WRITE_SCOPES,
  googleScopeLabel,
} from "./googleScopes.ts";

test("default Google connect scopes never enable opt-in write scopes", () => {
  assert.ok(!DEFAULT_GOOGLE_SCOPES.includes("gmail_send"));
  assert.ok(!DEFAULT_GOOGLE_SCOPES.includes("calendar_events"));
  assert.deepEqual(DEFAULT_GOOGLE_SCOPES, ["gmail_readonly", "calendar_readonly"]);
});

test("opt-in Google write scopes expose clear 1-tap approval labels", () => {
  const writeIds = GOOGLE_WRITE_SCOPES.map((s) => s.id);
  assert.deepEqual(writeIds, ["gmail_send", "calendar_events"]);
  assert.equal(googleScopeLabel("gmail_send"), "Send emails (1-tap approval required)");
  assert.equal(
    googleScopeLabel("calendar_events"),
    "Create & edit calendar events (1-tap approval required)",
  );
  const readIds = new Set(GOOGLE_READ_SCOPES.map((s) => s.id));
  for (const id of writeIds) {
    assert.ok(!readIds.has(id), `write scope ${id} must not be in read-only scope list`);
  }
});
