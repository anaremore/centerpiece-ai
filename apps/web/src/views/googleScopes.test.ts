import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_GOOGLE_SCOPES,
  GOOGLE_READ_SCOPES,
  GOOGLE_WRITE_SCOPES,
  googleScopeLabel,
  isPendingAuthComplete,
  scopeSignature,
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

test("B2: Permissions re-auth on an active account stays pending until granted scopes change", () => {
  const accountBefore = {
    slug: "google",
    status: "active" as const,
    scopes: ["gmail_readonly" as const, "calendar_readonly" as const],
    has_client: true,
  };
  const activeBefore = [accountBefore];
  const pendingReauth = {
    slug: "google",
    url: "https://accounts.google.com/o/oauth2/v2/auth?state=x",
    baselineScopes: scopeSignature(accountBefore.scopes),
  };
  // Still has old scopes -> MUST NOT be marked complete yet so 3s polling runs!
  assert.equal(isPendingAuthComplete(pendingReauth, activeBefore), false);

  // Once daemon returns updated scopes (opt-in added or narrowed away) -> completes!
  const activeAfter = [
    {
      ...accountBefore,
      scopes: ["gmail_readonly" as const, "calendar_readonly" as const, "gmail_send" as const],
    },
  ];
  assert.equal(isPendingAuthComplete(pendingReauth, activeAfter), true);

  // Initial connect (no baselineScopes) completes as soon as the account becomes active.
  const pendingInitial = {
    slug: "google",
    url: "https://accounts.google.com/o/oauth2/v2/auth?state=y",
  };
  assert.equal(isPendingAuthComplete(pendingInitial, []), false);
  assert.equal(isPendingAuthComplete(pendingInitial, activeBefore), true);
});
