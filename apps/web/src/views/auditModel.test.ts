import assert from "node:assert/strict";
import test from "node:test";
import {
  AUDIT_PAGE_SIZE,
  MAX_AUDIT_QUERY_CHARS,
  appendAuditPage,
  applyAuditError,
  applyAuditLoadMore,
  applyAuditReload,
  auditEmptyMessage,
  beginAuditLoadMore,
  beginAuditReload,
  buildAuditQueryParams,
  cancelAuditRequests,
  createInitialAuditState,
  hasActiveAuditFilter,
  normalizeAuditQuery,
} from "./auditModel.ts";

interface StubEvent {
  id: string;
  label: string;
}

const ev = (id: string, label = id): StubEvent => ({ id, label });

test("normalizeAuditQuery trims, handles blank input, and caps Unicode scalar values", () => {
  assert.equal(normalizeAuditQuery("   "), "");
  assert.equal(normalizeAuditQuery("  router_decision  "), "router_decision");
  const over = "a".repeat(MAX_AUDIT_QUERY_CHARS + 25);
  assert.equal(normalizeAuditQuery(over).length, MAX_AUDIT_QUERY_CHARS);
  // Multi-byte emoji (surrogate pairs in UTF-16) must not be sliced mid-code-point.
  const emoji = "🔒".repeat(MAX_AUDIT_QUERY_CHARS + 5);
  assert.equal(Array.from(normalizeAuditQuery(emoji)).length, MAX_AUDIT_QUERY_CHARS);
});

test("empty-state message and query parameter builder reflect filter/search state", () => {
  assert.equal(hasActiveAuditFilter({ eventType: "", query: "" }), false);
  assert.equal(auditEmptyMessage({ eventType: "", query: "   " }), "Nothing recorded yet.");
  assert.equal(
    auditEmptyMessage({ eventType: "privacy_policy", query: "" }),
    "No matching audit entries.",
  );
  assert.equal(
    auditEmptyMessage({ eventType: "", query: "hue" }),
    "No matching audit entries.",
  );

  assert.deepEqual(buildAuditQueryParams({ eventType: "", query: "  " }), {
    limit: AUDIT_PAGE_SIZE,
  });
  assert.deepEqual(
    buildAuditQueryParams({ eventType: "mcp_tool_call", query: "  sunroom  " }, "cur-1", 25),
    { eventType: "mcp_tool_call", q: "sunroom", before: "cur-1", limit: 25 },
  );
});

test("appendAuditPage deduplicates overlapping IDs while preserving order", () => {
  const page1 = [ev("e1", "first"), ev("e2", "second")];
  const page2 = [ev("e2", "duplicate-should-skip"), ev("e3", "third"), ev("e3", "dup-in-page2")];
  const merged = appendAuditPage(page1, page2);
  assert.deepEqual(merged, [ev("e1", "first"), ev("e2", "second"), ev("e3", "third")]);
});

test("pagination appends deduplicated pages and supports empty scan-cap continuation pages", () => {
  let state = createInitialAuditState<StubEvent>();
  const r1 = beginAuditReload(state);
  state = r1.state;
  assert.equal(state.loading, true);

  state = applyAuditReload(state, r1.requestId, {
    events: [ev("e1"), ev("e2")],
    next_cursor: "cur-1",
    has_more: true,
  });
  assert.deepEqual(state.events, [ev("e1"), ev("e2")]);
  assert.equal(state.hasMore, true);
  assert.equal(state.nextCursor, "cur-1");
  assert.equal(state.loading, false);

  // Page 2 hits backend scan cap with 0 new matches yet, advancing cursor cleanly.
  const m1 = beginAuditLoadMore(state);
  assert.ok(m1);
  assert.equal(m1.cursor, "cur-1");
  state = m1.state;
  assert.equal(state.loadingMore, true);
  // Concurrent click while loadingMore is ignored.
  assert.equal(beginAuditLoadMore(state), null);

  state = applyAuditLoadMore(state, m1.requestId, {
    events: [],
    next_cursor: "cur-2",
    has_more: true,
  });
  assert.deepEqual(state.events, [ev("e1"), ev("e2")]);
  assert.equal(state.hasMore, true);
  assert.equal(state.nextCursor, "cur-2");
  assert.equal(state.loadingMore, false);

  // Page 3 finds older matches with one overlap and terminates.
  const m2 = beginAuditLoadMore(state);
  assert.ok(m2);
  assert.equal(m2.cursor, "cur-2");
  state = m2.state;
  state = applyAuditLoadMore(state, m2.requestId, {
    events: [ev("e2"), ev("e3")],
    next_cursor: null,
    has_more: false,
  });
  assert.deepEqual(state.events, [ev("e1"), ev("e2"), ev("e3")]);
  assert.equal(state.hasMore, false);
  assert.equal(state.nextCursor, null);
  assert.equal(beginAuditLoadMore(state), null);
});

test("stale-response guard drops out-of-order reload, load-more, and error responses", () => {
  let state = createInitialAuditState<StubEvent>();

  // Rapid typing: req1 ("h") starts, then req2 ("hue") starts before req1 resolves.
  const req1 = beginAuditReload(state);
  state = req1.state;
  const req2 = beginAuditReload(state);
  state = req2.state;

  // Newer req2 finishes first.
  state = applyAuditReload(state, req2.requestId, {
    events: [ev("hue-1")],
    next_cursor: "cur-hue",
    has_more: true,
  });
  assert.deepEqual(state.events, [ev("hue-1")]);

  // Older req1 settles late -> must NOT overwrite req2's results.
  const afterStaleReload = applyAuditReload(state, req1.requestId, {
    events: [ev("stale-h-1"), ev("stale-h-2")],
    next_cursor: "cur-stale",
    has_more: true,
  });
  assert.equal(afterStaleReload, state);
  assert.deepEqual(state.events, [ev("hue-1")]);
  assert.equal(state.nextCursor, "cur-hue");

  // Start "Load more" (req3), then switch filter before req3 settles (req4).
  const req3 = beginAuditLoadMore(state);
  assert.ok(req3);
  state = req3.state;
  const req4 = beginAuditReload(state);
  state = req4.state;
  assert.equal(state.loadingMore, false);
  assert.equal(state.nextCursor, null);

  // Stale req3 ("Load more" from previous query) resolves late -> ignored.
  assert.equal(
    applyAuditLoadMore(state, req3.requestId, {
      events: [ev("hue-2")],
      next_cursor: null,
      has_more: false,
    }),
    state,
  );
  // Stale error from req3 -> ignored.
  assert.equal(applyAuditError(state, req3.requestId, "stale timeout"), state);

  // Active req4 error IS applied.
  state = applyAuditError(state, req4.requestId, "daemon unreachable");
  assert.equal(state.error, "daemon unreachable");
  assert.equal(state.loading, false);

  // Cancellation (unmount) invalidates an active in-flight request.
  const req5 = beginAuditReload(state);
  state = cancelAuditRequests(req5.state);
  assert.equal(
    applyAuditReload(state, req5.requestId, {
      events: [ev("after-unmount")],
      next_cursor: null,
      has_more: false,
    }),
    state,
  );
});
