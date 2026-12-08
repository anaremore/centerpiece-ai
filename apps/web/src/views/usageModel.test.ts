import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { CloudProfileHealth, LaneTotals, ProfileTotals, UsageReport, UsageTotals } from "../api.ts";
import {
  budgetPace,
  cacheHitRatio,
  capacityMeters,
  formatCountdown,
  formatTokens,
  formatUsd,
  groupLimitRows,
  honestPercent,
  limitRows,
  pctFromRemaining,
  privateSplit,
  providerGroup,
  referenceCostUsd,
  resetsIn,
  savingsEstimate,
  tokenColumns,
  validPct,
} from "./usageModel.ts";

/** Issue #63b: the Usage panel's pure arithmetic. */

function totals(overrides: Partial<UsageTotals> = {}): UsageTotals {
  return {
    turns: 0,
    prompt_tokens: 0,
    cached_tokens: 0,
    completion_tokens: 0,
    estimated_turns: 0,
    cost_micro_usd: 0,
    omitted_turns: 0,
    redaction_count: 0,
    failover_hops: 0,
    duration_ms: 0,
    ...overrides,
  };
}

function profile(overrides: Partial<CloudProfileHealth> = {}): CloudProfileHealth {
  return {
    label: "Claude-1",
    provider: "claude_cli",
    model: "sonnet",
    paid: false,
    state: "active",
    cooldown_until: null,
    kind: null,
    ...overrides,
  };
}

function report(overrides: Partial<UsageReport> = {}): UsageReport {
  return {
    window: "5h",
    since: "2026-12-07T07:00:00.000Z",
    until: "2026-12-07T12:00:00.000Z",
    bucket_secs: 900,
    totals: totals(),
    by_lane: [],
    by_profile: [],
    buckets: [],
    privacy_savings: {
      local_turns: 0,
      reflex_turns: 0,
      cloud_cli_turns: 0,
      cloud_api_turns: 0,
      omitted_turns: 0,
      redaction_count: 0,
      cached_tokens: 0,
      prompt_tokens: 0,
      avg_reflex_ms: null,
    },
    monthly_budget: { spent_usd: 0, limit_usd: 0, resets_at: "2027-01-01T00:00:00Z" },
    official_rate_limits: [],
    cloud_health: [],
    recent_failovers: [],
    external_quotas: [],
    ...overrides,
  };
}

describe("honestPercent", () => {
  it("is 0 for nothing and when the total is zero (no division by zero)", () => {
    assert.equal(honestPercent(0, 0), 0);
    assert.equal(honestPercent(5, 0), 0);
    assert.equal(honestPercent(0, 10), 0);
    assert.equal(honestPercent(Number.NaN, 10), 0);
  });

  it("only says 100 for everything and never rounds a sliver to 0", () => {
    assert.equal(honestPercent(10, 10), 100);
    assert.equal(honestPercent(996, 1000), 99);
    assert.equal(honestPercent(2, 1000), 1);
    assert.equal(honestPercent(1, 3), 33);
  });
});

describe("privateSplit", () => {
  it("splits turns private-first and counts reflex + local as private", () => {
    const split = privateSplit({
      ...report().privacy_savings,
      reflex_turns: 10,
      local_turns: 60,
      cloud_cli_turns: 25,
      cloud_api_turns: 5,
    });
    assert.deepEqual(
      split.segments.map((s) => [s.lane, s.turns, s.share]),
      [
        ["reflex", 10, 10],
        ["local", 60, 60],
        ["cloud_cli", 25, 25],
        ["cloud_api", 5, 5],
      ],
    );
    assert.equal(split.totalTurns, 100);
    assert.equal(split.privateTurns, 70);
    assert.equal(split.privatePct, 70);
  });

  it("handles zero turns without NaN", () => {
    const split = privateSplit(report().privacy_savings);
    assert.equal(split.totalTurns, 0);
    assert.equal(split.privatePct, 0);
    for (const segment of split.segments) assert.equal(segment.share, 0);
  });
});

describe("savings estimate", () => {
  it("prices cached prompt tokens at the cached rate", () => {
    const usd = referenceCostUsd(
      { prompt_tokens: 1_000_000, cached_tokens: 400_000, completion_tokens: 100_000 },
      { input: 3, cachedInput: 0.3, output: 15 },
    );
    // 600k × $3 + 400k × $0.30 + 100k × $15, per million.
    assert.ok(Math.abs(usd - (1.8 + 0.12 + 1.5)) < 1e-9, String(usd));
  });

  it("never counts more cached tokens than prompt tokens", () => {
    const rates = { input: 1, cachedInput: 0, output: 0 };
    assert.equal(referenceCostUsd({ prompt_tokens: 10, cached_tokens: 999, completion_tokens: 0 }, rates), 0);
  });

  it("estimates only the free lanes and reports real paid spending apart", () => {
    const lane = (l: LaneTotals["lane"], o: Partial<UsageTotals>): LaneTotals => ({ lane: l, ...totals(o) });
    const saved = savingsEstimate(
      {
        totals: totals({ cost_micro_usd: 2_500_000 }),
        by_lane: [
          lane("local", { turns: 3, prompt_tokens: 1_000_000 }),
          lane("cloud_cli", { turns: 2, completion_tokens: 1_000_000, estimated_turns: 2 }),
          lane("cloud_api", { turns: 1, prompt_tokens: 1_000_000, cost_micro_usd: 2_500_000 }),
        ],
      },
      { input: 2, cachedInput: 0, output: 10 },
    );
    assert.equal(saved.estimatedSavedUsd, 12);
    assert.equal(saved.paidUsd, 2.5);
    assert.equal(saved.estimatedTokens, true);
    assert.deepEqual(saved.byLane.map((row) => row.lane), ["reflex", "local", "cloud_cli"]);
  });

  it("is all zeros for an empty window", () => {
    const saved = savingsEstimate(report());
    assert.equal(saved.estimatedSavedUsd, 0);
    assert.equal(saved.paidUsd, 0);
    assert.equal(saved.estimatedTokens, false);
  });
});

describe("cacheHitRatio", () => {
  it("is cached / prompt, clamped, and null without prompt tokens", () => {
    assert.equal(cacheHitRatio(25, 100), 0.25);
    assert.equal(cacheHitRatio(0, 0), null);
    assert.equal(cacheHitRatio(5, 0), null);
    assert.equal(cacheHitRatio(500, 100), 1);
  });
});

describe("budgetPace", () => {
  const budget = { spent_usd: 5, limit_usd: 20, resets_at: "2027-01-01T00:00:00Z" };

  it("marks how far through the UTC month we are", () => {
    // 15.5 days into a 31-day December.
    const pace = budgetPace(budget, Date.parse("2026-12-16T12:00:00Z"));
    assert.equal(pace.monthStart.toISOString(), "2026-12-01T00:00:00.000Z");
    assert.equal(pace.pacePct, 50);
    assert.equal(pace.spentPct, 25);
    assert.equal(pace.aheadOfPace, false);
    assert.equal(pace.unset, false);
  });

  it("flags spending ahead of the calendar", () => {
    const pace = budgetPace({ ...budget, spent_usd: 15 }, Date.parse("2026-12-08T00:00:00Z"));
    assert.equal(pace.aheadOfPace, true);
  });

  it("handles a January reset (month start in the previous year)", () => {
    const pace = budgetPace({ ...budget, resets_at: "2027-02-01T00:00:00Z" }, Date.parse("2027-01-01T00:00:00Z"));
    assert.equal(pace.monthStart.toISOString(), "2027-01-01T00:00:00.000Z");
    assert.equal(pace.pacePct, 0);
  });

  it("treats a zero budget as unset (no division by zero) and unknown spending as unknown", () => {
    const unset = budgetPace({ ...budget, limit_usd: 0 }, Date.parse("2026-12-16T12:00:00Z"));
    assert.equal(unset.unset, true);
    assert.equal(unset.spentPct, null);
    assert.equal(unset.aheadOfPace, false);
    const unknown = budgetPace({ ...budget, spent_usd: null }, Date.parse("2026-12-16T12:00:00Z"));
    assert.equal(unknown.spentPct, null);
  });

  it("lets spending pass 100% so an overrun is visible", () => {
    assert.equal(budgetPace({ ...budget, spent_usd: 30 }, Date.parse("2026-12-16T12:00:00Z")).spentPct, 150);
  });

  it("survives a malformed reset time", () => {
    const pace = budgetPace({ ...budget, resets_at: "not a date" }, Date.now());
    assert.equal(pace.pacePct, 0);
  });
});

describe("reset countdowns", () => {
  it("formats the two largest units", () => {
    assert.equal(formatCountdown(8 * 60 + 5), "8m");
    assert.equal(formatCountdown(5 * 86400 + 11 * 3600 + 59), "5d 11h");
    assert.equal(formatCountdown(3 * 86400), "3d");
    assert.equal(formatCountdown(2 * 3600 + 20 * 60), "2h 20m");
    assert.equal(formatCountdown(3600), "1h");
    assert.equal(formatCountdown(30), "<1m");
    assert.equal(formatCountdown(Number.NaN), "<1m");
  });

  it("says when a reset is due, and nothing without a valid time", () => {
    const now = Date.parse("2026-12-07T12:00:00Z");
    assert.equal(resetsIn("2026-12-07T12:08:30Z", now), "↻ resets in 8m");
    assert.equal(resetsIn("2026-12-12T23:00:00Z", now), "↻ resets in 5d 11h");
    assert.equal(resetsIn("2026-12-07T11:00:00Z", now), "↻ resetting now");
    assert.equal(resetsIn(null, now), null);
    assert.equal(resetsIn(undefined, now), null);
    assert.equal(resetsIn("garbage", now), null);
  });
});

describe("provider grouping", () => {
  it("groups subscription CLIs by vendor and pay-per-token APIs together", () => {
    assert.equal(providerGroup("claude_cli", false), "claude");
    assert.equal(providerGroup("codex_cli", false), "codex");
    assert.equal(providerGroup("gemini_cli", false), "gemini");
    assert.equal(providerGroup("future_cli", false), "other");
    assert.equal(providerGroup("anthropic", true), "paid_api");
    assert.equal(providerGroup("open_ai_compatible", false), "paid_api");
    assert.equal(providerGroup("claude_cli", true), "paid_api");
  });
});

describe("capacity meters never fake a % left", () => {
  it("gives no meter without an external quota or official headers", () => {
    assert.deepEqual(capacityMeters(undefined, undefined), []);
  });

  it("gives no meter for a quota or headers whose numbers are all missing", () => {
    assert.deepEqual(
      capacityMeters(
        { profile_label: "Claude-1", session_pct_left: null, session_resets_at: "2026-12-07T13:00:00Z", weekly_pct_left: null, weekly_resets_at: null },
        {
          provider: "anthropic",
          observed_at: "2026-12-07T12:00:00Z",
          requests_limit: null,
          requests_remaining: 10,
          requests_reset_at: null,
          tokens_limit: 0,
          tokens_remaining: 0,
          tokens_reset_at: null,
        },
      ),
      [],
    );
  });

  it("uses real numbers, clamped, with their resets and sources", () => {
    const meters = capacityMeters(
      { profile_label: "Claude-1", session_pct_left: 42, session_resets_at: "2026-12-07T13:00:00Z", weekly_pct_left: 140, weekly_resets_at: null },
      {
        provider: "anthropic",
        observed_at: "2026-12-07T12:00:00Z",
        requests_limit: 50,
        requests_remaining: 40,
        requests_reset_at: "2026-12-07T12:01:00Z",
        tokens_limit: null,
        tokens_remaining: null,
        tokens_reset_at: null,
      },
    );
    assert.deepEqual(
      meters.map((m) => [m.name, m.pctLeft, m.source]),
      [
        ["Session", 42, "quota_probe"],
        ["Weekly", 100, "quota_probe"],
        ["Requests", 80, "official_headers"],
      ],
    );
    assert.equal(meters[0]?.resetsAt, "2026-12-07T13:00:00Z");
  });

  it("rejects NaN and infinities", () => {
    assert.equal(validPct(Number.NaN), null);
    assert.equal(validPct(Number.POSITIVE_INFINITY), null);
    assert.equal(validPct(null), null);
    assert.equal(validPct(-5), 0);
    assert.equal(pctFromRemaining(5, 0), null);
    assert.equal(pctFromRemaining(5, Number.NaN), null);
    assert.equal(pctFromRemaining(150, 100), 100);
  });
});

describe("limitRows", () => {
  const byProfile = (o: Partial<ProfileTotals>): ProfileTotals => ({
    lane: "cloud_cli",
    provider_kind: "claude_cli",
    profile_label: "Claude-1",
    ...totals(o),
    ...o,
  });

  it("merges health, quotas by label, headers by provider (APIs only) and burn", () => {
    const rows = limitRows(
      report({
        cloud_health: [
          profile({ label: "Claude-1" }),
          profile({ label: "Claude-2", state: "cooldown", cooldown_until: "2026-12-07T13:00:00Z", kind: "session_window" }),
          profile({ label: "Codex", provider: "codex_cli", state: "standby" }),
          profile({ label: "anthropic", provider: "anthropic", paid: true, state: "standby" }),
        ],
        external_quotas: [
          { profile_label: "Claude-2", session_pct_left: 0, session_resets_at: "2026-12-07T13:00:00Z", weekly_pct_left: 61, weekly_resets_at: null },
        ],
        official_rate_limits: [
          {
            provider: "anthropic",
            observed_at: "2026-12-07T12:00:00Z",
            requests_limit: 100,
            requests_remaining: 25,
            requests_reset_at: null,
            tokens_limit: null,
            tokens_remaining: null,
            tokens_reset_at: null,
          },
        ],
        by_profile: [
          byProfile({ turns: 4, prompt_tokens: 1000, completion_tokens: 500, estimated_turns: 4 }),
          byProfile({ lane: "local", profile_label: "Claude-1", turns: 99, prompt_tokens: 9999 }),
          byProfile({ lane: "cloud_api", provider_kind: "anthropic", profile_label: "anthropic", turns: 1, cost_micro_usd: 12_000 }),
        ],
      }),
    );
    const [claude1, claude2, codex, api] = rows;
    assert.deepEqual(claude1?.meters, []);
    assert.deepEqual(claude1?.burn, { turns: 4, tokens: 1500, costUsd: 0, estimatedTokens: true });
    assert.deepEqual(claude2?.meters.map((m) => [m.name, m.pctLeft]), [["Session", 0], ["Weekly", 61]]);
    assert.equal(claude2?.state, "cooldown");
    assert.equal(claude2?.cooldownUntil, "2026-12-07T13:00:00Z");
    assert.deepEqual(codex?.meters, []);
    assert.deepEqual(codex?.burn, { turns: 0, tokens: 0, costUsd: 0, estimatedTokens: false });
    assert.deepEqual(api?.meters.map((m) => [m.name, m.pctLeft]), [["Requests", 25]]);
    assert.equal(api?.burn.costUsd, 0.012);

    assert.deepEqual(
      groupLimitRows(rows).map((s) => [s.label, s.rows.map((r) => r.label)]),
      [
        ["Claude", ["Claude-1", "Claude-2"]],
        ["Codex", ["Codex"]],
        ["Paid API", ["anthropic"]],
      ],
    );
  });

  it("never applies a provider's API headers to a subscription CLI", () => {
    const rows = limitRows(
      report({
        cloud_health: [profile({ provider: "claude_cli" })],
        official_rate_limits: [
          {
            provider: "claude_cli",
            observed_at: "2026-12-07T12:00:00Z",
            requests_limit: 10,
            requests_remaining: 5,
            requests_reset_at: null,
            tokens_limit: null,
            tokens_remaining: null,
            tokens_reset_at: null,
          },
        ],
      }),
    );
    assert.deepEqual(rows[0]?.meters, []);
  });

  it("is empty without cloud profiles", () => {
    assert.deepEqual(limitRows(report()), []);
    assert.deepEqual(groupLimitRows([]), []);
  });
});

describe("tokenColumns", () => {
  it("fills every bucket of the window and sums lanes per bucket", () => {
    const columns = tokenColumns(
      report({
        buckets: [
          { start: "2026-12-07T07:00:00Z", lane: "local", turns: 1, prompt_tokens: 100, cached_tokens: 40, completion_tokens: 10, cost_micro_usd: 0 },
          { start: "2026-12-07T07:00:00Z", lane: "cloud_cli", turns: 1, prompt_tokens: 50, cached_tokens: 0, completion_tokens: 5, cost_micro_usd: 0 },
          { start: "2026-12-07T11:45:00Z", lane: "cloud_api", turns: 1, prompt_tokens: 10, cached_tokens: 99, completion_tokens: 1, cost_micro_usd: 1 },
          { start: "2030-01-01T00:00:00Z", lane: "local", turns: 1, prompt_tokens: 1, cached_tokens: 0, completion_tokens: 0, cost_micro_usd: 0 },
          { start: "nope", lane: "local", turns: 1, prompt_tokens: 1, cached_tokens: 0, completion_tokens: 0, cost_micro_usd: 0 },
        ],
      }),
    );
    assert.equal(columns.length, 20);
    assert.deepEqual(
      [columns[0]?.uncached, columns[0]?.cached, columns[0]?.output, columns[0]?.total],
      [110, 40, 15, 165],
    );
    assert.deepEqual([columns[19]?.uncached, columns[19]?.cached, columns[19]?.output], [0, 10, 1]);
    assert.equal(columns[5]?.total, 0);
  });

  it("is empty for a malformed window instead of looping", () => {
    assert.deepEqual(tokenColumns(report({ bucket_secs: 0 })), []);
    assert.deepEqual(tokenColumns(report({ since: "x" })), []);
    assert.deepEqual(tokenColumns(report({ until: "2026-12-07T06:00:00Z" })), []);
  });
});

describe("formatting", () => {
  it("formats money honestly", () => {
    assert.equal(formatUsd(0), "$0.00");
    assert.equal(formatUsd(-1), "$0.00");
    assert.equal(formatUsd(Number.NaN), "$0.00");
    assert.equal(formatUsd(0.004), "<$0.01");
    assert.equal(formatUsd(1234.5), "$1,234.50");
  });

  it("formats token counts compactly", () => {
    assert.equal(formatTokens(950), "950");
    assert.equal(formatTokens(12_345), "12.3k");
    assert.equal(formatTokens(4_000_000), "4M");
    assert.equal(formatTokens(250_000), "250k");
    assert.equal(formatTokens(-3), "0");
  });
});

describe("Usage panel source invariants", () => {
  const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

  it("never hardcodes the working title or injects raw HTML", () => {
    for (const file of ["./usageModel.ts", "./UsagePanel.tsx"]) {
      const text = source(file);
      assert.doesNotMatch(text, /centerpiece/iu, file);
      assert.doesNotMatch(text, /dangerouslySetInnerHTML/u, file);
    }
  });

  it("names the app through useBrand", () => {
    assert.match(source("./UsagePanel.tsx"), /useBrand\(\)/u);
  });

  it("is lazy-loaded by Settings, so it stays out of the first paint", () => {
    const settings = source("./Settings.tsx");
    assert.match(settings, /lazy\(\(\) => import\("\.\/UsagePanel"\)\)/u);
    assert.doesNotMatch(settings, /^import[^\n]*\.\/UsagePanel/mu);
  });

  it("offers loopback-only controls only off a paired device", () => {
    const panel = source("./UsagePanel.tsx");
    assert.match(panel, /!isRemote && \(/u);
    assert.match(panel, /api\.retryCloud\(/u);
    assert.match(panel, /api\.probeCloudClis\(/u);
  });

  it("labels the savings figure as an estimate", () => {
    assert.match(source("./UsagePanel.tsx"), /Est\. API equivalent/u);
  });
});

describe("scrubIndex (Issue #94)", () => {
  it("maps a pointer across the chart onto its bars", async () => {
    const { scrubIndex } = await import("./usageModel.ts");
    assert.equal(scrubIndex(100, 100, 200, 10), 0);
    assert.equal(scrubIndex(119.9, 100, 200, 10), 0);
    assert.equal(scrubIndex(120, 100, 200, 10), 1);
    assert.equal(scrubIndex(299.9, 100, 200, 10), 9);
  });

  it("clamps off either edge, so a drag past the chart keeps the end bar", async () => {
    const { scrubIndex } = await import("./usageModel.ts");
    assert.equal(scrubIndex(0, 100, 200, 10), 0);
    assert.equal(scrubIndex(10_000, 100, 200, 10), 9);
    assert.equal(scrubIndex(300, 100, 200, 10), 9);
  });

  it("has no bar to show without bars or width", async () => {
    const { scrubIndex } = await import("./usageModel.ts");
    assert.equal(scrubIndex(150, 100, 200, 0), null);
    assert.equal(scrubIndex(150, 100, 0, 10), null);
    assert.equal(scrubIndex(Number.NaN, 100, 200, 10), null);
  });
});
