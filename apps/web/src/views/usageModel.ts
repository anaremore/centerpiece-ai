import type {
  CloudProfileHealth,
  CooldownKind,
  ExternalQuota,
  MonthlyBudget,
  PrivacySavings,
  RateLimitSnapshot,
  UsageLane,
  UsageReport,
  UsageTotals,
} from "../api.ts";

/**
 * Issue #63b: the arithmetic behind the Usage panel, kept free of React so it can be tested on its
 * own. Every number here comes from `GET /usage` (Issue #63a, ADR-040); nothing is invented. Where
 * the report has no remaining-capacity number for a profile, none is shown.
 */

/** Private lanes first: what never left this device, then what did. */
export const LANES: readonly UsageLane[] = ["reflex", "local", "cloud_cli", "cloud_api"];

export const LANE_LABEL: Record<UsageLane, string> = {
  reflex: "Reflex",
  local: "Local GPU",
  cloud_cli: "Cloud Subscription CLIs",
  cloud_api: "Paid API",
};

/** Lanes whose turns never left this device and cost nothing. */
export function isPrivateLane(lane: UsageLane): boolean {
  return lane === "reflex" || lane === "local";
}

/**
 * `part / total` as a whole percentage that never lies at the edges: `0` only for nothing, `100`
 * only for everything (a 99.6% share reads `99`, a 0.2% share reads `1`). `0` when `total` is 0.
 */
export function honestPercent(part: number, total: number): number {
  if (!(total > 0) || !(part > 0)) return 0;
  if (part >= total) return 100;
  return Math.min(99, Math.max(1, Math.round((part / total) * 100)));
}

export interface LaneSegment {
  lane: UsageLane;
  turns: number;
  /** Exact share of all turns, 0..100 (for bar widths). */
  share: number;
}

export interface PrivateSplit {
  segments: LaneSegment[];
  totalTurns: number;
  privateTurns: number;
  /** "X% kept private & free on this machine" (whole number, see [`honestPercent`]). */
  privatePct: number;
}

/** The private-first split of turns across the four lanes. */
export function privateSplit(savings: PrivacySavings): PrivateSplit {
  const turns: Record<UsageLane, number> = {
    reflex: count(savings.reflex_turns),
    local: count(savings.local_turns),
    cloud_cli: count(savings.cloud_cli_turns),
    cloud_api: count(savings.cloud_api_turns),
  };
  const totalTurns = LANES.reduce((sum, lane) => sum + turns[lane], 0);
  const privateTurns = turns.reflex + turns.local;
  return {
    segments: LANES.map((lane) => ({
      lane,
      turns: turns[lane],
      share: totalTurns > 0 ? (turns[lane] / totalTurns) * 100 : 0,
    })),
    totalTurns,
    privateTurns,
    privatePct: honestPercent(privateTurns, totalTurns),
  };
}

/**
 * Reference list prices (USD per 1M tokens) used only for the `Est. API equivalent` figure: a
 * frontier pay-per-token model's input, cached-input and output rates. An estimate, always
 * labelled as one; never billed, never compared with a real invoice.
 */
export const REFERENCE_RATES = { input: 3, cachedInput: 0.3, output: 15 } as const;
export type ReferenceRates = { input: number; cachedInput: number; output: number };

/** What `totals` would have cost at `rates`, cached prompt tokens at the cached rate. */
export function referenceCostUsd(totals: TokenCounts, rates: ReferenceRates = REFERENCE_RATES): number {
  const prompt = count(totals.prompt_tokens);
  const cached = Math.min(count(totals.cached_tokens), prompt);
  const uncached = prompt - cached;
  return (
    (uncached * rates.input + cached * rates.cachedInput + count(totals.completion_tokens) * rates.output) /
    1_000_000
  );
}

export interface TokenCounts {
  prompt_tokens: number;
  cached_tokens: number;
  completion_tokens: number;
}

export interface Savings {
  /** Est. API equivalent of every flat-rate and local turn. */
  estimatedSavedUsd: number;
  /** Per lane that cost nothing: its Est. API equivalent. */
  byLane: { lane: UsageLane; turns: number; estimatedUsd: number }[];
  /** What the paid API really cost in this window. */
  paidUsd: number;
  /** Some flat-rate turns have estimated (not reported) token counts. */
  estimatedTokens: boolean;
}

/** Est. API equivalent of the free lanes against actual paid spending, from `by_lane`. */
export function savingsEstimate(report: Pick<UsageReport, "by_lane" | "totals">, rates?: ReferenceRates): Savings {
  const byLane = LANES.filter((lane) => lane !== "cloud_api").map((lane) => {
    const totals = report.by_lane.find((row) => row.lane === lane);
    return {
      lane,
      turns: count(totals?.turns),
      estimatedUsd: totals ? referenceCostUsd(totals, rates) : 0,
    };
  });
  return {
    estimatedSavedUsd: byLane.reduce((sum, row) => sum + row.estimatedUsd, 0),
    byLane,
    paidUsd: microToUsd(report.totals.cost_micro_usd),
    estimatedTokens: report.by_lane.some((row) => row.lane !== "cloud_api" && count(row.estimated_turns) > 0),
  };
}

/** `cached / prompt`, 0..1, or `null` when there were no prompt tokens. */
export function cacheHitRatio(cached: number, prompt: number): number | null {
  if (!(prompt > 0)) return null;
  return Math.min(1, Math.max(0, count(cached) / prompt));
}

export interface BudgetPace {
  /** No paid budget configured (limit 0 or less). */
  unset: boolean;
  /** Spent share of the limit, 0..100 (may pass 100 when over); `null` if unknown or unset. */
  spentPct: number | null;
  /** How far through the budget month `now` is, 0..100. */
  pacePct: number;
  /** Spending runs ahead of the calendar. */
  aheadOfPace: boolean;
  /** Start of the budget month (UTC). */
  monthStart: Date;
}

/**
 * The monthly budget against the calendar: the share spent and, as a vertical marker, how much of
 * the month (UTC, as the daemon counts it) has gone by.
 */
export function budgetPace(budget: MonthlyBudget, now: number): BudgetPace {
  const reset = new Date(budget.resets_at);
  const resetMs = reset.getTime();
  const monthStart = new Date(Date.UTC(reset.getUTCFullYear(), reset.getUTCMonth() - 1, 1));
  const span = resetMs - monthStart.getTime();
  const pacePct = Number.isFinite(span) && span > 0
    ? clamp(((now - monthStart.getTime()) / span) * 100, 0, 100)
    : 0;
  const unset = !(budget.limit_usd > 0);
  const spent = budget.spent_usd;
  const spentPct = unset || spent === null || !Number.isFinite(spent) ? null : (Math.max(0, spent) / budget.limit_usd) * 100;
  return {
    unset,
    spentPct,
    pacePct,
    aheadOfPace: spentPct !== null && spentPct > pacePct,
    monthStart,
  };
}

/** `5d 11h`, `3h 20m`, `8m`, `<1m`: the two largest units. */
export function formatCountdown(seconds: number): string {
  if (!(seconds >= 60)) return "<1m";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
  if (hours > 0) return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
  return `${minutes}m`;
}

/** `↻ resets in 8m`, or `↻ resetting now` once due; `null` without a valid time. */
export function resetsIn(iso: string | null | undefined, now: number): string | null {
  if (!iso) return null;
  const at = Date.parse(iso);
  if (!Number.isFinite(at)) return null;
  const seconds = Math.floor((at - now) / 1000);
  return seconds <= 0 ? "↻ resetting now" : `↻ resets in ${formatCountdown(seconds)}`;
}

/** The provider sections of the Limits tab, in display order. */
export type ProviderGroup = "claude" | "codex" | "gemini" | "other" | "paid_api";

export const GROUP_LABEL: Record<ProviderGroup, string> = {
  claude: "Claude",
  codex: "Codex",
  gemini: "Gemini",
  other: "Other cloud",
  paid_api: "Paid API",
};

const GROUP_ORDER: readonly ProviderGroup[] = ["claude", "codex", "gemini", "other", "paid_api"];

/** Which section a profile belongs in: subscription CLIs by vendor, pay-per-token APIs together. */
export function providerGroup(provider: string, paid: boolean): ProviderGroup {
  if (paid) return "paid_api";
  if (provider === "claude_cli") return "claude";
  if (provider === "codex_cli") return "codex";
  if (provider === "gemini_cli") return "gemini";
  if (!provider.endsWith("_cli")) return "paid_api";
  return "other";
}

/** A real remaining-capacity number with where it came from. */
export interface CapacityMeter {
  name: string;
  /** 0..100. */
  pctLeft: number;
  resetsAt: string | null;
  source: "quota_probe" | "official_headers";
}

export interface LimitRow {
  label: string;
  provider: string;
  model: string;
  paid: boolean;
  group: ProviderGroup;
  state: CloudProfileHealth["state"];
  cooldownUntil: string | null;
  kind: CooldownKind | null;
  /** Empty unless the quota probe or official headers gave a real number: never invented. */
  meters: CapacityMeter[];
  /** What this profile did in the window, from the ledger. */
  burn: { turns: number; tokens: number; costUsd: number; estimatedTokens: boolean };
}

/** `remaining / limit` as 0..100, or `null` unless both are real and the limit is positive. */
export function pctFromRemaining(remaining: number | null | undefined, limit: number | null | undefined): number | null {
  if (typeof remaining !== "number" || typeof limit !== "number") return null;
  if (!Number.isFinite(remaining) || !Number.isFinite(limit) || !(limit > 0)) return null;
  return clamp((remaining / limit) * 100, 0, 100);
}

/** A reported percentage, clamped to 0..100; `null` unless it is a real number. */
export function validPct(value: number | null | undefined): number | null {
  return typeof value === "number" && Number.isFinite(value) ? clamp(value, 0, 100) : null;
}

/** The meters a profile's external quota and official headers give, in that order. */
export function capacityMeters(
  quota: ExternalQuota | undefined,
  headers: RateLimitSnapshot | undefined,
): CapacityMeter[] {
  const meters: CapacityMeter[] = [];
  const add = (name: string, pct: number | null, resetsAt: string | null, source: CapacityMeter["source"]) => {
    if (pct !== null) meters.push({ name, pctLeft: pct, resetsAt, source });
  };
  if (quota) {
    add("Session", validPct(quota.session_pct_left), quota.session_resets_at, "quota_probe");
    add("Weekly", validPct(quota.weekly_pct_left), quota.weekly_resets_at, "quota_probe");
  }
  if (headers) {
    add("Requests", pctFromRemaining(headers.requests_remaining, headers.requests_limit), headers.requests_reset_at, "official_headers");
    add("Tokens", pctFromRemaining(headers.tokens_remaining, headers.tokens_limit), headers.tokens_reset_at, "official_headers");
  }
  return meters;
}

/**
 * One row per cloud profile: its health, real capacity meters (external quota by label, official
 * headers by provider for pay-per-token APIs) and its burn in the window.
 */
export function limitRows(
  report: Pick<UsageReport, "cloud_health" | "external_quotas" | "official_rate_limits" | "by_profile">,
): LimitRow[] {
  return report.cloud_health.map((profile) => {
    const group = providerGroup(profile.provider, profile.paid);
    const quota = report.external_quotas.find((q) => q.profile_label === profile.label);
    const headers =
      group === "paid_api"
        ? report.official_rate_limits.find((snapshot) => snapshot.provider === profile.provider)
        : undefined;
    const rows = report.by_profile.filter(
      (row) => row.profile_label === profile.label && row.lane !== "local" && row.lane !== "reflex",
    );
    return {
      label: profile.label,
      provider: profile.provider,
      model: profile.model,
      paid: profile.paid,
      group,
      state: profile.state,
      cooldownUntil: profile.cooldown_until,
      kind: profile.kind,
      meters: capacityMeters(quota, headers),
      burn: {
        turns: rows.reduce((sum, row) => sum + count(row.turns), 0),
        tokens: rows.reduce((sum, row) => sum + totalTokens(row), 0),
        costUsd: rows.reduce((sum, row) => sum + microToUsd(row.cost_micro_usd), 0),
        estimatedTokens: rows.some((row) => count(row.estimated_turns) > 0),
      },
    };
  });
}

/** The rows grouped into provider sections, in display order, empty sections left out. */
export function groupLimitRows(rows: LimitRow[]): { group: ProviderGroup; label: string; rows: LimitRow[] }[] {
  return GROUP_ORDER.map((group) => ({
    group,
    label: GROUP_LABEL[group],
    rows: rows.filter((row) => row.group === group),
  })).filter((section) => section.rows.length > 0);
}

export interface TokenColumn {
  start: string;
  uncached: number;
  cached: number;
  output: number;
  total: number;
}

/**
 * Token columns for the chart: every bucket of the window (`since + n * bucket_secs`), with the
 * lanes summed and empty buckets kept as zeros so time reads evenly left to right.
 */
export function tokenColumns(report: Pick<UsageReport, "since" | "until" | "bucket_secs" | "buckets">): TokenColumn[] {
  const since = Date.parse(report.since);
  const until = Date.parse(report.until);
  const step = report.bucket_secs * 1000;
  if (!Number.isFinite(since) || !Number.isFinite(until) || !(step > 0) || until <= since) return [];
  const n = Math.min(400, Math.ceil((until - since) / step));
  const columns: TokenColumn[] = Array.from({ length: n }, (_, i) => ({
    start: new Date(since + i * step).toISOString(),
    uncached: 0,
    cached: 0,
    output: 0,
    total: 0,
  }));
  for (const bucket of report.buckets) {
    const at = Date.parse(bucket.start);
    if (!Number.isFinite(at)) continue;
    const column = columns[Math.round((at - since) / step)];
    if (!column) continue;
    const prompt = count(bucket.prompt_tokens);
    const cached = Math.min(count(bucket.cached_tokens), prompt);
    column.uncached += prompt - cached;
    column.cached += cached;
    column.output += count(bucket.completion_tokens);
    column.total = column.uncached + column.cached + column.output;
  }
  return columns;
}

/** Prompt plus completion tokens. */
export function totalTokens(totals: Pick<UsageTotals, "prompt_tokens" | "completion_tokens">): number {
  return count(totals.prompt_tokens) + count(totals.completion_tokens);
}

export function microToUsd(micros: number | null | undefined): number {
  return count(micros) / 1_000_000;
}

/** `$1.23`, `<$0.01` for a positive amount under a cent, `$0.00` for nothing. */
export function formatUsd(usd: number): string {
  if (!Number.isFinite(usd) || usd <= 0) return "$0.00";
  if (usd < 0.01) return "<$0.01";
  return `$${usd.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

/** `950`, `12.3k`, `4.5M`. */
export function formatTokens(tokens: number): string {
  const n = count(tokens);
  if (n < 1000) return String(n);
  if (n < 1_000_000) return `${trim(n / 1000)}k`;
  if (n < 1_000_000_000) return `${trim(n / 1_000_000)}M`;
  return `${trim(n / 1_000_000_000)}B`;
}

function trim(value: number): string {
  return value >= 100 ? String(Math.round(value)) : value.toFixed(1).replace(/\.0$/u, "");
}

/** A non-negative finite count; anything else is 0. */
function count(value: number | null | undefined): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : 0;
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

/**
 * Issue #94: which bar of an `count`-bar chart a pointer at `clientX` is over, for the touch and
 * mouse scrub readout. Clamped to the first or last bar off either edge; `null` with no bars or no
 * measurable width.
 */
export function scrubIndex(clientX: number, left: number, width: number, count: number): number | null {
  if (count <= 0 || !(width > 0) || !Number.isFinite(clientX)) return null;
  const index = Math.floor(((clientX - left) / width) * count);
  return Math.min(count - 1, Math.max(0, index));
}
