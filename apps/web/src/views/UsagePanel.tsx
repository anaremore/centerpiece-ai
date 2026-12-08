import { useEffect, useRef, useState, type KeyboardEvent, type PointerEvent, type ReactNode } from "react";
import {
  api,
  type CloudProbe,
  type ProfileTotals,
  type UsageLane,
  type UsageReport,
  type UsageWindow,
} from "../api";
import { useBrand } from "../brand";
import { DataTable, Section } from "../components";
import { Badge, Button, ErrorNote } from "../components/ui";
import { useAction, useResource } from "../hooks";
import {
  budgetPace,
  cacheHitRatio,
  formatTokens,
  formatUsd,
  groupLimitRows,
  isPrivateLane,
  LANE_LABEL,
  limitRows,
  microToUsd,
  privateSplit,
  REFERENCE_RATES,
  resetsIn,
  savingsEstimate,
  scrubIndex,
  tokenColumns,
  totalTokens,
  type CapacityMeter,
  type LimitRow,
} from "./usageModel";

/**
 * Issue #63b: Settings › Usage. Four sub-tabs over `GET /usage` (Issue #63a, ADR-040): what stayed
 * private and what that saved, the cloud pool's limits, tokens over time and what the paid API
 * cost. Lazy-loaded, pure CSS and SVG. Every number comes from the zero-PII ledger; a `% left` is
 * shown only where the owner's quota command or a provider's official headers reported one.
 */

type UsageTab = "privacy" | "limits" | "tokens" | "cost";

const TABS: readonly { id: UsageTab; label: string }[] = [
  { id: "privacy", label: "Privacy & Savings" },
  { id: "limits", label: "Limits" },
  { id: "tokens", label: "Tokens" },
  { id: "cost", label: "Cost" },
];

const WINDOWS: readonly UsageWindow[] = ["5h", "7d", "30d"];

/** Private lanes in the local hue, the cloud in its own, the paid API in the caution hue. */
const LANE_COLOR: Record<UsageLane, string> = {
  reflex: "color-mix(in oklab, var(--local) 55%, transparent)",
  local: "var(--local)",
  cloud_cli: "var(--cloud)",
  cloud_api: "var(--ask)",
};

/**
 * Issue #93: token kinds are not privacy lanes, so they draw in the mineral inks (indigo, its
 * quieter shade, terracotta) and leave green/blue/amber to `LANE_COLOR`.
 */
const TOKEN_SERIES = [
  { key: "uncached", label: "Uncached input", color: "var(--ink-indigo)" },
  { key: "cached", label: "Cached input", color: "color-mix(in oklab, var(--ink-indigo) 42%, var(--raised))" },
  { key: "output", label: "Output", color: "var(--accent)" },
] as const;

const dayFormat = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });
const timeFormat = new Intl.DateTimeFormat(undefined, {
  weekday: "short",
  hour: "numeric",
  minute: "2-digit",
});

/** The time now, refreshed every 30 s so reset countdowns stay current. */
function useNow(): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

export default function UsagePanel({ isRemote }: { isRemote: boolean }) {
  const [tab, setTab] = useState<UsageTab>("privacy");
  const [range, setRange] = useState<UsageWindow>("7d");
  // Keyed by window: a slow answer for an earlier window never overwrites the current one.
  const usage = useResource(() => api.usage(range), range, "usage");
  const refresh = useAction();
  const now = useNow();
  const tabRefs = useRef(new Map<UsageTab, HTMLButtonElement>());
  const report = usage.data?.window === range ? usage.data : undefined;

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const index = TABS.findIndex((item) => item.id === tab);
    const next =
      event.key === "ArrowRight"
        ? (index + 1) % TABS.length
        : event.key === "ArrowLeft"
          ? (index - 1 + TABS.length) % TABS.length
          : -1;
    const target = TABS[next];
    if (!target) return;
    event.preventDefault();
    setTab(target.id);
    tabRefs.current.get(target.id)?.focus();
  };

  return (
    <div className="flex min-w-0 flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div role="tablist" aria-label="Usage sections" onKeyDown={onKeyDown} className="flex flex-wrap gap-1">
          {TABS.map((item) => (
            <button
              key={item.id}
              ref={(node) => {
                if (node) tabRefs.current.set(item.id, node);
                else tabRefs.current.delete(item.id);
              }}
              type="button"
              role="tab"
              id={`usage-tab-${item.id}`}
              aria-selected={item.id === tab}
              aria-controls="usage-panel"
              tabIndex={item.id === tab ? 0 : -1}
              onClick={() => setTab(item.id)}
              className="min-h-9 rounded-lg px-3 text-sm text-muted transition-colors hover:bg-raised hover:text-text aria-selected:bg-raised aria-selected:font-medium aria-selected:text-text"
            >
              {item.label}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <div role="group" aria-label="Window" className="flex rounded-lg border border-line p-0.5">
            {WINDOWS.map((value) => (
              <button
                key={value}
                type="button"
                aria-pressed={value === range}
                onClick={() => setRange(value)}
                className={`min-h-8 rounded-md px-2.5 text-xs font-medium tabular-nums ${value === range ? "bg-raised text-text" : "text-muted hover:text-text"}`}
              >
                {value}
              </button>
            ))}
          </div>
          <Button disabled={refresh.busy} onClick={() => void refresh.run(usage.reload)}>
            {refresh.busy ? "Refreshing…" : "Refresh"}
          </Button>
        </div>
      </div>
      <ErrorNote>{usage.error ?? refresh.error}</ErrorNote>
      <div
        role="tabpanel"
        id="usage-panel"
        aria-labelledby={`usage-tab-${tab}`}
        aria-busy={!report}
        className="flex min-w-0 flex-col gap-8"
      >
        {!report ? (
          <div className="min-h-24" />
        ) : tab === "privacy" ? (
          <PrivacyTab report={report} />
        ) : tab === "limits" ? (
          <LimitsTab report={report} now={now} isRemote={isRemote} onChanged={usage.reload} />
        ) : tab === "tokens" ? (
          <TokensTab report={report} />
        ) : (
          <CostTab report={report} now={now} />
        )}
      </div>
    </div>
  );
}

function Card({ title, badge, children }: { title: string; badge?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-2 rounded-xl border border-line bg-panel p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-muted">{title}</span>
        {badge}
      </div>
      {children}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3 text-sm">
      <span className="text-muted">{label}</span>
      <span className="font-medium tabular-nums">{value}</span>
    </div>
  );
}

function Swatch({ color }: { color: string }) {
  return <span aria-hidden className="size-3 shrink-0 rounded-full" style={{ background: color }} />;
}

/** A horizontal bar of segments whose widths are shares (0..100) of the whole. */
function StackBar({ parts, label }: { parts: { key: string; share: number; color: string }[]; label: string }) {
  return (
    <div role="img" aria-label={label} className="flex h-2 w-full overflow-hidden rounded-full bg-raised">
      {parts.map((part) =>
        part.share > 0 ? (
          <span key={part.key} className="h-full" style={{ width: `${part.share}%`, background: part.color }} />
        ) : null,
      )}
    </div>
  );
}

const EST_BADGE = <Badge>Est. API equivalent</Badge>;

function PrivacyTab({ report }: { report: UsageReport }) {
  const brand = useBrand();
  const split = privateSplit(report.privacy_savings);
  const savings = savingsEstimate(report);
  const savingsData = report.privacy_savings;
  const cache = cacheHitRatio(savingsData.cached_tokens, savingsData.prompt_tokens);
  return (
    <>
      <Section
        title={`${split.privatePct}% kept private & free on this machine`}
        description={
          split.totalTurns === 0
            ? "No turns in this window yet."
            : `${split.privateTurns} of ${split.totalTurns} turns never left this device: ${brand.display_name} answered them with a reflex or the local model.`
        }
      >
        <StackBar
          label={`${split.privatePct}% of turns stayed on this machine`}
          parts={split.segments.map((segment) => ({
            key: segment.lane,
            share: segment.share,
            color: LANE_COLOR[segment.lane],
          }))}
        />
        <ul className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
          {split.segments.map((segment) => (
            <li key={segment.lane} className="flex items-center gap-2">
              <Swatch color={LANE_COLOR[segment.lane]} />
              <span className="min-w-0">
                {LANE_LABEL[segment.lane]}{" "}
                <span className="text-muted tabular-nums">{segment.turns}</span>
              </span>
            </li>
          ))}
        </ul>
      </Section>
      <div className="grid gap-3 sm:grid-cols-3">
        <Card title="Value saved" badge={EST_BADGE}>
          <span className="text-2xl font-semibold tracking-tight tabular-nums text-local">
            {formatUsd(savings.estimatedSavedUsd)}
          </span>
          <Stat label="Actual paid API spend" value={formatUsd(savings.paidUsd)} />
          <p className="text-xs text-muted">
            Local and subscription turns priced at ${REFERENCE_RATES.input}/M input, $
            {REFERENCE_RATES.cachedInput}/M cached, ${REFERENCE_RATES.output}/M output.
            {savings.estimatedTokens && " Some CLI token counts are estimates."}
          </p>
        </Card>
        <Card title="Privacy Shield">
          <Stat label="Local-only turns" value={split.privateTurns} />
          <Stat label="Older turns kept out of cloud prompts" value={savingsData.omitted_turns} />
          <Stat label="Values scrubbed before the cloud" value={savingsData.redaction_count} />
        </Card>
        <Card title="Speed & Efficiency">
          <Stat
            label="Avg reflex reply"
            value={savingsData.avg_reflex_ms === null ? "–" : `${savingsData.avg_reflex_ms} ms`}
          />
          <Stat label="Prompt cache hits" value={cache === null ? "–" : `${Math.round(cache * 100)}%`} />
          <Stat label="Cached tokens" value={formatTokens(savingsData.cached_tokens)} />
        </Card>
      </div>
    </>
  );
}

function StatePill({ row, now }: { row: LimitRow; now: number }) {
  if (row.state === "cooldown") {
    const reset = resetsIn(row.cooldownUntil, now);
    return <Badge tone="ask">{reset ? `Cooldown (${reset})` : "Cooldown"}</Badge>;
  }
  return row.state === "active" ? <Badge tone="local">Active</Badge> : <Badge>Standby</Badge>;
}

/** A T3-style segmented capacity bar: 20 cells, filled for the share left. */
function Meter({ meter, now }: { meter: CapacityMeter; now: number }) {
  const filled = Math.round(meter.pctLeft / 5);
  const reset = resetsIn(meter.resetsAt, now);
  const color = meter.pctLeft <= 10 ? "var(--danger)" : meter.pctLeft <= 30 ? "var(--ask)" : "var(--local)";
  return (
    <div className="flex flex-col gap-1">
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
        <span>
          {meter.name} <span className="font-medium tabular-nums">{Math.round(meter.pctLeft)}% left</span>
        </span>
        {reset && <span className="text-muted">{reset}</span>}
      </div>
      <div
        role="meter"
        aria-label={`${meter.name}: ${Math.round(meter.pctLeft)}% left`}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(meter.pctLeft)}
        className="flex gap-0.5"
      >
        {Array.from({ length: 20 }, (_, i) => (
          <span
            key={i}
            className="h-2 flex-1 rounded"
            style={{ background: i < filled ? color : "var(--raised)" }}
          />
        ))}
      </div>
    </div>
  );
}

function LimitsTab({
  report,
  now,
  isRemote,
  onChanged,
}: {
  report: UsageReport;
  now: number;
  isRemote: boolean;
  onChanged: () => Promise<void>;
}) {
  const sections = groupLimitRows(limitRows(report));
  const local = report.by_lane.find((row) => row.lane === "local");
  const action = useAction();
  const [probes, setProbes] = useState<CloudProbe[]>();
  const cooling = report.cloud_health.some((profile) => profile.state === "cooldown");

  return (
    <>
      {sections.length === 0 && (
        <p className="text-muted">No cloud profiles are configured: every turn runs on this machine.</p>
      )}
      {sections.map((section) => (
        <Section key={section.group} title={section.label}>
          <div className="grid gap-3 sm:grid-cols-2">
            {section.rows.map((row) => (
              <Card key={row.label} title={row.label} badge={<StatePill row={row} now={now} />}>
                <span className="text-xs text-muted">{row.model}</span>
                {row.meters.length > 0 ? (
                  <>
                    {row.meters.map((meter) => (
                      <Meter key={meter.name} meter={meter} now={now} />
                    ))}
                    <p className="text-xs text-muted">
                      {row.meters[0]?.source === "quota_probe"
                        ? "Reported by your quota command."
                        : "From the provider's official rate-limit headers."}
                    </p>
                  </>
                ) : (
                  <p className="text-xs text-muted">
                    No % left reported for this plan. This window:{" "}
                    {row.burn.turns} turns · {row.burn.estimatedTokens && "~"}
                    {formatTokens(row.burn.tokens)} tokens
                  </p>
                )}
                {row.paid && <Stat label="Billed this window" value={formatUsd(row.burn.costUsd)} />}
              </Card>
            ))}
          </div>
        </Section>
      ))}
      <Section title="Local Floor: Always Ready" description="If every cloud profile is cooling down, turns fall back to the local model.">
        <Card title="Local GPU" badge={<Badge tone="local">Ready</Badge>}>
          <span className="text-xs text-muted">
            This window: {local?.turns ?? 0} turns · {formatTokens(local ? totalTokens(local) : 0)} tokens
          </span>
        </Card>
      </Section>
      <Section title="Recent failovers">
        {report.recent_failovers.length === 0 ? (
          <p className="text-muted">No turn switched backends in this window.</p>
        ) : (
          <ol className="flex flex-col gap-1 text-sm">
            {report.recent_failovers.map((failover, i) => (
              <li key={`${failover.created_at}-${i}`} className="flex flex-wrap gap-x-2">
                <span className="text-muted tabular-nums">{timeFormat.format(new Date(failover.created_at))}</span>
                <span>
                  → <strong className="font-medium">{failover.profile_label}</strong> ({LANE_LABEL[failover.lane]}
                  {failover.failover_hops > 1 && ` · ${failover.failover_hops} hops`})
                </span>
              </li>
            ))}
          </ol>
        )}
      </Section>
      {!isRemote && (
        <Section title="On this machine" description="Ends cooldowns at once, or checks each subscription CLI answers (zero tokens).">
          <div className="flex flex-wrap gap-2">
            <Button
              disabled={action.busy || !cooling}
              onClick={() =>
                void action.run(async () => {
                  await api.retryCloud();
                  await onChanged();
                })
              }
            >
              Clear cooldown
            </Button>
            <Button
              disabled={action.busy || report.cloud_health.length === 0}
              onClick={() => void action.run(async () => setProbes(await api.probeCloudClis()))}
            >
              Check CLI
            </Button>
          </div>
          <ErrorNote>{action.error}</ErrorNote>
          {probes && (
            <ul className="flex flex-col gap-1 text-sm">
              {probes.length === 0 && <li className="text-muted">No subscription CLI profiles to check.</li>}
              {probes.map((probe) => (
                <li key={probe.label} className="flex flex-wrap items-center gap-2">
                  <strong className="font-medium">{probe.label}</strong>
                  {probe.available ? <Badge tone="local">Available</Badge> : <Badge tone="danger">Not answering</Badge>}
                  {probe.version && <span className="text-muted">{probe.version}</span>}
                </li>
              ))}
            </ul>
          )}
        </Section>
      )}
    </>
  );
}

function TokensTab({ report }: { report: UsageReport }) {
  const columns = tokenColumns(report);
  const max = Math.max(1, ...columns.map((column) => column.total));
  const width = columns.length * 10;
  const first = columns[0];
  const tokenRows = report.by_profile;
  // Issue #94: the bar under a finger or the mouse, read out above the chart (touch has no hover).
  const [scrub, setScrub] = useState<number | null>(null);
  const pressed = useRef(false);
  const activeScrub = scrub !== null && scrub < columns.length ? scrub : null;
  const picked = activeScrub === null ? undefined : columns[activeScrub];
  const scrubTo = (event: PointerEvent<HTMLDivElement>) => {
    const box = event.currentTarget.getBoundingClientRect();
    setScrub(scrubIndex(event.clientX, box.left, box.width, columns.length));
  };
  const minutes = Math.round(report.bucket_secs / 60);
  return (
    <>
      <Section title="Tokens over time" description={`${formatTokens(totalTokens(report.totals))} tokens in this window.`}>
        <div className="flex flex-col gap-2">
          <p aria-live="polite" className="min-h-5 text-sm tabular-nums">
            {picked ? (
              <>
                <span className="font-medium">{timeFormat.format(new Date(picked.start))}</span>
                <span className="text-muted">
                  {` · ${formatTokens(picked.uncached)} uncached · ${formatTokens(picked.cached)} cached · ${formatTokens(picked.output)} output`}
                </span>
              </>
            ) : (
              <span className="text-muted">Drag across the bars to read each {minutes}-minute bucket.</span>
            )}
          </p>
          <div
            role="group"
            tabIndex={columns.length > 0 ? 0 : undefined}
            aria-label="Token chart: arrow keys step through the buckets"
            className="touch-pan-y rounded-sm select-none focus-visible:outline-2 focus-visible:outline-offset-2"
            onPointerDown={(event) => {
              pressed.current = true;
              event.currentTarget.setPointerCapture?.(event.pointerId);
              scrubTo(event);
            }}
            onPointerMove={(event) => {
              if (pressed.current || event.pointerType === "mouse") scrubTo(event);
            }}
            onPointerUp={() => {
              pressed.current = false;
            }}
            onPointerCancel={() => {
              pressed.current = false;
            }}
            onPointerLeave={(event) => {
              // A mouse that leaves clears the readout; a finger's last bar stays read out.
              if (event.pointerType === "mouse" && !pressed.current) setScrub(null);
            }}
            onKeyDown={(event) => {
              const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
              if (!step || columns.length === 0) return;
              event.preventDefault();
              setScrub((at) =>
                Math.min(columns.length - 1, Math.max(0, at === null ? (step > 0 ? 0 : columns.length - 1) : at + step)),
              );
            }}
          >
            <svg
              role="img"
              aria-label={`Tokens per ${minutes} minutes, stacked by uncached input, cached input and output`}
              viewBox={`0 0 ${Math.max(width, 10)} 100`}
              preserveAspectRatio="none"
              className="block w-full"
              style={{ height: 160 }}
            >
              {columns.map((column, i) => {
                let y = 100;
                return (
                  <g key={column.start} opacity={activeScrub === null || activeScrub === i ? 1 : 0.4}>
                    {TOKEN_SERIES.map((series) => {
                      const h = (column[series.key] / max) * 100;
                      y -= h;
                      return h > 0 ? (
                        <rect key={series.key} x={i * 10 + 1} y={y} width={8} height={h} fill={series.color} />
                      ) : null;
                    })}
                  </g>
                );
              })}
            </svg>
          </div>
          <div className="flex justify-between text-xs text-muted tabular-nums">
            <span>{first && timeFormat.format(new Date(first.start))}</span>
            <span>Now</span>
          </div>
          <ul className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
            {TOKEN_SERIES.map((series) => (
              <li key={series.key} className="flex items-center gap-2">
                <Swatch color={series.color} />
                {series.label}
              </li>
            ))}
          </ul>
        </div>
      </Section>
      <Section title="By lane and profile">
        <DataTable<ProfileTotals>
          label="Tokens by lane and profile"
          rows={tokenRows}
          rowKey={(row) => `${row.lane}\u0000${row.profile_label}\u0000${row.provider_kind}`}
          empty="No turns in this window yet."
          columns={[
            { id: "profile", header: "Profile", grow: true, cell: (row) => row.profile_label },
            { id: "lane", header: "Lane", secondary: true, cell: (row) => LANE_LABEL[row.lane] },
            { id: "turns", header: "Turns", cell: (row) => row.turns },
            {
              id: "input",
              header: "Uncached",
              cell: (row) => formatTokens(Math.max(0, row.prompt_tokens - row.cached_tokens)),
            },
            { id: "cached", header: "Cached", secondary: true, cell: (row) => formatTokens(row.cached_tokens) },
            { id: "output", header: "Output", cell: (row) => formatTokens(row.completion_tokens) },
          ]}
        />
        {report.totals.estimated_turns > 0 && (
          <p className="text-xs text-muted">
            {report.totals.estimated_turns} turns came from a CLI that reports no usage: their tokens are estimates.
          </p>
        )}
      </Section>
    </>
  );
}

function CostTab({ report, now }: { report: UsageReport; now: number }) {
  const budget = report.monthly_budget;
  const pace = budgetPace(budget, now);
  const savings = savingsEstimate(report);
  const billed = report.by_profile.filter((row) => row.cost_micro_usd > 0);
  const resets = dayFormat.format(new Date(budget.resets_at));
  const spent = budget.spent_usd;
  return (
    <>
      <Section title="Paid API budget this month">
        {pace.unset ? (
          <p className="text-muted">No monthly budget is set for the paid API, so it is never used.</p>
        ) : (
          <div className="flex flex-col gap-2">
            <p className="tabular-nums">
              <strong className="font-semibold">{spent === null ? "–" : formatUsd(spent)}</strong>
              {` / ${formatUsd(budget.limit_usd)} · resets ${resets}`}
            </p>
            <div className="relative h-2 w-full rounded-full bg-raised">
              <div
                role="meter"
                aria-label="Budget spent"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={Math.round(pace.spentPct ?? 0)}
                className="h-full rounded-full"
                style={{
                  width: `${Math.min(100, pace.spentPct ?? 0)}%`,
                  background: pace.aheadOfPace ? "var(--ask)" : "var(--cloud)",
                }}
              />
              <span
                aria-hidden
                title="Day of the month"
                className="absolute rounded-full bg-text"
                style={{ left: `${pace.pacePct}%`, top: -4, bottom: -4, width: 2 }}
              />
            </div>
            <p className="text-xs text-muted">
              {spent === null
                ? "This month's spending cannot be read right now."
                : pace.aheadOfPace
                  ? "Spending is ahead of the calendar (the line marks today)."
                  : "Spending is on or under pace (the line marks today)."}
            </p>
          </div>
        )}
      </Section>
      <Section title="Billed in this window">
        <DataTable<ProfileTotals>
          label="Billed by profile"
          rows={billed}
          rowKey={(row) => `${row.lane}\u0000${row.profile_label}\u0000${row.provider_kind}`}
          empty="Nothing was billed in this window."
          columns={[
            { id: "profile", header: "Profile", grow: true, cell: (row) => row.profile_label },
            { id: "turns", header: "Turns", cell: (row) => row.turns },
            { id: "cost", header: "Cost", cell: (row) => formatUsd(microToUsd(row.cost_micro_usd)) },
          ]}
        />
      </Section>
      <Section title="Cost avoided" description="Flat-rate and local turns, priced as if a pay-per-token API had answered them.">
        <Card title="Total" badge={EST_BADGE}>
          <span className="text-2xl font-semibold tracking-tight tabular-nums text-local">
            {formatUsd(savings.estimatedSavedUsd)}
          </span>
          {savings.byLane.map((row) => (
            <Stat
              key={row.lane}
              label={`${LANE_LABEL[row.lane]} · ${row.turns} turns${isPrivateLane(row.lane) ? " · private" : ""}`}
              value={formatUsd(row.estimatedUsd)}
            />
          ))}
        </Card>
      </Section>
    </>
  );
}
