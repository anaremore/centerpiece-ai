/**
 * Structured domain cards (`card.v1`, Issue #17b): the records behind an answer, drawn by the
 * daemon from stored data rather than by a model. Every field is untrusted plain text, so it is
 * only ever a React text node here — no HTML, no links, no images.
 *
 * Layout follows the container, not the viewport (`@container`): the same card is 2-across in
 * the narrow quick chat and 4-across in the full chat.
 */
import {
  Calendar,
  CheckSquare,
  HeartPulse,
  Lightbulb,
  type LucideIcon,
  Mail,
  Music,
  Pause,
  Play,
  SkipBack,
  SkipForward,
  Speaker,
  Wallet,
} from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { api } from "../api";
import type {
  AccountBalanceItem,
  CalendarCardItem,
  EmailCardItem,
  HealthMetricItem,
  HydratedCard,
  ResponseCard,
  TaskCardItem,
  TransactionItem,
  WorkoutCardItem,
} from "../api";
import { domainLabel } from "../labels";
import {
  amountClass,
  clockTime,
  drawableCards,
  emptyNotice,
  eventWhen,
  isExternal,
  lightsSummary,
  localDay,
  metricLabel,
  metricProgress,
  nowPlaying,
  roomTiles,
  shellBorder,
  shortDate,
  syncCaption,
} from "./cardModel";

interface CardContext {
  /** Connected over the E2EE relay: Setup is out of reach, so it is named, not linked. */
  isRemote: boolean;
  /** The narrow quick chat: fewer columns and rows, whatever the container says. */
  compact?: boolean;
  /** Opens Setup (loopback only). */
  onOpenSetup?: () => void;
}

/** The cards of one answer, above its prose. Renders nothing when there are none it can draw. */
export function DomainCards({ cards, ...context }: { cards: unknown } & CardContext) {
  const shown = drawableCards(cards);
  if (shown.length === 0) return null;
  return (
    <div className="@container mb-3 flex flex-col gap-2">
      {shown.map((card, index) => (
        <DomainCard key={`${card.card.kind}-${index}`} card={card} {...context} />
      ))}
    </div>
  );
}

/** One card. A kind this build does not know renders nothing, so a newer daemon breaks nothing. */
export function DomainCard({ card, ...context }: { card: HydratedCard } & CardContext) {
  const empty = emptyNotice(card, context.isRemote);
  const body = empty ? (
    <EmptySyncState notice={empty} onOpenSetup={context.onOpenSetup} />
  ) : (
    cardBody(card.card, context.compact ?? false)
  );
  if (body === null) return null;
  return <CardShell card={card}>{body}</CardShell>;
}

function cardBody(card: ResponseCard, compact: boolean): ReactNode {
  switch (card.kind) {
    case "finance":
      return <FinanceBody card={card} compact={compact} />;
    case "email":
      return <EmailFeed messages={card.messages} compact={compact} />;
    case "calendar":
      return <CalendarFeed label={card.window_label} events={card.events} compact={compact} />;
    case "tasks":
      return <TasksBody card={card} compact={compact} />;
    case "health":
      return <HealthBody card={card} />;
    case "smart_home":
      return <SmartHomeBody card={card} compact={compact} />;
    case "media":
      return <MediaBody card={card} compact={compact} />;
    default:
      // Adaptive Cards rule: an unknown schema fails silently instead of breaking the thread.
      return null;
  }
}

// ---------------------------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------------------------

/** A small neutral mark per kind; colour stays reserved for where data may go. */
const kindIcon: Partial<Record<string, LucideIcon>> = {
  finance: Wallet,
  email: Mail,
  calendar: Calendar,
  tasks: CheckSquare,
  health: HeartPulse,
  smart_home: Lightbulb,
  media: Music,
};

/** The frame: domain, then a quiet line on where the data comes from. */
export function CardShell({ card, children }: { card: HydratedCard; children: ReactNode }) {
  const caption = syncCaption(card.sync);
  const Icon = kindIcon[card.card.kind];
  return (
    <section
      aria-label={`${domainLabel[card.domain] ?? card.card.kind} card`}
      className={`hairline-top overflow-hidden rounded-xl bg-panel ${shellBorder(card)}`}
    >
      <header className="flex items-center justify-between gap-3 border-b border-line px-3 py-2">
        <h3 className="flex items-center gap-1.5 text-xs font-semibold tracking-wide text-text uppercase">
          {Icon && <Icon aria-hidden className="size-3.5 shrink-0 text-muted" />}
          {domainLabel[card.domain] ?? card.card.kind}
        </h3>
        <p className="min-w-0 truncate text-xs text-muted">
          {isExternal(card) && <span>External{caption && " · "}</span>}
          {caption}
        </p>
      </header>
      <div className="px-3 py-2.5">{children}</div>
    </section>
  );
}

export interface Stat {
  label: string;
  value: string;
  hint?: string;
  tone?: string;
}

/** Up to four figures: 2×2 in a narrow container, one row in a wide one. */
export function StatStrip({ stats }: { stats: Stat[] }) {
  if (stats.length === 0) return null;
  return (
    <dl className="grid grid-cols-2 gap-2 @[460px]:grid-cols-4">
      {stats.slice(0, 4).map((stat, index) => (
        <div key={index} className="min-w-0 rounded-lg bg-raised px-2.5 py-2 ring-1 ring-line ring-inset">
          <dt className="truncate text-xs text-muted">{stat.label}</dt>
          <dd className={`mt-0.5 truncate font-medium tabular-nums ${stat.tone ?? "text-text"}`}>
            {stat.value}
          </dd>
          {stat.hint && <dd className="truncate text-xs text-muted">{stat.hint}</dd>}
        </div>
      ))}
    </dl>
  );
}

/** Secondary columns: hidden in the quick chat and in any container under 440px. */
function secondary(compact: boolean): string {
  return compact ? "hidden" : "hidden @[440px]:table-cell";
}

/** Transactions as Date · Merchant · (Category · Account) · Amount. */
export function CompactTable({ rows, compact }: { rows: TransactionItem[]; compact: boolean }) {
  if (rows.length === 0) return null;
  const extra = secondary(compact);
  return (
    <table className="w-full table-fixed text-left text-xs">
      <thead className="text-muted">
        <tr>
          <th scope="col" className="w-14 py-1 font-normal">
            Date
          </th>
          <th scope="col" className="py-1 font-normal">
            Merchant
          </th>
          <th scope="col" className={`py-1 font-normal ${extra}`}>
            Category
          </th>
          <th scope="col" className={`py-1 font-normal ${extra}`}>
            Account
          </th>
          <th scope="col" className="w-24 py-1 text-right font-normal">
            Amount
          </th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row, index) => (
          <tr key={index} className="border-t border-line transition-colors hover:bg-raised/60">
            <td className="py-1.5 whitespace-nowrap text-muted tabular-nums">
              {shortDate(row.date)}
            </td>
            <td className="truncate py-1.5 pr-2">{row.merchant}</td>
            <td className={`truncate py-1.5 pr-2 text-muted ${extra}`}>{row.category ?? ""}</td>
            <td className={`truncate py-1.5 pr-2 text-muted ${extra}`}>{row.account}</td>
            <td
              className={`py-1.5 text-right whitespace-nowrap tabular-nums ${amountClass(row.amount)}`}
            >
              {row.amount} <span className="text-muted">{row.currency}</span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export interface FeedRow {
  primary: string;
  secondary?: string;
  meta?: string;
  detail?: string;
  pill?: string;
}

/** Stacked rows of plain text. */
export function ItemFeed({ rows }: { rows: FeedRow[] }) {
  if (rows.length === 0) return null;
  return (
    <ul className="-my-1.5 divide-y divide-line">
      {rows.map((row, index) => (
        <li
          key={index}
          className="-mx-1.5 flex min-w-0 flex-col gap-0.5 rounded-md px-1.5 py-1.5 transition-colors hover:bg-raised/60"
        >
          <div className="flex min-w-0 items-baseline gap-2">
            <span className="min-w-0 flex-1 truncate font-medium">{row.primary}</span>
            {row.pill && (
              <span className="shrink-0 rounded bg-raised px-1.5 text-xs text-ask">{row.pill}</span>
            )}
            {row.meta && (
              <span className="shrink-0 text-xs whitespace-nowrap text-muted tabular-nums">
                {row.meta}
              </span>
            )}
          </div>
          {row.secondary && <span className="truncate text-xs text-muted">{row.secondary}</span>}
          {row.detail && <span className="truncate text-xs text-muted">{row.detail}</span>}
        </li>
      ))}
    </ul>
  );
}

/** A tiny progress bar: two rects, no chart library. */
export function MicroBar({ value }: { value: number }) {
  const width = Math.round(Math.min(1, Math.max(0, value)) * 100);
  return (
    <svg viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true" className="h-1 w-full">
      <rect width="100" height="4" rx="2" className="fill-raised" />
      <rect width={width} height="4" rx="2" className="fill-muted" />
    </svg>
  );
}

/** What an empty card says, with a way to Setup where one is in reach. */
export function EmptySyncState({
  notice,
  onOpenSetup,
}: {
  notice: NonNullable<ReturnType<typeof emptyNotice>>;
  onOpenSetup?: () => void;
}) {
  const cta = notice.cta;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 text-muted">
      <p>{notice.text}</p>
      {cta &&
        (cta.interactive && onOpenSetup ? (
          <button
            type="button"
            onClick={onOpenSetup}
            className="rounded-md px-2 py-1 text-xs font-medium text-text underline-offset-2 hover:bg-raised hover:underline"
          >
            {cta.label}
          </button>
        ) : (
          <span className="text-xs">{cta.label}</span>
        ))}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Domains
// ---------------------------------------------------------------------------------------------

function balanceStat(balance: AccountBalanceItem): Stat {
  return {
    label: `${balance.institution} · ${balance.account}`,
    value: `${balance.balance} ${balance.currency}`,
    hint: balance.available ? `${balance.available} available` : undefined,
  };
}

function FinanceBody({
  card,
  compact,
}: {
  card: Extract<ResponseCard, { kind: "finance" }>;
  compact: boolean;
}) {
  const stats: Stat[] = [
    ...card.balances.map(balanceStat),
    ...card.period_net.map((net) => ({
      label: "Net of these",
      value: net,
      tone: amountClass(net),
    })),
  ];
  const rows = compact ? card.transactions.slice(0, 5) : card.transactions;
  return (
    <div className="flex flex-col gap-2.5">
      <StatStrip stats={stats} />
      <CompactTable rows={rows} compact={compact} />
    </div>
  );
}

function emailRow(message: EmailCardItem, compact: boolean): FeedRow {
  return {
    primary: message.sender,
    // Issue #20: which inbox, only when the card mixes accounts. Plain text, never markup.
    meta: [message.account, localDay(message.received_at)].filter(Boolean).join(" · "),
    secondary: message.has_attachment ? `${message.subject} · Attachment` : message.subject,
    detail: compact ? undefined : message.snippet,
  };
}

function EmailFeed({ messages, compact }: { messages: EmailCardItem[]; compact: boolean }) {
  return <ItemFeed rows={(compact ? messages.slice(0, 4) : messages).map((m) => emailRow(m, compact))} />;
}

function eventRow(event: CalendarCardItem): FeedRow {
  return {
    primary: event.title,
    meta: eventWhen(event),
    secondary: event.location ?? undefined,
  };
}

function CalendarFeed({
  label,
  events,
  compact,
}: {
  label: string;
  events: CalendarCardItem[];
  compact: boolean;
}) {
  return (
    <div className="flex flex-col gap-1.5">
      {label && <p className="text-xs text-muted">{label}</p>}
      <ItemFeed rows={(compact ? events.slice(0, 4) : events).map(eventRow)} />
    </div>
  );
}

function taskRow(task: TaskCardItem): FeedRow {
  const due = localDay(task.due_at);
  return {
    primary: task.title,
    meta: due ? `Due ${due}` : undefined,
    pill: task.overdue ? "Overdue" : undefined,
    secondary: task.status === "in_progress" ? "In progress" : undefined,
  };
}

function TasksBody({
  card,
  compact,
}: {
  card: Extract<ResponseCard, { kind: "tasks" }>;
  compact: boolean;
}) {
  return (
    <div className="flex flex-col gap-2.5">
      <StatStrip
        stats={[
          { label: "Open", value: String(card.total_open) },
          {
            label: "Overdue",
            value: String(card.overdue_count),
            tone: card.overdue_count > 0 ? "text-ask" : undefined,
          },
        ]}
      />
      <ItemFeed rows={(compact ? card.items.slice(0, 4) : card.items).map(taskRow)} />
    </div>
  );
}

function MetricTile({ metric }: { metric: HealthMetricItem }) {
  const progress = metricProgress(metric.label, metric.value);
  return (
    <div className="flex min-w-0 flex-col gap-1 rounded-lg bg-raised px-2.5 py-2 ring-1 ring-line ring-inset">
      <span className="truncate text-xs text-muted">{metricLabel(metric.label)}</span>
      <span className="truncate font-medium tabular-nums">{metric.value}</span>
      {progress !== null && <MicroBar value={progress} />}
    </div>
  );
}

function workoutLine(workout: WorkoutCardItem): FeedRow {
  const when = [localDay(workout.start_utc), clockTime(workout.start_utc)].filter(Boolean);
  return {
    primary: workout.label,
    meta: when.join(" · ") || undefined,
    secondary: [
      workout.active_minutes ? `${workout.active_minutes} min` : undefined,
      workout.distance ?? undefined,
      workout.calories ?? undefined,
    ]
      .filter(Boolean)
      .join(" · "),
  };
}

function HealthBody({ card }: { card: Extract<ResponseCard, { kind: "health" }> }) {
  return (
    <div className="flex flex-col gap-2.5">
      {card.metrics.length > 0 && (
        <div className="grid grid-cols-2 gap-2 @[460px]:grid-cols-4">
          {card.metrics.slice(0, 4).map((metric, index) => (
            <MetricTile key={index} metric={metric} />
          ))}
        </div>
      )}
      {card.latest_workout && <ItemFeed rows={[workoutLine(card.latest_workout)]} />}
      {card.as_of_date && (
        <p className="text-xs text-muted">As of {shortDate(card.as_of_date)}</p>
      )}
    </div>
  );
}

/**
 * Issue #25b: Mushroom-style room tiles. An `Off` room is a calm neutral tile; a lit one gets a
 * warm bulb and a warm brightness bar. Switching happens by asking in the chat, so the tiles
 * only show state.
 */
function SmartHomeBody({
  card,
  compact,
}: {
  card: Extract<ResponseCard, { kind: "smart_home" }>;
  compact: boolean;
}) {
  const tiles = roomTiles(card);
  const shown = compact ? tiles.slice(0, 4) : tiles;
  return (
    <div className="flex flex-col gap-2">
      <p className="text-xs text-muted">{lightsSummary(card)}</p>
      {shown.length > 0 && (
        <ul className="grid grid-cols-2 gap-2 @[460px]:grid-cols-3">
          {shown.map((tile, index) => (
            <li
              key={index}
              className={`flex min-w-0 items-center gap-2 rounded-lg px-2.5 py-2 ring-1 ring-inset ${
                tile.on ? "bg-ask/10 ring-ask/30" : "bg-raised ring-line"
              }`}
            >
              <span
                className={`grid size-7 shrink-0 place-items-center rounded-full ${
                  tile.on ? "bg-ask/20 text-ask" : "bg-panel text-muted"
                }`}
              >
                <Lightbulb aria-hidden className="size-3.5" />
              </span>
              <span className="flex min-w-0 flex-1 flex-col gap-0.5">
                <span className="truncate text-sm font-medium">{tile.name}</span>
                <span className="truncate text-xs text-muted tabular-nums">{tile.status}</span>
                {tile.level !== null && <WarmBar value={tile.level} />}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** The brightness of a lit room: a warm bar, shown only when the room is on. */
function WarmBar({ value }: { value: number }) {
  const width = Math.round(Math.min(1, Math.max(0, value)) * 100);
  return (
    <svg viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true" className="h-1 w-full">
      <rect width="100" height="4" rx="2" className="fill-raised" />
      <rect width={width} height="4" rx="2" className="fill-ask" />
    </svg>
  );
}

type SpotifyControl = "previous" | "play" | "pause" | "next";

/**
 * Issue #26b: Spotify `Now Playing`. Track, artist and album as plain text, the active speaker as
 * a pill, a progress bar and 1-tap Prev / Play-Pause / Next that call the daemon directly (no
 * model). Never an album image or any other external URL. With nothing playing, the recent plays.
 */
function MediaBody({
  card,
  compact,
}: {
  card: Extract<ResponseCard, { kind: "media" }>;
  compact: boolean;
}) {
  const view = nowPlaying(card);
  const viewPlaying = view?.isPlaying ?? false;
  const [playing, setPlaying] = useState(viewPlaying);
  const [busy, setBusy] = useState<SpotifyControl | null>(null);
  const [note, setNote] = useState<string | null>(
    card.premium_required
      ? "Spotify Premium is needed for playback control — listening history still syncs."
      : null,
  );
  useEffect(() => {
    setPlaying(viewPlaying);
  }, [viewPlaying]);
  useEffect(() => {
    setNote(
      card.premium_required
        ? "Spotify Premium is needed for playback control — listening history still syncs."
        : null,
    );
  }, [card.premium_required]);
  const send = async (action: SpotifyControl) => {
    setBusy(action);
    setNote(null);
    try {
      const result = await api.spotifyPlayerAction(action);
      if (!result.ok) setNote("Spotify is not connected.");
      else if (action === "play" || action === "pause") setPlaying(action === "play");
      else setNote(action === "next" ? "Skipped." : "Went back.");
    } catch (error) {
      setNote(error instanceof Error ? error.message : "Spotify did not answer.");
    } finally {
      setBusy(null);
    }
  };
  const recent = compact ? card.recent.slice(0, 3) : card.recent;
  return (
    <div className="flex flex-col gap-2.5">
      {view ? (
        <div className="flex flex-col gap-2 rounded-lg bg-raised px-3 py-2.5 ring-1 ring-line ring-inset">
          <div className="flex min-w-0 items-start justify-between gap-2">
            <div className="min-w-0">
              <p className="truncate font-medium">{view.title}</p>
              {view.subtitle && <p className="truncate text-xs text-muted">{view.subtitle}</p>}
            </div>
            {view.speaker && (
              <span className="flex shrink-0 items-center gap-1 rounded-full bg-panel px-2 py-0.5 text-xs text-muted ring-1 ring-line">
                <Speaker aria-hidden className="size-3" />
                <span className="max-w-32 truncate">{view.speaker}</span>
              </span>
            )}
          </div>
          {view.progress !== null && <MicroBar value={view.progress} />}
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs text-muted tabular-nums">{view.times ?? (playing ? "Playing" : "Paused")}</span>
            <div className="flex items-center gap-1">
              <ControlButton label="Previous track" busy={busy === "previous"} onClick={() => void send("previous")}>
                <SkipBack aria-hidden className="size-4" />
              </ControlButton>
              <ControlButton
                label={playing ? "Pause" : "Play"}
                busy={busy === "play" || busy === "pause"}
                primary
                onClick={() => void send(playing ? "pause" : "play")}
              >
                {playing ? <Pause aria-hidden className="size-4" /> : <Play aria-hidden className="size-4" />}
              </ControlButton>
              <ControlButton label="Next track" busy={busy === "next"} onClick={() => void send("next")}>
                <SkipForward aria-hidden className="size-4" />
              </ControlButton>
            </div>
          </div>
        </div>
      ) : (
        <p className="text-xs text-muted">Nothing is playing on Spotify right now.</p>
      )}
      {note && (
        <p role="status" className="text-xs text-muted">
          {note}
        </p>
      )}
      {!view && recent.length > 0 && (
        <ItemFeed
          rows={recent.map((track) => ({
            primary: track.name,
            meta: track.played_at ? (clockTime(track.played_at) ?? undefined) : undefined,
            secondary: [track.artists, track.album].filter(Boolean).join(" · "),
          }))}
        />
      )}
    </div>
  );
}

function ControlButton({
  label,
  busy,
  primary = false,
  onClick,
  children,
}: {
  label: string;
  busy: boolean;
  primary?: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      disabled={busy}
      onClick={onClick}
      className={`grid size-8 place-items-center rounded-full transition-colors disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-text ${
        primary ? "bg-text text-bg hover:opacity-90" : "text-muted hover:bg-panel hover:text-text"
      }`}
    >
      {children}
    </button>
  );
}
