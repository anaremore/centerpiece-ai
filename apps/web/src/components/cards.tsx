/**
 * Structured domain cards (`card.v1`, Issue #17b): the records behind an answer, drawn by the
 * daemon from stored data rather than by a model. Every field is untrusted plain text, so it is
 * only ever a React text node here — no HTML, no links, no images. The exceptions, the
 * `web_images` card (Issue #39b) and the `web_search` card (Issue #97), live in `WebImages.tsx` and
 * `WebSearch.tsx` under their own stricter rules.
 *
 * Layout follows the container, not the viewport (`@container`): the same card is 2-across in
 * the narrow quick chat and 4-across in the full chat.
 */
import {
  Calendar,
  Check,
  CheckSquare,
  CloudSun,
  HeartPulse,
  Image,
  Lightbulb,
  type LucideIcon,
  Mail,
  Music,
  Pause,
  Play,
  Search,
  SkipBack,
  SkipForward,
  SlidersHorizontal,
  Speaker,
  Wallet,
} from "lucide-react";
import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import { api } from "../api";
import type {
  AccountBalanceItem,
  CalendarCardItem,
  EmailCardItem,
  HealthMetricItem,
  HueLightPatch,
  HydratedCard,
  ResponseCard,
  TaskCardItem,
  TaskStatus,
  TransactionItem,
  WorkoutCardItem,
} from "../api";
import { domainLabel } from "../labels";
import {
  amountClass,
  clampPercent,
  clockTime,
  dimmedTile,
  displayedTile,
  drawableCards,
  emptyNotice,
  eventWhen,
  isExternal,
  isHexColor,
  type LightRow,
  lightsSummary,
  localDay,
  metricLabel,
  metricProgress,
  nextTaskStatus,
  nowPlaying,
  optimisticToggle,
  ROOM_SWATCHES,
  type RoomTile,
  roomTiles,
  shellBorder,
  shortDate,
  syncCaption,
} from "./cardModel";
import { INK_FILL, INK_WELL, type Ink, kindInk } from "./domainInk";
import { VaultPhotosBody } from "./VaultPhotos";
import { WebImagesBody } from "./WebImages";
import { WebSearchBody } from "./WebSearch";
import { WeatherBody } from "./WeatherCard";

interface CardContext {
  /** Connected over the E2EE relay: connectors are out of reach, so they are named, not linked. */
  isRemote: boolean;
  /** The narrow quick chat: fewer columns and rows, whatever the container says. */
  compact?: boolean;
  /** Opens Settings → Connections (loopback only). */
  onOpenSettings?: () => void;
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
    <EmptySyncState notice={empty} onOpenSettings={context.onOpenSettings} />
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
    case "web_images":
      return <WebImagesBody card={card} />;
    case "web_search":
      return <WebSearchBody card={card} />;
    case "weather":
      return <WeatherBody card={card} compact={compact} />;
    case "vault_photos":
      return <VaultPhotosBody card={card} />;
    default:
      // Adaptive Cards rule: an unknown schema fails silently instead of breaking the thread.
      return null;
  }
}

// ---------------------------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------------------------

/**
 * A small mark per kind in its mineral ink (Issue #93, `domainInk.ts`). The privacy hues stay
 * reserved for where data may go; the card itself (shell, tiles, tables) stays neutral.
 */
const kindIcon: Partial<Record<string, LucideIcon>> = {
  finance: Wallet,
  email: Mail,
  calendar: Calendar,
  tasks: CheckSquare,
  health: HeartPulse,
  smart_home: Lightbulb,
  media: Music,
  web_images: Image,
  web_search: Search,
  weather: CloudSun,
  vault_photos: Image,
};

/** A header title per kind where the domain's own name says too little. */
const kindTitle: Partial<Record<string, string>> = {
  web_images: "Images",
  web_search: "Web sources",
  weather: "Weather",
  vault_photos: "Photos",
};

/** The frame: domain, then a quiet line on where the data comes from. */
export function CardShell({ card, children }: { card: HydratedCard; children: ReactNode }) {
  const caption = syncCaption(card.sync);
  const Icon = kindIcon[card.card.kind];
  const title = kindTitle[card.card.kind] ?? domainLabel[card.domain] ?? card.card.kind;
  const ink = kindInk(card.card.kind);
  return (
    <section
      aria-label={`${title} card`}
      className={`@container hairline-top min-w-0 overflow-hidden rounded-xl bg-panel wrap-normal ${shellBorder(card)}`}
    >
      <header className="flex flex-wrap items-center justify-between gap-x-3 gap-y-0.5 border-b border-line px-3 py-2">
        <h3 className="flex shrink-0 items-center gap-1.5 text-xs font-semibold tracking-wide whitespace-nowrap text-text uppercase">
          {Icon && (
            <span
              data-ink={ink}
              className={`grid size-5 shrink-0 place-items-center rounded-md ${INK_WELL[ink]}`}
            >
              <Icon aria-hidden className="size-3.5" />
            </span>
          )}
          {title}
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
    <dl className="grid grid-cols-1 gap-2 @[280px]:grid-cols-2 @[520px]:grid-cols-4">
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

/** A tiny progress bar: two rects, no chart library. `ink` tints the fill (Issue #93). */
export function MicroBar({ value, ink = "neutral" }: { value: number; ink?: Ink }) {
  const width = Math.round(Math.min(1, Math.max(0, value)) * 100);
  return (
    <svg viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true" className="h-1 w-full">
      <rect width="100" height="4" rx="2" className="fill-raised" />
      <rect width={width} height="4" rx="2" className={INK_FILL[ink]} />
    </svg>
  );
}

/** What an empty card says, with a way to Settings → Connections where one is in reach. */
export function EmptySyncState({
  notice,
  onOpenSettings,
}: {
  notice: NonNullable<ReturnType<typeof emptyNotice>>;
  onOpenSettings?: () => void;
}) {
  const cta = notice.cta;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 text-muted">
      <p>{notice.text}</p>
      {cta &&
        (cta.interactive && onOpenSettings ? (
          <button
            type="button"
            onClick={onOpenSettings}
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

function errorText(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}

/**
 * Issue #29b: one task with a 1-tap checkbox. The tick shows at once and is taken back if the
 * daemon refuses. A task from an older daemon (no id) is shown, not tickable.
 */
function TaskCheckRow({ task, onError }: { task: TaskCardItem; onError: (note: string | null) => void }) {
  const [status, setStatus] = useState<TaskStatus>(task.status);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setStatus(task.status);
  }, [task.status]);
  const done = status === "done";
  const due = localDay(task.due_at);
  const id = task.id;
  const toggle = async () => {
    if (!id || busy) return;
    setBusy(true);
    onError(null);
    let failure: unknown = null;
    const held = await optimisticToggle(status, nextTaskStatus(status), setStatus, async () => {
      try {
        await api.updateTask(id, { status: nextTaskStatus(status) });
        return true;
      } catch (error) {
        failure = error;
        return false;
      }
    });
    if (!held) onError(errorText(failure, "The task could not be updated."));
    setBusy(false);
  };
  return (
    <li className="-mx-1.5 flex min-w-0 items-center gap-2 rounded-md px-1.5 transition-colors hover:bg-raised/60">
      <button
        type="button"
        role="checkbox"
        aria-checked={done}
        aria-label={done ? `Mark "${task.title}" as not done` : `Mark "${task.title}" as done`}
        disabled={!id || busy}
        onClick={() => void toggle()}
        className="flex min-h-9 min-w-0 flex-1 items-center gap-2 py-1.5 text-left disabled:cursor-default focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-text"
      >
        <span
          aria-hidden
          className={`grid size-4 shrink-0 place-items-center rounded ring-1 ring-inset transition-colors ${
            done ? "bg-text text-bg ring-text" : "bg-panel ring-line"
          } ${busy ? "opacity-60" : ""}`}
        >
          {done && <Check className="size-3" />}
        </span>
        <span className="flex min-w-0 flex-1 flex-col gap-0.5">
          <span className={`truncate font-medium ${done ? "text-muted line-through" : ""}`}>
            {task.title}
          </span>
          {status === "in_progress" && <span className="truncate text-xs text-muted">In progress</span>}
        </span>
        {task.overdue && !done && (
          <span className="shrink-0 rounded bg-raised px-1.5 text-xs text-ask">Overdue</span>
        )}
        {due && (
          <span className="shrink-0 text-xs whitespace-nowrap text-muted tabular-nums">Due {due}</span>
        )}
      </button>
    </li>
  );
}

function TasksBody({
  card,
  compact,
}: {
  card: Extract<ResponseCard, { kind: "tasks" }>;
  compact: boolean;
}) {
  const [note, setNote] = useState<string | null>(null);
  const items = compact ? card.items.slice(0, 4) : card.items;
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
      {items.length > 0 && (
        <ul className="-my-1.5 divide-y divide-line">
          {items.map((task, index) => (
            <TaskCheckRow key={task.id ?? `task-${index}`} task={task} onError={setNote} />
          ))}
        </ul>
      )}
      {note && (
        <p role="status" className="text-xs text-muted">
          {note}
        </p>
      )}
    </div>
  );
}

function MetricTile({ metric }: { metric: HealthMetricItem }) {
  const progress = metricProgress(metric.label, metric.value);
  return (
    <div className="flex min-w-0 flex-col gap-1 rounded-lg bg-raised px-2.5 py-2 ring-1 ring-line ring-inset">
      <span className="truncate text-xs text-muted">{metricLabel(metric.label)}</span>
      <span className="truncate font-medium tabular-nums">{metric.value}</span>
      {progress !== null && <MicroBar value={progress} ink="rose" />}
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
        <div className="grid grid-cols-1 gap-2 @[280px]:grid-cols-2 @[520px]:grid-cols-4">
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
 * warm bulb and a warm dimmer. Issue #29b: each tile is a 1-tap toggle that calls the daemon
 * directly (no model); a smart plug in the room is never switched from here. Issue #32: each tile
 * also has a live dimmer, and its controls button opens a drawer under the grid with the room's
 * colors and a row per light.
 */
function SmartHomeBody({
  card,
  compact,
}: {
  card: Extract<ResponseCard, { kind: "smart_home" }>;
  compact: boolean;
}) {
  const tiles = roomTiles(card);
  const shown = compact ? tiles.slice(0, 8) : tiles;
  const [note, setNote] = useState<string | null>(null);
  const [states, setStates] = useState<Record<string, RoomState>>({});
  const [openTarget, setOpenTarget] = useState<string | null>(null);
  const drawerId = useId();
  const signature = tiles.map((tile) => `${tile.target}:${tile.on}:${tile.brightness}`).join("|");
  useEffect(() => {
    // A card with a new state is the bridge's own word: local changes give way to it.
    setStates({});
  }, [signature]);
  const stateOf = (tile: RoomTile): RoomState =>
    states[tile.target] ?? { on: tile.on, level: tile.brightness };
  const setStateOf = (tile: RoomTile) => (next: RoomState) =>
    setStates((all) => ({ ...all, [tile.target]: next }));
  const open = shown.find((tile) => tile.target === openTarget) ?? null;
  return (
    <div className="flex flex-col gap-2">
      <p className="text-xs text-muted">{lightsSummary(card)}</p>
      {shown.length > 0 && (
        <ul className="grid grid-cols-1 gap-2 @[340px]:grid-cols-2 @[520px]:grid-cols-3">
          {shown.map((tile, index) => (
            <li key={`${tile.target}-${index}`} className="min-w-0">
              <RoomToggle
                tile={tile}
                state={stateOf(tile)}
                onState={setStateOf(tile)}
                open={open === tile}
                drawerId={drawerId}
                onOpen={() => setOpenTarget(open === tile ? null : tile.target)}
                onNote={setNote}
              />
            </li>
          ))}
        </ul>
      )}
      {open && (
        <RoomDrawer
          key={open.target}
          id={drawerId}
          tile={open}
          state={stateOf(open)}
          onState={setStateOf(open)}
          onNote={setNote}
        />
      )}
      {note && (
        <p role="status" className="text-xs text-muted">
          {note}
        </p>
      )}
    </div>
  );
}

/** What a room tile shows until the next card: on or off, and its dimmer level. */
interface RoomState {
  on: boolean;
  level: number | null;
}

/** How long a native color picker must rest before its color is sent (it fires while dragged). */
const COLOR_SETTLE_MS = 250;
/** Keys that move a range input. */
const SLIDER_KEYS = new Set(["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End", "PageUp", "PageDown"]);

/** Runs one Hue control; on failure tells `onNote` why. Resolves whether the bridge did it. */
async function hueDone(
  call: () => Promise<{ ok: boolean }>,
  onNote: (note: string | null) => void,
): Promise<boolean> {
  try {
    const result = await call();
    if (!result.ok) onNote("No Hue bridge is connected.");
    return result.ok;
  } catch (error) {
    onNote(errorText(error, "The Hue bridge did not answer."));
    return false;
  }
}

/** A room as shown: a level being dragged or held reads `On · 40%`; else the card's own state. */
function shownRoom(tile: RoomTile, state: RoomState, draft: number | null): RoomTile {
  if (draft !== null) return dimmedTile(tile, draft);
  if (state.on && state.level !== null && state.level !== tile.brightness) {
    return dimmedTile(tile, state.level);
  }
  return displayedTile(tile, state.on);
}

/**
 * One room tile: the bulb and name are a 1-tap toggle that flips at once and flips back if the
 * bridge does not do it; the dimmer below shows its level live while dragged and sends it on
 * release (or a key); the controls button opens the room's drawer.
 */
function RoomToggle({
  tile,
  state,
  onState,
  open,
  drawerId,
  onOpen,
  onNote,
}: {
  tile: RoomTile;
  state: RoomState;
  onState: (next: RoomState) => void;
  open: boolean;
  drawerId: string;
  onOpen: () => void;
  onNote: (note: string | null) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [draft, setDraft] = useState<number | null>(null);
  const on = state.on;
  const shown = shownRoom(tile, state, draft);
  const toggle = async () => {
    if (busy) return;
    setBusy(true);
    onNote(null);
    await optimisticToggle(on, !on, (next) => onState({ ...state, on: next }), () =>
      hueDone(() => api.toggleHueRoom(tile.target, !on), onNote),
    );
    setBusy(false);
  };
  const dim = async (pct: number) => {
    setDraft(null);
    if (busy || (on && pct === state.level)) return;
    setBusy(true);
    onNote(null);
    // Dimming switches the room on; a refusal puts both back.
    await optimisticToggle(state, { on: true, level: pct }, onState, () =>
      hueDone(() => api.controlHueRoom(tile.target, { brightness: pct }), onNote),
    );
    setBusy(false);
  };
  return (
    <div
      className={`flex min-w-0 flex-col gap-1 rounded-lg px-2 py-1.5 ring-1 ring-inset transition-colors ${
        shown.on ? "bg-lamp/10 ring-lamp/30" : "bg-raised ring-line"
      }`}
    >
      <div className="flex min-w-0 items-center gap-1">
        <button
          type="button"
          aria-pressed={shown.on}
          aria-label={`${tile.name}: ${shown.on ? "on, turn off" : "off, turn on"}`}
          disabled={busy}
          onClick={() => void toggle()}
          className="flex min-h-9 min-w-0 flex-1 items-center gap-2 rounded-md text-left disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-text"
        >
          <span
            className={`grid size-7 shrink-0 place-items-center rounded-full ${
              shown.on ? "bg-lamp/20 text-lamp" : "bg-panel text-muted"
            }`}
          >
            <Lightbulb aria-hidden className="size-3.5" />
          </span>
          <span className="flex min-w-0 flex-1 flex-col gap-0.5">
            <span className="truncate text-sm font-medium">{shown.name}</span>
            <span className="truncate text-xs text-muted tabular-nums">{shown.status}</span>
          </span>
        </button>
        <button
          type="button"
          aria-expanded={open}
          aria-controls={open ? drawerId : undefined}
          aria-label={`${tile.name}: colors and lights`}
          onClick={onOpen}
          className={`grid size-9 shrink-0 place-items-center rounded-md hover:bg-panel focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-text ${
            open ? "text-text" : "text-muted"
          }`}
        >
          <SlidersHorizontal aria-hidden className="size-4" />
        </button>
      </div>
      <Dimmer
        label={`${tile.name} brightness`}
        value={shown.level !== null ? Math.round(shown.level * 100) : (state.level ?? 100)}
        lit={shown.on}
        disabled={busy}
        onInput={setDraft}
        onCommit={(pct) => void dim(pct)}
        onCancel={() => setDraft(null)}
      />
    </div>
  );
}

/**
 * A live 1–100 dimmer. Its own events never reach the tile (a drag never toggles the room); it
 * reports the level while dragged (`onInput`) and sends it once on release or after a key.
 * Cancelled gestures (e.g. touch scroll takeover) discard the draft without committing.
 */
function Dimmer({
  label,
  value,
  lit,
  disabled,
  onInput,
  onCommit,
  onCancel,
}: {
  label: string;
  value: number;
  lit: boolean;
  disabled: boolean;
  onInput: (pct: number) => void;
  onCommit: (pct: number) => void;
  onCancel?: () => void;
}) {
  const dragging = useRef(false);
  const dirty = useRef(false);
  const latest = useRef(value);
  if (!dragging.current) latest.current = value;
  const release = () => {
    if (!dragging.current) return;
    dragging.current = false;
    if (dirty.current) {
      dirty.current = false;
      onCommit(latest.current);
    } else {
      onCancel?.();
    }
  };
  const cancel = () => {
    if (!dragging.current) return;
    dragging.current = false;
    dirty.current = false;
    onCancel?.();
  };
  return (
    <input
      type="range"
      min={1}
      max={100}
      step={1}
      value={value}
      aria-label={label}
      aria-valuetext={`${value}%`}
      disabled={disabled}
      onClick={(event) => event.stopPropagation()}
      onPointerDown={(event) => {
        event.stopPropagation();
        dragging.current = true;
        dirty.current = false;
        latest.current = value;
        event.currentTarget.setPointerCapture?.(event.pointerId);
      }}
      onChange={(event) => {
        const pct = clampPercent(event.currentTarget.value) ?? 1;
        latest.current = pct;
        dirty.current = true;
        onInput(pct);
      }}
      onPointerUp={(event) => {
        event.stopPropagation();
        release();
      }}
      onPointerCancel={cancel}
      onKeyUp={(event) => {
        if (SLIDER_KEYS.has(event.key) && dirty.current) {
          dirty.current = false;
          onCommit(latest.current);
        }
      }}
      className={`h-5 w-full min-w-0 cursor-pointer disabled:cursor-default disabled:opacity-60 ${
        lit ? "accent-lamp" : "accent-muted"
      }`}
    />
  );
}

/** A native color picker that sends its color once the user stops moving it. */
function ColorPicker({
  label,
  disabled,
  onPick,
}: {
  label: string;
  disabled?: boolean;
  onPick: (hex: string) => void;
}) {
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const onPickRef = useRef(onPick);
  onPickRef.current = onPick;
  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
    },
    [],
  );
  return (
    <input
      type="color"
      aria-label={label}
      title={label}
      defaultValue="#ffb46b"
      disabled={disabled}
      onClick={(event) => event.stopPropagation()}
      onChange={(event) => {
        const hex = event.currentTarget.value;
        if (!isHexColor(hex)) return;
        if (timer.current) clearTimeout(timer.current);
        timer.current = setTimeout(() => onPickRef.current(hex.toLowerCase()), COLOR_SETTLE_MS);
      }}
      className="h-8 w-9 shrink-0 cursor-pointer rounded-md bg-transparent p-0.5 ring-1 ring-inset ring-line disabled:cursor-default disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-text"
    />
  );
}

/** A room's drawer: 1-tap colors and a custom color for the whole room, then each light. */
function RoomDrawer({
  id,
  tile,
  state,
  onState,
  onNote,
}: {
  id: string;
  tile: RoomTile;
  state: RoomState;
  onState: (next: RoomState) => void;
  onNote: (note: string | null) => void;
}) {
  const [busy, setBusy] = useState(false);
  const paint = async (color: string) => {
    if (busy) return;
    setBusy(true);
    onNote(null);
    // A color switches the room on.
    try {
      await optimisticToggle(state, { ...state, on: true }, onState, () =>
        hueDone(() => api.controlHueRoom(tile.target, { color }), onNote),
      );
    } finally {
      setBusy(false);
    }
  };
  return (
    <section
      id={id}
      aria-label={`${tile.name}: colors and lights`}
      className="flex flex-col gap-3 rounded-lg bg-raised p-2.5 ring-1 ring-inset ring-line"
    >
      <div className="flex flex-col gap-1.5">
        <p className="text-xs font-medium text-muted">{tile.name} color</p>
        <div className="flex flex-wrap items-center gap-1.5">
          {ROOM_SWATCHES.map((swatch) => (
            <button
              key={swatch.color}
              type="button"
              aria-label={`${tile.name}: ${swatch.label}`}
              title={swatch.label}
              disabled={busy}
              onClick={() => void paint(swatch.color)}
              style={{ backgroundColor: swatch.css }}
              className="size-8 shrink-0 rounded-full ring-1 ring-inset ring-line hover:ring-2 hover:ring-text disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-text"
            />
          ))}
          <ColorPicker
            label={`${tile.name}: custom color`}
            disabled={busy}
            onPick={(hex) => void paint(hex)}
          />
        </div>
      </div>
      {tile.lights.length > 0 && (
        <div className="flex flex-col gap-1.5">
          <p className="text-xs font-medium text-muted">Lights</p>
          <ul className="flex flex-col gap-1.5">
            {tile.lights.map((light, index) => (
              <li key={`${light.target}-${index}`}>
                <LightControl light={light} onNote={onNote} />
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

/** One light of a drawer: a 1-tap toggle, a dimmer and, for a color light, a color picker. */
function LightControl({ light, onNote }: { light: LightRow; onNote: (note: string | null) => void }) {
  const [state, setState] = useState<RoomState>({ on: light.on, level: light.brightness });
  const [draft, setDraft] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setState({ on: light.on, level: light.brightness });
  }, [light.on, light.brightness]);
  const send = async (next: RoomState, patch: HueLightPatch) => {
    if (busy) return;
    setBusy(true);
    onNote(null);
    await optimisticToggle(state, next, setState, () =>
      hueDone(() => api.controlHueLight(light.target, patch), onNote),
    );
    setBusy(false);
  };
  const level = draft ?? state.level ?? 100;
  const lit = draft !== null || state.on;
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 @[380px]:flex-nowrap">
      <button
        type="button"
        aria-pressed={lit}
        aria-label={`${light.name}: ${lit ? "on, turn off" : "off, turn on"}`}
        disabled={busy}
        onClick={() => void send({ ...state, on: !state.on }, { on: !state.on })}
        className="flex min-h-9 w-full min-w-0 shrink-0 items-center gap-2 rounded-md text-left disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-text @[380px]:w-32 @[460px]:w-44"
      >
        <span
          className={`grid size-6 shrink-0 place-items-center rounded-full ${
            lit ? "bg-lamp/20 text-lamp" : "bg-panel text-muted"
          }`}
        >
          <Lightbulb aria-hidden className="size-3" />
        </span>
        <span className="truncate text-xs">{light.name}</span>
      </button>
      {/* Below 380px the name takes its own line and the dimmer row gets the full width. */}
      <div className="flex min-w-0 grow basis-full items-center gap-2 @[380px]:basis-0">
        <Dimmer
          label={`${light.name} brightness`}
          value={level}
          lit={lit}
          disabled={busy}
          onInput={setDraft}
          onCommit={(pct) => {
            setDraft(null);
            if (state.on && pct === state.level) return;
            void send({ on: true, level: pct }, { brightness: pct });
          }}
          onCancel={() => setDraft(null)}
        />
        <span className="w-8 shrink-0 text-right text-xs text-muted tabular-nums">
          {lit ? `${level}%` : "Off"}
        </span>
        {light.supportsColor && (
          <ColorPicker
            label={`${light.name}: color`}
            disabled={busy}
            onPick={(hex) => void send({ ...state, on: true }, { color: hex })}
          />
        )}
      </div>
    </div>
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
          {view.progress !== null && <MicroBar value={view.progress} ink="plum" />}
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
