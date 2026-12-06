/**
 * Pure helpers behind the structured domain cards (`card.v1`, Issue #17b). They live apart from
 * `cards.tsx` so `node --test` can check them without a JSX transform. Every card field is
 * untrusted plain text: nothing here builds HTML or a URL from one.
 */
import type { DomainSyncState, HydratedCard, ResponseCard } from "../api.ts";

/** The card kinds this build knows how to draw. A newer daemon may send others. */
export const KNOWN_CARD_KINDS = [
  "finance",
  "email",
  "calendar",
  "tasks",
  "health",
  "smart_home",
] as const;
export type KnownCardKind = (typeof KNOWN_CARD_KINDS)[number];

/**
 * The kind of `card` when this build can draw it, otherwise `null`. Payloads from the wire are not
 * trusted to match the types: an unknown or malformed card is skipped, never a crash.
 */
export function knownKind(card: unknown): KnownCardKind | null {
  if (!card || typeof card !== "object") return null;
  const sync = (card as { sync?: unknown }).sync;
  if (!sync || typeof sync !== "object" || typeof (sync as { state?: unknown }).state !== "string") {
    return null;
  }
  const body = (card as { card?: unknown }).card;
  if (!body || typeof body !== "object") return null;
  const kind = (body as { kind?: unknown }).kind;
  if (typeof kind !== "string" || !(KNOWN_CARD_KINDS as readonly string[]).includes(kind)) {
    return null;
  }
  const record = body as Record<string, unknown>;
  switch (kind as KnownCardKind) {
    case "finance":
      return Array.isArray(record.balances) && Array.isArray(record.transactions) ? "finance" : null;
    case "email":
      return Array.isArray(record.messages) ? "email" : null;
    case "calendar":
      return Array.isArray(record.events) ? "calendar" : null;
    case "tasks":
      return Array.isArray(record.items) ? "tasks" : null;
    case "health":
      return Array.isArray(record.metrics) ? "health" : null;
    case "smart_home":
      return Array.isArray(record.rooms) &&
        typeof record.total_on === "number" &&
        typeof record.total_lights === "number"
        ? "smart_home"
        : null;
  }
}

/** The cards of a message or an `event: cards` payload that this build can draw. */
export function drawableCards(cards: unknown): HydratedCard[] {
  return Array.isArray(cards) ? cards.filter((card) => knownKind(card) !== null) : [];
}

/** Drawable cards from an `event: cards` payload, ignoring unsupported schema versions. */
export function cardsFromEvent(payload: unknown): HydratedCard[] {
  if (!payload || typeof payload !== "object") return [];
  if ((payload as { schema?: unknown }).schema !== "card.v1") return [];
  return drawableCards((payload as { cards?: unknown }).cards);
}

/** How many records a card shows. */
export function itemCount(card: ResponseCard): number {
  switch (card.kind) {
    case "finance":
      return card.balances.length + card.transactions.length;
    case "email":
      return card.messages.length;
    case "calendar":
      return card.events.length;
    case "tasks":
      return card.items.length || card.total_open;
    case "health":
      return card.metrics.length + (card.latest_workout ? 1 : 0);
    case "smart_home":
      return card.rooms.length || card.total_lights;
    default:
      return 0;
  }
}

/** One Hue room as a Mushroom-style tile: its state line and, only when on, a brightness level. */
export interface RoomTile {
  name: string;
  on: boolean;
  /** `Off`, `2 of 3 on · 30%`, `On`. */
  status: string;
  /** 0–1 for the warm bar, or `null` when the room is off (no bar, calm neutral tile). */
  level: number | null;
}

/** The tiles of a `smart_home` card. Counts from the wire are clamped, never trusted. */
export function roomTiles(card: Extract<ResponseCard, { kind: "smart_home" }>): RoomTile[] {
  return card.rooms.map((room) => {
    const total = Math.max(0, Math.floor(Number(room.lights_total) || 0));
    const lit = Math.min(total, Math.max(0, Math.floor(Number(room.lights_on) || 0)));
    const pct = Number(room.brightness_pct);
    const brightness = Number.isFinite(pct) && pct > 0 ? Math.min(100, Math.round(pct)) : null;
    const on = room.on === true && (lit > 0 || total === 0);
    if (!on) return { name: room.name, on: false, status: "Off", level: null };
    const parts = [
      total > 1 && lit < total ? `${lit} of ${total} on` : "On",
      brightness !== null ? `${brightness}%` : null,
    ].filter(Boolean);
    return { name: room.name, on: true, status: parts.join(" · "), level: (brightness ?? 100) / 100 };
  });
}

/** `3 of 8 lights on` for a smart home card's summary. */
export function lightsSummary(card: Extract<ResponseCard, { kind: "smart_home" }>): string {
  const total = Math.max(0, Math.floor(Number(card.total_lights) || 0));
  const on = Math.min(total, Math.max(0, Math.floor(Number(card.total_on) || 0)));
  if (total === 0) return "No lights";
  if (on === 0) return total === 1 ? "The light is off" : `All ${total} lights off`;
  return `${on} of ${total} light${total === 1 ? "" : "s"} on`;
}

/** `3m ago`-style age of `iso` at `now`. Unparseable times give an empty string. */
export function relativeAge(iso: string, now: number = Date.now()): string {
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return "";
  const minutes = Math.floor(Math.max(0, now - then) / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

/**
 * The quiet provenance line in a card's header. Local records say `Local`, with no badge: silence
 * means the data never left this machine.
 */
export function syncCaption(sync: DomainSyncState, now: number = Date.now()): string {
  switch (sync.state) {
    case "synced": {
      const age = relativeAge(sync.last_synced_at, now);
      return ["Synced", sync.sources.join(", "), age].filter(Boolean).join(" · ");
    }
    case "pending_first_sync":
      return ["Syncing", sync.sources.join(", ")].filter(Boolean).join(" · ");
    case "reauth_required":
      return ["Needs sign-in", sync.source_label].filter(Boolean).join(" · ");
    case "not_connected":
      return "Not connected";
    case "local_only_store":
      return "Local";
    default:
      return "";
  }
}

/** What an empty card says, and whether it offers a way to Setup. */
export interface EmptyNotice {
  text: string;
  cta: { label: string; interactive: boolean } | null;
}

/**
 * The notice for a card with nothing to show, or `null` when it has records. Setup changes
 * connectors over loopback only, so a remote device gets a plain sentence instead of a button.
 */
export function emptyNotice(card: HydratedCard, isRemote: boolean): EmptyNotice | null {
  if (itemCount(card.card) > 0) return null;
  const setup = (verb: "Connect" | "Reconnect") =>
    isRemote
      ? { label: `${verb} on your home machine`, interactive: false }
      : { label: `${verb} in Setup`, interactive: true };
  switch (card.sync.state) {
    case "not_connected":
      return { text: "Nothing is connected for this yet.", cta: setup("Connect") };
    case "reauth_required":
      return {
        text: `${card.sync.source_label || "A connection"} needs you to sign in again.`,
        cta: setup("Reconnect"),
      };
    case "pending_first_sync":
      return { text: "The first sync is still running. Check back in a minute.", cta: null };
    default:
      return { text: "Nothing to show here.", cta: null };
  }
}

/** Whether a card shows records from outside sources (mail, calendars, feeds). */
export function isExternal(card: HydratedCard): boolean {
  return card.trust === "untrusted_external";
}

/** The card frame: dashed when its records came from outside, plain otherwise. */
export function shellBorder(card: HydratedCard): string {
  return isExternal(card) ? "border border-dashed border-line" : "border border-line";
}

/**
 * The tone of a pre-formatted amount. Outflows stay neutral (spending is not an alarm); inflows
 * get a quiet accent.
 */
export function amountTone(amount: string): "outflow" | "inflow" | "zero" {
  const value = Number.parseFloat(amount.replace(/[^0-9.+-]/gu, ""));
  if (!Number.isFinite(value) || value === 0) return "zero";
  return value < 0 ? "outflow" : "inflow";
}

/** The class of an amount by its tone. */
export function amountClass(amount: string): string {
  return amountTone(amount) === "inflow" ? "text-local" : "text-text";
}

const SHORT_DATE = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "numeric",
  timeZone: "UTC",
});

/** `Dec 5` from `YYYY-MM-DD` (read as a calendar date, so no time zone shifts it). */
export function shortDate(ymd: string): string {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/u.exec(ymd);
  if (!match) return ymd;
  const date = new Date(Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3])));
  return Number.isNaN(date.getTime()) ? ymd : SHORT_DATE.format(date);
}

/** A local `9:30 AM` from an ISO instant, or `null`. */
export function clockTime(iso: string | null): string | null {
  if (!iso) return null;
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? null
    : date.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
}

/** A local `Dec 5` from an ISO instant, or `null`. */
export function localDay(iso: string | null): string | null {
  if (!iso) return null;
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? null
    : date.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

/** When a calendar event happens, in one short line. */
export function eventWhen(event: {
  all_day: boolean;
  local_date: string;
  start_utc: string | null;
  end_utc: string | null;
}): string {
  const day = shortDate(event.local_date);
  if (event.all_day) return `${day} · All day`;
  const start = clockTime(event.start_utc);
  const end = clockTime(event.end_utc);
  if (!start) return day;
  return end ? `${day} · ${start}–${end}` : `${day} · ${start}`;
}

/**
 * How full a health metric's micro-bar is (0 to 1), or `null` for metrics without a sensible
 * scale. Steps and sleep fill toward a daily goal; resting heart rate sits on a 40–100 bpm range.
 */
export function metricProgress(label: string, value: string): number | null {
  const number = Number.parseFloat(value);
  if (!Number.isFinite(number)) return null;
  const name = label.toLowerCase();
  const unit = value.replace(/^[\s\d.,+-]+/u, "").trim().toLowerCase();
  const clamp = (x: number) => Math.min(1, Math.max(0, x));
  if (name.includes("step")) return clamp(number / 10_000);
  if (name.includes("sleep")) {
    const hours = unit.startsWith("min") ? number / 60 : unit === "s" ? number / 3600 : number;
    return clamp(hours / 8);
  }
  if (name.includes("heart")) return clamp((number - 40) / 60);
  return null;
}

/** Sentence-case a metric label (`resting heart rate` → `Resting heart rate`). */
export function metricLabel(label: string): string {
  return label.charAt(0).toUpperCase() + label.slice(1);
}
