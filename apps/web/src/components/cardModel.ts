/**
 * Pure helpers behind the structured domain cards (`card.v1`, Issue #17b). They live apart from
 * `cards.tsx` so `node --test` can check them without a JSX transform. Every card field is
 * untrusted plain text: nothing here builds HTML or a URL from one.
 */
import type { DomainSyncState, HydratedCard, ResponseCard, TaskStatus } from "../api.ts";
import { isMediaImageId, isVaultPhotoId } from "../apiCore.ts";

/** The card kinds this build knows how to draw. A newer daemon may send others. */
export const KNOWN_CARD_KINDS = [
  "finance",
  "email",
  "calendar",
  "tasks",
  "health",
  "smart_home",
  "media",
  "web_images",
  "web_search",
  "weather",
  "vault_photos",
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
    case "media":
      return Array.isArray(record.devices) &&
        Array.isArray(record.recent) &&
        typeof record.is_playing === "boolean" &&
        (record.now_playing === null ||
          (typeof record.now_playing === "object" &&
            typeof (record.now_playing as { name?: unknown }).name === "string"))
        ? "media"
        : null;
    case "web_images":
      return Array.isArray(record.items) && Array.isArray(record.links) ? "web_images" : null;
    case "web_search":
      return Array.isArray(record.results) ? "web_search" : null;
    case "weather":
      return typeof record.location === "string" &&
        typeof record.current_temp === "string" &&
        typeof record.condition === "string" &&
        Array.isArray(record.daily)
        ? "weather"
        : null;
    case "vault_photos":
      return Array.isArray(record.items) ? "vault_photos" : null;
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
    case "media":
      return (card.now_playing ? 1 : 0) + card.recent.length + card.devices.length;
    case "web_images":
      return webImageItems(card).length + webLinks(card).length;
    case "web_search":
      return webSearchHits(card).length;
    case "weather":
      return (card.current_temp || card.condition ? 1 : 0) + weatherDays(card).length;
    case "vault_photos":
      return vaultPhotoItems(card).length;
    default:
      return 0;
  }
}

/** One Hue room as a Mushroom-style tile: its state line and, only when on, a brightness level. */
export interface RoomTile {
  name: string;
  /** What the 1-tap toggle names (Issue #29b): the room's grouped-light id, else its name. */
  target: string;
  on: boolean;
  /** `Off`, `2 of 3 on · 30%`, `On`. */
  status: string;
  /** 0–1 for the warm bar, or `null` when the room is off (no bar, calm neutral tile). */
  level: number | null;
  /** 1–100, what the dimmer shows (Issue #32); `null` when the card has no level. */
  brightness: number | null;
  /** The room's lights for the drawer (Issue #32), never its smart plugs. */
  lights: LightRow[];
}

/** One light of a room's drawer (Issue #32). */
export interface LightRow {
  /** What `POST /hue/light` names: the light's id when it is a sane one, else its name. */
  target: string;
  name: string;
  on: boolean;
  /** 1–100, or `null` when unknown. */
  brightness: number | null;
  supportsColor: boolean;
}

/** Most lights a room's drawer lists (the daemon sends at most as many). */
export const MAX_ROOM_LIGHTS = 16;

/** A whole percentage 1–100 from anything; `null` for what is not a positive finite number. */
export function clampPercent(value: unknown): number | null {
  const pct = Number(value);
  if (value === null || value === undefined || !Number.isFinite(pct) || pct <= 0) return null;
  return Math.min(100, Math.max(1, Math.round(pct)));
}

/** The drawer rows of a room. Anything malformed on the wire is skipped, never trusted. */
export function lightRows(room: { lights?: unknown }): LightRow[] {
  if (!Array.isArray(room.lights)) return [];
  const rows: LightRow[] = [];
  for (const raw of room.lights.slice(0, MAX_ROOM_LIGHTS)) {
    if (typeof raw !== "object" || raw === null) continue;
    const light = raw as Record<string, unknown>;
    if (typeof light.name !== "string") continue;
    const id = light.id;
    const target = typeof id === "string" && HUE_ID.test(id) ? id : light.name;
    if (!target.trim()) continue;
    rows.push({
      target,
      name: light.name,
      on: light.on === true,
      brightness: clampPercent(light.brightness),
      supportsColor: light.supports_color === true,
    });
  }
  return rows;
}

/** The tiles of a `smart_home` card. Counts from the wire are clamped, never trusted. */
export function roomTiles(card: Extract<ResponseCard, { kind: "smart_home" }>): RoomTile[] {
  return card.rooms.map((room) => {
    const total = Math.max(0, Math.floor(Number(room.lights_total) || 0));
    const lit = Math.min(total, Math.max(0, Math.floor(Number(room.lights_on) || 0)));
    const pct = Number(room.brightness_pct);
    const brightness = Number.isFinite(pct) && pct > 0 ? Math.min(100, Math.round(pct)) : null;
    const on = room.on === true && (lit > 0 || total === 0);
    const target = roomTarget(room);
    const lights = lightRows(room);
    if (!on) {
      return { name: room.name, target, on: false, status: "Off", level: null, brightness, lights };
    }
    const parts = [
      total > 1 && lit < total ? `${lit} of ${total} on` : "On",
      brightness !== null ? `${brightness}%` : null,
    ].filter(Boolean);
    return {
      name: room.name,
      target,
      on: true,
      status: parts.join(" · "),
      level: (brightness ?? 100) / 100,
      brightness,
      lights,
    };
  });
}

/** A Hue resource id as the bridge writes them: short, letters, digits and dashes only. */
const HUE_ID = /^[A-Za-z0-9-]{1,64}$/;

/** What a room tile's toggle names: its grouped-light id when it is a sane one, else its name. */
export function roomTarget(room: { name: string; grouped_light_id?: string | null }): string {
  const id = room.grouped_light_id;
  return typeof id === "string" && HUE_ID.test(id) ? id : room.name;
}

/**
 * A room tile as shown while a toggle may be pending: the card's own state, or, when the user's
 * tap flipped it, a plain `On` / `Off` (the real level arrives with the next card).
 */
export function displayedTile(tile: RoomTile, on: boolean): RoomTile {
  if (on === tile.on) return tile;
  return { ...tile, on, status: on ? "On" : "Off", level: null };
}

/**
 * A room tile as shown while its dimmer is dragged or a level is pending (Issue #32): dimming
 * switches the room on, so it reads `On · 40%` with a bar at that level.
 */
export function dimmedTile(tile: RoomTile, pct: number): RoomTile {
  const level = clampPercent(pct) ?? 100;
  return { ...tile, on: true, status: `On · ${level}%`, level: level / 100, brightness: level };
}

/** A room color swatch (Issue #32): `color` is what the daemon parses, `css` only draws it. */
export interface ColorSwatch {
  label: string;
  color: string;
  css: string;
}

/** The 1-tap colors of a room's drawer: three whites, then the hues. */
export const ROOM_SWATCHES: readonly ColorSwatch[] = [
  { label: "Warm", color: "warm white", css: "#ffb46b" },
  { label: "Daylight", color: "daylight", css: "#eef2ff" },
  { label: "Candle", color: "candlelight", css: "#ff9a3c" },
  { label: "Red", color: "red", css: "#ff3b30" },
  { label: "Orange", color: "orange", css: "#ff8a00" },
  { label: "Yellow", color: "yellow", css: "#ffd60a" },
  { label: "Green", color: "green", css: "#34c759" },
  { label: "Cyan", color: "cyan", css: "#32d2f5" },
  { label: "Blue", color: "blue", css: "#2f6bff" },
  { label: "Purple", color: "purple", css: "#8e44ff" },
  { label: "Pink", color: "pink", css: "#ff4fa0" },
];

/** A `#rrggbb` code, as `<input type="color">` gives and the daemon accepts. */
export function isHexColor(value: unknown): value is string {
  return typeof value === "string" && /^#[0-9a-f]{6}$/iu.test(value);
}

/** The status a task card checkbox sets: a done task reopens, anything else is done. */
export function nextTaskStatus(status: TaskStatus): TaskStatus {
  return status === "done" ? "open" : "done";
}

/**
 * A 1-tap optimistic change (Issue #29b): shows `next` at once, then keeps it only if `commit`
 * resolves `true`. A `false` answer or an error puts `previous` back. Resolves whether it held.
 */
export async function optimisticToggle<T>(
  previous: T,
  next: T,
  apply: (value: T) => void,
  commit: () => Promise<boolean>,
): Promise<boolean> {
  apply(next);
  try {
    if (await commit()) return true;
  } catch {
    // Rolled back below; the caller says why.
  }
  apply(previous);
  return false;
}

/** `YYYY-MM-DD` of an RFC 3339 instant in local time, for `<input type="date">`; `""` if none. */
export function dueDateInput(iso: string | null | undefined): string {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

/**
 * The due instant of a `YYYY-MM-DD` picked in `<input type="date">`: the end of that local day,
 * so a task due today is not overdue until the day is over. `null` for an empty or invalid value.
 */
export function dueAtFromInput(value: string): string | null {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/u.exec(value.trim());
  if (!match) return null;
  const [year, month, day] = [Number(match[1]), Number(match[2]), Number(match[3])];
  const date = new Date(year, month - 1, day, 23, 59, 59);
  if (date.getFullYear() !== year || date.getMonth() !== month - 1 || date.getDate() !== day) {
    return null;
  }
  return date.toISOString();
}

/** `3 of 8 lights on` for a smart home card's summary. */
export function lightsSummary(card: Extract<ResponseCard, { kind: "smart_home" }>): string {
  const total = Math.max(0, Math.floor(Number(card.total_lights) || 0));
  const on = Math.min(total, Math.max(0, Math.floor(Number(card.total_on) || 0)));
  if (total === 0) return "No lights";
  if (on === 0) return total === 1 ? "The light is off" : `All ${total} lights off`;
  return `${on} of ${total} light${total === 1 ? "" : "s"} on`;
}

/** `1:01` from milliseconds; `null` for anything that is not a sane duration. */
export function trackTime(ms: unknown): string | null {
  const value = Number(ms);
  if (!Number.isFinite(value) || value < 0 || value > 86_400_000) return null;
  const secs = Math.floor(value / 1000);
  return `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
}

/** What the `Now Playing` card shows, with every number from the wire clamped. */
export interface NowPlayingView {
  title: string;
  /** `Artist · Album`, or empty. */
  subtitle: string;
  isPlaying: boolean;
  /** 0–1, or `null` without a known duration. */
  progress: number | null;
  /** `1:01 / 3:20`, or `null`. */
  times: string | null;
  /** `Kitchen · 40%`, or `null` without an active device. */
  speaker: string | null;
}

/** The `Now Playing` view of a `media` card, or `null` when nothing is loaded. */
export function nowPlaying(
  card: Extract<ResponseCard, { kind: "media" }>,
): NowPlayingView | null {
  const track = card.now_playing;
  if (!track) return null;
  const duration = Number(card.duration_ms);
  const at = Math.max(0, Number(card.progress_ms) || 0);
  const known = Number.isFinite(duration) && duration > 0;
  const progress = known ? Math.min(1, at / duration) : null;
  const start = trackTime(known ? Math.min(at, duration) : at);
  const end = known ? trackTime(duration) : null;
  const volume = card.volume_percent == null ? NaN : Number(card.volume_percent);
  const speaker = card.device_name
    ? [card.device_name, Number.isFinite(volume) ? `${Math.min(100, Math.max(0, Math.round(volume)))}%` : null]
        .filter(Boolean)
        .join(" · ")
    : null;
  return {
    title: track.name,
    subtitle: [track.artists, track.album].filter(Boolean).join(" · "),
    isPlaying: card.is_playing === true,
    progress,
    times: start && end ? `${start} / ${end}` : null,
    speaker,
  };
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

/** What an empty card says, and whether it offers a way to Settings → Connections. */
export interface EmptyNotice {
  text: string;
  cta: { label: string; interactive: boolean } | null;
}

/**
 * The notice for a card with nothing to show, or `null` when it has records. Settings changes
 * connectors over loopback only, so a remote device gets a plain sentence instead of a button.
 */
export function emptyNotice(card: HydratedCard, isRemote: boolean): EmptyNotice | null {
  if (itemCount(card.card) > 0) return null;
  const setup = (verb: "Connect" | "Reconnect") =>
    isRemote
      ? { label: `${verb} on your home machine`, interactive: false }
      : { label: `${verb} in Settings`, interactive: true };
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

// ---------------------------------------------------------------------------------------------
// Web images (Issue #39b)
// ---------------------------------------------------------------------------------------------

/** Same bounds as `core_types::cards` (`MAX_WEB_*`). */
export const MAX_WEB_IMAGE_ITEMS = 6;
export const MAX_WEB_IMAGE_LINKS = 4;
export const MAX_WEB_URL_CHARS = 2048;
/** How many tiles the collage shows; the rest open from the last tile's `+N`. */
export const WEB_IMAGE_TILES = 3;

/**
 * `url` when it is a plain `https://` link a card may open, else `null`: at most
 * [`MAX_WEB_URL_CHARS`], printable ASCII only (no spaces, controls or backslashes), no user info,
 * a non-empty host. The same rule as `core_types::https_host`, checked again here because a card
 * on the wire is never trusted: `javascript:`, `data:`, `http:` and the rest are refused.
 */
export function safeHttpsUrl(url: unknown): string | null {
  if (typeof url !== "string" || url.length > MAX_WEB_URL_CHARS) return null;
  if (!/^[!-~]+$/u.test(url) || url.includes("\\")) return null;
  if (!url.startsWith("https://")) return null;
  const authority = url.slice("https://".length).split(/[/?#]/u, 1)[0] ?? "";
  if (authority === "" || authority.includes("@")) return null;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || !parsed.hostname) {
    return null;
  }
  return url;
}

/** The lowercase host of a safe `https://` URL (no port), or `""`. */
export function httpsHostOf(url: string): string {
  if (!safeHttpsUrl(url)) return "";
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

/** Whether `url` is an object URL this page made (`URL.createObjectURL`): the only image source a card shows. */
export function isBlobUrl(url: unknown): url is string {
  return typeof url === "string" && url.startsWith("blob:");
}

/** One image of a `web_images` card as drawn: every field checked, nothing taken on trust. */
export interface WebImageView {
  id: string;
  title: string;
  alt: string;
  /** Derived here from `url`, never the wire's `source_host`. */
  host: string;
  /** A safe `https://` page URL. */
  url: string;
  width: number;
  height: number;
}

/** One plain link of a `web_images` card as drawn. */
export interface WebLinkView {
  title: string;
  host: string;
  url: string;
}

function plainText(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function dimension(value: unknown): number {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.min(4096, Math.round(n)) : 0;
}

/**
 * The images of a `web_images` card that can be drawn: a well-formed opaque id and a safe source
 * page, at most [`MAX_WEB_IMAGE_ITEMS`]. Anything else is dropped, never repaired.
 */
export function webImageItems(card: { items?: unknown }): WebImageView[] {
  if (!Array.isArray(card.items)) return [];
  const views: WebImageView[] = [];
  const seen = new Set<string>();
  for (const raw of card.items) {
    if (views.length >= MAX_WEB_IMAGE_ITEMS) break;
    if (!raw || typeof raw !== "object") continue;
    const item = raw as Record<string, unknown>;
    const url = safeHttpsUrl(item.source_url);
    if (!isMediaImageId(item.id) || !url || seen.has(item.id)) continue;
    seen.add(item.id);
    const host = httpsHostOf(url);
    views.push({
      id: item.id,
      title: plainText(item.title).trim() || host,
      alt: plainText(item.alt).trim(),
      host,
      url,
      width: dimension(item.width),
      height: dimension(item.height),
    });
  }
  return views;
}

/** The plain links of a `web_images` card with a safe `https://` URL, at most four. */
export function webLinks(card: { links?: unknown }): WebLinkView[] {
  if (!Array.isArray(card.links)) return [];
  const views: WebLinkView[] = [];
  for (const raw of card.links) {
    if (views.length >= MAX_WEB_IMAGE_LINKS) break;
    if (!raw || typeof raw !== "object") continue;
    const link = raw as Record<string, unknown>;
    const url = safeHttpsUrl(link.url);
    if (!url) continue;
    const host = httpsHostOf(url);
    views.push({ title: plainText(link.title).trim() || host, host, url });
  }
  return views;
}

/** Same bounds as `core_types::cards` (`MAX_WEB_SEARCH_*`). */
export const MAX_WEB_SEARCH_RESULTS = 5;
export const MAX_WEB_SEARCH_TITLE_CHARS = 140;
export const MAX_WEB_SEARCH_SNIPPET_CHARS = 280;

/** One source of a `web_search` card as drawn (Issue #97): every field checked again. */
export interface WebSearchView {
  title: string;
  /** Derived here from `url`, never the wire's `domain`. */
  domain: string;
  /** A safe `https://` link to a public host. */
  url: string;
  snippet: string;
}

/**
 * `url` when a `web_search` source may link to it (Issue #97): `safeHttpsUrl`, and a public DNS
 * name. Every IP literal (`127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `[::1]`, `2130706433`),
 * `localhost` and private-network names (`.local`, `.internal`, `.lan`, `.home.arpa`) are refused,
 * as `core_types::public_https_host` does.
 */
export function publicHttpsUrl(url: unknown): string | null {
  const safe = safeHttpsUrl(url);
  if (!safe) return null;
  const authority = safe.slice("https://".length).split(/[/?#]/u, 1)[0] ?? "";
  if (authority.startsWith("[")) return null;
  const host = (authority.split(":", 1)[0] ?? "").replace(/\.+$/u, "").toLowerCase();
  const labels = host.split(".");
  if (labels.length < 2) return null;
  if (!labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label))) return null;
  const last = labels[labels.length - 1] ?? "";
  if (!/[a-z]/u.test(last) || last.startsWith("0x")) return null;
  const privateSuffixes = ["localhost", "local", "internal", "intranet", "lan", "home", "corp", "private", "home.arpa", "localdomain"];
  if (privateSuffixes.some((suffix) => host === suffix || host.endsWith(`.${suffix}`))) return null;
  return safe;
}

/** Plain text of at most `max` characters, with no angle brackets or control characters. */
export function untrustedText(value: unknown, max: number): string {
  const text = plainText(value)
    .replace(/[<>\uFF1C\uFF1E]/gu, "")
    .replace(/[\p{Cc}\p{Cf}]/gu, " ")
    .replace(/\s+/gu, " ")
    .trim();
  return [...text].slice(0, max).join("");
}

/**
 * The sources of a `web_search` card that can be drawn: a safe public `https://` link, at most
 * [`MAX_WEB_SEARCH_RESULTS`], no duplicate link. Anything else is dropped, never repaired.
 */
export function webSearchHits(card: { results?: unknown }): WebSearchView[] {
  if (!Array.isArray(card.results)) return [];
  const views: WebSearchView[] = [];
  const seen = new Set<string>();
  for (const raw of card.results) {
    if (views.length >= MAX_WEB_SEARCH_RESULTS) break;
    if (!raw || typeof raw !== "object") continue;
    const hit = raw as Record<string, unknown>;
    const url = publicHttpsUrl(hit.url);
    if (!url || seen.has(url)) continue;
    seen.add(url);
    const domain = httpsHostOf(url).replace(/\.+$/u, "");
    views.push({
      title: untrustedText(hit.title, MAX_WEB_SEARCH_TITLE_CHARS) || domain,
      domain,
      url,
      snippet: untrustedText(hit.snippet, MAX_WEB_SEARCH_SNIPPET_CHARS),
    });
  }
  return views;
}

/** How the collage is laid out: how many tiles, and the `+N` on the last one. */
export interface BentoLayout {
  tiles: number;
  overflow: number;
  /** `single` (one wide tile), `pair` (two side by side) or `trio` (one large, two stacked). */
  shape: "none" | "single" | "pair" | "trio";
}

export function bentoLayout(count: number): BentoLayout {
  const total = Math.max(0, Math.floor(count));
  const tiles = Math.min(total, WEB_IMAGE_TILES);
  const shape = tiles === 0 ? "none" : tiles === 1 ? "single" : tiles === 2 ? "pair" : "trio";
  return { tiles, overflow: total - tiles, shape };
}

/** The search backend's name for the attribution line; an unknown one as plain text. */
export function providerLabel(provider: unknown): string {
  switch (provider) {
    case "wikimedia":
      return "Wikimedia Commons";
    case "openverse":
      return "Openverse";
    case "brave":
      return "Brave Search";
    default:
      return plainText(provider).trim();
  }
}

/** The index after `index` moving by `step` through `count` images, wrapping around. */
export function stepIndex(index: number, step: number, count: number): number {
  if (count <= 0) return 0;
  return (((index + step) % count) + count) % count;
}

/** Most daily forecast rows a `weather` card draws (Issue #109). */
export const MAX_WEATHER_DAYS = 5;

/** One validated daily forecast row of a `weather` card (plain text only). */
export interface WeatherDayView {
  date: string;
  condition: string;
  high: string;
  low: string;
}

/** Validated, bounded daily forecast rows of a `weather` card (at most 5). */
export function weatherDays(card: { daily?: unknown }): WeatherDayView[] {
  if (!Array.isArray(card.daily)) return [];
  const rows: WeatherDayView[] = [];
  for (const raw of card.daily) {
    if (rows.length >= MAX_WEATHER_DAYS) break;
    if (!raw || typeof raw !== "object") continue;
    const day = raw as Record<string, unknown>;
    const date = untrustedText(day.date, 32);
    const condition = untrustedText(day.condition, 80);
    const high = untrustedText(day.high, 24);
    const low = untrustedText(day.low, 24);
    if (!date && !condition && !high && !low) continue;
    rows.push({ date, condition, high, low });
  }
  return rows;
}

/** Most thumbnails a `vault_photos` card draws (Issue #114, ADR-067). */
export const MAX_VAULT_PHOTOS = 6;

/** One validated imported photo thumbnail of a `vault_photos` card. No external URL. */
export interface VaultPhotoView {
  id: string;
  filename: string;
  takenAt: string;
  width: number;
  height: number;
  camera: string | null;
  sourceLabel: string | null;
}

/**
 * Validated, bounded items of a `vault_photos` card: canonical UUID id, positive bounded
 * dimensions, sanitized untrusted text, deduplicated by id, at most [`MAX_VAULT_PHOTOS`].
 */
export function vaultPhotoItems(card: { items?: unknown }): VaultPhotoView[] {
  if (!Array.isArray(card.items)) return [];
  const views: VaultPhotoView[] = [];
  const seen = new Set<string>();
  for (const raw of card.items) {
    if (views.length >= MAX_VAULT_PHOTOS) break;
    if (!raw || typeof raw !== "object") continue;
    const item = raw as Record<string, unknown>;
    if (!isVaultPhotoId(item.id) || seen.has(item.id)) continue;
    const width = dimension(item.width);
    const height = dimension(item.height);
    if (width === 0 || height === 0) continue;
    seen.add(item.id);
    const camera = untrustedText(item.camera, 160);
    const sourceLabel = untrustedText(item.source_label, 160);
    views.push({
      id: item.id,
      filename: untrustedText(item.filename, 160) || "Photo",
      takenAt: untrustedText(item.taken_at, 64),
      width,
      height,
      camera: camera || null,
      sourceLabel: sourceLabel || null,
    });
  }
  return views;
}
