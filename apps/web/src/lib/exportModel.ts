/**
 * Issue #71: what Copy, Share and Export put on the clipboard, in the share sheet or in a `.md`
 * file. Pure (no React, no DOM), so `node --test` checks it. Imported only by the lazy Chat chunk.
 *
 * Every card field is untrusted plain text from stored records: it is only ever written out as
 * text, one line per record, never turned into a link or HTML here.
 */
import type { HydratedCard, Message, ResponseCard, Thread } from "../api.ts";
import {
  eventWhen,
  knownKind,
  lightsSummary,
  localDay,
  nowPlaying,
  shortDate,
  vaultPhotoItems,
  weatherDays,
  webImageItems,
  webLinks,
  webSearchHits,
} from "../components/cardModel.ts";
import { splitActionBreadcrumbs } from "../views/turnActivity.ts";

/** The most records of one card that are written out; the rest are counted. */
export const MAX_CARD_LINES = 12;

/** One field on one line: runs of whitespace (line breaks too) become one space. */
function flat(value: unknown): string {
  return typeof value === "string" || typeof value === "number"
    ? String(value).replace(/\s+/gu, " ").trim()
    : "";
}

/** Non-empty parts joined with `sep`. */
function join(sep: string, ...parts: unknown[]): string {
  return parts.map(flat).filter(Boolean).join(sep);
}

/** A card's records as bullets, at most `MAX_CARD_LINES`, with `…and N more` after. */
function bullets(lines: readonly string[]): string[] {
  const kept = lines.filter(Boolean);
  const shown = kept.slice(0, MAX_CARD_LINES).map((line) => `- ${line}`);
  if (kept.length > MAX_CARD_LINES) shown.push(`- …and ${kept.length - MAX_CARD_LINES} more`);
  return shown;
}

/** The title line and the record lines of one card body. */
function cardBody(card: ResponseCard): { title: string; lines: string[] } {
  switch (card.kind) {
    case "tasks": {
      const counts = join(
        ", ",
        card.total_open ? `${card.total_open} open` : "",
        card.overdue_count ? `${card.overdue_count} overdue` : "",
      );
      // A card may carry only the counts.
      if (card.items.length === 0) return { title: "Tasks", lines: [counts] };
      return {
        title: counts ? `Tasks (${counts})` : "Tasks",
        lines: card.items.map((item) => {
          const box = item.status === "done" ? "[x]" : "[ ]";
          const due = localDay(item.due_at);
          const tail = join(", ", due ? `due ${due}` : "", item.overdue ? "overdue" : "");
          const title = flat(item.title);
          return title ? `${box} ${title}${tail ? ` (${tail})` : ""}` : "";
        }),
      };
    }
    case "calendar":
      return {
        title: join(" · ", "Calendar", card.window_label),
        lines: card.events.map((event) => join(" · ", event.title, eventWhen(event), event.location)),
      };
    case "email":
      return {
        title: "Email",
        lines: card.messages.map((mail) => {
          const subject = flat(mail.subject) || "(no subject)";
          const sender = flat(mail.sender);
          return sender ? `${subject} — from ${sender}` : subject;
        }),
      };
    case "finance":
      return {
        title: "Finance",
        lines: [
          ...card.balances.map((balance) => {
            const name = join(" ", balance.institution, balance.account);
            const amount = join(" ", balance.balance, balance.currency);
            return name && amount ? `${name}: ${amount}` : name || amount;
          }),
          ...card.transactions.map((tx) =>
            join(" · ", shortDate(flat(tx.date)), tx.merchant, join(" ", tx.amount, tx.currency)),
          ),
          ...(Array.isArray(card.period_net) && card.period_net.length > 0
            ? [`Net: ${card.period_net.map(flat).filter(Boolean).join(", ")}`]
            : []),
        ],
      };
    case "health": {
      const workout = card.latest_workout;
      return {
        title: card.as_of_date ? `Health (as of ${shortDate(flat(card.as_of_date))})` : "Health",
        lines: [
          ...card.metrics.map((metric) => join(": ", metric.label, metric.value)),
          workout
            ? `Workout: ${join(
                ", ",
                workout.label,
                flat(workout.active_minutes) ? `${flat(workout.active_minutes)} min` : "",
                workout.distance,
                workout.calories,
              )}`
            : "",
        ],
      };
    }
    case "smart_home":
      return {
        title: `Smart home (${lightsSummary(card)})`,
        lines: card.rooms.map((room) => {
          const name = flat(room.name);
          if (!name) return "";
          if (!room.on) return `${name}: off`;
          const lights = room.lights_total ? `${room.lights_on}/${room.lights_total} lights` : "";
          const level = typeof room.brightness_pct === "number" ? `${Math.round(room.brightness_pct)}%` : "";
          const detail = join(", ", lights, level);
          return `${name}: on${detail ? ` (${detail})` : ""}`;
        }),
      };
    case "media": {
      const now = nowPlaying(card);
      return {
        title: "Media",
        lines: [
          now ? `${now.isPlaying ? "Now playing" : "Paused"}: ${join(" — ", now.title, now.subtitle)}` : "",
          ...card.recent.map((track) => `Played: ${join(" — ", track.name, track.artists)}`),
        ],
      };
    }
    case "web_images":
      return {
        title: join(" · ", "Web images", card.query ? `"${flat(card.query)}"` : ""),
        lines: [
          ...webImageItems(card).map((item) => `${flat(item.title)} (${item.url})`),
          ...webLinks(card).map((link) => `${flat(link.title)} (${link.url})`),
        ],
      };
    case "web_search":
      return {
        title: join(" · ", "Web sources", card.query ? `"${flat(card.query)}"` : ""),
        lines: webSearchHits(card).map((hit, index) => `[${index + 1}] ${flat(hit.title)} (${hit.url})`),
      };
    case "weather": {
      const now = join(
        " · ",
        join(" ", card.current_temp, card.condition),
        flat(card.feels_like) ? `feels like ${flat(card.feels_like)}` : "",
        flat(card.high) || flat(card.low)
          ? `H ${flat(card.high) || "—"} / L ${flat(card.low) || "—"}`
          : "",
      );
      return {
        title: join(" · ", "Weather", card.location),
        lines: [
          now,
          ...weatherDays(card).map((day) =>
            join(" · ", shortDate(day.date) || day.date, day.condition, `${day.high} / ${day.low}`),
          ),
        ],
      };
    }
    case "vault_photos":
      return {
        title: "Photos",
        lines: vaultPhotoItems(card).map((item) =>
          join(
            " · ",
            item.filename,
            localDay(item.takenAt) ?? shortDate(item.takenAt.slice(0, 10)),
            item.camera,
            item.width && item.height ? `${item.width}×${item.height}` : "",
          ),
        ),
      };
    default:
      return { title: "", lines: [] };
  }
}

/**
 * Whether a card holds records worth copying: a kind this build knows, synced (not a "Connect" or
 * "Sign in again" placeholder) and not empty.
 */
function copyable(card: HydratedCard): boolean {
  if (knownKind(card) === null) return false;
  const state = card.sync.state;
  return state !== "not_connected" && state !== "reauth_required";
}

/** A short plain-text summary of each card with records, one block per card. Empty for none. */
export function cardsAsText(cards: readonly HydratedCard[] | undefined): string {
  if (!Array.isArray(cards)) return "";
  const blocks: string[] = [];
  for (const card of cards) {
    if (!copyable(card)) continue;
    const { title, lines } = cardBody(card.card);
    const items = bullets(lines);
    if (items.length === 0) continue;
    blocks.push([`**${title}**`, ...items].join("\n"));
  }
  return blocks.join("\n\n");
}

/**
 * A reply as Copy and Share give it: its text without the daemon's trailing `[Action run: …]`
 * breadcrumbs, then a summary of the cards that came with it.
 */
export function formatMessageForCopy(content: string, cards?: readonly HydratedCard[]): string {
  const prose = splitActionBreadcrumbs(content).text.trim();
  const summary = cardsAsText(cards);
  return [prose, summary].filter(Boolean).join("\n\n");
}

/** The section heading of each role an export keeps. System and tool messages are left out. */
const ROLE_HEADING: Partial<Record<Message["role"], string>> = {
  user: "## You",
  assistant: "## Assistant",
};

/**
 * A chat as a Markdown document: its title, who exported it and when, then one `## You` or
 * `## Assistant` section per message. `appName` is the brand's display name (never hardcoded).
 */
export function formatThreadAsMarkdown(
  thread: Pick<Thread, "title">,
  messages: readonly Message[],
  appName: string,
  now: Date = new Date(),
): string {
  const title = flat(thread.title) || "Untitled chat";
  const stamp = Number.isNaN(now.getTime())
    ? ""
    : `${now.toISOString().slice(0, 16).replace("T", " ")} UTC`;
  const byline = join(" on ", flat(appName) ? `Exported from ${flat(appName)}` : "Exported", stamp);
  const parts = [`# ${title}`, `_${byline}_`];
  for (const message of messages) {
    const heading = ROLE_HEADING[message.role];
    if (!heading) continue;
    const body =
      message.role === "assistant"
        ? formatMessageForCopy(message.content, message.cards)
        : message.content.trim();
    if (!body) continue;
    parts.push(heading, body);
  }
  return `${parts.join("\n\n")}\n`;
}

/** Names Windows will not take as a file name, whatever the extension. */
const RESERVED = /^(con|prn|aux|nul|com\d|lpt\d)$/u;

/**
 * A safe file name for a chat's export: its title as a lowercase ASCII slug (accents folded, every
 * other run of characters a single `-`, at most 60 characters), then `.md`. `chat.md` when nothing
 * is left.
 */
export function markdownFileName(title: string): string {
  const slug = title
    .normalize("NFKD")
    .replace(/[̀-ͯ]/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, "-")
    .slice(0, 60)
    .replace(/^-+|-+$/gu, "");
  if (!slug) return "chat.md";
  return `${RESERVED.test(slug) ? `chat-${slug}` : slug}.md`;
}
