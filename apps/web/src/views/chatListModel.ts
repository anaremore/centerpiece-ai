/**
 * Issue #64: the phone's chat list (Level 1). Pure helpers for its filter pills, search and the
 * relative time on each row. No DOM, no React.
 */

import type { Domain } from "../api.ts";
import { previewTopic } from "../classify.ts";
import { fuzzyScore } from "../components/commandPaletteModel.ts";

export type ChatFilter = "all" | "local" | "archived";

export const CHAT_FILTERS: readonly { id: ChatFilter; label: string }[] = [
  { id: "all", label: "All" },
  { id: "local", label: "Local" },
  { id: "archived", label: "Archived" },
];

/**
 * The threads a filter and a search show. `All` is the active chats, `Local` those locked to this
 * machine, `Archived` the archived ones. A search keeps their order (newest first, so the recency
 * groups still read top to bottom) and drops the titles that do not match.
 */
export function filterThreads<T extends { title: string; locked_local: boolean }>(
  active: readonly T[],
  archived: readonly T[],
  filter: ChatFilter,
  query: string,
): T[] {
  const pool =
    filter === "archived" ? archived : filter === "local" ? active.filter((item) => item.locked_local) : active;
  if (!query.trim()) return [...pool];
  return pool.filter((item) => fuzzyScore(query, item.title) !== null);
}

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/**
 * A row's compact time: `now`, `5m`, `3h`, `2d`, then a short date (`Mar 4`, with the year when it
 * is not this one). An unreadable date is blank; a future one (a clock ahead) is `now`.
 */
export function relativeTime(iso: string, now: number = Date.now(), locale?: string): string {
  const time = Date.parse(iso);
  if (Number.isNaN(time)) return "";
  const elapsed = Math.max(0, now - time);
  if (elapsed < MINUTE) return "now";
  if (elapsed < HOUR) return `${Math.floor(elapsed / MINUTE)}m`;
  if (elapsed < DAY) return `${Math.floor(elapsed / HOUR)}h`;
  if (elapsed < 7 * DAY) return `${Math.floor(elapsed / DAY)}d`;
  const date = new Date(time);
  const sameYear = date.getFullYear() === new Date(now).getFullYear();
  return date.toLocaleDateString(
    locale,
    sameYear ? { month: "short", day: "numeric" } : { month: "short", day: "numeric", year: "numeric" },
  );
}

/** The parts of a search hit the chat list uses (`SearchHit` in `api.ts`). */
export interface ListHit {
  thread_id: string;
  message_id: string | null;
  archived: boolean;
  pinned_local: boolean;
}

/**
 * Issue #68: the daemon's search hits that belong under a filter, without the title hits of chats
 * already listed. `All` is active chats, `Archived` archived ones, `Local` what never leaves this
 * machine (a pinned message, or a chat locked to it), and no filter (the desktop rail) both
 * active and archived ones.
 */
export function visibleHits<H extends ListHit>(
  hits: readonly H[],
  filter: ChatFilter | undefined,
  listed: readonly { id: string }[],
): H[] {
  const shown = new Set(listed.map((item) => item.id));
  return hits.filter(
    (hit) =>
      (filter === undefined || (filter === "archived" ? hit.archived : !hit.archived)) &&
      (filter !== "local" || hit.pinned_local) &&
      (hit.message_id !== null || !shown.has(hit.thread_id)),
  );
}

/**
 * Issue #68: chats from several pages as one list, newest first (ties by id, as the daemon orders
 * them). A chat in more than one page is kept once, as the first page that has it (the freshest)
 * has it.
 */
export function mergeThreadPages<T extends { id: string; updated_at: string }>(
  ...pages: readonly (readonly T[])[]
): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  for (const page of pages) {
    for (const item of page) {
      if (seen.has(item.id)) continue;
      seen.add(item.id);
      out.push(item);
    }
  }
  const time = (item: T) => Date.parse(item.updated_at) || 0;
  return out.sort((a, b) => time(b) - time(a) || (b.id > a.id ? 1 : b.id < a.id ? -1 : 0));
}

/** The chats without the one with `id`. */
export function withoutThread<T extends { id: string }>(list: readonly T[], id: string): T[] {
  return list.filter((item) => item.id !== id);
}

/** At most this many topic chips on a phone's chat row. */
export const MAX_ROW_TOPICS = 2;

/**
 * Issue #93: the topics a chat row shows, most telling first. A thread's `taint_domains` is the
 * sticky union of everything its turns were allowed to see, including the LifeMap ambient context
 * (status lines such as steps or unread mail, open tasks) that every local turn reads. That union
 * is a privacy record and stays as it is; as a label it is noise ("Health · Email +2" on a chat
 * about the lights). So a row names only the tainted domains its own title is about, by the same
 * Layer A preview as the composer's topic chip. A title about nothing personal shows none, and
 * its squircle is the neutral General mark.
 */
export function threadTopics(item: { title: string; taint_domains: readonly Domain[] }): Domain[] {
  const tainted = new Set(item.taint_domains);
  return previewTopic(item.title)
    .domains.filter((domain) => domain !== "public" && tainted.has(domain))
    .slice(0, MAX_ROW_TOPICS);
}
