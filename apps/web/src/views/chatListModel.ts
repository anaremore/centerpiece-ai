/**
 * Issue #64: the phone's chat list (Level 1). Pure helpers for its filter pills, search and the
 * relative time on each row. No DOM, no React.
 */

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
