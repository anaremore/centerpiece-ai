/**
 * Pure helpers for the `⌘K` command palette and the chat list: fuzzy filtering and ranking,
 * wrapping keyboard selection, and grouping threads by recency. No DOM, no React.
 */

/** Asks a mounted chat to start a new clean conversation. */
export const NEW_CHAT_EVENT = "cp:new-chat";

/** Asks a mounted chat to archive the chat that is open, if any. */
export const ARCHIVE_CHAT_EVENT = "cp:archive-chat";

/** Asks a mounted chat to open the thread whose id is the event's `detail` (Issue #22). */
export const OPEN_THREAD_EVENT = "cp:open-thread";

let pendingOpenThreadId: string | undefined;

/** Queues `threadId` for Chat if it has not mounted yet, and notifies it if already mounted. */
export function requestOpenThread(threadId: string) {
  pendingOpenThreadId = threadId;
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent(OPEN_THREAD_EVENT, { detail: threadId }));
  }
}

/** Consumes any queued thread id (called by Chat on mount and on `OPEN_THREAD_EVENT`). */
export function takePendingOpenThread(): string | undefined {
  const id = pendingOpenThreadId;
  pendingOpenThreadId = undefined;
  return id;
}

/** Issue #82: asks the shell to open the palette (the phone header's trigger). */
export const OPEN_PALETTE_EVENT = "cp:open-palette";

/**
 * Issue #82: the palette's sections, in the order shown. "Recent Chats" lists the latest chats
 * while nothing is typed; "Chats" holds what the chat search found once something is.
 */
export const PALETTE_GROUPS = ["Actions", "Navigation", "Recent Chats", "Chats"] as const;
export type PaletteGroup = (typeof PALETTE_GROUPS)[number];

export interface PaletteItem {
  id: string;
  label: string;
  /** Extra words that should find this item, e.g. "dark" for the theme switch. */
  keywords?: readonly string[];
  /** Its section; "Actions" when left out. */
  group?: PaletteGroup;
}

export interface PaletteSection<T> {
  group: PaletteGroup;
  items: T[];
}

/**
 * Items in their sections, in `PALETTE_GROUPS` order, keeping the order given (best match first)
 * inside each and leaving out empty sections. Flattened, this is also the order the arrow keys
 * walk.
 */
export function groupCommands<T extends PaletteItem>(items: readonly T[]): PaletteSection<T>[] {
  return PALETTE_GROUPS.map((group) => ({
    group,
    items: items.filter((item) => (item.group ?? "Actions") === group),
  })).filter((section) => section.items.length > 0);
}

const WORD_START = /[\s&/(\-·]/u;

function wordStart(text: string, at: number): boolean {
  return at === 0 || WORD_START.test(text[at - 1] ?? "");
}

/**
 * How well `query` matches `text`, higher is better, or `null` for no match. A prefix beats a
 * match at a word start, which beats a substring, which beats a scattered subsequence.
 */
export function fuzzyScore(query: string, text: string): number | null {
  const q = query.trim().toLowerCase().replace(/\s+/gu, " ");
  const t = text.toLowerCase();
  if (!q) return 0;
  const at = t.indexOf(q);
  if (at === 0) return 1000 - t.length;
  if (at > 0) return (wordStart(t, at) ? 800 : 600) - at;
  let score = 400;
  let from = 0;
  let previous = -1;
  for (const ch of q) {
    if (ch === " ") continue;
    const found = t.indexOf(ch, from);
    if (found < 0) return null;
    if (previous >= 0) score -= found - previous - 1;
    if (wordStart(t, found)) score += 5;
    previous = found;
    from = found + 1;
  }
  return Math.min(score, 599);
}

/** The items that match, best first; ties keep their original order. An empty query keeps all. */
export function filterCommands<T extends PaletteItem>(items: readonly T[], query: string): T[] {
  if (!query.trim()) return [...items];
  const scored: { item: T; score: number; index: number }[] = [];
  items.forEach((item, index) => {
    let best: number | null = null;
    for (const text of [item.label, ...(item.keywords ?? [])]) {
      const score = fuzzyScore(query, text);
      if (score !== null && (best === null || score > best)) best = score;
    }
    if (best !== null) scored.push({ item, score: best, index });
  });
  scored.sort((a, b) => b.score - a.score || a.index - b.index);
  return scored.map((entry) => entry.item);
}

/** Arrow-key movement that wraps around; `-1` when there is nothing to select. */
export function moveSelection(index: number, delta: number, length: number): number {
  if (length <= 0) return -1;
  return (((index + delta) % length) + length) % length;
}

export type RecencyLabel = "Today" | "Yesterday" | "Earlier";

export interface RecencyGroup<T> {
  label: RecencyLabel;
  items: T[];
}

function startOfLocalDay(time: number): number {
  const day = new Date(time);
  day.setHours(0, 0, 0, 0);
  return day.getTime();
}

/**
 * Threads in Today / Yesterday / Earlier by local calendar day, keeping their order inside each
 * group and leaving out empty groups. An unreadable or future date counts as Today rather than
 * hiding the thread.
 */
export function recencyGroups<T extends { updated_at: string }>(
  threads: readonly T[],
  now: number = Date.now(),
): RecencyGroup<T>[] {
  const today = startOfLocalDay(now);
  const yesterday = startOfLocalDay(today - 1);
  const groups: Record<RecencyLabel, T[]> = { Today: [], Yesterday: [], Earlier: [] };
  for (const thread of threads) {
    const time = Date.parse(thread.updated_at);
    const label: RecencyLabel =
      Number.isNaN(time) || time >= today ? "Today" : time >= yesterday ? "Yesterday" : "Earlier";
    groups[label].push(thread);
  }
  return (["Today", "Yesterday", "Earlier"] as const)
    .filter((label) => groups[label].length > 0)
    .map((label) => ({ label, items: groups[label] }));
}
