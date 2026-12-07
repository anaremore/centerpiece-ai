/**
 * Issue #68: chat search helpers shared by the `⌘K` palette's chat results and the chat lists:
 * the debounced, latest-query-only search, snippet highlighting, and jump-to-message. No DOM, no
 * React. Kept out of `commandPaletteModel.ts` so that none of it weighs on the first paint.
 */

/** Issue #68: tells a mounted chat that a message is waiting to be scrolled to. */
export const FOCUS_MESSAGE_EVENT = "cp:focus-message";

let pendingFocus: { threadId: string; messageId: string } | undefined;

/** Issue #68: asks Chat to scroll to and highlight `messageId` once `threadId` is on screen. */
export function requestFocusMessage(threadId: string, messageId: string) {
  pendingFocus = { threadId, messageId };
  if (typeof window !== "undefined") window.dispatchEvent(new Event(FOCUS_MESSAGE_EVENT));
}

/** Issue #68: drops any pending message jump when navigating elsewhere. */
export function clearFocusMessage() {
  pendingFocus = undefined;
}

/**
 * The message to focus now that `threadId`'s messages (`loaded` ids) are on screen, if one waits
 * for it. A request for another thread waits; one whose message is not among those loaded (older
 * than the history shown) is dropped, so it never fires later by surprise.
 */
export function takeFocusMessage(
  threadId: string | undefined,
  loaded: readonly string[],
): string | undefined {
  const focus = pendingFocus;
  if (!focus || focus.threadId !== threadId || loaded.length === 0) return undefined;
  pendingFocus = undefined;
  return loaded.includes(focus.messageId) ? focus.messageId : undefined;
}

/** Issue #68: the shortest query sent to the daemon's chat search, and the typing pause before. */
export const MIN_SEARCH_CHARS = 2;
export const SEARCH_DEBOUNCE_MS = 200;

/**
 * Runs `search` for the latest query only, `delay` ms after typing stops and for
 * `MIN_SEARCH_CHARS` or more characters. Results of an older query (a slow response that lost the
 * race) never reach `onResults`; a failed search gives none, and a too-short query clears them
 * at once.
 */
export function createDebouncedSearch<T>(
  search: (query: string) => Promise<T[]>,
  onResults: (query: string, results: T[]) => void,
  delay = SEARCH_DEBOUNCE_MS,
) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let latest = 0;
  return {
    update(raw: string) {
      clearTimeout(timer);
      const query = raw.trim();
      const turn = ++latest;
      if ([...query].length < MIN_SEARCH_CHARS) return onResults(query, []);
      timer = setTimeout(() => {
        search(query).then(
          (results) => turn === latest && onResults(query, results),
          () => turn === latest && onResults(query, []),
        );
      }, delay);
    },
    /** Drops the pending search and any response still on its way. */
    cancel() {
      clearTimeout(timer);
      latest++;
    },
  };
}

/**
 * `text` cut into runs that match a word of `query` (case-insensitive) and runs that do not, for
 * highlighting a snippet as plain text (never HTML).
 */
export function highlightParts(text: string, query: string): { text: string; hit: boolean }[] {
  const words = query
    .trim()
    .split(/\s+/u)
    .filter(Boolean)
    .sort((a, b) => b.length - a.length)
    .map((word) => word.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&"));
  if (words.length === 0) return [{ text, hit: false }];
  return text
    .split(new RegExp(`(${words.join("|")})`, "giu"))
    .map((part, index) => ({ text: part, hit: index % 2 === 1 }))
    .filter((part) => part.text);
}
