import { MessageSquare } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { createDebouncedSearch, highlightParts, requestFocusMessage } from "./chatSearch";
import type { Command } from "./CommandPalette";

/** `text` with the words of `query` marked, as text nodes only (never HTML). */
export function Highlight({ text, query }: { text: string; query: string }) {
  return highlightParts(text, query).map((part, index) =>
    part.hit ? (
      <mark key={index} className="rounded bg-accent/12 text-text ring-1 ring-accent/35">
        {part.text}
      </mark>
    ) : (
      part.text
    ),
  );
}

/** Issue #82: how many of the latest chats the palette lists before anything is typed. */
export const RECENT_CHAT_COUNT = 5;

/**
 * Issue #68: the `⌘K` palette's chat results, loaded on demand so the first paint does not carry
 * them. Renders nothing itself: it hands the palette one command per hit (a chat whose title
 * matched, or a message, with its snippet), opened at the message.
 *
 * Issue #82: while nothing is typed it hands over the latest few chats instead, as "Recent Chats".
 */
export function PaletteChatSearch({
  query,
  onItems,
  onOpen,
}: {
  query: string;
  onItems: (items: Command[]) => void;
  onOpen: (threadId: string) => void;
}) {
  const [recent, setRecent] = useState<Command[]>([]);
  const [searcher] = useState(() =>
    createDebouncedSearch(api.searchThreads, (text, hits) =>
      onItems(
        hits.map((hit) => ({
          id: `hit-${hit.message_id ?? hit.thread_id}`,
          label: hit.thread_title,
          group: "Chats" as const,
          detail: hit.message_id ? <Highlight text={hit.snippet} query={text} /> : undefined,
          icon: MessageSquare,
          run: () => {
            if (hit.message_id) requestFocusMessage(hit.thread_id, hit.message_id);
            onOpen(hit.thread_id);
          },
        })),
      ),
    ),
  );
  useEffect(() => {
    let live = true;
    api.threads().then(
      (threads) =>
        live &&
        setRecent(
          threads.slice(0, RECENT_CHAT_COUNT).map((thread) => ({
            id: `recent-${thread.id}`,
            label: thread.title || "New chat",
            group: "Recent Chats" as const,
            icon: MessageSquare,
            run: () => onOpen(thread.id),
          })),
        ),
      // Recents are a convenience: without them the palette still works.
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [onOpen]);
  const blank = !query.trim();
  /** Recents are on show: the first letter typed clears them rather than leave them unfiltered. */
  const showingRecent = useRef(false);
  useEffect(() => {
    if (blank) {
      searcher.cancel();
      showingRecent.current = true;
      onItems(recent);
      return;
    }
    if (showingRecent.current) {
      showingRecent.current = false;
      onItems([]);
    }
    searcher.update(query);
  }, [blank, query, recent, searcher, onItems]);
  useEffect(() => searcher.cancel, [searcher]);
  return null;
}
