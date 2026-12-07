import { MessageSquare } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api";
import { createDebouncedSearch, highlightParts, requestFocusMessage } from "./chatSearch";
import type { Command } from "./CommandPalette";

/** `text` with the words of `query` marked, as text nodes only (never HTML). */
export function Highlight({ text, query }: { text: string; query: string }) {
  return highlightParts(text, query).map((part, index) =>
    part.hit ? (
      <mark key={index} className="rounded bg-ask/10 text-text">
        {part.text}
      </mark>
    ) : (
      part.text
    ),
  );
}

/**
 * Issue #68: the `⌘K` palette's chat results, loaded on demand so the first paint does not carry
 * them. Renders nothing itself: it hands the palette one command per hit (a chat whose title
 * matched, or a message, with its snippet), opened at the message.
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
  const [searcher] = useState(() =>
    createDebouncedSearch(api.searchThreads, (text, hits) =>
      onItems(
        hits.map((hit) => ({
          id: `hit-${hit.message_id ?? hit.thread_id}`,
          label: hit.thread_title,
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
    searcher.update(query);
  }, [query, searcher]);
  useEffect(() => searcher.cancel, [searcher]);
  return null;
}
