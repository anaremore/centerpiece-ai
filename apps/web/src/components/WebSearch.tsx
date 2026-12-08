/**
 * The `web_search` card (Issue #97, `ADR-059`): the sources of a daemon-side web search, as a
 * compact numbered list the answer cites by number and domain.
 *
 * Privacy and safety rules, enforced here and by `cards.test.ts`:
 * - A link only ever opens a URL that passed `publicHttpsUrl` (via `webSearchHits`): `https://` to a
 *   public DNS name, no credentials, no IP literal or private-network name. It opens in a new tab
 *   with `rel="noopener noreferrer"` and `referrerPolicy="no-referrer"`.
 * - Titles, domains and snippets are untrusted plain text, rendered as React text nodes only.
 */
import type { ResponseCard } from "../api";
import { untrustedText, webSearchHits } from "./cardModel";

// Issue #97b: the owner's Brave Search key or a self-hosted SearXNG; nothing else.
const KNOWN_SOURCES = new Set(["Brave Search", "SearXNG"]);

export function WebSearchBody({ card }: { card: Extract<ResponseCard, { kind: "web_search" }> }) {
  const hits = webSearchHits(card);
  const rawSource = typeof card.source_label === "string" ? card.source_label.trim() : "";
  const source = KNOWN_SOURCES.has(rawSource) ? rawSource : "";
  const query = untrustedText(card.query, 200);
  return (
    <div className="flex flex-col gap-2">
      <ol className="flex flex-col gap-2">
        {hits.map((hit, index) => (
          <li key={hit.url} className="flex min-w-0 items-start gap-2">
            <span
              aria-hidden
              className="mt-0.5 grid size-5 shrink-0 place-items-center rounded-md bg-ink-indigo/12 text-[11px] font-semibold text-ink-indigo tabular-nums"
            >
              {index + 1}
            </span>
            <div className="flex min-w-0 flex-col gap-0.5">
              <a
                href={hit.url}
                target="_blank"
                rel="noopener noreferrer"
                referrerPolicy="no-referrer"
                className="truncate text-sm font-medium text-text underline-offset-2 hover:underline focus-visible:underline"
              >
                {hit.title}
              </a>
              <span className="truncate text-xs text-ink-indigo">{hit.domain}</span>
              {hit.snippet && <p className="line-clamp-2 text-xs text-muted">{hit.snippet}</p>}
            </div>
          </li>
        ))}
      </ol>
      {(query || source) && (
        <p className="truncate text-xs text-muted">
          {query && `“${query}”`}
          {query && source && " · "}
          {source && `via ${source}`}
        </p>
      )}
    </div>
  );
}
