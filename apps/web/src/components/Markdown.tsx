import { Check, Copy } from "lucide-react";
import { memo, type ReactNode, useState } from "react";
import { tableToTsv } from "../lib/tsv";
import { renderCodeTokens, tokenizeCode } from "./codeTokens";
import { CopyTsvButton } from "./CopyTsvButton";
import {
  type Block,
  healStreamingTail,
  inlinePlainText,
  parseBlocks,
  safeHref,
  safeLocalMediaSrc,
} from "./markdownModel";

export { healStreamingTail, parseBlocks, safeHref, safeLocalMediaSrc };

const VIDEO_EXT = /\.(mp4|webm|ogg|mov)(?:[?#]|$)/i;

const INLINE_RE =
  /(`[^`\n]+`)|(!\[[^\]]*\]\([^)\s]+\))|(\[[^\]]+\]\([^)\s]+\))|(\*\*[^*\n]+\*\*|__[^_\n]+__)|(~~[^~\n]+~~)|(\*[^*\n]+\*|_[^_\n]+_)/g;

function renderInline(text: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let last = 0;
  let key = 0;

  for (const match of text.matchAll(INLINE_RE)) {
    const index = match.index ?? 0;
    if (index > last) nodes.push(text.slice(last, index));
    const token = match[0];

    if (match[1]) {
      nodes.push(
        <code
          key={key++}
          className="rounded bg-raised px-1.5 py-0.5 font-mono text-[0.85em] text-text"
        >
          {token.slice(1, -1)}
        </code>,
      );
    } else if (match[2]) {
      const inner = token.match(/^!\[([^\]]*)\]\(([^)\s]+)\)$/);
      const alt = inner?.[1] ?? "";
      const rawUrl = inner?.[2] ?? "";
      const localSrc = safeLocalMediaSrc(rawUrl);
      if (localSrc) {
        nodes.push(
          VIDEO_EXT.test(localSrc) ? (
            <video
              key={key++}
              src={localSrc}
              controls
              preload="metadata"
              className="my-2 max-h-96 max-w-full rounded-lg border border-line"
            />
          ) : (
            <img
              key={key++}
              src={localSrc}
              alt={alt}
              loading="lazy"
              className="my-2 max-h-96 max-w-full rounded-lg border border-line"
            />
          ),
        );
      } else {
        const href = safeHref(rawUrl);
        nodes.push(
          href ? (
            <a
              key={key++}
              href={href}
              target="_blank"
              rel="noopener noreferrer"
              className="underline decoration-muted underline-offset-2 hover:text-text"
            >
              {alt || href}
            </a>
          ) : (
            alt || token
          ),
        );
      }
    } else if (match[3]) {
      const inner = token.match(/^\[([^\]]+)\]\(([^)\s]+)\)$/);
      const label = inner?.[1] ?? token;
      const href = safeHref(inner?.[2] ?? "");
      nodes.push(
        href ? (
          <a
            key={key++}
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            className="underline decoration-muted underline-offset-2 hover:text-text"
          >
            {label}
          </a>
        ) : (
          label
        ),
      );
    } else if (match[4]) {
      nodes.push(
        <strong key={key++} className="font-semibold text-text">
          {renderInline(token.slice(2, -2))}
        </strong>,
      );
    } else if (match[5]) {
      nodes.push(
        <del key={key++} className="text-muted">
          {renderInline(token.slice(2, -2))}
        </del>,
      );
    } else if (match[6]) {
      nodes.push(
        <em key={key++} className="italic">
          {renderInline(token.slice(1, -1))}
        </em>,
      );
    }

    last = index + token.length;
  }

  if (last < text.length) nodes.push(text.slice(last));
  return nodes;
}

function CodeBlock({ lang, text }: { lang: string; text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    void navigator.clipboard?.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  };
  return (
    // Issue #94: `overflow-clip` (not `hidden`) keeps the rounded corners without making a scroll
    // container, so the header sticks to the top of the transcript and Copy stays in reach.
    <div className="my-2 overflow-clip rounded-lg border border-line bg-panel">
      <div className="sticky top-0 z-10 flex items-center justify-between rounded-t-lg border-b border-line bg-panel/95 px-3 py-1.5 text-xs text-muted backdrop-blur-sm">
        <span className="font-mono">{lang || "code"}</span>
        <button
          type="button"
          onClick={copy}
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 transition-colors hover:bg-raised hover:text-text"
        >
          {copied ? <Check aria-hidden className="size-3.5" /> : <Copy aria-hidden className="size-3.5" />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="overflow-x-auto p-3 font-mono text-xs leading-relaxed text-text">
        <code>{renderCodeTokens(tokenizeCode(text, lang))}</code>
      </pre>
    </div>
  );
}

/** One top-level block. Re-renders only when its own source lines change. */
const BlockView = memo(
  function BlockView({ block }: { block: Block }) {
    switch (block.kind) {
      case "code":
        return <CodeBlock lang={block.lang} text={block.text} />;
      case "heading": {
        const cls =
          block.level === 1
            ? "mt-1 text-lg font-semibold"
            : block.level === 2
              ? "mt-1 text-base font-semibold"
              : "mt-0.5 text-sm font-semibold";
        return <p className={cls}>{renderInline(block.text)}</p>;
      }
      case "hr":
        return <hr className="my-1 border-line" />;
      case "quote":
        return (
          <blockquote className="border-l-2 border-line pl-3 text-muted">
            {block.lines.map((line, lineIdx) => (
              <p key={lineIdx}>{renderInline(line)}</p>
            ))}
          </blockquote>
        );
      case "list": {
        const Tag = block.ordered ? "ol" : "ul";
        return (
          <Tag className={`flex flex-col gap-1 pl-5 ${block.ordered ? "list-decimal" : "list-disc"}`}>
            {block.items.map((item, itemIdx) => (
              <li key={itemIdx}>{renderInline(item)}</li>
            ))}
          </Tag>
        );
      }
      case "table":
        return (
          <div className="my-1 flex flex-col items-end gap-1">
            <div className="w-full overflow-x-auto rounded-lg border border-line">
              <table className="w-full border-collapse text-left text-sm">
                <thead className="border-b border-line bg-panel text-xs text-muted">
                  <tr>
                    {block.headers.map((header, cellIdx) => (
                      <th key={cellIdx} className="px-3 py-2 font-medium">
                        {renderInline(header)}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {block.rows.map((row, rowIdx) => (
                    <tr key={rowIdx}>
                      {row.map((cell, cellIdx) => (
                        <td key={cellIdx} className="px-3 py-2">
                          {renderInline(cell)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <CopyTsvButton
              label="table"
              tsv={() =>
                tableToTsv(
                  block.headers.map(inlinePlainText),
                  block.rows.map((row) => row.map(inlinePlainText)),
                )
              }
            />
          </div>
        );
      case "paragraph":
        return <p className="whitespace-pre-wrap">{renderInline(block.lines.join("\n"))}</p>;
    }
  },
  // A block is a pure function of its source lines.
  (prev, next) => prev.block.raw === next.block.raw,
);

/**
 * Pure-React Markdown renderer (zero `dangerouslySetInnerHTML`, blocks `javascript:`/`data:` URLs,
 * and allows inline `<img>`/`<video>` only for same-origin `/api/v1/` local media).
 *
 * While `streaming`, the unfinished last line is healed so half-arrived `**` or `` ` `` never
 * flash, and every finished block is skipped by React: only the block still growing reconciles.
 */
export const Markdown = memo(function Markdown({
  text,
  streaming = false,
}: {
  text: string;
  streaming?: boolean;
}) {
  const blocks = parseBlocks(streaming ? healStreamingTail(text) : text);
  return (
    <div className="flex flex-col gap-2.5 text-[0.9375rem] leading-relaxed wrap-anywhere">
      {blocks.map((block, index) => (
        <BlockView key={index} block={block} />
      ))}
    </div>
  );
});
