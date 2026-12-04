import { Check, Copy } from "lucide-react";
import { type ReactNode, useState } from "react";

const VIDEO_EXT = /\.(mp4|webm|ogg|mov)(?:[?#]|$)/i;

/** Allows only safe link schemes or same-origin API paths (blocks `javascript:`, `data:`, etc.). */
export function safeHref(raw: string): string | null {
  const url = raw.trim();
  if (!url) return null;
  if (url.startsWith("/api/v1/")) return url;
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "https:" || parsed.protocol === "http:" || parsed.protocol === "mailto:") {
      return parsed.href;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Only local same-origin `/api/v1/` media may auto-load inline as `<img>` or `<video>`.
 * Remote image URLs are never auto-fetched (prevents markdown tracking-pixel exfiltration).
 */
export function safeLocalMediaSrc(raw: string): string | null {
  const url = raw.trim();
  if (url.startsWith("/api/v1/") && !url.startsWith("//") && !url.includes("..")) {
    return url;
  }
  return null;
}

type Block =
  | { kind: "code"; lang: string; text: string }
  | { kind: "heading"; level: number; text: string }
  | { kind: "hr" }
  | { kind: "quote"; lines: string[] }
  | { kind: "list"; ordered: boolean; items: string[] }
  | { kind: "table"; headers: string[]; rows: string[][] }
  | { kind: "paragraph"; lines: string[] };

function isTableSeparator(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes("|") || !trimmed.includes("-")) return false;
  return /^\|?(\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?$/.test(trimmed);
}

function splitTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return trimmed.split("|").map((cell) => cell.trim());
}

export function parseBlocks(source: string): Block[] {
  const lines = source.replace(/\r\n?/g, "\n").split("\n");
  const blocks: Block[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i] ?? "";
    const trimmed = line.trim();
    if (!trimmed) {
      i++;
      continue;
    }

    // Fenced code block (``` or ~~~)
    const fence = trimmed.match(/^(`{3,}|~{3,})\s*([a-zA-Z0-9_+-]*)/);
    if (fence) {
      const marker = fence[1] ?? "```";
      const lang = fence[2] ?? "";
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !(lines[i] ?? "").trim().startsWith(marker)) {
        codeLines.push(lines[i] ?? "");
        i++;
      }
      if (i < lines.length) i++;
      blocks.push({ kind: "code", lang, text: codeLines.join("\n") });
      continue;
    }

    // Heading (# .. ####)
    const heading = line.match(/^\s*(#{1,4})\s+(.+?)\s*#*\s*$/);
    if (heading) {
      blocks.push({
        kind: "heading",
        level: (heading[1] ?? "#").length,
        text: heading[2] ?? "",
      });
      i++;
      continue;
    }

    // Horizontal rule
    if (/^\s*([-*_])(?:\s*\1){2,}\s*$/.test(line)) {
      blocks.push({ kind: "hr" });
      i++;
      continue;
    }

    // GFM table
    if (trimmed.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1] ?? "")) {
      const headers = splitTableRow(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length) {
        const rowLine = lines[i] ?? "";
        if (!rowLine.trim() || !rowLine.includes("|")) break;
        rows.push(splitTableRow(rowLine));
        i++;
      }
      blocks.push({ kind: "table", headers, rows });
      continue;
    }

    // Blockquote
    if (/^\s*>\s?/.test(line)) {
      const quoteLines: string[] = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i] ?? "")) {
        quoteLines.push((lines[i] ?? "").replace(/^\s*>\s?/, ""));
        i++;
      }
      blocks.push({ kind: "quote", lines: quoteLines });
      continue;
    }

    // Unordered or ordered list
    const ul = line.match(/^\s*[-*+]\s+(.+)/);
    const ol = line.match(/^\s*\d+[.)]\s+(.+)/);
    if (ul || ol) {
      const ordered = Boolean(ol);
      const pattern = ordered ? /^\s*\d+[.)]\s+(.+)/ : /^\s*[-*+]\s+(.+)/;
      const items: string[] = [];
      while (i < lines.length) {
        const match = (lines[i] ?? "").match(pattern);
        if (!match) break;
        items.push(match[1] ?? "");
        i++;
      }
      blocks.push({ kind: "list", ordered, items });
      continue;
    }

    // Paragraph (stop before next block construct)
    const paraLines: string[] = [line];
    i++;
    while (i < lines.length) {
      const next = lines[i] ?? "";
      const nextTrim = next.trim();
      if (
        !nextTrim ||
        /^(`{3,}|~{3,})/.test(nextTrim) ||
        /^\s*#{1,4}\s+/.test(next) ||
        /^\s*>\s?/.test(next) ||
        /^\s*[-*+]\s+/.test(next) ||
        /^\s*\d+[.)]\s+/.test(next) ||
        (nextTrim.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1] ?? ""))
      ) {
        break;
      }
      paraLines.push(next);
      i++;
    }
    blocks.push({ kind: "paragraph", lines: paraLines });
  }
  return blocks;
}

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
    <div className="my-2 overflow-hidden rounded-lg border border-line bg-panel">
      <div className="flex items-center justify-between border-b border-line px-3 py-1.5 text-xs text-muted">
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
        <code>{text}</code>
      </pre>
    </div>
  );
}

/**
 * Pure-React Markdown renderer (zero `dangerouslySetInnerHTML`, blocks `javascript:`/`data:` URLs,
 * and allows inline `<img>`/`<video>` only for same-origin `/api/v1/` local media).
 */
export function Markdown({ text }: { text: string }) {
  const blocks = parseBlocks(text);
  return (
    <div className="flex flex-col gap-2.5 text-[0.9375rem] leading-relaxed wrap-anywhere">
      {blocks.map((block, index) => {
        switch (block.kind) {
          case "code":
            return <CodeBlock key={index} lang={block.lang} text={block.text} />;
          case "heading": {
            const cls =
              block.level === 1
                ? "mt-1 text-lg font-semibold"
                : block.level === 2
                  ? "mt-1 text-base font-semibold"
                  : "mt-0.5 text-sm font-semibold";
            return (
              <p key={index} className={cls}>
                {renderInline(block.text)}
              </p>
            );
          }
          case "hr":
            return <hr key={index} className="my-1 border-line" />;
          case "quote":
            return (
              <blockquote
                key={index}
                className="border-l-2 border-line pl-3 text-muted"
              >
                {block.lines.map((line, lineIdx) => (
                  <p key={lineIdx}>{renderInline(line)}</p>
                ))}
              </blockquote>
            );
          case "list": {
            const Tag = block.ordered ? "ol" : "ul";
            return (
              <Tag
                key={index}
                className={`flex flex-col gap-1 pl-5 ${block.ordered ? "list-decimal" : "list-disc"}`}
              >
                {block.items.map((item, itemIdx) => (
                  <li key={itemIdx}>{renderInline(item)}</li>
                ))}
              </Tag>
            );
          }
          case "table":
            return (
              <div key={index} className="my-1 overflow-x-auto rounded-lg border border-line">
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
            );
          case "paragraph":
            return (
              <p key={index} className="whitespace-pre-wrap">
                {renderInline(block.lines.join("\n"))}
              </p>
            );
        }
      })}
    </div>
  );
}
