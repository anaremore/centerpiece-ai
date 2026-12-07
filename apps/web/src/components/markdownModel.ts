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

const PLAIN_INLINE_RE =
  /`([^`\n]+)`|!\[([^\]]*)\]\([^)\s]+\)|\[([^\]]+)\]\([^)\s]+\)|\*\*([^*\n]+)\*\*|__([^_\n]+)__|~~([^~\n]+)~~|\*([^*\n]+)\*|_([^_\n]+)_/g;

/**
 * Inline Markdown as the text the renderer shows (Issue #71, for a table's Copy TSV): code spans,
 * emphasis and strike-through lose their markers, a link becomes its label and an image its alt.
 */
export function inlinePlainText(text: string): string {
  return text.replace(
    PLAIN_INLINE_RE,
    (_token, code?: string, alt?: string, label?: string, ...spans: unknown[]) => {
      if (code !== undefined) return code;
      if (alt !== undefined) return alt;
      if (label !== undefined) return inlinePlainText(label);
      const inner = spans.slice(0, 5).find((span): span is string => typeof span === "string");
      return inner === undefined ? "" : inlinePlainText(inner);
    },
  );
}

type BlockBody =
  | { kind: "code"; lang: string; text: string }
  | { kind: "heading"; level: number; text: string }
  | { kind: "hr" }
  | { kind: "quote"; lines: string[] }
  | { kind: "list"; ordered: boolean; items: string[] }
  | { kind: "table"; headers: string[]; rows: string[][] }
  | { kind: "paragraph"; lines: string[] };

/**
 * One top-level block. `raw` is the exact source lines it was parsed from: a block is a pure
 * function of its `raw`, so a renderer may skip any block whose `raw` did not change.
 */
export type Block = BlockBody & { raw: string };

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
  // First line of the block being parsed; `push` runs once `i` is past its last line.
  let from = 0;
  const push = (body: BlockBody) => {
    blocks.push({ ...body, raw: lines.slice(from, i).join("\n") });
  };

  while (i < lines.length) {
    const line = lines[i] ?? "";
    const trimmed = line.trim();
    if (!trimmed) {
      i++;
      continue;
    }
    from = i;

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
      push({ kind: "code", lang, text: codeLines.join("\n") });
      continue;
    }

    // Heading (# .. ####)
    const heading = line.match(/^\s*(#{1,4})\s+(.+?)\s*#*\s*$/);
    if (heading) {
      i++;
      push({
        kind: "heading",
        level: (heading[1] ?? "#").length,
        text: heading[2] ?? "",
      });
      continue;
    }

    // Horizontal rule
    if (/^\s*([-*_])(?:\s*\1){2,}\s*$/.test(line)) {
      i++;
      push({ kind: "hr" });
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
      push({ kind: "table", headers, rows });
      continue;
    }

    // Blockquote
    if (/^\s*>\s?/.test(line)) {
      const quoteLines: string[] = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i] ?? "")) {
        quoteLines.push((lines[i] ?? "").replace(/^\s*>\s?/, ""));
        i++;
      }
      push({ kind: "quote", lines: quoteLines });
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
      push({ kind: "list", ordered, items });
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
    push({ kind: "paragraph", lines: paraLines });
  }
  return blocks;
}


const FENCE_RE = /^(`{3,}|~{3,})/;

/** Whether `source` ends inside a fenced code block that has not been closed yet. */
function endsInOpenFence(lines: string[]): boolean {
  let marker: string | undefined;
  for (const line of lines) {
    const trimmed = line.trim();
    if (marker) {
      if (trimmed.startsWith(marker)) marker = undefined;
    } else {
      marker = trimmed.match(FENCE_RE)?.[1];
    }
  }
  return marker !== undefined;
}

/**
 * Makes a half-streamed answer render as it will once finished, instead of flashing raw markers.
 *
 * Inline spans never cross a line here, so only the last line can hold an opener whose closer
 * has not arrived yet. An unclosed inline `` ` `` or `**` on it is closed; an opener with nothing
 * after it yet is dropped (closing it would show `****`). An open code fence is left alone: the
 * parser already renders it as a code block. Text that is already balanced comes back unchanged.
 */
export function healStreamingTail(source: string): string {
  const text = source.replace(/\r\n?/g, "\n");
  const lines = text.split("\n");
  if (endsInOpenFence(lines)) return source;
  const last = lines[lines.length - 1] ?? "";
  if (FENCE_RE.test(last.trim())) return source;
  const head = text.slice(0, text.length - last.length);

  let codeAt = -1;
  let boldAt = -1;
  for (let i = 0; i < last.length; i++) {
    const ch = last[i];
    if (codeAt < 0 && ch === "\\") {
      i++;
    } else if (ch === "`") {
      codeAt = codeAt < 0 ? i : -1;
    } else if (codeAt < 0 && ch === "*" && last[i + 1] === "*") {
      boldAt = boldAt < 0 ? i : -1;
      i++;
    }
  }
  if (codeAt < 0 && boldAt < 0) return source;

  let line = last;
  let suffix = "";
  // Close the innermost span first: a code span opened inside bold closes before the bold.
  if (codeAt >= 0) {
    if (line.slice(codeAt + 1).trim()) suffix += "`";
    else line = line.slice(0, codeAt);
  }
  if (boldAt >= 0 && boldAt < line.length) {
    let body = line.slice(boldAt + 2);
    // `**word*` is a closer half-way through arriving.
    if (codeAt < 0 && body.endsWith("*")) {
      body = body.slice(0, -1);
      line = line.slice(0, -1);
    }
    if (body.trim()) suffix += "**";
    else line = line.slice(0, boldAt);
  }
  return head + line + suffix;
}
