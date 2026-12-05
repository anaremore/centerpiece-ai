/**
 * Streaming sentence chunker for spoken replies (Issue #11b).
 *
 * Mirrors `core_audio::SentenceChunker`: model output is fed token by token and complete,
 * naturally spoken chunks come back as soon as a sentence boundary (`. `, `! `, `? ` or a blank
 * line) has arrived. Abbreviations (`Dr.`, `e.g.`), version numbers (`v0.3`) and list numbers
 * (`1.`) do not end a sentence, and no chunk exceeds `maxChars`. Unlike the Rust chunker, fenced
 * code blocks and GFM pipe tables are dropped here: nobody wants code or `| a | b |` read aloud, and
 * the daemon strips the remaining markdown from each chunk.
 */

export const DEFAULT_SENTENCE_MAX_CHARS = 240;
/** Fenced code buffered at most before it is discarded in pieces. */
const MAX_FENCE_CHARS = 8 * 1024;

const ABBREVIATIONS = new Set([
  "mr", "mrs", "ms", "dr", "prof", "sr", "jr", "st", "vs", "etc", "e.g", "i.e", "eg", "ie",
  "approx", "inc", "ltd", "co", "corp", "no", "fig", "vol", "ca", "cf", "al", "a.m", "p.m",
  "u.s", "u.k", "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept", "oct", "nov",
  "dec", "mt", "ft", "est", "dept", "min", "max",
]);
const TERMINATORS = ".!?…";
const CLOSERS = ".!?…\"')]”’»";

/** A GFM table delimiter row: `|---|:--:|`, `--- | ---`. */
const TABLE_SEPARATOR = /^[ \t]*\|?[ \t]*:?-+:?[ \t]*(\|[ \t]*:?-+:?[ \t]*)+\|?[ \t]*$/u;
/** What an unfinished line looks like while it may still become a delimiter row. */
const TABLE_SEPARATOR_PREFIX = /^[ \t]*[-:|][-:| \t]*$/u;

/** Whether `line` (without its newline) is a GFM pipe-table row or delimiter row. */
export function isTableLine(line: string): boolean {
  return /^[ \t]*\|/u.test(line) || TABLE_SEPARATOR.test(line);
}

/** Whether an unfinished `line` may still become a table line, so it must not be spoken yet. */
function mayBeTableLine(line: string): boolean {
  return /^[ \t]*\|/u.test(line) || TABLE_SEPARATOR_PREFIX.test(line);
}

type Cut =
  | { at: number; drop: false }
  | { at: number; drop: true; inFenceAfter: boolean; inTableAfter?: boolean };

function isSpace(ch: string | undefined): boolean {
  return ch !== undefined && /\s/u.test(ch);
}

/** Whether the `.` at `dot` ends an abbreviation, an initial or a list number. */
function isNonTerminalPeriod(buf: string, dot: number): boolean {
  const before = buf.slice(0, dot);
  const match = /\S*$/u.exec(before);
  const wordStart = match ? match.index : before.length;
  const word = before
    .slice(wordStart)
    .replace(/^[("'[“‘]+/u, "")
    .toLowerCase();
  if (!word) return false;
  if (ABBREVIATIONS.has(word)) return true;
  if (/^\p{L}$/u.test(word)) return true;
  if (/^\d{1,3}$/.test(word)) {
    const lineStart = before.lastIndexOf("\n", wordStart - 1) + 1;
    return before.slice(lineStart, wordStart).trim() === "";
  }
  return false;
}

export class SentenceChunker {
  private buf = "";
  private inFence = false;
  /** Inside a table: rows without outer pipes (`a | b`) are table rows too, until a line has no `|`. */
  private inTable = false;
  private atLineStart = true;
  private readonly maxChars: number;

  constructor(maxChars = DEFAULT_SENTENCE_MAX_CHARS) {
    this.maxChars = Math.max(16, maxChars);
  }

  /** Appends `token` and returns every chunk it completed, in order. */
  push(token: string): string[] {
    this.buf += token;
    const out: string[] = [];
    for (let cut = this.findCut(); cut; cut = this.findCut()) {
      const head = this.buf.slice(0, cut.at);
      this.buf = this.buf.slice(cut.at);
      if (cut.drop) {
        this.inFence = cut.inFenceAfter;
        this.inTable = cut.inTableAfter ?? false;
        this.atLineStart = true;
        continue;
      }
      this.inTable = false;
      this.atLineStart = head.endsWith("\n");
      const text = head.trim();
      if (text) out.push(text);
    }
    return out;
  }

  /** Returns what is left (unless it is unfinished code) and resets the chunker. */
  finish(): string | null {
    const lines = this.buf.split("\n");
    if (this.inTable) while (lines.length > 0 && lines[0]?.includes("|")) lines.shift();
    const rest = lines
      .filter((line) => !isTableLine(line))
      .join("\n")
      .trim();
    const wasFence = this.inFence || /^[ \t]*(```|~~~)/u.test(this.buf);
    this.buf = "";
    this.inFence = false;
    this.inTable = false;
    this.atLineStart = true;
    return rest && !wasFence ? rest : null;
  }

  private findCut(): Cut | null {
    const buf = this.buf;
    let inFence = this.inFence;
    let inTable = this.inTable;
    let atLineStart = this.atLineStart;
    let count = 0;
    let lastSpace = -1;
    let i = 0;
    while (i < buf.length) {
      if (atLineStart) {
        const rest = buf.slice(i);
        const trimmed = rest.replace(/^[ \t]+/u, "");
        if (trimmed.startsWith("```") || trimmed.startsWith("~~~")) {
          const nl = rest.indexOf("\n");
          if (nl < 0) return null;
          const lineEnd = i + nl + 1;
          if (inFence) return { at: lineEnd, drop: true, inFenceAfter: false };
          if (i > 0 && buf.slice(0, i).trim()) return { at: i, drop: false };
          inFence = true;
          i = lineEnd;
          atLineStart = true;
          continue;
        }
        if (!inFence) {
          const nl = rest.indexOf("\n");
          const line = nl < 0 ? rest : rest.slice(0, nl);
          if (inTable) {
            // Whether a line has a `|` decides if the table goes on, so wait for the whole line,
            // unless it is already a sentence with no `|`: prose right after the table.
            const prose = !line.includes("|") && /[.!?…]["')\]”’»]*\s/u.test(line);
            if (nl < 0 && !prose) {
              return rest.length > MAX_FENCE_CHARS
                ? { at: buf.length, drop: true, inFenceAfter: false }
                : null;
            }
            if (!prose && line.includes("|")) {
              return { at: i + nl + 1, drop: true, inFenceAfter: false, inTableAfter: true };
            }
            inTable = false;
          }
          if (nl < 0 && mayBeTableLine(line)) {
            // Wait for the rest of the row; an endless one is dropped like oversized code.
            return rest.length > MAX_FENCE_CHARS
              ? { at: buf.length, drop: true, inFenceAfter: false }
              : null;
          }
          if (nl >= 0 && isTableLine(line)) {
            // A delimiter row also takes the header row above it, which needs no leading `|`.
            const prevStart = buf.lastIndexOf("\n", i - 2) + 1;
            const header =
              i > 0 && TABLE_SEPARATOR.test(line) && buf.slice(prevStart, i).includes("|");
            const start = header ? prevStart : i;
            if (start > 0 && buf.slice(0, start).trim()) return { at: start, drop: false };
            return { at: i + nl + 1, drop: true, inFenceAfter: false, inTableAfter: true };
          }
        }
      }
      const ch = String.fromCodePoint(buf.codePointAt(i) ?? 0);
      atLineStart = ch === "\n";
      i += ch.length;

      if (inFence) {
        if (ch === "\n" && i > MAX_FENCE_CHARS) return { at: i, drop: true, inFenceAfter: true };
        continue;
      }

      count += 1;
      if (isSpace(ch)) lastSpace = i - ch.length;

      if (ch === "\n" && buf[i] === "\n") return { at: i + 1, drop: false };

      if (TERMINATORS.includes(ch)) {
        let end = i;
        while (end < buf.length && CLOSERS.includes(buf.charAt(end))) end += 1;
        if (isSpace(buf[end]) && !(ch === "." && isNonTerminalPeriod(buf, i - 1))) {
          return { at: end, drop: false };
        }
      }

      if (count >= this.maxChars) return { at: lastSpace > 0 ? lastSpace : i, drop: false };
    }
    if (inFence && buf.length > MAX_FENCE_CHARS * 2) {
      return { at: buf.length, drop: true, inFenceAfter: true };
    }
    return null;
  }
}
