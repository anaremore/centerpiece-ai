/**
 * Issue #56 (`ADR-034`): streaming text deltas in, speakable sentences out.
 *
 * Built on {@link SentenceChunker} (sentence boundaries at `.`, `!`, `?` and blank lines;
 * abbreviations such as `Dr.`, `Mr.`, `Mrs.`, `Ms.`, `St.`, `vs.`, `e.g.`, `i.e.`, decimals
 * such as `3.5`, list numbers, fenced code and pipe tables never end or start a spoken chunk).
 * On top of that it:
 * - drops the daemon's `[Action run: …]` breadcrumb lines (Issue #50) as they stream, so a tool
 *   call is never read aloud, and any breadcrumb text inside a sentence;
 * - strips markdown (emphasis, inline code, headings, quotes, list markers, links, images, HTML
 *   tags and bare URLs) so only words are spoken;
 * - holds a chunk shorter than `minChars` and speaks it with the next one, so "Sure." does not
 *   become its own choppy clip;
 * - `flush()` (on `done`) speaks what is left; `reset()` (on cancel) forgets everything.
 *
 * Pure and synchronous: no audio, network or DOM. Imported only by the lazy Quick Chat chunk.
 */
import { DEFAULT_SENTENCE_MAX_CHARS, SentenceChunker } from "../speech.ts";

/** Chunks shorter than this (characters, after cleaning) wait for the next one. */
export const DEFAULT_MIN_SPOKEN_CHARS = 20;
/** How every breadcrumb line starts (`core_router::ACTION_BREADCRUMB_PREFIX`). */
const BREADCRUMB_PREFIX = "[Action run: ";

export interface SentenceStreamOptions {
  minChars?: number;
  maxChars?: number;
}

/**
 * `raw` as it should be spoken: no breadcrumbs, no markdown, no URLs, single-spaced. Empty when
 * nothing speakable (no letter or digit) is left.
 */
export function speakableText(raw: string): string {
  const text = raw
    // A breadcrumb, or the start of one cut off by a chunk boundary.
    .replace(/\[Action run: [^\]\n]*\]?/gu, " ")
    .replace(/!\[([^\]\n]*)\]\([^)\n]*\)/gu, "$1")
    .replace(/\[([^\]\n]+)\]\([^)\n]*\)/gu, "$1")
    .replace(/<\/?[a-z][^<>\n]*>/giu, " ")
    .replace(/\bhttps?:\/\/\S+/giu, " ")
    .replace(/^[ \t]*#{1,6}[ \t]+/gmu, "")
    .replace(/^[ \t]*>[ \t]?/gmu, "")
    .replace(/^[ \t]*(?:[-*+•]|\d{1,3}[.)])[ \t]+/gmu, "")
    .replace(/(^|[^\p{L}\p{N}])(\*\*|__|~~)(?=\S)([^\n]*?\S)\2(?![\p{L}\p{N}])/gu, "$1$3")
    .replace(/(^|[^\p{L}\p{N}*_])[*_](?=\S)([^*_\n]*?\S)[*_](?![\p{L}\p{N}])/gu, "$1$2")
    .replace(/`+/gu, "")
    .replace(/(^|\s)(?:\*{2,}|_{2,}|~{2,})(?=\s|$)/gu, "$1")
    .replace(/\s+/gu, " ")
    .trim();
  return /[\p{L}\p{N}]/u.test(text) ? text : "";
}

export class SentenceStream {
  private readonly chunker: SentenceChunker;
  private readonly minChars: number;
  /** Cleaned text shorter than `minChars`, waiting for more. */
  private pending = "";
  /** A line that may still turn out to be a breadcrumb (it starts like one). */
  private held = "";
  /** Inside a breadcrumb line: dropped up to its closing `]` or the end of the line. */
  private dropping = false;
  private lineStart = true;

  constructor(options: SentenceStreamOptions = {}) {
    this.chunker = new SentenceChunker(options.maxChars ?? DEFAULT_SENTENCE_MAX_CHARS);
    this.minChars = Math.max(0, options.minChars ?? DEFAULT_MIN_SPOKEN_CHARS);
  }

  /** Appends a streamed delta; returns every sentence it completed, in order. */
  push(delta: string): string[] {
    return this.emit(this.chunker.push(this.withoutBreadcrumbs(delta)));
  }

  /** The end of the stream: returns what is left and resets. */
  flush(): string[] {
    const held = this.held;
    this.held = "";
    this.dropping = false;
    const out = held ? this.emit(this.chunker.push(held)) : [];
    const rest = this.chunker.finish();
    if (rest) out.push(...this.emit([rest]));
    if (this.pending) out.push(this.pending);
    this.reset();
    return out;
  }

  /** Forgets everything not yet returned (cancel, a new turn). */
  reset(): void {
    this.chunker.finish();
    this.pending = "";
    this.held = "";
    this.dropping = false;
    this.lineStart = true;
  }

  /** Cleans chunks and holds short ones for the next. */
  private emit(chunks: readonly string[]): string[] {
    const out: string[] = [];
    for (const chunk of chunks) {
      const text = speakableText(chunk);
      if (!text) continue;
      this.pending = this.pending ? `${this.pending} ${text}` : text;
      if (this.pending.length >= this.minChars) {
        out.push(this.pending);
        this.pending = "";
      }
    }
    return out;
  }

  /** `delta` without any breadcrumb line, across delta boundaries. */
  private withoutBreadcrumbs(delta: string): string {
    let out = "";
    for (const ch of delta) {
      if (this.dropping) {
        if (ch === "]" || ch === "\n") {
          this.dropping = false;
          if (ch === "\n") {
            out += ch;
            this.lineStart = true;
          }
        }
        continue;
      }
      if (this.held || (this.lineStart && ch === "[")) {
        this.held += ch;
        if (BREADCRUMB_PREFIX.startsWith(this.held)) {
          if (this.held === BREADCRUMB_PREFIX) {
            this.held = "";
            this.dropping = true;
            this.lineStart = false;
          }
          continue;
        }
        out += this.held;
        this.lineStart = ch === "\n";
        this.held = "";
        continue;
      }
      out += ch;
      this.lineStart = ch === "\n" || (this.lineStart && (ch === " " || ch === "\t"));
    }
    return out;
  }
}
