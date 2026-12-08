/**
 * Issue #94: a small, pure syntax highlighter for chat code blocks. It splits code into tokens and
 * renders each as a `<span>` holding a React text node, so code is never parsed as HTML (zero
 * `dangerouslySetInnerHTML`). It is a heuristic, not a parser: comments, strings, keywords,
 * numbers and type names, tinted with the Mineral inks, for any common language.
 */
import { createElement, type ReactNode } from "react";

export type TokenKind = "plain" | "comment" | "string" | "keyword" | "number" | "type";

export interface CodeToken {
  kind: TokenKind;
  text: string;
}

/** Past this many characters a block is shown plain: the eye can't use colour that long anyway. */
export const HIGHLIGHT_MAX_CHARS = 20_000;

/** Mineral Ink: muted comments, accent strings, indigo keywords, ochre numbers and types. */
export const TOKEN_CLASS: Record<Exclude<TokenKind, "plain">, string> = {
  comment: "text-muted",
  string: "text-accent",
  keyword: "text-ink-indigo",
  number: "text-ink-ochre",
  type: "text-ink-ochre",
};

const KEYWORDS = new Set(
  (
    "abstract as async await break case catch class const continue crate def default defer del " +
    "delete do elif else enum except export extends false final finally fn for from func function " +
    "go if impl implements import in instanceof interface is let lambda loop match mod module move " +
    "mut new nil none not null of or and package pass private protected pub public raise readonly " +
    "ref return self Self static struct super switch then this throw throws trait true try type " +
    "typeof undefined unsafe use val var void where while with yield None True False echo fi done " +
    "esac local"
  ).split(" "),
);

const PRIMITIVES = new Set(
  (
    "i8 i16 i32 i64 i128 isize u8 u16 u32 u64 u128 usize f32 f64 bool char str string number " +
    "boolean bigint symbol any unknown never int float double long short byte object"
  ).split(" "),
);

type CommentStyle = "c" | "hash" | "dash";

const HASH_LANGS = new Set(
  "py python sh bash shell zsh fish console shellsession ps1 powershell yaml yml toml rb ruby r perl pl dockerfile makefile make nix elixir ex exs conf ini".split(
    " ",
  ),
);
const DASH_LANGS = new Set("sql psql mysql sqlite lua hs haskell elm ada".split(" "));

function commentStyle(lang: string): CommentStyle {
  const key = lang.trim().toLowerCase();
  if (HASH_LANGS.has(key)) return "hash";
  if (DASH_LANGS.has(key)) return "dash";
  return "c";
}

/** `"…"` and `'…'` end at the line (or EOL if unclosed); a `` `…` `` template may span lines. */
const STRING = /"(?:[^"\\\n]|\\.)*(?:"|\n|$)|'(?:[^'\\\n]|\\.)*(?:'|\n|$)|`(?:[^`\\]|\\[\s\S])*(?:`|$)/.source;
const NUMBER =
  /\b(?:0[xX][0-9a-fA-F_]+(?:[g-zG-Z][a-zA-Z0-9]*)?|0[bB][01_]+(?:[2-9a-zA-Z][a-zA-Z0-9]*)?|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?(?:[a-zA-Z][a-zA-Z0-9]*)?)\b/
    .source;
const WORD = /[A-Za-z_$][\w$]*/.source;

const COMMENT: Record<CommentStyle, string> = {
  c: /\/\/[^\n]*|\/\*[\s\S]*?(?:\*\/|$)/.source,
  // `#` starts a comment only at a line start or after whitespace (`$#` and `a#b` are code).
  hash: /(?<![^\s])#[^\n]*/.source,
  dash: /--[^\n]*|\/\*[\s\S]*?(?:\*\/|$)/.source,
};

const PATTERNS: Record<CommentStyle, RegExp> = {
  c: new RegExp(`(${COMMENT.c})|(${STRING})|(${NUMBER})|(${WORD})`, "g"),
  hash: new RegExp(`(${COMMENT.hash})|(${STRING})|(${NUMBER})|(${WORD})`, "g"),
  dash: new RegExp(`(${COMMENT.dash})|(${STRING})|(${NUMBER})|(${WORD})`, "g"),
};

function wordKind(word: string): TokenKind {
  if (KEYWORDS.has(word)) return "keyword";
  if (PRIMITIVES.has(word) || /^[A-Z][A-Z0-9_]*[a-z][A-Za-z0-9_]*$/u.test(word)) return "type";
  return "plain";
}

/**
 * Splits `code` into tokens. Lossless: the tokens' texts joined are always exactly `code`, so
 * highlighting can never drop, add or reorder a character.
 */
export function tokenizeCode(code: string, lang = ""): CodeToken[] {
  if (!code) return [];
  if (code.length > HIGHLIGHT_MAX_CHARS) return [{ kind: "plain", text: code }];
  const tokens: CodeToken[] = [];
  const push = (kind: TokenKind, text: string) => {
    if (!text) return;
    const last = tokens[tokens.length - 1];
    if (last && last.kind === kind) last.text += text;
    else tokens.push({ kind, text });
  };
  const pattern = PATTERNS[commentStyle(lang)];
  pattern.lastIndex = 0;
  let at = 0;
  for (const match of code.matchAll(pattern)) {
    const index = match.index ?? 0;
    const text = match[0];
    if (!text) continue;
    push("plain", code.slice(at, index));
    const kind: TokenKind = match[1]
      ? "comment"
      : match[2]
        ? "string"
        : match[3]
          ? "number"
          : wordKind(text);
    push(kind, text);
    at = index + text.length;
  }
  push("plain", code.slice(at));
  return tokens;
}

/** The tokens as React nodes: plain text as-is, the rest in tinted `<span>` text nodes. */
export function renderCodeTokens(tokens: readonly CodeToken[]): ReactNode[] {
  return tokens.map((token, index) =>
    token.kind === "plain"
      ? token.text
      : createElement("span", { key: index, className: TOKEN_CLASS[token.kind] }, token.text),
  );
}
