import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { createElement, Fragment } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { HIGHLIGHT_MAX_CHARS, renderCodeTokens, tokenizeCode, type CodeToken } from "./codeTokens.ts";

const kinds = (tokens: CodeToken[]) =>
  tokens.filter((token) => token.kind !== "plain").map((token) => [token.kind, token.text]);
const html = (code: string, lang = "") =>
  renderToStaticMarkup(createElement(Fragment, null, renderCodeTokens(tokenizeCode(code, lang))));

describe("tokenizeCode (Issue #94)", () => {
  const samples: [string, string][] = [
    ["ts", "const a: Thing = `x ${1}`; // done\n/* block\n*/ let b = 0x1F;"],
    ["rust", "fn main() -> Result<(), Error> { let s: &str = \"hi\\\"\"; 'a' }"],
    ["python", "def f(x):  # note\n    return x // 2 + 1.5e3"],
    ["bash", "echo $# ${#arr[@]} 'q' # comment"],
    ["sql", "SELECT 1 -- trailing\nFROM t"],
    ["", "unclosed \"string\nnext line ' and ` tick"],
    ["", "<script>alert(1)</script> &amp; <img src=x onerror=alert(1)>"],
    ["", ""],
  ];

  it("is lossless: the tokens join back to exactly the code", () => {
    for (const [lang, code] of samples) {
      assert.equal(tokenizeCode(code, lang).map((t) => t.text).join(""), code, `${lang}: ${code}`);
    }
  });

  it("is lossless on random input too", () => {
    const alphabet = "ab_Z09 \n\t\"'`/\\*#-<>&{}()$.;:xXeE+";
    let seed = 7;
    const next = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31);
    for (let round = 0; round < 300; round++) {
      let code = "";
      const length = next() % 80;
      for (let i = 0; i < length; i++) code += alphabet[next() % alphabet.length];
      for (const lang of ["ts", "python", "sql", ""]) {
        assert.equal(tokenizeCode(code, lang).map((t) => t.text).join(""), code, JSON.stringify(code));
      }
    }
  });

  it("finds comments, strings, keywords, numbers and types", () => {
    assert.deepEqual(kinds(tokenizeCode('const n: Thing = "x"; // hi', "ts")), [
      ["keyword", "const"],
      ["type", "Thing"],
      ["string", '"x"'],
      ["comment", "// hi"],
    ]);
    assert.deepEqual(kinds(tokenizeCode("return 42", "ts")), [
      ["keyword", "return"],
      ["number", "42"],
    ]);
  });

  it("knows each language's comments", () => {
    assert.deepEqual(kinds(tokenizeCode("x // 2 # c", "python")), [
      ["number", "2"],
      ["comment", "# c"],
    ]);
    assert.deepEqual(kinds(tokenizeCode("echo $#", "bash")), [["keyword", "echo"]], "$# is no comment");
    assert.deepEqual(kinds(tokenizeCode("a -- b", "sql")), [["comment", "-- b"]]);
    assert.deepEqual(kinds(tokenizeCode("a -- b", "ts")), []);
  });

  it("never tints identifiers that merely contain a keyword or a number", () => {
    assert.deepEqual(kinds(tokenizeCode("letter iffy x1 ALL_CAPS", "ts")), []);
  });

  it("shows a huge block plain", () => {
    const code = "let x = 1;\n".repeat(HIGHLIGHT_MAX_CHARS / 10);
    assert.deepEqual(tokenizeCode(code, "ts"), [{ kind: "plain", text: code }]);
  });

  it("stays linear on pathological 20k-char inputs (zero quadratic backtracking)", () => {
    const cases = [
      "0".repeat(19_998) + "a_",
      "0x" + "0".repeat(19_996) + "g_",
      "A" + "a".repeat(19_998) + "$",
      '"' + '\\"'.repeat(9_999),
      "`" + "\\`".repeat(9_999),
    ];
    const start = performance.now();
    for (const input of cases) {
      const tokens = tokenizeCode(input, "ts");
      assert.equal(tokens.map((t) => t.text).join(""), input);
    }
    const elapsed = performance.now() - start;
    assert.ok(elapsed < 100, `expected <100ms for all 5 pathological 20k cases, got ${elapsed.toFixed(1)}ms`);
  });
});

describe("renderCodeTokens: zero HTML injection", () => {
  it("renders markup in code as escaped text, never as elements", () => {
    const out = html('<script>alert(1)</script> "<img src=x onerror=alert(1)>" // <b>x</b>', "ts");
    assert.ok(!out.includes("<script"), out);
    assert.ok(!out.includes("<img"), out);
    assert.ok(!out.includes("<b>"), out);
    assert.ok(out.includes("&lt;script&gt;"), out);
    assert.ok(out.includes("&lt;img src=x onerror=alert(1)&gt;"), out);
  });

  it("only ever emits span elements with a fixed class", () => {
    const out = html('fn x() { let s = "a"; 1 } // c', "rust");
    const tags = [...out.matchAll(/<(\w+)([^>]*)>/g)];
    assert.ok(tags.length > 0);
    for (const [, tag, attrs] of tags) {
      assert.equal(tag, "span");
      assert.match(attrs!, /^ class="text-(muted|accent|ink-indigo|ink-ochre)"$/);
    }
  });

  it("keeps the code's text exactly", () => {
    const code = "a < b && c > d // 'q'";
    const out = html(code, "ts").replace(/<[^>]+>/g, "");
    const text = out.replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&amp;", "&").replaceAll("&#x27;", "'");
    assert.equal(text, code);
  });

  it("the Markdown renderer never uses dangerouslySetInnerHTML", () => {
    for (const file of ["./Markdown.tsx", "./codeTokens.ts"]) {
      const source = readFileSync(new URL(file, import.meta.url), "utf8");
      assert.ok(!/dangerouslySetInnerHTML\s*[=:]/u.test(source), file);
    }
  });
});
