import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  healStreamingTail,
  inlinePlainText,
  parseBlocks,
  safeHref,
  safeLocalMediaSrc,
} from "./markdownModel.ts";

describe("healStreamingTail", () => {
  it("closes an unclosed ** on the last line", () => {
    assert.equal(healStreamingTail("Here is **very import"), "Here is **very import**");
  });

  it("closes an unclosed inline code span", () => {
    assert.equal(healStreamingTail("Run `cargo te"), "Run `cargo te`");
  });

  it("closes a code span opened inside bold before the bold", () => {
    assert.equal(healStreamingTail("**see `foo"), "**see `foo`**");
  });

  it("drops an opener that has nothing after it yet instead of showing ****", () => {
    assert.equal(healStreamingTail("Hello **"), "Hello ");
    assert.equal(healStreamingTail("Hello `"), "Hello ");
  });

  it("finishes a closer that is half-way through arriving", () => {
    assert.equal(healStreamingTail("a **bold*"), "a **bold**");
  });

  it("only heals the last line", () => {
    assert.equal(
      healStreamingTail("**done** line\nnow **open"),
      "**done** line\nnow **open**",
    );
  });

  it("leaves an open code fence alone (the parser renders it as code)", () => {
    for (const fence of ["```", "~~~"]) {
      const src = `Intro\n${fence}ts\nconst a = \`x; // **b`;
      assert.equal(healStreamingTail(src), src);
      const blocks = parseBlocks(healStreamingTail(src));
      assert.equal(blocks.at(-1)?.kind, "code");
    }
  });

  it("heals prose after a closed fence", () => {
    assert.equal(healStreamingTail("```\ncode\n```\nthen **x"), "```\ncode\n```\nthen **x**");
  });

  it("ignores ** inside a code span and escaped markers", () => {
    assert.equal(healStreamingTail("use `a ** b` now"), "use `a ** b` now");
    assert.equal(healStreamingTail("literal \\** star"), "literal \\** star");
    assert.equal(healStreamingTail("literal \\` tick"), "literal \\` tick");
  });

  it("returns already-balanced markdown unchanged", () => {
    const balanced = [
      "",
      "plain text",
      "**bold** and `code` and *em*",
      "- **a**\n- `b`",
      "| a | b |\n| --- | --- |\n| **x** | `y` |",
      "```js\nlet a = '**';\n```",
    ];
    for (const src of balanced) assert.equal(healStreamingTail(src), src);
  });

  it("renders the healed tail as bold, not raw markers", () => {
    const [para] = parseBlocks(healStreamingTail("so **this"));
    assert.equal(para?.kind, "paragraph");
    assert.deepEqual(para?.kind === "paragraph" && para.lines, ["so **this**"]);
  });
});

describe("parseBlocks raw slices", () => {
  it("keeps finished blocks' raw text stable while the last block grows", () => {
    const before = parseBlocks("# Title\n\nFirst para.\n\nSecond gro");
    const after = parseBlocks("# Title\n\nFirst para.\n\nSecond growing more");
    assert.equal(before.length, 3);
    assert.deepEqual(
      before.slice(0, -1).map((b) => b.raw),
      after.slice(0, -1).map((b) => b.raw),
    );
    assert.notEqual(before.at(-1)?.raw, after.at(-1)?.raw);
    assert.deepEqual(
      after.map((b) => b.raw),
      ["# Title", "First para.", "Second growing more"],
    );
  });

  it("includes both fences in a code block's raw", () => {
    const [code] = parseBlocks("```ts\nlet a;\n```");
    assert.equal(code?.raw, "```ts\nlet a;\n```");
  });
});

describe("markdown XSS invariants", () => {
  it("safeHref blocks script and data URLs", () => {
    assert.equal(safeHref("javascript:alert(1)"), null);
    assert.equal(safeHref("  JavaScript:alert(1)"), null);
    assert.equal(safeHref("data:text/html,<script>alert(1)</script>"), null);
    assert.equal(safeHref("vbscript:x"), null);
    assert.equal(safeHref(""), null);
    assert.equal(safeHref("https://example.com/a"), "https://example.com/a");
    assert.equal(safeHref("mailto:a@example.com"), "mailto:a@example.com");
    assert.equal(safeHref("/api/v1/media/1"), "/api/v1/media/1");
  });

  it("safeLocalMediaSrc only auto-loads same-origin /api/v1/ media", () => {
    assert.equal(safeLocalMediaSrc("/api/v1/media/a.png"), "/api/v1/media/a.png");
    assert.equal(safeLocalMediaSrc("https://tracker.example/p.gif"), null);
    assert.equal(safeLocalMediaSrc("//tracker.example/p.gif"), null);
    assert.equal(safeLocalMediaSrc("/api/v1/../secret"), null);
    assert.equal(safeLocalMediaSrc("/other/a.png"), null);
  });

  it("healing never turns text into a link or media", () => {
    const healed = healStreamingTail("[x](javascript:alert(1)) **y");
    assert.equal(healed, "[x](javascript:alert(1)) **y**");
  });
});

describe("inlinePlainText (Issue #71, Copy TSV)", () => {
  it("drops inline markers and keeps the shown text", () => {
    assert.equal(inlinePlainText("**bold** and *em* and `code`"), "bold and em and code");
    assert.equal(inlinePlainText("~~old~~ __strong__ _it_"), "old strong it");
    assert.equal(inlinePlainText("[**Docs**](https://example.com)"), "Docs");
    assert.equal(inlinePlainText("![alt text](/api/v1/x.png)"), "alt text");
    assert.equal(inlinePlainText("`**not bold**`"), "**not bold**");
    assert.equal(inlinePlainText("plain | text"), "plain | text");
  });
});
