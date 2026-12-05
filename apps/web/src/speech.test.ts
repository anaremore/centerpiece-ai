import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { DEFAULT_SENTENCE_MAX_CHARS, isTableLine, SentenceChunker } from "./speech.ts";

function chunkAll(text: string, max?: number): string[] {
  const chunker = new SentenceChunker(max);
  const out = chunker.push(text);
  const rest = chunker.finish();
  return rest ? [...out, rest] : out;
}

function chunkStreamed(text: string, max?: number): string[] {
  const chunker = new SentenceChunker(max);
  const out: string[] = [];
  for (const ch of text) out.push(...chunker.push(ch));
  const rest = chunker.finish();
  return rest ? [...out, rest] : out;
}

describe("SentenceChunker (spoken replies)", () => {
  it("splits on sentence ends and blank lines, waiting for the following space", () => {
    assert.deepEqual(chunkAll("Hello there. How are you? Great!\n\nNew paragraph"), [
      "Hello there.",
      "How are you?",
      "Great!",
      "New paragraph",
    ]);
    const chunker = new SentenceChunker();
    assert.deepEqual(chunker.push("It is 3."), []);
    assert.deepEqual(chunker.push("5 today"), []);
    assert.deepEqual(chunker.push(". Then"), ["It is 3.5 today."]);
    assert.equal(chunker.finish(), "Then");
  });

  it("respects abbreviations, versions, initials and list numbers", () => {
    assert.deepEqual(chunkAll("Dr. Smith met Mr. Jones, e.g. at noon. Ship v0.3 now. Done"), [
      "Dr. Smith met Mr. Jones, e.g. at noon.",
      "Ship v0.3 now.",
      "Done",
    ]);
    assert.deepEqual(chunkAll("Steps:\n1. Buy milk\n2. Pay. Then rest"), [
      "Steps:\n1. Buy milk\n2. Pay.",
      "Then rest",
    ]);
    assert.deepEqual(chunkAll('Really?! "Yes." Fine'), ["Really?!", '"Yes."', "Fine"]);
  });

  it("drops fenced code, streamed or whole", () => {
    const text =
      "Run this. Then:\n```rust\nfn main() { println!(\"Hi. There.\"); }\n\nlet x = 1. ;\n```\nAll done. Bye";
    const expected = ["Run this.", "Then:", "All done.", "Bye"];
    assert.deepEqual(chunkAll(text), expected);
    assert.deepEqual(chunkStreamed(text), expected);
    assert.deepEqual(chunkStreamed("Look:\n```\nunfinished. code. here.\n"), ["Look:"]);
  });

  it("bounds chunk length and handles astral characters", () => {
    const chunks = chunkAll("word ".repeat(200));
    assert.ok(chunks.length > 1);
    for (const chunk of chunks) {
      assert.ok([...chunk].length <= DEFAULT_SENTENCE_MAX_CHARS, chunk);
      assert.ok(chunk.endsWith("word"), chunk);
    }
    const emoji = chunkStreamed("👋".repeat(300));
    assert.equal(emoji.join(""), "👋".repeat(300), "no surrogate pair is split");
    const text = "Héllo wörld 👋. Ünïcode is fine! Dr. Who? Yes.\n\nMore e.g. this. End";
    assert.deepEqual(chunkStreamed(text), chunkAll(text));
  });

  it("bounds a huge code block", () => {
    const chunker = new SentenceChunker();
    const out = chunker.push("```\n");
    for (let i = 0; i < 2000; i += 1) out.push(...chunker.push("let value = compute(); // more.\n"));
    assert.deepEqual(out, []);
    assert.equal(chunker.finish(), null);
  });

  it("drops GFM pipe tables, streamed or whole (Issue #17b)", () => {
    const text = [
      "Here is your spending. Look:",
      "| Date | Merchant | Amount |",
      "|---|:---|---:|",
      "| Dec 1 | Cafe. Co | -4.50 |",
      "| Dec 2 | Shop | -12.00 |",
      "That is all. Bye",
    ].join("\n");
    const expected = ["Here is your spending.", "Look:", "That is all.", "Bye"];
    assert.deepEqual(chunkAll(text), expected);
    assert.deepEqual(chunkStreamed(text), expected);
  });

  it("drops a table whose rows have no outer pipes", () => {
    const text = ["Totals:", "", "Name | Amount", "--- | ---", "Rent | 1200", "Food | 300", "", "Done."].join(
      "\n",
    );
    assert.deepEqual(chunkAll(text), ["Totals:", "Done."]);
    assert.deepEqual(chunkStreamed(text), ["Totals:", "Done."]);
  });

  it("drops a table split across stream chunk boundaries and at the very end", () => {
    const chunker = new SentenceChunker();
    const out = [
      ...chunker.push("Balances below.\n| Acc"),
      ...chunker.push("ount | Balance |\n|--"),
      ...chunker.push("-|---|\n| Checking | 1,204.10 |\nSavings | 50"),
    ];
    assert.deepEqual(out, ["Balances below."]);
    assert.equal(chunker.finish(), null, "an unfinished trailing row is never spoken");
  });

  it("keeps bullets, rules and prose that only look a little like tables", () => {
    const text = ["- Buy milk", "- Pay rent", "", "---", "", "Cats | dogs are fine. Ok."].join("\n");
    const expected = ["- Buy milk\n- Pay rent", "---", "Cats | dogs are fine.", "Ok."];
    assert.deepEqual(chunkAll(text), expected);
    assert.deepEqual(chunkStreamed(text), expected);
    assert.equal(isTableLine("| a | b |"), true);
    assert.equal(isTableLine(":--- | ---:"), true);
    assert.equal(isTableLine("---"), false);
    assert.equal(isTableLine("cats | dogs"), false);
  });
});
