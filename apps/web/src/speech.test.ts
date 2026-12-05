import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { DEFAULT_SENTENCE_MAX_CHARS, SentenceChunker } from "./speech.ts";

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
});
