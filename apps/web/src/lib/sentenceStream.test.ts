/**
 * Issue #56 (`ADR-034`): streaming deltas in, speakable sentences out, for sentence-pipelined
 * spoken replies in Quick Chat.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { DEFAULT_MIN_SPOKEN_CHARS, SentenceStream, speakableText } from "./sentenceStream.ts";

/** Feeds `text` in deltas of `size` characters; returns what each step emitted, then the flush. */
function stream(text: string, size = 1, options = {}): { pushed: string[]; flushed: string[] } {
  const sentences = new SentenceStream(options);
  const pushed: string[] = [];
  for (let at = 0; at < text.length; at += size) pushed.push(...sentences.push(text.slice(at, at + size)));
  return { pushed, flushed: sentences.flush() };
}

const all = (text: string, size = 1, options = {}) => {
  const { pushed, flushed } = stream(text, size, options);
  return [...pushed, ...flushed];
};

describe("SentenceStream (Issue #56)", () => {
  it("emits each sentence as soon as its boundary arrives, whatever the delta size", () => {
    const text = "The office lights are off now. The living room is still on! Want me to dim it? Done.";
    for (const size of [1, 3, 7, 1000]) {
      const { pushed, flushed } = stream(text, size);
      assert.deepEqual(
        pushed,
        ["The office lights are off now.", "The living room is still on!"],
        `size ${size}`,
      );
      // "Want me to dim it?" (18) is held for the next one, and both go out on `done`.
      assert.deepEqual(flushed, ["Want me to dim it? Done."], `size ${size}`);
    }
  });

  it("returns a sentence before the rest of the reply streams", () => {
    const sentences = new SentenceStream();
    assert.deepEqual(sentences.push("Turning off the office lights"), []);
    assert.deepEqual(sentences.push(" for you. And"), ["Turning off the office lights for you."]);
    assert.deepEqual(sentences.flush(), ["And"]);
  });

  it("does not end a sentence at abbreviations or decimals", () => {
    const text =
      "Dr. Smith met Mr. Jones, Mrs. Brown and Ms. Lee at St. Mary's vs. the others, e.g. today, i.e. now. " +
      "The price rose 3.5 percent to 12.75 dollars. Version 2.0 shipped.";
    assert.deepEqual(all(text), [
      "Dr. Smith met Mr. Jones, Mrs. Brown and Ms. Lee at St. Mary's vs. the others, e.g. today, i.e. now.",
      "The price rose 3.5 percent to 12.75 dollars.",
      "Version 2.0 shipped.",
    ]);
  });

  it("cuts at paragraph breaks without punctuation", () => {
    assert.deepEqual(all("Here is what I found for you\n\nThe second paragraph starts here."), [
      "Here is what I found for you",
      "The second paragraph starts here.",
    ]);
  });

  it("strips markdown before speaking", () => {
    const text =
      "## Your evening\n\n**Bold** news: the _office_ is `purple` now. See [the docs](https://example.com/a.b) " +
      "or https://example.com/x for more. ![a lamp](https://example.com/lamp.png) is shown.\n\n" +
      "- Dim the lights first.\n1. Then play some jazz.\n> Quoted words are spoken too.\n";
    // No minimum here, so each cleaned chunk shows on its own.
    assert.deepEqual(all(text, 1, { minChars: 0 }), [
      "Your evening",
      "Bold news: the office is purple now.",
      "See the docs or for more.",
      "a lamp is shown.",
      "Dim the lights first.",
      "Then play some jazz.",
      "Quoted words are spoken too.",
    ]);
  });

  it("never speaks code fences or tables", () => {
    const text = "Run this command now.\n```sh\nrm -rf / --no-preserve-root\n```\n| a | b |\n|---|---|\n| 1 | 2 |\nThat is all for today.";
    assert.deepEqual(all(text), ["Run this command now.", "That is all for today."]);
  });

  it("drops [Action run: …] breadcrumb lines however the deltas split them", () => {
    const text =
      "The office is purple now.\n\n" +
      '[Action run: hue__set_room_light(color="purple", room="Office")]\n' +
      "[Action run: spotify__control(action=\"pause\")]";
    for (const size of [1, 2, 5, 13, 1000]) {
      const spoken = all(text, size);
      assert.deepEqual(spoken, ["The office is purple now."], `size ${size}`);
    }
  });

  it("drops breadcrumb text inside a sentence and keeps a bracket that is not one", () => {
    assert.deepEqual(all("I did it. [Action run: x(a=1)] All set now, see you."), [
      "I did it. All set now, see you.",
    ]);
    assert.deepEqual(all("[Note] the lamp is a floor lamp in the den."), [
      "[Note] the lamp is a floor lamp in the den.",
    ]);
    // Starts like a breadcrumb but never becomes one: spoken as written.
    assert.deepEqual(all("[Action required] Check the stove before you leave."), [
      "[Action required] Check the stove before you leave.",
    ]);
  });

  it("holds chunks shorter than the minimum and speaks them with the next", () => {
    assert.equal(DEFAULT_MIN_SPOKEN_CHARS, 20);
    assert.deepEqual(all("Sure. Okay. The office lights are off now. Bye."), [
      "Sure. Okay. The office lights are off now.",
      "Bye.",
    ]);
    // A one-sentence reflex confirmation is still spoken, on `done`.
    assert.deepEqual(stream("Paused.").pushed, []);
    assert.deepEqual(stream("Paused.").flushed, ["Paused."]);
    assert.deepEqual(all("Hi. There.", 1, { minChars: 0 }), ["Hi.", "There."]);
  });

  it("flush returns nothing for an empty or unspeakable stream", () => {
    assert.deepEqual(all(""), []);
    assert.deepEqual(all("**  **\n\n---\n"), []);
    assert.deepEqual(all("```\nconst x = 1;\n"), []);
  });

  it("reset forgets everything not yet returned, and the stream can be reused", () => {
    const sentences = new SentenceStream();
    sentences.push("This sentence is never finished and then the turn is cancel");
    sentences.push("\n[Action run: hu");
    sentences.reset();
    assert.deepEqual(sentences.flush(), []);
    assert.deepEqual(sentences.push("A fresh turn starts here. "), ["A fresh turn starts here."]);
    assert.deepEqual(sentences.flush(), []);
  });

  it("speakableText is empty without letters or digits", () => {
    assert.equal(speakableText("  **`  `**  "), "");
    assert.equal(speakableText("[Action run: hue__x()]"), "");
    assert.equal(speakableText("It costs **3.5** dollars."), "It costs 3.5 dollars.");
    assert.equal(speakableText("hue__set_room_light stays as one word"), "hue__set_room_light stays as one word");
    assert.equal(speakableText("a __bold__ and ~~gone~~ word ** here"), "a bold and gone word here");
  });
});
