import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { readFileSync } from "node:fs";
import { WEAK_FIRST_PERSON, previewTopic } from "./classify.ts";

describe("topic preview: world images vs. personal photos (Issue #52)", () => {
  it("keeps images of the world public without grammar rules, like the daemon", () => {
    for (const text of [
      "Find your fav pic on the internet",
      "a picture of the Eiffel Tower",
      "photos of red pandas in the snow",
      "pictures of Japanese joinery",
      "pics of nudibranchs",
      "Photos of tardigrades, please",
      "what does a pangolin look like?",
    ]) {
      assert.deepEqual(previewTopic(text), { domains: ["public"], personal: false }, text);
    }
    // Issue #99: a weak first-person word ("show me", "can I") is the local intent router's to
    // judge; the preview shows the daemon's fail-closed fallback.
    for (const text of [
      "show me a picture of the Eiffel Tower",
      "show me the photos of the aurora at night",
      "can I see some photos of the aurora borealis",
    ]) {
      assert.deepEqual(previewTopic(text), { domains: ["notes"], personal: true }, text);
    }
  });

  it("keeps screenshots and the photo library vision", () => {
    for (const text of [
      "what's in my camera roll",
      "describe this screenshot",
      "search my photo library for receipts",
      "open google photos",
      "take a selfie",
    ]) {
      assert.ok(previewTopic(text).domains.includes("vision"), text);
    }
  });

  it("keeps the user's own photos personal (notes), never public", () => {
    for (const text of [
      "my vacation pics",
      "pictures of mom at the party",
      "find my vacation pictures",
      "my photos from Hawaii",
      "photos I took last weekend",
      "our dog pictures",
    ]) {
      assert.deepEqual(previewTopic(text), { domains: ["notes"], personal: true }, text);
    }
  });
});

describe("topic preview: smart home lights (Issue #48)", () => {
  it("counts the singular light and brightness as smart home, like the daemon", () => {
    for (const text of [
      "office light purple",
      "make the desk light warm white",
      "set the kitchen light brightness to 40%",
      "brightness to 40% in the office",
    ]) {
      assert.ok(previewTopic(text).domains.includes("smart_home"), text);
    }
  });

  it("leaves light and brightness outside the home public", () => {
    for (const text of [
      "switch the app to light mode",
      "which is better, a dark or light theme?",
      "what is the speed of light",
      "how does light travel through glass",
      "in light of the new rules, what changes?",
      "how far is a light year",
      "recommend a light novel",
      "why do traffic lights turn yellow",
      "how to lower screen brightness in css",
      "apply a brightness filter to the image",
    ]) {
      assert.deepEqual(previewTopic(text).domains, ["public"], text);
    }
  });
});

describe("topic preview: weak first-person words (Issue #99, ADR-060)", () => {
  it("shows the daemon's fail-closed fallback for every weak first-person word", () => {
    for (const text of [
      "I'm trying to understand how heat pumps work",
      "I've been trying to understand async Rust",
      "I wonder how bees navigate",
      "I’d love to learn about Roman history",
      "how do I reverse a list in Python?",
      "tell me about the history of Rome",
      "why won't my code compile with a borrow error?",
      "I'm moving to Austin next month",
      "we're so tired lately",
      "I'ma head out early",
      "We’ll probably split up after the holidays",
      "I’’m moving out next week",
    ]) {
      assert.deepEqual(previewTopic(text), { domains: ["notes"], personal: true }, text);
    }
    for (const text of ["explain how heat pumps work", "Who wrote Dune?", "imagine a world"]) {
      assert.deepEqual(previewTopic(text), { domains: ["public"], personal: false }, text);
    }
  });

  it("keeps every hard cue whatever first-person phrasing surrounds it", () => {
    for (const [text, domain] of [
      ["I'm trying to understand my blood test", "health"],
      ["I'm trying to understand why my rent went up", "finance"],
      ["I’m curious about my wife’s schedule", "calendar"],
      ["I want to learn about my 401k options", "finance"],
      ["I wonder if I have diabetes", "health"],
      ["I'd like to understand SSN 123-45-6789", "finance"],
      ["I'm curious what the kids think", "notes"],
      ["I'm curious, can you remind me", "tasks"],
      ["Mom’ll be home late tonight", "notes"],
      ["Kids’ll be home soon", "notes"],
      ["Rent’ll be late again this month", "finance"],
      ["The doctor’ll call tomorrow", "health"],
      ["Chemo’ll start on Monday", "health"],
      ["he said‘chemo’means nothing", "health"],
      ["kids’insulin ran out", "health"],
      ["my mom’chemo starts monday", "health"],
    ] as const) {
      assert.deepEqual(previewTopic(text).domains, [domain], text);
    }
  });

  it("uses exactly the daemon's weak first-person table (core-types/src/classify.rs)", () => {
    const rust = readFileSync(
      new URL("../../../crates/core-types/src/classify.rs", import.meta.url),
      "utf8",
    ).replace(/\r\n/g, "\n");
    const at = rust.indexOf("const WEAK_FIRST_PERSON: ");
    assert.ok(at >= 0, "WEAK_FIRST_PERSON exists in Rust");
    const body = rust.slice(rust.indexOf("= &[", at) + 4, rust.indexOf("];\n", at));
    const words = [...body.matchAll(/"([^"]*)"/g)].map((word) => word[1] ?? "");
    assert.deepEqual([...WEAK_FIRST_PERSON].sort(), words.sort());
    // The deleted grammar tables are gone from the daemon too.
    for (const deleted of ["EPISTEMIC_FRAMES", "GENERIC_ME_VERBS", "GENERIC_I_AUX", "TECH_POSSESSIONS", "NON_SUBJECT_WORDS", "ENCYCLOPEDIC_WHO_VERBS"]) {
      assert.ok(!rust.includes(`const ${deleted}`), deleted);
    }
  });
});
