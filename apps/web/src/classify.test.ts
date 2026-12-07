import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { readFileSync } from "node:fs";
import { EPISTEMIC_FRAMES, previewTopic } from "./classify.ts";

describe("topic preview: world images vs. personal photos (Issue #52)", () => {
  it("keeps images of the world public without grammar rules, like the daemon", () => {
    for (const text of [
      "Find your fav pic on the internet",
      "show me a picture of the Eiffel Tower",
      "photos of red pandas in the snow",
      "pictures of Japanese joinery",
      "show me pics of nudibranchs",
      "show me the photos of the aurora at night",
      "can I see some photos of the aurora borealis",
      "Photos of tardigrades, please",
      "what does a pangolin look like? show me pics",
    ]) {
      assert.deepEqual(previewTopic(text), { domains: ["public"], personal: false }, text);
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
      "how do I lower screen brightness in css",
      "apply a brightness filter to the image",
    ]) {
      assert.deepEqual(previewTopic(text).domains, ["public"], text);
    }
  });
});

describe("topic preview: epistemic frames (Issue #54, ADR-032)", () => {
  it("keeps a frame that only asks to learn or understand public, like the daemon", () => {
    for (const text of [
      "I'm trying to understand how heat pumps work",
      "I'm trying to learn Rust lifetimes",
      "I'm trying to figure out how OAuth2 works",
      "I'm curious about how induction stoves work",
      "I'm wondering why the sky is blue",
      "I'm learning about distributed consensus",
      "I wonder how bees navigate",
      "I want to learn about sourdough fermentation",
      "I want to understand how transformers work",
      "I want to compare Postgres and SQLite",
      "I'd like to understand how heat pumps work",
      "I'd love to learn about Roman history",
      "I need to understand how TLS handshakes work",
      "help me think through Postgres vs SQLite",
      "I am trying to understand how heat pumps work",
      "im curious how airplanes fly",
      "I would like to learn about the Roman empire",
      "i'd like to compare tcp and udp",
      "I’m trying to understand how heat pumps work",
      "I’d love to learn about Roman history",
    ]) {
      assert.deepEqual(previewTopic(text), { domains: ["public"], personal: false }, text);
    }
  });

  it("never lets a frame hide another cue, a second pronoun or a non-learning verb", () => {
    for (const [text, domain] of [
      ["I'm trying to understand my blood test", "health"],
      ["I'm trying to understand why my rent went up", "finance"],
      ["I'm curious about my wife's schedule", "calendar"],
      ["I’m curious about my wife’s schedule", "calendar"],
      ["I'm curious about what I spent last month", "finance"],
      ["I want to learn about my 401k options", "finance"],
      ["I wonder if I have diabetes", "health"],
      ["I'd like to understand SSN 123-45-6789", "finance"],
      ["I'm trying to understand my feelings lately", "notes"],
      ["I'm stressed about work", "notes"],
      ["I'm moving to Austin next month", "notes"],
      ["I went to the store", "notes"],
      ["I want to buy a house", "notes"],
      ["I need to call the plumber", "notes"],
      ["I'd like to lose weight", "notes"],
      ["I'm trying to sleep better", "notes"],
      ["I wonder if my mom called", "notes"],
      ["I want to understand why I feel tired", "notes"],
      ["I'm trying to understand why I feel so anxious", "notes"],
      ["I'm trying to understand my anxiety", "health"],
      ["I'm trying to understand why I feel so sad", "notes"],
      ["I'm curious about what I told you yesterday", "notes"],
      ["I wonder whether my boss likes me", "notes"],
      ["I'm curious what the kids think", "notes"],
      ["I want to learn how to talk to our neighbors", "notes"],
      ["I'd love to understand why we're always fighting", "notes"],
      ["I'm curious, can you remind me", "tasks"],
      ["I want to learn more, tell me about yourself and me", "notes"],
      ["I'm trying to", "notes"],
      ["I'm trying to figure out what to wear", "notes"],
      ["I want to know how bees navigate", "notes"],
      ["I need to learning", "notes"],
      ["I'm wonder", "notes"],
      ["I'd wonder", "notes"],
      ["I think I want to learn", "notes"],
      ["curious I am", "notes"],
      ["We’ll probably split up after the holidays", "notes"],
      ["We’d been fighting all week", "notes"],
      ["we’ll be at the courthouse tomorrow", "notes"],
      ["I’’m moving out next week", "notes"],
      ["We'll probably split up after the holidays", "notes"],
      ["We'd been fighting all week", "notes"],
      ["I'ma head out early", "notes"],
      ["Mom’ll be home late tonight", "notes"],
      ["Kids’ll be home soon", "notes"],
      ["Husband’d rather stay in tonight", "notes"],
      ["Mom'll be home late tonight", "notes"],
      ["Rent’ll be late again this month", "finance"],
      ["The doctor’ll call tomorrow", "health"],
      ["Chemo’ll start on Monday", "health"],
      ["Therapist’d said to rest", "health"],
      ["he said‘chemo’means nothing", "health"],
      ["kids’insulin ran out", "health"],
      ["my mom’chemo starts monday", "health"],
    ] as const) {
      assert.deepEqual(previewTopic(text).domains, [domain], text);
    }
  });

  it("never makes a prompt less private by putting a frame in front of it", () => {
    const frames = ["I'm trying to understand ", "I wonder ", "I'd like to learn ", "I want to compare ", "I am curious "];
    for (const text of [
      "my A1C is 6.4",
      "what did I spend at Costco",
      "why my boss yelled at me",
      "SSN 123-45-6789",
      "my vacation pics",
      "whether I should quit",
      "how to tell my wife",
      "describe this screenshot",
    ]) {
      const alone = previewTopic(text).domains;
      assert.ok(!alone.includes("public"), text);
      for (const frame of frames) {
        const framed = previewTopic(frame + text).domains;
        assert.ok(!framed.includes("public"), frame + text);
        for (const domain of alone) assert.ok(framed.includes(domain), frame + text);
      }
    }
  });

  it("uses exactly the daemon's frame tables (core-types/src/classify.rs)", () => {
    const rust = readFileSync(
      new URL("../../../crates/core-types/src/classify.rs", import.meta.url),
      "utf8",
    ).replace(/\r\n/g, "\n");
    const table = (name: string): string[][] => {
      const at = rust.indexOf(`const ${name}: `);
      assert.ok(at >= 0, `${name} exists in Rust`);
      const body = rust.slice(rust.indexOf("= &[", at) + 4, rust.indexOf("];\n", at));
      return [...body.matchAll(/&\[([^[\]]*)\]/g)].map((group) =>
        [...(group[1] ?? "").matchAll(/"([^"]*)"/g)].map((word) => word[1] ?? ""),
      );
    };
    assert.match(
      rust,
      /const EPISTEMIC_FRAMES: [^=]+= &\[\n\s+\(BE_SUBJECTS, BE_TAILS\),\n\s+\(PLAIN_SUBJECTS, PLAIN_TAILS\),\n\s+\(WOULD_SUBJECTS, WOULD_TAILS\),\n\];/,
    );
    assert.deepEqual(EPISTEMIC_FRAMES, [
      [table("BE_SUBJECTS"), table("BE_TAILS")],
      [table("PLAIN_SUBJECTS"), table("PLAIN_TAILS")],
      [table("WOULD_SUBJECTS"), table("WOULD_TAILS")],
    ]);
  });
});
