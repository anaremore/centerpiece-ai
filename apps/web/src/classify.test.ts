import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { previewTopic } from "./classify.ts";

describe("topic preview: world images vs. personal photos (Issue #39a)", () => {
  it("keeps images of the world public, like the daemon", () => {
    for (const text of [
      "show me photos of nudibranchs",
      "show me pictures of red pandas",
      "pictures of japanese joinery",
      "what does a pangolin look like? show me pics",
      "Show me pics",
      "can I see some photos of the aurora borealis",
      "Photos of tardigrades, please",
    ]) {
      assert.deepEqual(previewTopic(text).domains, ["public"], text);
    }
  });

  it("defaults photo nouns to vision when any personal cue is present (review B1)", () => {
    for (const text of [
      "show me photos from last weekend",
      "show me pics from the wedding",
      "show me photos from the beach",
      "pictures from Sarah's birthday party",
      "show me pictures of Sarah at the party",
      "photos from yesterday",
      "show me the photos of the party last night",
      "any pictures from Christmas?",
      "show me the photos",
      "send those pics to the group chat",
      "show me pictures of",
      "show me a picture of the Eiffel Tower",
      "pictures of Japanese joinery",
    ]) {
      assert.ok(previewTopic(text).domains.includes("vision"), text);
    }
  });

  it("keeps the user's own photos vision", () => {
    for (const text of [
      "show me my photos from Hawaii",
      "find my vacation pictures",
      "photos I took last weekend",
      "pictures of mom at the party",
      "find the photos from the beach",
      "what's in my camera roll",
      "search my photo library for receipts",
      "open google photos",
      "describe this screenshot",
      "pictures of our dog",
      "take a selfie",
    ]) {
      assert.ok(previewTopic(text).domains.includes("vision"), text);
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
