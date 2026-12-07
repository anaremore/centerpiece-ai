import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { previewTopic } from "./classify.ts";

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
