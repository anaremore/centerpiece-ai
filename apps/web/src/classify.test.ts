import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { previewTopic } from "./classify.ts";

describe("topic preview: world images vs. personal photos (Issue #39a)", () => {
  it("keeps images of the world public, like the daemon", () => {
    for (const text of [
      "show me photos of nudibranchs",
      "pictures of Japanese joinery",
      "show me a picture of the Eiffel Tower",
      "what does a pangolin look like? show me pics",
      "can I see some photos of the aurora borealis",
      "show me the photos of the Apollo 11 landing",
    ]) {
      assert.deepEqual(previewTopic(text).domains, ["public"], text);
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
