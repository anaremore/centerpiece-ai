import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { TurnStart } from "../api.ts";
import { composerRoute } from "./turnRouting.ts";

/** Issue #38: per-turn hybrid routing in Chat and Quick Chat. */

function start(overrides: Partial<TurnStart> = {}): TurnStart {
  return {
    backend: "local",
    model: "qwen3.5:9b",
    locked_local: true,
    pinned_local: true,
    omitted_turns: 0,
    domains: ["health"],
    retrieved_count: 0,
    ...overrides,
  };
}

describe("composerRoute", () => {
  it("keeps auto and an enabled picker after a local-only turn", () => {
    const route = composerRoute("auto", start());
    assert.equal(route.target, "auto");
    assert.equal(route.pickerDisabled, false);
    assert.equal(route.pillLocked, true, "the pinned turn itself shows the lock");
  });

  it("shows the next turn's own backend, not a thread-wide lock", () => {
    const cloud = start({ backend: "cloud", locked_local: false, pinned_local: false, omitted_turns: 1 });
    assert.deepEqual(composerRoute("auto", cloud), { target: "auto", pickerDisabled: false, pillLocked: false });
    assert.equal(composerRoute("auto").pillLocked, false);
  });

  it("reads the older locked_local field from a daemon without pinned_local", () => {
    const old = start();
    delete old.pinned_local;
    assert.equal(composerRoute("auto", old).pillLocked, true);
  });

  it("never rewrites the user's choice", () => {
    for (const target of ["auto", "force_local", "force_cloud"] as const) {
      assert.equal(composerRoute(target, start()).target, target);
    }
  });
});

describe("Chat and Quick Chat", () => {
  for (const file of ["Chat.tsx", "QuickChat.tsx"]) {
    const source = readFileSync(new URL(`./${file}`, import.meta.url), "utf8");

    it(`${file} never clamps a chat to the local model after a local-only turn`, () => {
      assert.doesNotMatch(source, /locked_local\s*\?\s*"force_local"/);
      assert.doesNotMatch(source, /disabled=\{thread\?\.locked_local\}/);
      assert.match(source, /target: composerRoute\(target\)\.target/);
    });

    it(`${file} renders no raw HTML`, () => {
      assert.doesNotMatch(source, /dangerouslySetInnerHTML/);
    });
  }
});
