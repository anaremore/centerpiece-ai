import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AutoUnlock, PROMPT_GRACE_MS } from "./autoUnlock.ts";

describe("AutoUnlock (Issue #94)", () => {
  it("prompts once when the app comes back from the background locked", () => {
    const auto = new AutoUnlock();
    auto.onLifecycle("background", 1_000);
    auto.onLifecycle("active", 5_000);
    assert.equal(auto.take(true), true);
    assert.equal(auto.take(true), false, "once per resume");
  });

  it("does not prompt on a cold start or a plain active", () => {
    const auto = new AutoUnlock();
    assert.equal(auto.take(true), false);
    auto.onLifecycle("active", 10);
    assert.equal(auto.take(true), false);
  });

  it("does not prompt when the app is already unlocked", () => {
    const auto = new AutoUnlock();
    auto.onLifecycle("background", 0);
    auto.onLifecycle("active", 5_000);
    assert.equal(auto.take(false), false);
  });

  it("never loops: a cancelled prompt's inactive/active round trip does not re-arm", () => {
    const auto = new AutoUnlock();
    auto.onLifecycle("background", 0);
    auto.onLifecycle("active", 5_000);
    assert.equal(auto.take(true), true);
    auto.promptStarted();
    auto.onLifecycle("inactive", 5_010); // the system prompt covers the app
    auto.onLifecycle("active", 6_000); // cancelled
    auto.promptSettled(6_000);
    assert.equal(auto.take(true), false);
  });

  it("never loops when the system pauses the app under the prompt", () => {
    const auto = new AutoUnlock();
    auto.onLifecycle("background", 0);
    auto.onLifecycle("active", 5_000);
    assert.equal(auto.take(true), true);
    auto.promptStarted();
    auto.onLifecycle("background", 5_010); // paused while the prompt is up
    auto.promptSettled(6_000); // failed
    auto.onLifecycle("active", 6_010);
    assert.equal(auto.take(true), false);
    // A pause just after the prompt closed is the prompt's too.
    auto.onLifecycle("background", 6_000 + PROMPT_GRACE_MS - 1);
    auto.onLifecycle("active", 6_000 + PROMPT_GRACE_MS + 10);
    assert.equal(auto.take(true), false);
  });

  it("prompts again on the next real resume after a cancel", () => {
    const auto = new AutoUnlock();
    auto.onLifecycle("background", 0);
    auto.onLifecycle("active", 5_000);
    assert.equal(auto.take(true), true);
    auto.promptStarted();
    auto.promptSettled(6_000);
    auto.onLifecycle("background", 60_000);
    auto.onLifecycle("active", 90_000);
    assert.equal(auto.take(true), true);
  });

  it("a tap on Unlock uses up the pending automatic prompt", () => {
    const auto = new AutoUnlock();
    auto.onLifecycle("background", 0);
    auto.onLifecycle("active", 5_000);
    auto.promptStarted(); // the button, before the automatic prompt ran
    assert.equal(auto.take(true), false, "no second prompt while one is open");
    auto.promptSettled(6_000);
    assert.equal(auto.take(true), false, "nor after it closed");
  });
});
