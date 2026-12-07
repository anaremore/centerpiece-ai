import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { QUICK_CHAT_IDLE_ROTATE_MS, shouldRotateIdleThread } from "./quickChatIdle.ts";

/** Issue #50: Quick Chat starts a fresh thread after 30 minutes idle. */
describe("shouldRotateIdleThread", () => {
  const minute = 60 * 1000;
  const last = Date.UTC(2026, 11, 6, 9, 0, 0);

  it("is thirty minutes", () => {
    assert.equal(QUICK_CHAT_IDLE_ROTATE_MS, 30 * minute);
  });

  it("keeps the thread for less than thirty minutes", () => {
    for (const idle of [0, 1, 5 * minute, 29 * minute, 30 * minute - 1]) {
      assert.equal(shouldRotateIdleThread(last, last + idle), false, `${idle}`);
    }
  });

  it("rotates at thirty minutes and after", () => {
    for (const idle of [30 * minute, 30 * minute + 1, 6 * 60 * minute]) {
      assert.equal(shouldRotateIdleThread(last, last + idle), true, `${idle}`);
    }
  });

  it("never rotates without a known last activity or when the clock went back", () => {
    assert.equal(shouldRotateIdleThread(undefined, last), false);
    assert.equal(shouldRotateIdleThread(Number.NaN, last), false);
    assert.equal(shouldRotateIdleThread(last, Number.NaN), false);
    assert.equal(shouldRotateIdleThread(last, last - 60 * minute), false);
  });

  it("is wired into Quick Chat on focus, on show and before sending", () => {
    const source = readFileSync(new URL("./QuickChat.tsx", import.meta.url), "utf8");
    assert.match(source, /shouldRotateIdleThread\(lastActivityAt\.current, Date\.now\(\)\)/);
    assert.match(source, /const onFocus = \(\) => \{\s+rotateIfIdle\(\);/);
    assert.match(source, /if \(!document\.hidden\) rotateIfIdle\(\);/);
    // Issue #51: a send that rotates keeps the files it is sending.
    assert.match(source, /const active = rotateIfIdle\(\{ keepFiles: true \}\) \? undefined : thread;/);
  });
});
