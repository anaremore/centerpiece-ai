import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { DEVICE_MUTE_KEY, readDeviceMute, writeDeviceMute, type MuteStorage } from "./deviceMute.ts";

/** Issue #72: this phone's own notification mute. */

function memory(): MuteStorage & { map: Map<string, string> } {
  const map = new Map<string, string>();
  return {
    map,
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => void map.set(key, value),
    removeItem: (key) => void map.delete(key),
  };
}

describe("deviceMute", () => {
  it("round-trips the mute and removes the key when unmuted", () => {
    const storage = memory();
    assert.equal(readDeviceMute(storage), false);
    assert.equal(writeDeviceMute(storage, true), true);
    assert.equal(readDeviceMute(storage), true);
    assert.equal(storage.map.get(DEVICE_MUTE_KEY), "1");
    assert.equal(writeDeviceMute(storage, false), true);
    assert.equal(readDeviceMute(storage), false);
    assert.equal(storage.map.has(DEVICE_MUTE_KEY), false);
  });

  it("treats missing or throwing storage as not muted and reports a refused save", () => {
    assert.equal(readDeviceMute(undefined), false);
    const broken: MuteStorage = {
      getItem: () => {
        throw new Error("denied");
      },
      setItem: () => {
        throw new Error("denied");
      },
      removeItem: () => {
        throw new Error("denied");
      },
    };
    assert.equal(readDeviceMute(broken), false);
    assert.equal(writeDeviceMute(broken, true), false);
    assert.equal(writeDeviceMute(undefined, true), false);
  });

  it("is what the native shell's notifier checks before every notification", () => {
    const entry = readFileSync(new URL("../mobile/nativeEntry.ts", import.meta.url), "utf8");
    assert.match(entry, /isMuted: \(\) => readDeviceMute\(globalThis\.localStorage\)/u);
  });
});
