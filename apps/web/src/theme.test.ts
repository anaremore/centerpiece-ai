import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { applyTheme, nextTheme, parseTheme, readTheme, saveTheme, THEME_KEY } from "./theme.ts";

function memoryStorage(initial: Record<string, string> = {}) {
  const data = new Map(Object.entries(initial));
  return {
    data,
    getItem: (key: string) => data.get(key) ?? null,
    setItem: (key: string, value: string) => void data.set(key, value),
  };
}

function fakeRoot() {
  const attrs = new Map<string, string>();
  return {
    attrs,
    setAttribute: (name: string, value: string) => void attrs.set(name, value),
    removeAttribute: (name: string) => void attrs.delete(name),
  };
}

describe("theme", () => {
  it("cycles Dark → Light → System → Dark", () => {
    assert.equal(nextTheme("dark"), "light");
    assert.equal(nextTheme("light"), "system");
    assert.equal(nextTheme("system"), "dark");
  });

  it("treats a missing, unknown or hostile stored value as System", () => {
    assert.equal(parseTheme(null), "system");
    assert.equal(parseTheme("Dark"), "system");
    assert.equal(parseTheme("light; color: red"), "system");
    assert.equal(parseTheme({}), "system");
    assert.equal(parseTheme("dark"), "dark");
  });

  it("persists under cp.theme and reads it back", () => {
    const storage = memoryStorage();
    assert.equal(readTheme(storage), "system");
    saveTheme("light", storage);
    assert.equal(storage.data.get(THEME_KEY), "light");
    assert.equal(THEME_KEY, "cp.theme");
    assert.equal(readTheme(storage), "light");
  });

  it("survives storage that throws", () => {
    const broken = {
      getItem: () => {
        throw new Error("SecurityError");
      },
      setItem: () => {
        throw new Error("QuotaExceeded");
      },
    };
    assert.equal(readTheme(broken), "system");
    assert.doesNotThrow(() => saveTheme("dark", broken));
  });

  it("sets data-theme for an explicit choice and removes it for System", () => {
    const root = fakeRoot();
    applyTheme("light", root);
    assert.equal(root.attrs.get("data-theme"), "light");
    applyTheme("dark", root);
    assert.equal(root.attrs.get("data-theme"), "dark");
    applyTheme("system", root);
    assert.equal(root.attrs.has("data-theme"), false);
  });
});
