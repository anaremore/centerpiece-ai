import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";

/**
 * Issue #98c: structural decoupling invariants between Chat.tsx, QuickChat.tsx and the shared
 * conversation modules in views/chat/.
 */
const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

describe("Chat / QuickChat decoupling (Issue #98c)", () => {
  const chatDir = new URL("./chat/", import.meta.url);
  const chatModules = readdirSync(chatDir)
    .filter((name) => name.endsWith(".ts") || name.endsWith(".tsx"))
    .sort();

  it("keeps QuickChat.tsx completely decoupled from Chat.tsx", () => {
    const quick = read("./QuickChat.tsx");
    assert.doesNotMatch(
      quick,
      /["']\.\/Chat(?:\.tsx?)?["']/u,
      "QuickChat must not import ./Chat (static, dynamic, or side-effect)",
    );
    assert.match(quick, /from\s+["']\.\/chat\//u, "QuickChat imports shared conversation primitives");
  });

  it("prevents shared chat modules from importing Chat.tsx", () => {
    assert.ok(chatModules.length >= 10, "Chat.tsx is split into focused modules");
    for (const file of chatModules) {
      const text = read(`./chat/${file}`);
      assert.doesNotMatch(
        text,
        /["']\.\.\/Chat(?:\.tsx?)?["']/u,
        `${file} must not import ../Chat (static, dynamic, or side-effect)`,
      );
    }
  });

  it("keeps every Chat module brand-neutral, HTML-injection-free, and under 1,000 lines", () => {
    for (const rel of ["./Chat.tsx", ...chatModules.map((file) => `./chat/${file}`)]) {
      const text = read(rel);
      const lines = text.split(/\r?\n/u).length;
      assert.ok(lines <= 1000, `${rel} has ${lines} lines (limit: 1,000)`);
      assert.doesNotMatch(text, /dangerouslySetInnerHTML/u, rel);
      assert.doesNotMatch(text, /centerpiece/iu, rel);
    }
  });
});
