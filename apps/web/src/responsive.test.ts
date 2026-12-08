import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

/**
 * Issue #33: source invariants for the narrow layouts (the 420px desktop Quick Chat window and
 * 320px phones). The classes are Tailwind container queries, so a DOM-free check of the source is
 * what pins them down.
 */
const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

/** The source of one top-level function, from its declaration to the next top-level one. */
function body(tsx: string, name: string): string {
  const start = tsx.search(new RegExp(`^(export )?function ${name}\\b`, "mu"));
  assert.ok(start >= 0, `${name} is defined`);
  const rest = tsx.slice(start + 1);
  const end = rest.search(/^(export )?(function|const|type) /mu);
  return end < 0 ? tsx.slice(start) : tsx.slice(start, start + 1 + end);
}

/** The className string on the first JSX element with this opening tag. */
function classOf(tsx: string, tag: string): string {
  const match = tsx.match(new RegExp(`<${tag}\\b[^>]*?className=(?:"([^"]*)"|\\{\`([^\`]*)\`\\})`, "su"));
  assert.ok(match, `a <${tag}> with a className`);
  return match[1] ?? match[2] ?? "";
}

const classes = (value: string) => new Set(value.split(/\s+/u));

describe("Quick Chat at the 420px minimum", () => {
  const quick = source("./views/QuickChat.tsx");

  it("is a container that never scrolls sideways", () => {
    const root = classes(classOf(quick, "div"));
    for (const cls of ["@container", "min-w-0", "overflow-x-hidden"]) {
      assert.ok(root.has(cls), `the root lacks ${cls}`);
    }
  });

  it("never truncates the brand name", () => {
    const brand = quick.match(/<span className="([^"]*)">\{brand\.display_name\}<\/span>/u);
    assert.ok(brand, "the brand name is a span");
    const brandClasses = classes(brand[1] ?? "");
    assert.ok(brandClasses.has("shrink-0"), "a shrinking brand collapses to \"C.\"");
    assert.ok(brandClasses.has("whitespace-nowrap"));
    assert.ok(!brandClasses.has("truncate"));
  });

  it("reveals header labels progressively", () => {
    const header = quick.slice(quick.indexOf("<header"), quick.indexOf("</header>"));
    assert.match(header, /hidden @\[420px\]:contents">\s*<ShortcutRecorder \/>/u);
    assert.match(header, /<span className="hidden @\[560px\]:inline">New<\/span>/u);
    assert.match(header, /hidden whitespace-nowrap @\[680px\]:inline">Open Control Plane</u);
    assert.match(header, /aria-label="Open Control Plane"/u, "the icon-only button keeps a name");
    assert.match(header, /<PrivacyPill[\s\S]*?compact\s*\/>/u);
    assert.match(source("./views/chat/PrivacyControls.tsx"), /const detail = compact \? "hidden @\[520px\]:inline" : "";/u);
  });

  it("wraps the composer bar", () => {
    assert.match(quick, /className="flex min-w-0 flex-wrap items-center gap-0\.5 pt-1"/u);
  });
});

describe("structured cards on narrow containers", () => {
  const cards = source("./components/cards.tsx");

  it("CardShell is a container that resets inherited wrap-anywhere", () => {
    const shell = body(cards, "CardShell");
    const section = classes(classOf(shell, "section"));
    assert.ok(section.has("@container"));
    assert.ok(section.has("wrap-normal"), "inside a reply, titles break letter by letter");
    assert.ok(classes(classOf(shell, "header")).has("flex-wrap"));
    const title = classes(classOf(shell, "h3"));
    assert.ok(title.has("shrink-0") && title.has("whitespace-nowrap"));
  });

  it("room tiles start at one column", () => {
    assert.match(
      body(cards, "SmartHomeBody"),
      /className="grid grid-cols-1 gap-2 @\[340px\]:grid-cols-2 @\[520px\]:grid-cols-3"/u,
    );
  });

  it("stat and health figures start at one column", () => {
    const grid = /className="grid grid-cols-1 gap-2 @\[280px\]:grid-cols-2 @\[520px\]:grid-cols-4"/u;
    assert.match(body(cards, "StatStrip"), grid);
    assert.match(body(cards, "HealthBody"), grid);
  });

  it("a light row wraps its dimmer under the name below 380px", () => {
    const light = body(cards, "LightControl");
    assert.match(light, /flex-wrap[^"]*@\[380px\]:flex-nowrap/u);
    assert.match(light, /w-full[^"]*@\[380px\]:w-32/u);
    assert.match(light, /grow basis-full[^"]*@\[380px\]:basis-0/u);
  });
});

describe("desktop window bounds", () => {
  it("keeps the Quick Chat window at least 420x360", () => {
    const config = JSON.parse(source("../../desktop-agent/tauri.conf.json")) as {
      app: { windows: Record<string, unknown>[] };
    };
    const quick = config.app.windows.find((window) => window.label === "quick-chat");
    assert.ok(quick, "a quick-chat window is configured");
    const num = (key: string) => {
      const value = quick[key];
      assert.equal(typeof value, "number", `quick-chat ${key} is a number`);
      return value as number;
    };
    const [minWidth, minHeight, width, height] = ["minWidth", "minHeight", "width", "height"].map(num) as [
      number,
      number,
      number,
      number,
    ];
    assert.ok(minWidth >= 420, `minWidth ${minWidth}`);
    assert.ok(minHeight >= 360, `minHeight ${minHeight}`);
    assert.ok(width >= minWidth && height >= minHeight);
  });
});
