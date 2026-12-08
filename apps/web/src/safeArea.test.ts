import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";

/**
 * Issue #43: on Android 15+ (edge-to-edge) and iOS (notch, Dynamic Island, home indicator) the app
 * must never draw under the system bars, and on desktop the insets are 0px. Pinned by source: the
 * classes are Tailwind utilities defined in index.css.
 */
const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

describe("safe-area insets", () => {
  it("lets the page extend under the system bars so the insets are reported", () => {
    const viewport = source("../index.html").match(/<meta name="viewport" content="([^"]*)"/u);
    assert.ok(viewport, "a viewport meta");
    assert.match(viewport[1]!, /(^|, )viewport-fit=cover(,|$)/u);
  });

  it("prefers Capacitor's injected insets, falls back to env(), and is 0px elsewhere", () => {
    const css = source("./index.css");
    for (const side of ["top", "right", "bottom", "left"]) {
      assert.ok(
        css.includes(`--safe-${side}: var(--safe-area-inset-${side}, env(safe-area-inset-${side}, 0px));`),
        `--safe-${side}`,
      );
    }
    assert.match(css, /@utility safe-pt \{\s*padding-top: var\(--safe-top\);/u);
    assert.match(css, /@utility safe-pb \{\s*padding-bottom: var\(--safe-bottom\);/u);
    assert.match(css, /@utility safe-px \{\s*padding-left: var\(--safe-left\);\s*padding-right: var\(--safe-right\);/u);
    assert.match(css, /@utility page-safe \{\s*padding: calc\(1rem \+ var\(--safe-top\)\) calc\(1rem \+ var\(--safe-right\)\) calc\(1rem \+ var\(--safe-bottom\)\)\s*calc\(1rem \+ var\(--safe-left\)\);/u);
  });

  it("keeps the app shell, its bottom tab bar and the full-screen pages clear of the bars", () => {
    const app = source("./App.tsx");
    assert.match(app, /<div className="safe-pt safe-px flex h-dvh flex-col md:flex-row md:safe-pb">/u);
    const nav = app.match(/<nav\s+aria-label="Main"\s+className=\{`([^`]*)`\}/u);
    assert.ok(nav, "the main nav");
    assert.ok(nav[1]!.split(/\s+/u).includes("safe-pb"), "the bottom tab bar clears the gesture bar");
    assert.match(app, /function RemoteRejected[\s\S]*?<main className="page-safe /u);
    assert.match(source("./views/Pair.tsx"), /<main className="page-safe flex min-h-dvh items-center justify-center">/u);
    assert.match(source("./SignIn.tsx"), /<main className="page-safe /u);
    assert.match(source("./mobile/LockScreen.tsx"), /className="fixed inset-0 [^"]*\bpage-safe\b/u);
    assert.match(source("./components/BottomSheet.tsx"), /pb-\[calc\(1rem\+var\(--safe-bottom\)\)\]/u);
  });

  it("hides the tab bar for a phone's chat and makes the composer clear the gesture bar (Issue #64)", () => {
    const app = source("./App.tsx");
    const nav = app.match(/<nav\s+aria-label="Main"\s+className=\{`([^`]*)`\}/u);
    assert.ok(nav, "the main nav");
    // Only below `md`: the desktop rail is never hidden by a chat route.
    assert.match(nav[1]!, /\$\{chatDetail \? "max-md:hidden" : ""\}/u);
    assert.doesNotMatch(nav[1]!, /(^|\s)hidden(\s|$)/u);
    assert.match(app, /const chatDetail = view === "chat" && isChatDetail\(route\.chat\);/u);
    const composer = source("./views/chat/ComposerBar.tsx");
    const form = composer.slice(composer.indexOf("export function Composer("), composer.indexOf("export function OptionRow"));
    assert.match(form, /className="[^"]*\bpb-\[calc\(0\.5rem\+var\(--safe-bottom\)\)\] [^"]*\bmd:pb-4\b/u);
    assert.doesNotMatch(composer, /env\(safe-area-inset/u);
  });

  it("reads every inset through the shared variables", () => {
    const dirFiles = (relDir: string) =>
      readdirSync(new URL(relDir, import.meta.url))
        .filter((name) => name.endsWith(".ts") || name.endsWith(".tsx"))
        .map((name) => `${relDir}${name}`);
    for (const file of [
      "./App.tsx",
      "./views/Chat.tsx",
      ...dirFiles("./views/chat/"),
      "./views/Pair.tsx",
      "./SignIn.tsx",
      "./mobile/LockScreen.tsx",
      "./components/BottomSheet.tsx",
      "./views/Setup.tsx",
      ...dirFiles("./views/setup/"),
    ]) {
      assert.doesNotMatch(source(file), /env\(safe-area-inset/u, `${file} bypasses --safe-*`);
    }
  });

  it("asks Capacitor 8 for edge-to-edge insets as CSS on Android", () => {
    const config = source("../../mobile/capacitor.config.ts");
    assert.match(config, /SystemBars: \{\s*insetsHandling: "css",/u);
    assert.match(config, /initialViewportFitValueHint: "cover"/u);
  });
});
