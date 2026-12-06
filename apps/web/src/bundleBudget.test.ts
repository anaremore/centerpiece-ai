import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  type BundleItem,
  CORE_BUDGET_BYTES,
  checkBundleBudget,
  coreFiles,
  gzipBytes,
} from "./bundleBudget.ts";

/** Random base64: gzip keeps about 3/4 of it, whatever the seed. */
const incompressible = (chars: number) => randomBytes(chars).toString("base64").slice(0, chars);

function chunk(
  fileName: string,
  code: string,
  options: { isEntry?: boolean; imports?: string[]; css?: string[] } = {},
): BundleItem {
  return {
    type: "chunk",
    fileName,
    code,
    isEntry: options.isEntry ?? false,
    imports: options.imports ?? [],
    viteMetadata: { importedCss: new Set(options.css ?? []) },
  };
}

const asset = (fileName: string, source: string): BundleItem => ({ type: "asset", fileName, source });

function bundleOf(...items: BundleItem[]): Record<string, BundleItem> {
  return Object.fromEntries(items.map((item) => [item.fileName, item]));
}

describe("core bundle budget", () => {
  it("is 120 KiB", () => {
    assert.equal(CORE_BUDGET_BYTES, 122_880);
  });

  it("passes under the budget and leaves lazy chunks and their CSS out", () => {
    const bundle = bundleOf(
      chunk("assets/index.js", incompressible(40_000), {
        isEntry: true,
        imports: ["assets/vendor.js"],
        css: ["assets/index.css"],
      }),
      chunk("assets/vendor.js", incompressible(20_000)),
      asset("assets/index.css", incompressible(10_000)),
      // Far over the budget on its own, but only loaded by import().
      chunk("assets/Chat.js", incompressible(500_000), { css: ["assets/Chat.css"] }),
      asset("assets/Chat.css", incompressible(50_000)),
      asset("manifest.webmanifest", incompressible(50_000)),
    );
    const report = checkBundleBudget(bundle);
    assert.deepEqual(
      report.files.map((file) => file.fileName),
      ["assets/index.css", "assets/index.js", "assets/vendor.js"],
    );
    const sizeOf = (item: BundleItem | undefined) =>
      item ? gzipBytes(item.type === "chunk" ? item.code : item.source) : 0;
    assert.equal(
      report.totalGzipBytes,
      sizeOf(bundle["assets/index.js"]) + sizeOf(bundle["assets/vendor.js"]) + sizeOf(bundle["assets/index.css"]),
    );
    assert.ok(report.totalGzipBytes > 40_000 && report.totalGzipBytes < CORE_BUDGET_BYTES);
    assert.equal(report.limitBytes, CORE_BUDGET_BYTES);
  });

  it("fails, naming the files, when entry JS plus CSS is over the budget", () => {
    const bundle = bundleOf(
      chunk("assets/index.js", incompressible(120_000), { isEntry: true, css: ["assets/index.css"] }),
      asset("assets/index.css", incompressible(60_000)),
    );
    assert.throws(
      () => checkBundleBudget(bundle),
      (error: Error) => {
        assert.match(error.message, /^Core bundle budget exceeded: /u);
        assert.match(error.message, /assets\/index\.js .* \+ .*assets\/index\.css|assets\/index\.css .* \+ .*assets\/index\.js/u);
        assert.match(error.message, /of 120\.00 KiB \(122880 bytes\)/u);
        return true;
      },
    );
  });

  it("counts the CSS: JS alone under the budget still fails with it", () => {
    const bundle = bundleOf(
      chunk("assets/index.js", incompressible(150_000), { isEntry: true, css: ["assets/index.css"] }),
      asset("assets/index.css", incompressible(20_000)),
    );
    assert.ok(gzipBytes((bundle["assets/index.js"] as { code: string }).code) < CORE_BUDGET_BYTES);
    assert.throws(() => checkBundleBudget(bundle), /budget exceeded/u);
  });

  it("follows static imports and visits each file once", () => {
    const bundle = bundleOf(
      chunk("a.js", "a", { isEntry: true, imports: ["b.js", "c.js"], css: ["a.css"] }),
      chunk("b.js", "b", { imports: ["c.js"], css: ["a.css"] }),
      chunk("c.js", "c", { imports: ["a.js"] }),
      asset("a.css", "x"),
      chunk("lazy.js", "z"),
    );
    assert.deepEqual(coreFiles(bundle), ["a.css", "a.js", "b.js", "c.js"]);
  });

  it("refuses to pass a bundle with no entry chunk", () => {
    assert.throws(() => checkBundleBudget(bundleOf(chunk("lazy.js", "z"))), /no entry chunk/u);
  });

  it("takes a custom limit and fails one byte over it", () => {
    const bundle = bundleOf(chunk("e.js", "console.log(1)", { isEntry: true }));
    const size = gzipBytes("console.log(1)");
    assert.equal(checkBundleBudget(bundle, size).totalGzipBytes, size);
    assert.throws(() => checkBundleBudget(bundle, size - 1), /budget exceeded/u);
  });
});

describe("bottom sheet source invariants", () => {
  const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
  it("uses the native dialog and no raw HTML or brand name", () => {
    const tsx = source("./components/BottomSheet.tsx");
    assert.match(tsx, /<dialog/u);
    assert.match(tsx, /showModal\(\)/u);
    // Issue #43: through the shared inset variable (Capacitor-injected first, then env()).
    assert.match(tsx, /var\(--safe-bottom\)/u);
    for (const file of ["./components/BottomSheet.tsx", "./bundleBudget.ts"]) {
      const text = source(file);
      assert.doesNotMatch(text, /dangerouslySetInnerHTML/u, file);
      assert.doesNotMatch(text, /centerpiece/iu, file);
    }
  });

  it("dismisses on the backdrop only when the press also started there", () => {
    const tsx = source("./components/BottomSheet.tsx");
    assert.match(tsx, /onPointerDown=/u);
    assert.match(tsx, /pressedBackdrop\.current && event\.target === event\.currentTarget/u);
  });

  it("guards the high-stakes privacy actions with a sheet", () => {
    const privacy = source("./views/Privacy.tsx");
    assert.match(privacy, /<BottomSheet/u);
    assert.match(privacy, /Revoke all devices/u);
    // Neither revoke route runs straight from the list or the section header.
    assert.doesNotMatch(privacy, /onClick=\{\(\) => revoke\(/u);
  });
});
