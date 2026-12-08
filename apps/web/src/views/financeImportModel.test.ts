import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  FINANCE_IMPORT_MAX_BYTES,
  checkFinanceFile,
  financeImportBody,
  financeImportSummary,
  type FinanceImportResult,
} from "./financeImportModel.ts";

/** Issue #76: the one-drop Finance import card. */

function result(overrides: Partial<FinanceImportResult> = {}): FinanceImportResult {
  return {
    format: "ofx",
    transactions: 0,
    balances: 0,
    stored: 0,
    duplicates: 0,
    errors: 0,
    error_samples: [],
    ...overrides,
  };
}

describe("checkFinanceFile", () => {
  it("accepts OFX, QFX and CSV statements of any case within the cap", () => {
    assert.equal(checkFinanceFile("checking.ofx", 10), null);
    assert.equal(checkFinanceFile("Card.QFX", 10), null);
    assert.equal(checkFinanceFile("export.csv", FINANCE_IMPORT_MAX_BYTES), null);
  });

  it("refuses other types, empty and oversized files", () => {
    assert.match(checkFinanceFile("statement.pdf", 10)!, /\.ofx/);
    assert.match(checkFinanceFile("noext", 10)!, /\.ofx/);
    assert.match(checkFinanceFile("a.csv", 0)!, /empty/);
    assert.match(checkFinanceFile("a.csv", FINANCE_IMPORT_MAX_BYTES + 1)!, /4 MiB/);
  });
});

describe("financeImportSummary", () => {
  it("counts what was stored and what was already there", () => {
    assert.equal(
      financeImportSummary(result({ transactions: 12, balances: 1, stored: 13 })),
      "Imported 12 transactions and 1 balance.",
    );
    assert.equal(
      financeImportSummary(result({ transactions: 3, stored: 2, duplicates: 1, errors: 1 })),
      "Imported 3 transactions (1 already here). 1 row was skipped.",
    );
    assert.equal(
      financeImportSummary(result({ transactions: 1, stored: 0, duplicates: 1 })),
      "Already up to date: nothing new in this statement.",
    );
  });
});

describe("financeImportBody", () => {
  it("sends only the file name and text: never a domain or trust", () => {
    assert.deepEqual(Object.keys(financeImportBody("a.ofx", "x")).sort(), ["content", "filename"]);
  });
});

describe("Settings → Connections", () => {
  it("loads the Finance import card lazily, off the core bundle", () => {
    const setup = readFileSync(new URL("./setup/ConnectionsSection.tsx", import.meta.url), "utf8");
    assert.match(setup, /lazy\(\(\) =>\s*import\("\.\.\/FinanceImport"\)/);
    const setupFiles = [
      "./Setup.tsx",
      ...readdirSync(new URL("./setup/", import.meta.url))
        .filter((name) => name.endsWith(".ts") || name.endsWith(".tsx"))
        .map((name) => `./setup/${name}`),
    ];
    for (const file of setupFiles) {
      const text = readFileSync(new URL(file, import.meta.url), "utf8");
      assert.doesNotMatch(text, /^import .*from ["']\.\.?\/FinanceImport["']/m, `${file} eagerly imports FinanceImport`);
    }
  });
});
