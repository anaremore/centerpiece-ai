import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { tableToTsv, tsvCell } from "./tsv.ts";

/** Issue #71: tables copied as TSV paste into spreadsheet cells. */
describe("tableToTsv", () => {
  it("writes headers then rows, tab-separated, one row per line", () => {
    assert.equal(
      tableToTsv(["Name", "Amount"], [["Coffee", "-4.50"], ["Salary", "2000"]]),
      "Name\tAmount\nCoffee\t-4.50\nSalary\t2000",
    );
  });

  it("keeps an embedded tab, line break or CR from starting a new cell or row", () => {
    const tsv = tableToTsv(["A\tB", "C"], [["one\ttwo", "line1\nline2"], ["cr\r\nlf", "x\ry"]]);
    assert.equal(tsv, "A B\tC\none two\tline1 line2\ncr lf\tx y");
    const lines = tsv.split("\n");
    assert.equal(lines.length, 3, "one line per row");
    for (const line of lines) assert.equal(line.split("\t").length, 2, `two cells in ${line}`);
    assert.doesNotMatch(tsv, /\r/u);
  });

  it("keeps empty cells as empty columns and pads short rows to the header width", () => {
    assert.equal(tableToTsv(["A", "B", "C"], [["", "x", ""], ["only"]]), "A\tB\tC\n\tx\t\nonly\t\t");
  });

  it("writes null, undefined and numbers as text", () => {
    assert.equal(tableToTsv(["n", "u", "num"], [[null, undefined, 42]]), "n\tu\tnum\n\t\t42");
  });

  it("gives just the header line for a table without rows", () => {
    assert.equal(tableToTsv(["A", "B"], []), "A\tB");
  });
});

describe("tsvCell", () => {
  it("collapses whitespace runs and trims", () => {
    assert.equal(tsvCell("  a \t\t b\n\n c  "), "a b c");
    assert.equal(tsvCell(" nbsp sep"), "nbsp sep");
  });
});
