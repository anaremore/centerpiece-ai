/**
 * Issue #71: tables copied as TSV, which Excel, Google Sheets and Numbers paste into cells. Pure,
 * so `node --test` checks it. Kept apart from `exportModel.ts` so the shared table components pull
 * in nothing else.
 */

/**
 * One cell on one line: a tab would start a new column and a line break a new row, so each run of
 * tabs, line breaks or other whitespace becomes a single space. Leading and trailing space goes.
 */
export function tsvCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  return String(value).replace(/\s+/gu, " ").trim();
}

/**
 * Headers then rows, tab-separated, one row per line (`\n`). A short row is padded to the header
 * width so every column lines up; a longer row keeps its extra cells.
 */
export function tableToTsv(headers: readonly unknown[], rows: readonly (readonly unknown[])[]): string {
  const width = headers.length;
  const line = (cells: readonly unknown[]) => {
    const padded = cells.length < width ? [...cells, ...Array(width - cells.length).fill("")] : cells;
    return padded.map(tsvCell).join("\t");
  };
  return [line(headers), ...rows.map(line)].join("\n");
}
