import { type ReactNode, useRef } from "react";
import { tableToTsv } from "../lib/tsv";
import { CopyTsvButton } from "./CopyTsvButton";

export interface Column<Row> {
  id: string;
  header: string;
  cell: (row: Row) => ReactNode;
  /** Optional explicit plain-text value for TSV copy (Issue #71). */
  tsv?: (row: Row) => string;
  /** Takes the remaining width and may wrap. */
  grow?: boolean;
  /** Left out on narrow screens. */
  secondary?: boolean;
}

/** Extracts readable plain text from a rendered table cell, handling form controls & stacked spans. */
function cellText(cell: HTMLTableCellElement): string {
  const checked = cell.querySelector<HTMLInputElement>('input[type="radio"]:checked');
  if (checked) return (checked.closest("label")?.textContent ?? checked.value).trim();
  const select = cell.querySelector<HTMLSelectElement>("select");
  if (select) return (select.selectedOptions[0]?.textContent ?? select.value).trim();
  const input = cell.querySelector<HTMLInputElement>('input:not([type="radio"]):not([type="checkbox"])');
  if (input) return input.value.trim();
  const parts: string[] = [];
  const walk = (node: Node) => {
    if (node.nodeType === Node.TEXT_NODE) {
      const text = node.textContent?.trim();
      if (text) parts.push(text);
      return;
    }
    if (node.nodeType !== Node.ELEMENT_NODE) return;
    const el = node as HTMLElement;
    if (el.tagName === "BUTTON" || el.tagName === "SUMMARY" || el.classList.contains("sr-only")) return;
    for (const child of el.childNodes) walk(child);
  };
  walk(cell);
  return parts.join(" ");
}

/**
 * Rows of uniform records, with a 1-click Copy TSV once there are rows (Issue #71).
 *
 * Issue #94: with `mobileRow`, a phone (below `md`) gets a stacked single-column list instead of a
 * table to scroll sideways. The table stays in the DOM (hidden), so Copy TSV still reads it.
 */
export function DataTable<Row>({
  label,
  columns,
  rows,
  rowKey,
  empty,
  mobileRow,
}: {
  label: string;
  columns: Column<Row>[];
  rows: Row[] | undefined;
  rowKey: (row: Row) => string;
  empty: ReactNode;
  /** Issue #94: one row as a phone shows it, in place of the table below `md`. */
  mobileRow?: (row: Row) => ReactNode;
}) {
  const cellLook = (column: Column<Row>) =>
    `px-3 py-3 md:py-2 first:pl-4 last:pr-4 ${column.grow ? "w-full min-w-24" : "whitespace-nowrap"} ${column.secondary ? "max-md:hidden" : ""}`;
  const tableRef = useRef<HTMLTableElement>(null);
  // The body as shown (columns hidden on narrow screens included), read when copied.
  const tsv = () => {
    const trs = Array.from(tableRef.current?.tBodies[0]?.rows ?? []);
    return tableToTsv(
      columns.map((column) => column.header),
      (rows ?? []).map((row, rowIndex) =>
        columns.map((column, colIndex) => {
          if (column.tsv) return column.tsv(row);
          const cell = trs[rowIndex]?.cells[colIndex];
          return cell ? cellText(cell) : "";
        }),
      ),
    );
  };
  return (
    <div className="flex flex-col gap-1">
      {mobileRow && (
        <ul aria-label={label} className="flex flex-col divide-y divide-line rounded-xl border border-line bg-panel md:hidden">
          {rows?.map((row) => (
            <li key={rowKey(row)} className="cv-row min-w-0 px-4 py-3">
              {mobileRow(row)}
            </li>
          ))}
          {rows?.length === 0 && <li className="px-4 py-8 text-center text-muted">{empty}</li>}
          {!rows && (
            <li aria-busy="true" className="px-4 py-3">
              <span className="block h-11 rounded-lg bg-raised motion-safe:animate-pulse" />
            </li>
          )}
        </ul>
      )}
      <div
        className={`overflow-x-auto rounded-xl border border-line bg-panel ${mobileRow ? "max-md:hidden" : ""}`}
      >
        <table ref={tableRef} aria-label={label} className="w-full border-collapse text-left">
          <thead>
            <tr className="border-b border-line text-xs text-muted">
              {columns.map((column) => (
                <th key={column.id} scope="col" className={`font-medium ${cellLook(column)}`}>
                  {column.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {rows?.map((row) => (
              <tr key={rowKey(row)}>
                {columns.map((column) => (
                  <td key={column.id} className={`align-middle ${cellLook(column)}`}>
                    {column.cell(row)}
                  </td>
                ))}
              </tr>
            ))}
            {rows?.length === 0 && (
              <tr>
                <td colSpan={columns.length} className="px-4 py-8 text-center text-muted">
                  {empty}
                </td>
              </tr>
            )}
            {!rows && (
              <tr>
                <td colSpan={columns.length} className="px-4 py-8 text-center text-muted">
                  Loading…
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {rows && rows.length > 0 && (
        <div className="flex justify-end">
          <CopyTsvButton tsv={tsv} label={label} />
        </div>
      )}
    </div>
  );
}
