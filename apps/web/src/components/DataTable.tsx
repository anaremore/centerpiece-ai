import { type ReactNode, useRef } from "react";
import { tableToTsv } from "../lib/tsv";
import { CopyTsvButton } from "./CopyTsvButton";

export interface Column<Row> {
  id: string;
  header: string;
  cell: (row: Row) => ReactNode;
  /** Takes the remaining width and may wrap. */
  grow?: boolean;
  /** Left out on narrow screens. */
  secondary?: boolean;
}

/** The text of each cell of a table row, as shown. */
function rowText(row: HTMLTableRowElement): string[] {
  return Array.from(row.cells, (cell) => cell.textContent ?? "");
}

/** Rows of uniform records, with a 1-click Copy TSV once there are rows (Issue #71). */
export function DataTable<Row>({
  label,
  columns,
  rows,
  rowKey,
  empty,
}: {
  label: string;
  columns: Column<Row>[];
  rows: Row[] | undefined;
  rowKey: (row: Row) => string;
  empty: ReactNode;
}) {
  const cellLook = (column: Column<Row>) =>
    `px-3 py-3 md:py-2 first:pl-4 last:pr-4 ${column.grow ? "w-full min-w-24" : "whitespace-nowrap"} ${column.secondary ? "max-md:hidden" : ""}`;
  const tableRef = useRef<HTMLTableElement>(null);
  // The body as shown (columns hidden on narrow screens included), read when copied.
  const tsv = () =>
    tableToTsv(
      columns.map((column) => column.header),
      Array.from(tableRef.current?.tBodies[0]?.rows ?? [], rowText),
    );
  return (
    <div className="flex flex-col gap-1">
      <div className="overflow-x-auto rounded-xl border border-line bg-panel">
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
