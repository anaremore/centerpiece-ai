import type { ReactNode } from "react";

export interface Column<Row> {
  id: string;
  header: string;
  cell: (row: Row) => ReactNode;
  /** Takes the remaining width and may wrap. */
  grow?: boolean;
  /** Left out on narrow screens. */
  secondary?: boolean;
}

/** Rows of uniform records. */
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
  return (
    <div className="overflow-x-auto rounded-xl border border-line bg-panel">
      <table aria-label={label} className="w-full border-collapse text-left">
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
  );
}
