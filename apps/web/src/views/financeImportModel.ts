/**
 * Issue #76: the pure parts of the one-drop Finance import card (`FinanceImport.tsx`), which
 * sends one bank statement (OFX, QFX or a bank CSV) to `POST /finance/import`.
 */

/** The daemon's cap on one statement (`MAX_FINANCE_IMPORT_BYTES`). */
export const FINANCE_IMPORT_MAX_BYTES = 4 * 1024 * 1024;

/** What the file picker offers. */
export const FINANCE_IMPORT_ACCEPT = ".ofx,.qfx,.csv";

const EXTENSIONS = ["ofx", "qfx", "csv"];

/** What `POST /finance/import` answers. */
export interface FinanceImportResult {
  format: "ofx" | "bank_csv";
  transactions: number;
  balances: number;
  stored: number;
  duplicates: number;
  errors: number;
  error_samples: string[];
}

/** Why `file` cannot be imported, or `null` when it may be sent. */
export function checkFinanceFile(name: string, size: number): string | null {
  const ext = name.includes(".") ? name.split(".").pop()!.toLowerCase() : "";
  if (!EXTENSIONS.includes(ext)) return "Choose an .ofx, .qfx or .csv bank statement.";
  if (size <= 0) return "That file is empty.";
  if (size > FINANCE_IMPORT_MAX_BYTES) return "That file is larger than 4 MiB.";
  return null;
}

/** The request body for one file's text. */
export function financeImportBody(name: string, content: string): { filename: string; content: string } {
  return { filename: name, content };
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** One line for the card after an import. */
export function financeImportSummary(result: FinanceImportResult): string {
  const skipped =
    result.errors > 0 ? ` ${plural(result.errors, "row was", "rows were")} skipped.` : "";
  if (result.stored === 0) {
    return `Already up to date: nothing new in this statement.${skipped}`;
  }
  const parts = [plural(result.transactions, "transaction", "transactions")];
  if (result.balances > 0) parts.push(plural(result.balances, "balance", "balances"));
  const already = result.duplicates > 0 ? ` (${result.duplicates} already here)` : "";
  return `Imported ${parts.join(" and ")}${already}.${skipped}`;
}
