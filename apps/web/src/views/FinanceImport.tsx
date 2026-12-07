import { useState, type DragEvent } from "react";
import { apiJson } from "../api";
import { ErrorNote } from "../components/ui";
import { useAction } from "../hooks";
import {
  FINANCE_IMPORT_ACCEPT,
  checkFinanceFile,
  financeImportBody,
  financeImportSummary,
  type FinanceImportResult,
} from "./financeImportModel";

/**
 * Issue #76: drop (or pick) one bank statement, an `.ofx`, `.qfx` or bank `.csv`, and it is
 * imported read-only as untrusted Finance data on this machine. Loaded lazily from Settings →
 * Connections so the core bundle does not grow.
 */
export function FinanceImport() {
  const action = useAction();
  const [note, setNote] = useState<string>();
  const [dragging, setDragging] = useState(false);

  const send = (file: File) =>
    void action.run(async () => {
      setNote(undefined);
      const problem = checkFinanceFile(file.name, file.size);
      if (problem) throw new Error(problem);
      const bytes = new Uint8Array(await file.arrayBuffer());
      let text: string;
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      } catch {
        text = new TextDecoder("windows-1252").decode(bytes);
      }
      const result = await apiJson<FinanceImportResult>(
        "POST",
        "/finance/import",
        financeImportBody(file.name, text),
      );
      setNote(financeImportSummary(result));
    });

  const onDrop = (event: DragEvent<HTMLLabelElement>) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files[0];
    if (file) send(file);
  };

  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-panel p-3">
      <p className="font-medium">Import a bank statement</p>
      <p className="text-muted">
        OFX, QFX or a bank CSV export (one amount column, or debit and credit). Read once,
        stored encrypted on this machine; importing the same statement again adds nothing.
      </p>
      <label
        className={`flex cursor-pointer flex-col items-center gap-1 rounded-lg border border-dashed p-4 text-center ${
          dragging ? "border-line-strong bg-raised" : "border-line"
        } ${action.busy ? "opacity-60" : ""}`}
        onDragOver={(event) => {
          event.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
      >
        <span>{action.busy ? "Importing…" : "Drop a statement here, or choose a file"}</span>
        <input
          type="file"
          accept={FINANCE_IMPORT_ACCEPT}
          className="sr-only"
          disabled={action.busy}
          onChange={(event) => {
            const file = event.target.files?.[0];
            if (file) send(file);
            event.target.value = "";
          }}
        />
      </label>
      {note && (
        <p role="status" className="text-muted">
          {note}
        </p>
      )}
      <ErrorNote>{action.error}</ErrorNote>
    </div>
  );
}
