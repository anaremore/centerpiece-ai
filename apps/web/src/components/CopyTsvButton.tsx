import { Check, Copy } from "lucide-react";
import { useEffect, useState } from "react";

/**
 * Issue #71: copies a table as TSV, which Excel, Google Sheets and Numbers paste into cells, with a
 * brief `Copied`. `tsv` runs on click, so a table pays nothing until it is copied.
 */
export function CopyTsvButton({ tsv, label }: { tsv: () => string; label: string }) {
  const [copiedCount, setCopiedCount] = useState(0);
  const copied = copiedCount > 0;
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopiedCount(0), 1500);
    return () => clearTimeout(timer);
  }, [copied, copiedCount]);
  return (
    <button
      type="button"
      aria-label={copied ? "Copied" : `Copy ${label} as TSV`}
      title={copied ? "Copied" : "Copy as tab-separated values (pastes into spreadsheets)"}
      onClick={() => {
        void navigator.clipboard?.writeText(tsv()).then(
          () => setCopiedCount((n) => n + 1),
          () => {},
        );
      }}
      className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs text-muted transition-colors hover:bg-raised hover:text-text"
    >
      {copied ? <Check aria-hidden className="size-3.5 text-local" /> : <Copy aria-hidden className="size-3.5" />}
      {copied ? "Copied" : "Copy TSV"}
    </button>
  );
}
