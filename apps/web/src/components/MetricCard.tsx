import { type Tone, toneText } from "./ui";

/** One number or state with its name, optionally leading to the place that explains it. */
export function MetricCard({
  label,
  value,
  detail,
  tone = "neutral",
  onOpen,
}: {
  label: string;
  value: string | number | undefined;
  detail?: string;
  tone?: Tone;
  onOpen?: () => void;
}) {
  const content = (
    <>
      <span className="text-muted">{label}</span>
      <span
        className={`text-2xl font-semibold tracking-tight tabular-nums ${tone === "neutral" ? "" : toneText[tone]}`}
      >
        {value ?? "–"}
      </span>
      {detail && <span className="text-xs text-muted">{detail}</span>}
    </>
  );
  const look = "flex min-w-0 flex-col gap-1 rounded-xl border border-line bg-panel p-4 text-left";
  return onOpen ? (
    <button type="button" onClick={onOpen} className={`${look} transition-colors hover:bg-raised`}>
      {content}
    </button>
  ) : (
    <div className={look}>{content}</div>
  );
}
