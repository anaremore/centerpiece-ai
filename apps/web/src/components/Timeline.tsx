import type { ReactNode } from "react";
import { formatDate } from "../labels";
import { type Tone, toneText } from "./ui";

export interface TimelineItem {
  id: string;
  title: string;
  /** Text, or (Issue #65) an inline editor in its place. */
  body?: ReactNode;
  /** ISO 8601 */
  at: string;
  tone?: Tone;
  badges?: ReactNode;
  actions?: ReactNode;
}

/** Dated entries in the order given. */
export function Timeline({
  label,
  items,
  empty,
}: {
  label: string;
  items: TimelineItem[] | undefined;
  empty: ReactNode;
}) {
  if (!items?.length) {
    return (
      <div className="rounded-xl border border-dashed border-line px-4 py-8 text-center text-muted">
        {items ? empty : "Loading…"}
      </div>
    );
  }
  return (
    <ol aria-label={label} className="flex flex-col">
      {items.map((item) => (
        // Issue #82: `cv-row` skips rendering the rows scrolled far out of view.
        <li key={item.id} className="cv-row group relative flex gap-4 pb-5 last:pb-0">
          <span className={`flex w-2 shrink-0 flex-col items-center ${toneText[item.tone ?? "neutral"]}`}>
            <span className="mt-1.5 size-2 shrink-0 rounded-full bg-current" />
            <span className="mt-1.5 -mb-5 w-px grow bg-line group-last:hidden" />
          </span>
          <div className="min-w-0 grow">
            <div className="flex flex-wrap items-baseline justify-between gap-x-3">
              <h3 className="font-medium wrap-anywhere">{item.title}</h3>
              <time dateTime={item.at} className="text-xs text-muted tabular-nums">
                {formatDate(item.at)}
              </time>
            </div>
            {item.body && (
              <div className="mt-1 max-w-prose whitespace-pre-wrap text-muted wrap-anywhere">
                {item.body}
              </div>
            )}
            {(item.badges || item.actions) && (
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                {item.badges && <div className="flex flex-wrap gap-1.5">{item.badges}</div>}
                {item.actions && <div className="flex flex-wrap gap-1.5">{item.actions}</div>}
              </div>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}
