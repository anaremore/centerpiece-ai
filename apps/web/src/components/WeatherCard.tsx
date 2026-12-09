/**
 * The `weather` card (Issue #109): current conditions and up to 5-day forecast from Open-Meteo.
 * Every field is untrusted plain text rendered strictly as React text nodes — no HTML, no links,
 * no images. Uses Warm Obsidian / Mineral Ink tokens (`bg-raised`, `text-text`, `text-muted`,
 * `ring-line`, `tabular-nums`).
 */
import type { ResponseCard } from "../api";
import { shortDate, untrustedText, weatherDays } from "./cardModel";

export function WeatherBody({
  card,
  compact,
}: {
  card: Extract<ResponseCard, { kind: "weather" }>;
  compact?: boolean;
}) {
  const location = untrustedText(card.location, 80);
  const currentTemp = untrustedText(card.current_temp, 24);
  const feelsLike = untrustedText(card.feels_like, 24);
  const condition = untrustedText(card.condition, 80);
  const high = untrustedText(card.high, 24);
  const low = untrustedText(card.low, 24);
  const days = weatherDays(card);

  return (
    <div className="flex flex-col gap-2.5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <div className="flex min-w-0 items-baseline gap-2.5">
          {currentTemp && (
            <span className="text-2xl font-semibold tracking-tight text-text tabular-nums">
              {currentTemp}
            </span>
          )}
          <div className="min-w-0">
            {location && <p className="truncate text-sm font-medium text-text">{location}</p>}
            {condition && <p className="truncate text-xs text-muted">{condition}</p>}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-xs text-muted tabular-nums">
          {feelsLike && <span>Feels like {feelsLike}</span>}
          {(high || low) && (
            <span>
              H {high || "—"} · L {low || "—"}
            </span>
          )}
        </div>
      </div>

      {days.length > 0 && (
        <ul
          className={
            compact
              ? "grid grid-cols-1 gap-1.5"
              : "grid grid-cols-1 gap-1.5 @[360px]:grid-cols-5"
          }
        >
          {days.map((day, index) => (
            <li
              key={`${day.date}-${index}`}
              className={
                compact
                  ? "flex items-center justify-between gap-2 rounded-lg bg-raised px-2.5 py-1.5 text-xs ring-1 ring-line ring-inset"
                  : "flex items-center justify-between gap-2 rounded-lg bg-raised px-2.5 py-1.5 text-xs ring-1 ring-line ring-inset @[360px]:flex-col @[360px]:items-start @[360px]:gap-0.5"
              }
            >
              <span className="font-medium text-text tabular-nums">
                {shortDate(day.date) || day.date}
              </span>
              <span className="min-w-0 truncate text-muted">{day.condition}</span>
              <span className="shrink-0 text-text tabular-nums">
                {day.high}
                {day.low && <span className="text-muted"> / {day.low}</span>}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
