/**
 * Issue #69: Pulse's actionable insights. Pure, so `node --test` covers it without React.
 */

/** The daemon's snooze bounds (`POST /insights/:id/snooze`): 1 minute to 7 days. */
export const MAX_SNOOZE_MINUTES = 7 * 24 * 60;
/** "Snooze 1h". */
export const HOUR_SNOOZE_MINUTES = 60;
/** "Tomorrow" means this local hour of the next day. */
export const TOMORROW_HOUR = 9;

/** Minutes from `now` until 09:00 local time tomorrow, within the daemon's bounds. */
export function minutesUntilTomorrowMorning(now: Date): number {
  const tomorrow = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, TOMORROW_HOUR);
  const minutes = Math.ceil((tomorrow.getTime() - now.getTime()) / 60_000);
  return Math.min(MAX_SNOOZE_MINUTES, Math.max(1, minutes));
}

/** Whether an insight belongs in Pulse's list: not acknowledged and not snoozed at `now`. */
export function isActiveInsight(
  insight: { acknowledged: boolean; snoozed_until?: string | null },
  now: number,
): boolean {
  if (insight.acknowledged) return false;
  const until = insight.snoozed_until ? Date.parse(insight.snoozed_until) : Number.NaN;
  return !(until > now);
}
