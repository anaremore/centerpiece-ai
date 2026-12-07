/**
 * Issue #72: Settings → Notifications. Pure, so `node --test` covers it without React.
 */

import type { NotificationPrefsPatch, RuleMode } from "../api";

/**
 * The fixed privacy line under the panel's title. Notifications carry metadata only (the app
 * name and a count), and no preference can change that.
 */
export function privacyPreview(appName: string): string {
  return `Notifications only say '${appName} - 1 item in Pulse needs your attention.' Never what it's about.`;
}

/** `HH:MM`, `00:00` to `23:59`, exactly as the daemon accepts it. */
export function isClockTime(text: string): boolean {
  return /^(?:[01]\d|2[0-3]):[0-5]\d$/u.test(text);
}

/** A daily cap the daemon accepts: a whole number within its bounds. */
export function isValidCap(value: number, min: number, max: number): boolean {
  return Number.isInteger(value) && value >= min && value <= max;
}

/** The choices for one rule; `auto` is "no choice": the default policy. */
export const RULE_MODES: readonly { value: RuleMode; label: string }[] = [
  { value: "auto", label: "Default" },
  { value: "now", label: "Right away" },
  { value: "digest", label: "Daily digest" },
  { value: "pulse_only", label: "Pulse only" },
  { value: "off", label: "Off" },
];

/** The `PUT` that sets one rule's mode (`auto` clears the user's choice). */
export function ruleModePatch(ruleId: string, mode: RuleMode): NotificationPrefsPatch {
  return { rule_overrides: { [ruleId]: mode === "auto" ? null : mode } };
}

/** Whether quiet hours run past midnight (e.g. 22:00–07:00). */
export function quietWraps(start: string, end: string): boolean {
  return start > end;
}
