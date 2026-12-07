/**
 * Issue #75: what the Health Connect card says and offers, from the companion's status. Pure, so
 * `node --test` covers every state without a phone.
 */

import type { HealthConnectStatus, HealthSyncSummary } from "../mobile/healthConnectPanel.ts";

export type HealthConnectAction = "connect" | "sync" | null;

export interface HealthConnectView {
  badge: { label: string; tone: "neutral" | "local" | "ask" };
  detail: string;
  /** The main button; `null` when there is nothing the app can do (Health Connect missing). */
  action: HealthConnectAction;
  /** Shown next to "Sync now" when some types are still off: ask again for the rest. */
  canAskMore: boolean;
}

/** Plain names of the record types, in the order the shim reads them. */
const TYPE_LABELS: Readonly<Record<string, string>> = {
  StepsRecord: "steps",
  SleepSessionRecord: "sleep",
  RestingHeartRateRecord: "resting heart rate",
  ExerciseSessionRecord: "workouts",
  WeightRecord: "weight",
  NutritionRecord: "meals and macros",
};

export function grantedLabel(granted: readonly string[]): string {
  const names = Object.keys(TYPE_LABELS)
    .filter((type) => granted.includes(type))
    .map((type) => TYPE_LABELS[type]!);
  if (names.length === 0) return "nothing yet";
  if (names.length === 1) return names[0]!;
  return `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
}

export function healthConnectView(status: HealthConnectStatus): HealthConnectView {
  if (!status.available) {
    return {
      badge: { label: status.needsUpdate ? "Update needed" : "Not available", tone: "neutral" },
      detail: status.needsUpdate
        ? "Update Health Connect from the Play Store, then come back here."
        : "Health Connect is not available on this phone.",
      action: null,
      canAskMore: false,
    };
  }
  if (status.granted.length === 0) {
    return {
      badge: { label: "Not connected", tone: "ask" },
      detail: "Choose what to share: sleep, steps, workouts, resting heart rate, weight, and meals and macros.",
      action: "connect",
      canAskMore: false,
    };
  }
  return {
    badge: { label: status.connected ? "Connected" : "Partly connected", tone: "local" },
    detail: `Reading ${grantedLabel(status.granted)}.`,
    action: "sync",
    canAskMore: !status.connected,
  };
}

/** "Synced just now" style line for the last sync of this run. */
export function lastSyncLabel(lastSyncAt: number | null, now: number): string | null {
  if (lastSyncAt === null) return null;
  const minutes = Math.max(0, Math.floor((now - lastSyncAt) / 60_000));
  if (minutes < 1) return "Last synced just now";
  if (minutes < 60) return `Last synced ${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  return `Last synced ${hours} h ago`;
}

export function syncResultLabel(summary: HealthSyncSummary): string {
  if (summary.failed) return "Could not sync right now. It will try again when the app opens.";
  if (summary.queued === 0 && summary.sent === 0) return "Up to date.";
  if (summary.sent === 0) return "Saved on this phone; it will be sent once your computer is reachable.";
  return `Sent ${summary.sent} ${summary.sent === 1 ? "update" : "updates"}.`;
}

/** The parts of a background sync result the card needs (`BackgroundSyncResult`). */
export interface SyncResultLike {
  queued: number;
  drain: { sent: number } | null;
  errors: Partial<Record<string, string>>;
}

export function summarizeSync(result: SyncResultLike): HealthSyncSummary {
  return {
    queued: result.queued,
    sent: result.drain?.sent ?? 0,
    failed: result.errors.health !== undefined || result.errors.drain !== undefined,
  };
}
