/**
 * Issue #75: the Health Connect controls Settings shows on Android. `nativeEntry` registers them
 * once the companion has started (only when the native shim is installed); Settings subscribes, so
 * the card appears whether it mounts before or after that. The web, PWA and desktop builds never
 * register anything, so the card never shows there. No runtime imports: this module stays tiny and
 * only Settings and `nativeEntry` (both lazy chunks) load it.
 */

import type { HealthConnectBackgroundStatus, HealthConnectStatus } from "../../../mobile/src/bootstrap.ts";

export type { HealthConnectBackgroundStatus, HealthConnectStatus };

/** What the sync button reports: items sealed into the outbox and items delivered this run. */
export interface HealthSyncSummary {
  queued: number;
  sent: number;
  /** The health step or the delivery failed (codes only; nothing to show but "try again"). */
  failed: boolean;
}

export interface HealthConnectPanel {
  status(): Promise<HealthConnectStatus>;
  /** Health Connect's own permission sheet; resolves with the new status. */
  connect(): Promise<HealthConnectStatus>;
  /** One background sync now (health, shares, notifications → outbox → relay). */
  syncNow(): Promise<HealthSyncSummary>;
  /** Issue #89: the 4-hourly background check on or off; resolves with the new status. */
  setBackgroundSync(enabled: boolean): Promise<HealthConnectStatus>;
}

let current: HealthConnectPanel | null = null;
const listeners = new Set<() => void>();

export function setHealthConnectPanel(panel: HealthConnectPanel | null): void {
  current = panel;
  for (const listener of listeners) listener();
}

export function healthConnectPanel(): HealthConnectPanel | null {
  return current;
}

export function subscribeHealthConnectPanel(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
