/**
 * Which path the paired device's current connection took (Issue #86): `lan` (direct to the daemon
 * on the home network) or `relay`. `null` before the first connection, in a browser that cannot
 * use the LAN, and on the daemon's own machine. Only shown, never used to decide anything.
 */

import { useSyncExternalStore } from "react";

export type TransportPath = "lan" | "relay";

let current: TransportPath | null = null;
const listeners = new Set<() => void>();

export function setTransportPath(path: TransportPath | null): void {
  if (path === current) return;
  current = path;
  listeners.forEach((listener) => listener());
}

export function transportPath(): TransportPath | null {
  return current;
}

export function subscribeTransportPath(listener: () => void): () => void {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

export function useTransportPath(): TransportPath | null {
  return useSyncExternalStore(subscribeTransportPath, transportPath, () => null);
}

/** The quiet label in Settings → Devices. */
export const TRANSPORT_LABEL: Record<TransportPath, string> = {
  lan: "Direct (LAN)",
  relay: "Relay",
};
