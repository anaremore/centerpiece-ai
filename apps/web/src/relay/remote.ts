/**
 * Whether this page talks to the daemon over loopback (the default, unchanged) or through the relay
 * as a paired device. Small on purpose: it is in the main bundle, and the relay code, the key store
 * and the WASM module load only when they are needed.
 */

import { useSyncExternalStore } from "react";
import { openedForPairing } from "./fragment.ts";
import { initialModeFor } from "./runtime.ts";

export type RemoteMode =
  /** Served by the daemon on this machine (or inside the desktop app): the relay is never used. */
  | "local"
  /** Looking for a stored pairing. */
  | "checking"
  /** Not paired, or pairing now. */
  | "pair"
  /** Paired; API requests go through the relay. */
  | "remote"
  /** The daemon did not accept this device. */
  | "rejected";

export interface RemoteState {
  mode: RemoteMode;
  /** Why the last attempt failed, for the pairing view. */
  problem: string | null;
  /** Changes whenever a new remote session starts, so views start over. */
  epoch: number;
}

function initialMode(): RemoteMode {
  // The daemon only ever serves the app on plaintext loopback; any other origin, the Capacitor
  // shell's `https://localhost` and `capacitor://localhost` included, is a paired device.
  return initialModeFor(typeof window === "undefined" ? undefined : window, openedForPairing());
}

let state: RemoteState = { mode: initialMode(), problem: null, epoch: 0 };
const listeners = new Set<() => void>();

export function setRemoteState(next: Partial<RemoteState>) {
  const epoch = next.mode === "remote" ? state.epoch + 1 : state.epoch;
  state = { ...state, problem: null, ...next, epoch };
  listeners.forEach((listener) => listener());
}

export function remoteState(): RemoteState {
  return state;
}

export function subscribeRemote(listener: () => void): () => void {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

export function useRemote(): RemoteState {
  return useSyncExternalStore(subscribeRemote, () => state);
}

/** Resumes a stored pairing, once, if this is the remote web app. */
export function startRemote() {
  if (state.mode !== "checking") return;
  void import("./remoteSession.ts").then(
    (session) => session.resume(),
    () => setRemoteState({ mode: "pair", problem: "The relay client could not be loaded." }),
  );
}
