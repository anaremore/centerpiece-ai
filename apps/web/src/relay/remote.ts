/**
 * Whether this page talks to the daemon over loopback (the default, unchanged) or through the relay
 * as a paired device. Small on purpose: it is in the main bundle, and the relay code, the key store
 * and the WASM module load only when they are needed.
 */

import { useSyncExternalStore } from "react";
import { openedForPairing } from "./fragment.ts";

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

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function initialMode(): RemoteMode {
  if (typeof window === "undefined") return "local";
  if ("__TAURI_INTERNALS__" in window) return "local";
  // The daemon only ever serves the app on loopback; any other origin is the remote web app.
  if (LOOPBACK_HOSTS.has(window.location.hostname)) return "local";
  return openedForPairing() ? "pair" : "checking";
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

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useRemote(): RemoteState {
  return useSyncExternalStore(subscribe, () => state);
}

/** Resumes a stored pairing, once, if this is the remote web app. */
export function startRemote() {
  if (state.mode !== "checking") return;
  void import("./remoteSession.ts").then(
    (session) => session.resume(),
    () => setRemoteState({ mode: "pair", problem: "The relay client could not be loaded." }),
  );
}
