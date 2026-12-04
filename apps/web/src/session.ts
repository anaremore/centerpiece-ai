import { useSyncExternalStore } from "react";

const KEY = `${import.meta.env.VITE_SLUG}.token`;
const listeners = new Set<() => void>();

let token = read();
let rejected = false;

function read(): string | null {
  try {
    return sessionStorage.getItem(KEY) ?? localStorage.getItem(KEY);
  } catch {
    return null; // Storage is blocked; the token then lives as long as the page.
  }
}

function changed() {
  listeners.forEach((listener) => listener());
}

export function getToken(): string | null {
  return token;
}

/** Keeps the token for this tab, or with `remember` until it is rejected. */
export function signIn(next: string, remember: boolean) {
  token = next;
  rejected = false;
  try {
    (remember ? localStorage : sessionStorage).setItem(KEY, next);
  } catch {
    // See `read`.
  }
  changed();
}

/** Forgets the token. `refused` is the one the daemon turned down, which may be outdated by now. */
export function signOut(refused?: string | null) {
  if (refused !== undefined && refused !== token) return;
  rejected = Boolean(refused);
  token = null;
  try {
    sessionStorage.removeItem(KEY);
    localStorage.removeItem(KEY);
  } catch {
    // See `read`.
  }
  changed();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useSession() {
  return {
    token: useSyncExternalStore(subscribe, () => token),
    rejected: useSyncExternalStore(subscribe, () => rejected),
  };
}
