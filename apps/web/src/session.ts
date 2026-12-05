import { useSyncExternalStore } from "react";
import { clearResourceCache } from "./hooks";

/**
 * Whether this browser has a session with the daemon. The session itself is an `HttpOnly` cookie
 * that scripts cannot read; the page never holds the access token.
 */
export type SessionStatus = "checking" | "signed_in" | "signed_out";

/** Sent with every API request. Pages of other origins cannot add it, so the cookie alone is useless. */
export const CSRF_HEADERS = { "x-cp-csrf": "1" } as const;

const LEGACY_KEY = `${import.meta.env.VITE_SLUG}.token`;
const TICKET = /^[A-Za-z0-9_-]{43}$/;

const listeners = new Set<() => void>();
let status: SessionStatus = "checking";
let rejected = false;
/** Changes with every sign-in, so that the app starts over with a fresh state. */
let epoch = 0;

function changed() {
  listeners.forEach((listener) => listener());
}

/**
 * Takes a launch ticket out of `#launch=…` and out of the address bar, history and any later
 * `Referer` at once, before anything else runs. It is good for one use within a minute.
 */
function takeLaunchTicket(): string | null {
  if (!location.hash.startsWith("#launch=")) return null;
  const ticket = location.hash.slice("#launch=".length);
  history.replaceState(null, "", location.pathname + location.search);
  return TICKET.test(ticket) ? ticket : null;
}

/** A token kept by earlier versions in web storage. It is exchanged for a cookie once and erased. */
function takeLegacyToken(): string | null {
  try {
    const token = sessionStorage.getItem(LEGACY_KEY) ?? localStorage.getItem(LEGACY_KEY);
    sessionStorage.removeItem(LEGACY_KEY);
    localStorage.removeItem(LEGACY_KEY);
    return token;
  } catch {
    return null; // Storage is blocked.
  }
}

const launchTicket = takeLaunchTicket();

async function post(path: string, body?: unknown): Promise<Response> {
  return fetch(`/api/v1/auth/${path}`, {
    method: "POST",
    credentials: "same-origin",
    headers:
      body === undefined ? CSRF_HEADERS : { ...CSRF_HEADERS, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/** The current sign-in or sign-out. A request remembers it, so that its late answer cannot end a
 * session that started after it was sent. */
export function currentEpoch(): number {
  return epoch;
}

export function markSignedIn() {
  clearResourceCache(); // A new session never sees what an earlier one loaded.
  status = "signed_in";
  rejected = false;
  epoch += 1;
  changed();
}

/**
 * After the daemon turned the session down (`refused`) or the user locked the browser.
 * `sentAt` is the epoch a refused request was sent in; answers from an earlier one are ignored.
 */
export function markSignedOut(refused = false, sentAt?: number) {
  if (sentAt !== undefined && sentAt !== epoch) return;
  clearResourceCache(); // Locking or losing the session wipes cached personal data from memory.
  if (status === "signed_out" && rejected === refused) return;
  status = "signed_out";
  rejected = refused;
  epoch += 1;
  changed();
}

/** Exchanges a pasted access token for a session cookie. `false` if the daemon refused it. Throws
 * an `Error` whose message says what went wrong otherwise. */
export async function signInWithToken(token: string): Promise<boolean> {
  let response: Response;
  try {
    response = await post("token-session", { token });
  } catch {
    throw new Error("The daemon is not answering. Check that it is running.");
  }
  if (response.ok) {
    markSignedIn();
    return true;
  }
  if (response.status === 401) return false;
  const message = await response.json().then(
    (payload) => payload?.error?.message,
    () => undefined,
  );
  throw new Error(message ?? `The daemon answered with status ${response.status}.`);
}

/** Ends this browser's session on the daemon, which also removes the cookie. */
export async function signOut() {
  clearResourceCache();
  try {
    await post("logout");
  } finally {
    markSignedOut();
  }
}

/** Runs once at start: in Tauri the Rust backend authenticates over loopback; in browsers check
 * a launch ticket first, then an earlier token, then an existing cookie. */
async function start() {
  if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
    markSignedIn();
    return;
  }
  try {
    if (launchTicket && (await post("claim-ticket", { ticket: launchTicket })).ok) {
      markSignedIn();
      return;
    }
    const legacy = takeLegacyToken();
    if (legacy && (await signInWithToken(legacy))) return;
    const probe = await fetch("/api/v1/auth/session", {
      credentials: "same-origin",
      headers: CSRF_HEADERS,
    });
    if (probe.ok) markSignedIn();
    else markSignedOut(false);
  } catch {
    markSignedOut(false); // The daemon is not answering; the sign-in page says how to start it.
  }
}

void start();

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useSession() {
  return {
    status: useSyncExternalStore(subscribe, () => status),
    rejected: useSyncExternalStore(subscribe, () => rejected),
    epoch: useSyncExternalStore(subscribe, () => epoch),
  };
}
