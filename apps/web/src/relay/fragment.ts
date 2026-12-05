/**
 * Takes a pairing URL's fragment (`/pair#relay=…&room=…&daemon_pk=…&psk=…&exp=…`, see
 * `QrOffer::url` in `crates/core-e2ee/src/pairing.rs`) out of the address bar and the history entry.
 *
 * `main.tsx` imports this module first and it has no imports of its own, so it runs before React
 * renders and before any other module can make a request. The secret then exists only in this
 * module's memory until the pairing view takes it, once.
 */

export const PAIR_PATH = "/pair";

/** Minimal view of `window.location` and `window.history`, so tests can pass fakes. */
export interface PageLocation {
  readonly location: { pathname: string; search: string; hash: string; href: string };
  readonly history: { replaceState(data: unknown, unused: string, url?: string): void };
}

/**
 * If the page is `/pair` with a fragment, returns the full URL and scrubs the fragment. Any other
 * page is left alone, as is `/pair` without a fragment.
 */
export function scrubPairFragment(page: PageLocation): string | null {
  const { location, history } = page;
  if (location.pathname !== PAIR_PATH || location.hash.length <= 1) return null;
  const url = location.href;
  // The query is dropped too: a pairing URL never has one (`QrInvite::parse` refuses it), so
  // keeping it could only keep something an attacker put there.
  history.replaceState(null, "", PAIR_PATH);
  return url;
}

let pending: string | null =
  typeof window === "undefined" ? null : scrubPairFragment(window);

/** The scrubbed pairing URL, once. */
export function takePairUrl(): string | null {
  const url = pending;
  pending = null;
  return url;
}

/** Whether the app was opened for pairing. */
export function openedForPairing(): boolean {
  return typeof window !== "undefined" && window.location.pathname === PAIR_PATH;
}
