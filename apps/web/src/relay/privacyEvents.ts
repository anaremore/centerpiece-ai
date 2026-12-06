/**
 * Privacy events the phone companion acts on (`apps/mobile/src/bootstrap.ts`): a panic forget wipes
 * the matching window of the encrypted outbox, an unpair wipes everything it holds on the phone.
 *
 * A tiny pub/sub with no runtime imports, so it costs the main bundle nearly nothing. On the web and
 * the desktop app nobody subscribes and an event goes nowhere. Events carry no content.
 */

export type PrivacyEvent =
  /** `POST /privacy/forget-recent` succeeded; `windowMs` is the window the daemon forgot. */
  | { type: "forget_recent"; windowMs: number }
  /** This device's stored pairing was cleared. */
  | { type: "unpair" };

export interface PrivacyEvents {
  subscribe(listener: (event: PrivacyEvent) => void): () => void;
}

const listeners = new Set<(event: PrivacyEvent) => void>();

export const privacyEvents: PrivacyEvents = {
  subscribe(listener) {
    listeners.add(listener);
    return () => listeners.delete(listener);
  },
};

/** Tells every listener. One that throws never stops the others (a wipe must always start). */
export function emitPrivacyEvent(event: PrivacyEvent): void {
  for (const listener of [...listeners]) {
    try {
      listener(event);
    } catch {
      // Nothing to report to: the next listener still runs.
    }
  }
}

/** The forget-recent windows in milliseconds, as the daemon reads them. */
export const FORGET_WINDOW_MS = { "15m": 15 * 60 * 1000, "1h": 60 * 60 * 1000 } as const;

/**
 * Clears the stored pairing, then announces the unpair, even if the clear failed: the companion's
 * own wipe also clears the key store, so a failed clear here is retried there, never skipped.
 */
export async function clearPairing(clear: () => Promise<void>): Promise<void> {
  try {
    await clear();
  } finally {
    emitPrivacyEvent({ type: "unpair" });
  }
}
