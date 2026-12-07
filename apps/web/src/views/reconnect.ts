/**
 * Issue #67: what Chat does after a turn's stream ended badly (a phone switching from Wi-Fi to
 * 5G, an elevator). The hub keeps answering when the stream drops and stores the answer, so a
 * message is only put back in the composer once the stored history *confirms* it was not kept:
 * a reload that fails proves nothing, and sending it again would duplicate it.
 */

import type { Message } from "../api.ts";
import { ApiError } from "../apiCore.ts";
import { splitAttachmentBadges } from "../attachments.ts";

/**
 * `answered`: the message and an answer to it are stored. `stored`: the message only. `take_back`:
 * the message is not stored, back to the composer. `wait`: not settled yet, check again.
 */
export type Reconcile = "answered" | "stored" | "take_back" | "wait";

/** How long Chat keeps waiting for an answer the hub is still finishing (its grace is 60 s). */
export const RECONCILE_FOR_MS = 75_000;
export const RECONCILE_EVERY_MS = 3_000;

/** Errors that mean "the connection went", not "the hub refused": the turn may still be running. */
const LOST = new Set(["unreachable", "relay_unreachable", "relay_connection_lost", "relay_incomplete"]);

export function isConnectionLoss(cause: unknown): boolean {
  return !(cause instanceof ApiError) || LOST.has(cause.code);
}

/**
 * `stored` is the reloaded history, `null` when the reload failed. `sent` is the text sent, `lost`
 * whether the stream was cut off (rather than ended by the hub), `expired` whether the hub has
 * had longer than its grace to finish the answer.
 */
export function reconcile(
  stored: readonly Message[] | null,
  sent: string,
  lost: boolean,
  expired: boolean,
): Reconcile {
  // Unverified. After a lost stream the hub may well have kept the message (and be answering it):
  // wait. A turn the hub itself ended with an error that cannot be reloaded (a thread deleted
  // elsewhere) goes back, as before.
  if (stored === null) return lost ? "wait" : "take_back";
  const at = stored.findLastIndex((message) => message.role === "user");
  const last = stored[at];
  if (!last || splitAttachmentBadges(last.content).text !== sent) return "take_back";
  if (stored.slice(at + 1).some((message) => message.role === "assistant")) return "answered";
  // The answer to a cut-off stream may still be on its way: the hub finishes it.
  return lost && !expired ? "wait" : "stored";
}
