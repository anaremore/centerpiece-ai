import type { Approval, Insight } from "./api.ts";
import { isActiveInsight } from "./views/insightModel.ts";

/**
 * Issue #94: whether the Pulse nav item shows its quiet dot: a tool call waiting on the user, or
 * an urgent insight neither acknowledged nor snoozed. Silent otherwise (no count, no badge).
 * Unknown data (still loading, or a failed load) is silent too.
 */
export function needsAttention({
  approvals,
  insights,
  now,
}: {
  approvals?: readonly Pick<Approval, "status">[];
  insights?: readonly Pick<Insight, "severity" | "acknowledged" | "snoozed_until">[];
  now: number;
}): boolean {
  const waiting = approvals?.some((item) => item.status === "pending" || item.status === "approved");
  const urgent = insights?.some((insight) => insight.severity === "urgent" && isActiveInsight(insight, now));
  return Boolean(waiting || urgent);
}

/** How often a visible app re-checks, on top of focus, coming back and leaving Pulse. */
export const ATTENTION_POLL_MS = 60_000;
