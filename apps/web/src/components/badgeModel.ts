import type { Trust } from "../api.ts";

/** Plain-text provenance for copies and exports, where a silent badge would leave a blank. */
export const trustLabel: Record<Trust, string> = {
  trusted_user: "From you",
  untrusted_external: "External",
};

/**
 * Issue #82, silence by default: what the user wrote carries no badge at all (`null`). Outside
 * content gets a quiet neutral `↗ External` tag, and turns amber only where it is about to act or
 * to leave the machine (`escalate`: an approval or a cloud consent waiting on a decision).
 */
export function trustBadge(
  trust: Trust,
  escalate = false,
): { tone: "neutral" | "ask"; label: string } | null {
  if (trust === "trusted_user") return null;
  return { tone: escalate ? "ask" : "neutral", label: trustLabel[trust] };
}
