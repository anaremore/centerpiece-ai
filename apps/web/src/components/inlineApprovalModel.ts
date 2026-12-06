// Pure logic behind the inline approval card and hands-free Push-to-Talk (Issue #30). No React,
// so `node --test` can check it.
import type { ApprovalConsentRequired, ApprovalExecuted, ApprovalQuestion } from "../api.ts";

/**
 * An `approval_required` event as the daemon now sends it. Older daemons send only the fields of
 * [`ApprovalQuestion`]; everything added by Issue #30 is optional here.
 */
export type ApprovalPrompt = Partial<ApprovalQuestion> & {
  server_id?: string;
  human_diff?: string;
};

/** Where one inline approval stands. */
export type InlinePhase =
  | { kind: "pending" }
  | { kind: "busy"; action: "approve" | "reject" | "consent" }
  | { kind: "consent"; consent: ApprovalConsentRequired }
  | { kind: "ran"; output: ApprovalExecuted }
  | { kind: "rejected" }
  | { kind: "cancelled" }
  | { kind: "failed"; message: string };

/** An approval can be decided in place only when the daemon named it. Otherwise: Pulse. */
export function canDecideInline(prompt: ApprovalPrompt): prompt is ApprovalPrompt & {
  approval_id: string;
} {
  return typeof prompt.approval_id === "string" && prompt.approval_id.trim() !== "";
}

/** `tool on server`, from whichever server field the daemon sent. */
export function approvalLabel(prompt: ApprovalPrompt): string {
  const tool = prompt.tool_name?.trim() || "A tool";
  const server = (prompt.server_id ?? prompt.server_name)?.trim();
  return server ? `${tool} on ${server}` : tool;
}

/** The text the user decides on, or `undefined` when the daemon sent none (older daemons). */
export function diffText(prompt: ApprovalPrompt): string | undefined {
  const diff = prompt.human_diff?.trim();
  return diff ? diff : undefined;
}

/** Whether the approval has run out by `now` (ms). Unknown or unreadable expiry: not expired. */
export function isExpired(prompt: ApprovalPrompt, now: number): boolean {
  if (!prompt.expires_at) return false;
  const at = Date.parse(prompt.expires_at);
  return Number.isFinite(at) && at <= now;
}

/** The calm one-line result shown once the approval is settled. */
export function settledText(phase: InlinePhase): string | undefined {
  switch (phase.kind) {
    case "ran":
      return phase.output.is_error ? "Approved, but the tool reported an error." : "Approved and ran.";
    case "rejected":
      return "Rejected.";
    case "cancelled":
      return "Not run. Nothing was sent.";
    default:
      return undefined;
  }
}

/** A short, readable message for a failed decision. The daemon's own messages are already plain. */
export function failureText(cause: unknown): string {
  const code = (cause as { code?: unknown } | null)?.code;
  if (code === "approval_closed") return "This approval has expired or was already decided.";
  if (code === "consent_invalid") return "This permission has expired or was already used.";
  if (cause instanceof Error && cause.message) return cause.message;
  return "Something went wrong. Try again from Pulse.";
}

/** Where the Push-to-Talk choice is remembered (this device only). */
export const PTT_AUTO_SEND_KEY = "cp.pttAutoSend";

/** Hands-free by default: only an explicit "off" turns auto-send off. */
export function parseAutoSend(stored: string | null | undefined): boolean {
  return stored !== "off";
}

export interface PttRelease {
  /** The transcript, already trimmed. */
  spoken: string;
  /** The composer held text when the recording started. */
  hadDraft: boolean;
  /** The remembered preference. */
  autoSend: boolean;
  /** Shift was held on release: review in the composer instead. */
  shiftHeld: boolean;
  /** A turn is already streaming, so nothing can be sent now. */
  busy: boolean;
}

/**
 * What a finished recording does: `send` it at once (hands-free), put it in the composer as a
 * `draft` to edit, or `nothing` when no speech was heard.
 */
export function pttReleaseAction(release: PttRelease): "send" | "draft" | "nothing" {
  if (!release.spoken) return "nothing";
  if (release.autoSend && !release.shiftHeld && !release.hadDraft && !release.busy) return "send";
  return "draft";
}

/** The composer text after a transcript is added as a draft. */
export function mergeDraft(current: string, spoken: string): string {
  return current.trim() ? `${current.trimEnd()} ${spoken}` : spoken;
}
