// Pure logic for Issue #91 (`ADR-074`) "Ask Cloud (De-identified)…". No React, so `node --test`
// can check it directly.
import type {
  AskCloudScan,
  Domain,
  Message,
  PrivacyPolicy,
} from "../../api.ts";
import type { TurnActivity } from "../turnActivity.ts";

const ALL_DOMAINS: readonly Domain[] = [
  "audio",
  "health",
  "finance",
  "email",
  "calendar",
  "notes",
  "tasks",
  "smart_home",
  "activity",
  "public",
  "vision",
  "media",
];

/** Hard character cap enforced on both daemon and client. */
export const MAX_DEIDENTIFIED_CHARS = 600;

/** Honest disclosure displayed inside the de-identified cloud approval modal. */
export const ASK_CLOUD_DISCLOSURE =
  "Only the exact text above is sent to your cloud model (0 chat history, 0 tools). Your cloud provider can still link this request to your account, and its reply is treated as untrusted external input and joined locally.";

/**
 * Returns `true` when `policy` is unknown (fail-closed) or strict-local (no domain is
 * `cloud_allowed`, or `public` itself is `local_only`).
 */
export function isStrictLocalPolicy(policy?: PrivacyPolicy): boolean {
  if (!policy) return true;
  if ((policy.domain_policies.public ?? "local_only") === "local_only") return true;
  return ALL_DOMAINS.every(
    (domain) => (policy.domain_policies[domain] ?? "local_only") !== "cloud_allowed",
  );
}

/**
 * Whether to show the subtle `Ask Cloud (De-identified)…` action on a stored assistant reply.
 *
 * Shown ONLY on `LocalOnly` or `pinned_local` assistant messages when a cloud model is configured
 * and the active privacy policy is NOT Strict Local. Fails closed.
 */
export function canAskCloudDeidentified({
  cloudModel,
  message,
  activity,
  policy,
  cloudModels = [],
}: {
  cloudModel: string | null | undefined;
  message: Message;
  activity?: TurnActivity;
  policy?: PrivacyPolicy;
  cloudModels?: readonly string[];
}): boolean {
  if (!cloudModel || message.role !== "assistant") return false;
  if (isStrictLocalPolicy(policy)) return false;

  const isPinned = message.pinned_local === true || activity?.pinnedLocal === true;
  const domains = new Set<Domain>([
    ...(message.domains ?? []),
    ...(activity?.domains ?? []),
  ]);
  const hasLocalOnlyDomain = [...domains].some(
    (domain) => (policy?.domain_policies[domain] ?? "local_only") === "local_only",
  );
  if (!isPinned && !hasLocalOnlyDomain) return false;

  // Never show on a non-pinned direct cloud reply.
  const model = message.model_used;
  if (!isPinned && model && (model === cloudModel || cloudModels.includes(model))) {
    return false;
  }
  return true;
}

/** Counts Unicode scalar values to match Rust's `str::chars().count()`. */
export function deidentifiedCharCounter(text: string): {
  count: number;
  max: number;
  over: boolean;
} {
  const count = [...text].length;
  return { count, max: MAX_DEIDENTIFIED_CHARS, over: count > MAX_DEIDENTIFIED_CHARS };
}

/** Total non-blocking warnings across Layers 2 and 3. */
export function warningCount(scan?: AskCloudScan): number {
  if (!scan) return 0;
  return scan.entity_warnings.length + scan.overlap_warnings.length;
}

/** Whether `[Approve & Send]` may be enabled for the current modal state. */
export function canApproveAskCloud({
  text,
  scan,
  approvedSha256,
  ackWarnings,
  scanning,
  busy,
}: {
  text: string;
  scan?: AskCloudScan;
  approvedSha256?: string;
  ackWarnings: boolean;
  scanning: boolean;
  busy: boolean;
}): boolean {
  if (busy || scanning || !approvedSha256 || !scan) return false;
  if (!text.trim()) return false;
  if (deidentifiedCharCounter(text).over) return false;
  if (scan.has_hard_pii) return false;
  if (warningCount(scan) > 0 && !ackWarnings) return false;
  return true;
}

const HARD_PII_LABELS: Record<string, string> = {
  email: "Email address",
  phone: "Phone number",
  ssn: "Social Security number",
  api_key: "API key or bearer token",
  private_key: "Private key",
  card_number: "Payment card number",
  ip_address: "IP address",
  url: "URL with path or query",
  street_address: "Street address",
  account_number: "Account or routing number",
  hard_pii: "Sensitive identifier",
};

/** Human-readable label for a sanitized Layer 1 hard-PII category code. */
export function hardPiiLabel(category: string): string {
  return HARD_PII_LABELS[category] ?? category.replace(/_/g, " ");
}
