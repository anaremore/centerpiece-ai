import type { GoogleAccount, GoogleScope } from "../api.ts";

export interface GoogleScopeOption {
  id: GoogleScope;
  label: string;
}

/** Pending Google OAuth consent flow tracked by GoogleConnectorCard. */
export interface PendingGoogleAuth {
  slug: string;
  url: string;
  /**
   * Canonical sorted scope signature captured before re-authorizing an already-active account
   * (Issue #115b review B2). Undefined for initial connects / reauth_required reconnects.
   */
  baselineScopes?: string;
}

export function scopeSignature(scopes: readonly GoogleScope[]): string {
  return [...new Set(scopes)].sort().join(",");
}

/**
 * Whether a pending Google OAuth consent flow has completed on the daemon.
 *
 * For initial connects or `reauth_required` reconnects (`baselineScopes === undefined`), the flow
 * completes once the account becomes `active`. For an already-active account re-authorizing via
 * Permissions (`baselineScopes !== undefined`), it completes once the account's granted scope
 * signature changes from the pre-reauth baseline so polling actually runs and clears the banner.
 */
export function isPendingAuthComplete(
  pending: PendingGoogleAuth | undefined,
  accounts: readonly GoogleAccount[],
): boolean {
  if (!pending) return false;
  const account = accounts.find((a) => a.slug === pending.slug);
  if (!account || account.status !== "active") return false;
  if (pending.baselineScopes !== undefined) {
    return scopeSignature(account.scopes) !== pending.baselineScopes;
  }
  return true;
}

/** Read-only Google scopes offered in Settings -> Connections. */
export const GOOGLE_READ_SCOPES: readonly GoogleScopeOption[] = [
  { id: "gmail_readonly", label: "Gmail" },
  { id: "calendar_readonly", label: "Calendar" },
  { id: "tasks_readonly", label: "Tasks" },
  { id: "contacts_readonly", label: "Contacts" },
  // Opt-in (Issue #13d): Pixel Watch / Fitbit data, and photos the user picks one session at a time.
  { id: "health_readonly", label: "Health" },
  { id: "photos_picker", label: "Photos" },
];

/**
 * Opt-in write scopes (Issue #115b, ADR-064).
 *
 * CRITICAL LEAST-PRIVILEGE INVARIANT: neither scope is ever enabled by default; the user must
 * explicitly tick them, and every write action still requires explicit 1-tap approval.
 */
export const GOOGLE_WRITE_SCOPES: readonly GoogleScopeOption[] = [
  { id: "gmail_send", label: "Send emails (1-tap approval required)" },
  { id: "calendar_events", label: "Create & edit calendar events (1-tap approval required)" },
];

export const GOOGLE_ALL_SCOPES: readonly GoogleScopeOption[] = [
  ...GOOGLE_READ_SCOPES,
  ...GOOGLE_WRITE_SCOPES,
];

/** Default scopes checked on a new Google connection (strictly read-only). */
export const DEFAULT_GOOGLE_SCOPES: readonly GoogleScope[] = [
  "gmail_readonly",
  "calendar_readonly",
];

export function googleScopeLabel(id: GoogleScope): string {
  return GOOGLE_ALL_SCOPES.find((scope) => scope.id === id)?.label ?? id;
}
