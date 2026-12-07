import type {
  ConnectorStatus,
  GoogleAccount,
  HueBridgeStatus,
  SpotifyStatus,
} from "../api.ts";

/**
 * Issue #66: the one-tap first questions of an empty chat, chosen from what is connected. A new
 * hub with nothing connected never offers "Check my recent emails" (which could only answer that
 * nothing is connected); it always keeps questions that work on any hub.
 */

/** A domain a starter needs to be connected (Settings → Connections). */
export type ConnectableDomain = "email" | "calendar" | "finance" | "smart_home" | "media";

/** Which kind of starter: a connectable domain, or one that works on any hub. */
export type StarterKind = ConnectableDomain | "tasks" | "notes" | "images" | "general";

export interface Starter {
  kind: StarterKind;
  label: string;
  prompt: string;
}

/** Shown only when their domain is connected, in this order. */
export const CONNECTED_STARTERS: readonly Starter[] = [
  { kind: "email", label: "Email", prompt: "Check my recent emails" },
  { kind: "calendar", label: "Calendar", prompt: "What's on my calendar today?" },
  { kind: "finance", label: "Finance", prompt: "How's my spending this week?" },
  { kind: "smart_home", label: "Smart Home", prompt: "Which of my lights are on?" },
  { kind: "media", label: "Music", prompt: "What's playing on Spotify?" },
];

/**
 * Work on every hub: tasks are stored on this device, image search and general questions need no
 * connection. (No "lights" in the image prompt: it would read as a smart-home turn.)
 */
export const UNIVERSAL_STARTERS: readonly Starter[] = [
  { kind: "tasks", label: "Tasks", prompt: "What tasks are open?" },
  { kind: "images", label: "Web Images", prompt: "Show me pictures of red pandas" },
  { kind: "notes", label: "Notes", prompt: "Remember that my spare key is in the kitchen drawer" },
  { kind: "general", label: "Ask anything", prompt: "Explain how heat pumps work in two sentences" },
];

/** Tiles in the empty chat (a 2 × 2 grid). */
export const MAX_STARTERS = 4;
/** At least this many of them always work on any hub. */
const MIN_UNIVERSAL = 1;

/** The starters for the connected `domains`: theirs first, then universal ones, at most four. */
export function pickStarters(domains: ReadonlySet<ConnectableDomain>): Starter[] {
  const own = CONNECTED_STARTERS.filter((starter) =>
    domains.has(starter.kind as ConnectableDomain),
  ).slice(0, MAX_STARTERS - MIN_UNIVERSAL);
  return [...own, ...UNIVERSAL_STARTERS].slice(0, MAX_STARTERS);
}

/** What the connection status routes said; any of them may be missing (refused or failed). */
export interface ConnectionSources {
  connectors?: ConnectorStatus;
  google?: { accounts: GoogleAccount[] };
  hue?: { bridges: HueBridgeStatus[] };
  spotify?: SpotifyStatus;
}

/**
 * The domains that answer from a working connection. A connector that is not running, a Google
 * account that needs signing in again, and anything a route did not say count as not connected.
 */
export function connectedDomains(sources: ConnectionSources): Set<ConnectableDomain> {
  const domains = new Set<ConnectableDomain>();
  for (const connector of sources.connectors?.configured ?? []) {
    if (!connector.running) continue;
    if (connector.kind === "imap" || connector.kind === "jmap") domains.add("email");
    if (connector.kind === "caldav") domains.add("calendar");
    if (connector.kind === "simplefin") domains.add("finance");
  }
  for (const account of sources.google?.accounts ?? []) {
    if (account.status !== "active") continue;
    if (account.scopes.includes("gmail_readonly")) domains.add("email");
    if (account.scopes.includes("calendar_readonly")) domains.add("calendar");
  }
  if ((sources.hue?.bridges ?? []).length > 0) domains.add("smart_home");
  if (
    (sources.spotify?.accounts ?? []).some(
      (account) => account.status === "active" || account.status === "premium_required",
    )
  ) {
    domains.add("media");
  }
  return domains;
}
