/**
 * Issue #97b (`ADR-059`): the web search provider of local and API models, as Settings shows it.
 *
 * The daemon decides everything (`web_search.rs`): it accepts a SearXNG address only on this
 * machine's loopback or a private LAN IP literal with an explicit port of 1024 or higher, and it
 * searches with exactly one provider. The check here only spares the owner a round trip; the
 * daemon's answer is the one that counts.
 */
import type { WebSearchProvider } from "../api";
import { isLanUnicastIp } from "./satellitesModel.ts";

/** The card name of each provider (one of the daemon's `WEB_SEARCH_SOURCE_LABELS`). */
export const WEB_SEARCH_PROVIDER_LABELS: Readonly<Record<WebSearchProvider, string>> = {
  searxng: "SearXNG",
  brave: "Brave Search",
};

/** What the Privacy view says under "Web search on public questions" while it is on. */
export function webSearchStatusLine(provider: WebSearchProvider | null | undefined): string {
  if (provider === undefined) return "";
  if (provider === null) {
    return "Active for Cloud CLIs. For local & API models, add Brave Search or SearXNG in Connections.";
  }
  const label = WEB_SEARCH_PROVIDER_LABELS[provider];
  return label ? `Local & API models search via ${label}.` : "";
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * Why a typed SearXNG address would be refused, or `null` if it looks acceptable. Mirrors the
 * daemon's `parse_searxng_url`; never echoes the address.
 */
export function searxngUrlProblem(raw: string): string | null {
  const text = raw.trim();
  if (!text) return "Enter the address of your SearXNG, e.g. http://127.0.0.1:8888.";
  if (text.length > 512 || /[\u0000-\u001f\u007f]/u.test(text)) return "That address is not valid.";
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return "Enter a full address, e.g. http://127.0.0.1:8888.";
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return "Use http:// (or https:// on a LAN address).";
  }
  if (url.username || url.password) return "Leave out any user name or password.";
  if (url.search || url.hash || text.includes("?") || text.includes("#")) {
    return "Leave out any ? query or # fragment.";
  }
  const host = url.hostname.toLowerCase();
  const loopback = LOOPBACK_HOSTS.has(host);
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  if (!loopback && (bare.startsWith("::ffff:") || !isLanUnicastIp(bare))) {
    return "Use this computer (127.0.0.1, localhost) or a private LAN IP address like 192.168.1.20.";
  }
  if (loopback && url.protocol !== "http:") return "Use http:// for SearXNG on this computer.";
  const port = Number(url.port);
  if (!url.port || !Number.isInteger(port) || port < 1024) {
    return "Include the port, 1024 or higher, e.g. :8888.";
  }
  return null;
}
