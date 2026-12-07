import type { SettingsTab } from "./hooks.ts";

/**
 * Issue #34: the tabs of Settings and the URLs that lead to them. Kept free of React so the
 * routing can be tested on its own, and tiny, because the shell (core bundle) imports it.
 */
export interface SettingsTabInfo {
  id: SettingsTab;
  label: string;
  /** Served over loopback only: a paired device never sees the tab, so it never meets a 404. */
  loopbackOnly: boolean;
}

export const SETTINGS_TABS: readonly SettingsTabInfo[] = [
  { id: "connections", label: "Connections", loopbackOnly: true },
  { id: "models", label: "Models & Voice", loopbackOnly: true },
  // Issue #63b: usage, limits and savings, on this machine and on paired phones alike.
  { id: "usage", label: "Usage", loopbackOnly: false },
  // Issue #72: quiet hours, the daily cap and per-rule choices, here and on paired phones.
  { id: "notifications", label: "Notifications", loopbackOnly: false },
  { id: "privacy", label: "Privacy", loopbackOnly: false },
  { id: "devices", label: "Devices", loopbackOnly: false },
];

/**
 * The tabs this device can use: all six on loopback; Privacy (first), Usage, Notifications and
 * Devices on a paired device.
 */
export function settingsTabs(isRemote: boolean): SettingsTabInfo[] {
  const tabs = SETTINGS_TABS.filter((tab) => !isRemote || !tab.loopbackOnly);
  // A paired device opens on Privacy, so its 1-tap forget buttons lead the row.
  if (isRemote) tabs.sort((a, b) => +(b.id === "privacy") - +(a.id === "privacy"));
  return tabs;
}

/**
 * The tab to show for a requested one. Anything unknown, or out of reach on this device, falls back
 * to the first tab: Connections on loopback, Privacy on a paired device (so `Forget last 15m / 1h`
 * and `Strict Local` are one tap away).
 */
export function resolveSettingsTab(requested: string | null | undefined, isRemote: boolean): SettingsTab {
  const tabs = settingsTabs(isRemote);
  return tabs.find((tab) => tab.id === requested)?.id ?? (isRemote ? "privacy" : "connections");
}

/**
 * Issue #64: what Chat shows. `undefined` is the chat list (Level 1 on a phone), `"new"` the empty
 * composer and anything else a thread id (Level 2 on a phone). From `md` up both are one split view.
 */
export type ChatRoute = string | undefined;

/** Thread ids are UUIDs; anything else in `/chat/…` is not one and opens the list instead. */
const THREAD_ID = /^[A-Za-z0-9_-]{1,128}$/u;

/**
 * The view id, Settings tab and chat a location asks for. `/` is Chat. `/privacy` (the former
 * Privacy & Devices view) still works: it opens Settings at the Privacy tab. `/settings?tab=…`
 * names the tab. `/chat/new` and `/chat/<id>` name what Chat shows.
 */
export function routeOf(pathname: string, search: string): { id: string; tab?: string; chat?: string } {
  const [id = "", sub, ...rest] = pathname.replace(/^\/+/u, "").replace(/\/+$/u, "").split("/");
  if (id === "" || id === "chat") {
    return sub !== undefined && rest.length === 0 && THREAD_ID.test(sub) ? { id: "chat", chat: sub } : { id: "chat" };
  }
  if (sub !== undefined) return { id: `${id}/${[sub, ...rest].join("/")}` };
  if (id === "privacy") return { id: "settings", tab: "privacy" };
  if (id === "settings") return { id, tab: new URLSearchParams(search).get("tab") ?? undefined };
  return { id };
}

/** Whether a chat route is a phone's full-screen Level 2 (a thread or the new-chat composer). */
export function isChatDetail(chat: ChatRoute): boolean {
  return chat !== undefined;
}

/**
 * The `history.state` of an entry pushed from the chat list, so the header's Back pops it (one
 * step, as the system Back does) instead of stacking another `/chat` entry.
 */
export function chatBackState(fromList: boolean): { chatBack: true } | null {
  return fromList ? { chatBack: true } : null;
}

/** Whether `state` (`history.state`) was pushed from the chat list. */
export function cameFromChatList(state: unknown): boolean {
  return typeof state === "object" && state !== null && (state as { chatBack?: unknown }).chatBack === true;
}

/** The URL of a chat route: `/chat`, `/chat/new` or `/chat/<id>`. */
export function chatUrl(chat: ChatRoute): string {
  return chat === undefined ? "/chat" : `/chat/${encodeURIComponent(chat)}`;
}

/** The URL of a Settings tab. */
export function settingsUrl(tab: SettingsTab): string {
  return `/settings?tab=${tab}`;
}
