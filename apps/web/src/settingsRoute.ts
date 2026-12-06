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
  { id: "privacy", label: "Privacy", loopbackOnly: false },
  { id: "devices", label: "Devices", loopbackOnly: false },
];

/** The tabs this device can use: all four on loopback, Privacy and Devices on a paired device. */
export function settingsTabs(isRemote: boolean): SettingsTabInfo[] {
  return SETTINGS_TABS.filter((tab) => !isRemote || !tab.loopbackOnly);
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
 * The view id and Settings tab a location asks for. `/privacy` (the former Privacy & Devices view)
 * still works: it opens Settings at the Privacy tab. `/settings?tab=…` names the tab.
 */
export function routeOf(pathname: string, search: string): { id: string; tab?: string } {
  const id = pathname.replace(/^\/+/u, "").replace(/\/+$/u, "");
  if (id === "privacy") return { id: "settings", tab: "privacy" };
  if (id === "settings") return { id, tab: new URLSearchParams(search).get("tab") ?? undefined };
  return { id };
}

/** The URL of a Settings tab. */
export function settingsUrl(tab: SettingsTab): string {
  return `/settings?tab=${tab}`;
}
