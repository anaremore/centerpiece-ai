import { lazy, Suspense, useEffect, useRef, useSyncExternalStore, type KeyboardEvent } from "react";
import type { SettingsTab } from "../hooks";
import { healthConnectPanel, subscribeHealthConnectPanel } from "../mobile/healthConnectPanel.ts";
import { useRemote } from "../relay/remote";
import { resolveSettingsTab, settingsTabs, settingsUrl } from "../settingsRoute";
import { DevicesSection, PrivacySection } from "./Privacy";

// Loopback-only sections: a paired device never downloads the connector and model code.
const ConnectionsSection = lazy(() =>
  import("./Setup").then((module) => ({ default: module.ConnectionsSection })),
);
const ModelsVoiceSection = lazy(() =>
  import("./Setup").then((module) => ({ default: module.ModelsVoiceSection })),
);
// Issue #63b: usage, limits and savings load only when the tab opens (zero first-paint bytes).
const UsagePanel = lazy(() => import("./UsagePanel"));
// Issue #72: notification preferences, lazy like Usage.
const NotificationsPanel = lazy(() => import("./NotificationsPanel"));
// Issue #75: Android only; registered by the native entry, so the web never loads the card.
const HealthConnectCard = lazy(() => import("./HealthConnectCard"));

/**
 * Issue #34: one Settings view with tabs. Loopback gets Connections, Models & Voice, Usage,
 * Notifications, Privacy and Devices; a paired device gets Privacy (first, so the 1-tap forget
 * buttons and Strict Local are on screen at once), Usage, Notifications and Devices, and never a
 * tab whose routes it cannot reach.
 */
export function Settings({
  tab: requested,
  onTab,
}: {
  /** The tab the URL or a deep link asks for; anything out of reach falls back to the first. */
  tab: string | undefined;
  onTab: (tab: SettingsTab) => void;
}) {
  const isRemote = useRemote().mode === "remote";
  const tabs = settingsTabs(isRemote);
  const active = resolveSettingsTab(requested, isRemote);
  const tabRefs = useRef(new Map<SettingsTab, HTMLButtonElement>());
  const healthConnect = useSyncExternalStore(subscribeHealthConnectPanel, healthConnectPanel, () => null);

  // The address bar always names the tab on screen (also for `/privacy` and unknown tabs).
  useEffect(() => {
    const url = settingsUrl(active);
    if (`${location.pathname}${location.search}` !== url) history.replaceState(history.state, "", url);
  }, [active, requested]);

  const select = (tab: SettingsTab, focus = false) => {
    onTab(tab);
    if (focus) tabRefs.current.get(tab)?.focus();
  };

  // WAI-ARIA tabs: arrows, Home and End move between tabs and select them.
  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const index = tabs.findIndex((tab) => tab.id === active);
    const next =
      event.key === "ArrowRight"
        ? (index + 1) % tabs.length
        : event.key === "ArrowLeft"
          ? (index - 1 + tabs.length) % tabs.length
          : event.key === "Home"
            ? 0
            : event.key === "End"
              ? tabs.length - 1
              : -1;
    const tab = tabs[next];
    if (!tab) return;
    event.preventDefault();
    select(tab.id, true);
  };

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>
      <div
        role="tablist"
        aria-label="Settings sections"
        onKeyDown={onKeyDown}
        className="-mt-4 flex min-w-0 flex-wrap gap-1 border-b border-line"
      >
        {tabs.map((tab) => (
          <button
            key={tab.id}
            ref={(node) => {
              if (node) tabRefs.current.set(tab.id, node);
              else tabRefs.current.delete(tab.id);
            }}
            type="button"
            role="tab"
            id={`settings-tab-${tab.id}`}
            aria-selected={tab.id === active}
            aria-controls={`settings-panel-${tab.id}`}
            tabIndex={tab.id === active ? 0 : -1}
            onClick={() => select(tab.id)}
            className="-mb-px min-h-10 shrink-0 whitespace-nowrap border-b-2 border-transparent px-3 text-sm text-muted transition-colors hover:text-text aria-selected:border-accent aria-selected:font-medium aria-selected:text-text"
          >
            {tab.label}
          </button>
        ))}
      </div>
      <div
        role="tabpanel"
        id={`settings-panel-${active}`}
        aria-labelledby={`settings-tab-${active}`}
        className="flex min-w-0 flex-col gap-8"
      >
        <Suspense fallback={<div aria-busy="true" className="min-h-24" />}>
          {active === "connections" && <ConnectionsSection />}
          {active === "models" && <ModelsVoiceSection />}
          {active === "usage" && <UsagePanel isRemote={isRemote} />}
          {active === "notifications" && <NotificationsPanel />}
          {active === "privacy" && <PrivacySection />}
          {active === "devices" && healthConnect && <HealthConnectCard panel={healthConnect} />}
          {active === "devices" && <DevicesSection />}
        </Suspense>
      </div>
    </>
  );
}
