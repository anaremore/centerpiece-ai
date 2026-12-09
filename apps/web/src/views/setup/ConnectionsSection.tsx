import { lazy, Suspense, useEffect } from "react";
import { api } from "../../api";
import { ErrorNote } from "../../components/ui";
import { useResource } from "../../hooks";
import { HueCard, SimplefinCard, SpotifyCard } from "./FinanceMediaHueCards";
import { GoogleCard } from "./GoogleConnectorCard";
import { CalendarCard, MailCard } from "./MailCalendarCards";
import { WeatherSettingsCard } from "./WeatherSettingsCard";
import { BraveSearchCard } from "./WebSearchCard";

// Issue #76: one-drop bank statement import, off the core bundle.
const FinanceImport = lazy(() =>
  import("../FinanceImport").then((m) => ({ default: m.FinanceImport })),
);

/**
 * Settings → Connections (Issue #34): the wizard's connector cards without its chrome. Loopback
 * only; Settings never shows it on a paired device.
 */
export function ConnectionsSection() {
  const status = useResource(api.setupStatus);
  return (
    <section className="flex flex-col gap-5">
      <ConnectStep
        simplefinConnected={Boolean(status.data?.simplefin_connected)}
        weatherLocation={status.data?.settings.weather_location}
        reloadSetup={() => void status.reload()}
      />
      <Suspense fallback={null}>
        <FinanceImport />
      </Suspense>
    </section>
  );
}

export function ConnectStep({
  simplefinConnected,
  weatherLocation,
  reloadSetup,
}: {
  simplefinConnected: boolean;
  weatherLocation?: import("../../api").WeatherLocation | null;
  reloadSetup?: () => void;
}) {
  const status = useResource(api.connectorStatus);
  const configured = status.data?.configured ?? [];
  const reloadStatus = status.reload;
  const reload = () => void reloadStatus();
  // While a source syncs, look again now and then so "Syncing…" turns into the outcome.
  const syncing = configured.some((c) => c.syncing);
  useEffect(() => {
    if (!syncing) return;
    const timer = setInterval(() => void reloadStatus(), 4000);
    return () => clearInterval(timer);
  }, [syncing, reloadStatus]);
  const simplefin = configured.filter((c) => c.kind === "simplefin");
  return (
    <>
      <h2 className="font-medium">Connect your data (optional)</h2>
      <p className="text-muted">
        Everything you connect is stored encrypted on this machine and synced read-only.
      </p>
      <GoogleCard connectors={configured.filter((c) => c.kind === "google")} reloadSync={reload} />
      <MailCard connectors={configured.filter((c) => c.kind === "imap" || c.kind === "jmap")} reload={reload} />
      <CalendarCard connectors={configured.filter((c) => c.kind === "caldav")} reload={reload} />
      <SimplefinCard
        connected={simplefinConnected || simplefin.length > 0}
        connectors={simplefin}
        reload={reload}
      />
      <HueCard />
      <SpotifyCard connectors={configured.filter((c) => c.kind === "spotify")} reload={reload} />
      <BraveSearchCard />
      <WeatherSettingsCard
        saved={weatherLocation}
        onSaved={() => {
          reloadSetup?.();
        }}
      />
      <ErrorNote>{status.error}</ErrorNote>
    </>
  );
}
