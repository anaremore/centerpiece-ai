import { HeartPulse } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Badge, Button, ErrorNote } from "../components/ui";
import { useAction } from "../hooks";
import type { HealthConnectPanel, HealthConnectStatus } from "../mobile/healthConnectPanel.ts";
import { backgroundSyncView, healthConnectView, lastSyncLabel, syncResultLabel } from "./healthConnectModel.ts";

/**
 * Settings → Devices → Health Connect (Issue #75), Android only. Connecting opens Health
 * Connect's own permission sheet; reading happens in the background lane (on open, on resume and
 * on reconnect) and is end-to-end encrypted to your computer, where health stays local only.
 */
export default function HealthConnectCard({ panel }: { panel: HealthConnectPanel }) {
  const [status, setStatus] = useState<HealthConnectStatus>();
  const [result, setResult] = useState<string>();
  const action = useAction();

  const refresh = useCallback(() => action.run(async () => setStatus(await panel.status())), [action.run, panel]);
  useEffect(() => {
    void refresh();
  }, [refresh]);

  const connect = () =>
    action.run(async () => {
      setResult(undefined);
      setStatus(await panel.connect());
    });
  const sync = () =>
    action.run(async () => {
      setResult(undefined);
      setResult(syncResultLabel(await panel.syncNow()));
      setStatus(await panel.status());
    });

  const setBackground = (enabled: boolean) =>
    action.run(async () => {
      setStatus(await panel.setBackgroundSync(enabled));
    });

  const view = status ? healthConnectView(status) : null;
  const last = status ? lastSyncLabel(status, Date.now()) : null;
  const background = status ? backgroundSyncView(status) : null;
  return (
    <div className="flex flex-col gap-3 rounded-xl border border-line bg-panel p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 font-medium">
          <HeartPulse aria-hidden className="size-4 text-muted" />
          Health Connect
        </h3>
        {view && <Badge tone={view.badge.tone}>{view.badge.label}</Badge>}
      </div>
      <p className="max-w-prose text-muted">
        Sleep, steps, workouts, weight and meals from this phone, end-to-end encrypted to your computer and
        never sent to a cloud model. MyFitnessPal and other food diaries sync automatically once you allow
        them to write to Health Connect in its own settings.
      </p>
      {view && <p className="text-sm">{view.detail}</p>}
      <div className="flex flex-wrap items-center gap-2">
        {view?.action === "connect" && (
          <Button look="primary" disabled={action.busy} onClick={connect}>
            Connect Health Connect
          </Button>
        )}
        {view?.action === "sync" && (
          <Button look="primary" disabled={action.busy} onClick={sync}>
            Sync now
          </Button>
        )}
        {view?.canAskMore && (
          <Button disabled={action.busy} onClick={connect}>
            Choose data
          </Button>
        )}
        {last && <span className="text-xs text-muted">{last}</span>}
      </div>
      {background && (
        <label className="flex items-start gap-3 border-t border-line pt-3">
          <input
            type="checkbox"
            role="switch"
            className="mt-0.5 size-4 shrink-0 accent-local"
            checked={background.on}
            disabled={action.busy}
            onChange={(event) => void setBackground(event.target.checked)}
          />
          <span className="min-w-0">
            <span className="block text-sm font-medium">Background sync (every 4h)</span>
            <span className="block text-xs text-muted">{background.detail}</span>
          </span>
        </label>
      )}
      {result && (
        <p role="status" className="text-sm text-muted">
          {result}
        </p>
      )}
      <ErrorNote>{action.error}</ErrorNote>
    </div>
  );
}
