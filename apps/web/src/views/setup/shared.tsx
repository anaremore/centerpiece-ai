import { Check, RefreshCw } from "lucide-react";
import { api, type ConfiguredConnector } from "../../api";
import { relativeAge } from "../../components/cardModel";
import { Badge, Button } from "../../components/ui";
import { useAction } from "../../hooks";
import { useRemote } from "../../relay/remote";

export function ManagedBadge() {
  return <Badge tone="ask">Managed by config.toml</Badge>;
}

const PRESET_NAMES: Record<string, string> = {
  gmail: "Gmail",
  icloud: "iCloud Mail",
  google_ics: "Google Calendar",
  icloud_ics: "iCloud Calendar",
};

/**
 * Issue #24: a connector's live sync state (`Synced 3m ago`, `Syncing…`, `Never synced yet`, or
 * its plain-English last error in amber) and a `Sync now` button, which exists on this machine
 * only. Renders nothing for daemons that do not report sync health.
 */
export function SyncLine(props: { connector: ConfiguredConnector | undefined; onSynced: () => void }) {
  const remote = useRemote();
  const action = useAction();
  const { connector } = props;
  if (!connector || (connector.syncing === undefined && connector.last_synced_at === undefined)) {
    return null;
  }
  const [text, tone] = connector.syncing
    ? ["Syncing…", "text-muted"]
    : connector.last_error
      ? [connector.last_error, "text-ask"]
      : connector.last_synced_at
        ? [`Synced ${relativeAge(connector.last_synced_at)}`, "text-muted"]
        : ["Never synced yet", "text-muted"];
  const canSync = remote.mode === "local" && connector.running && !connector.syncing;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
      <p role="status" aria-live="polite" className={`min-w-0 ${tone}`}>
        {text}
      </p>
      {canSync && (
        <Button
          look="ghost"
          disabled={action.busy}
          onClick={() =>
            void action.run(async () => {
              await api.syncConnector(connector.slug);
              props.onSynced();
              // The sync runs in the background; look again once it has likely finished.
              window.setTimeout(props.onSynced, 2500);
            })
          }
        >
          <RefreshCw aria-hidden className="inline size-3" /> Sync now
        </Button>
      )}
      {action.error && <p className="w-full text-danger">{action.error}</p>}
    </div>
  );
}

/** Connected state of a card: what is connected, and Replace / Disconnect for vault connectors. */
export function Connected(props: {
  connector: ConfiguredConnector;
  busy: boolean;
  /** Left out where the connector cannot be replaced from this card. */
  onReplace?: () => void;
  onDisconnect: () => void;
  /** Name the slug too, to tell several connectors of one provider apart. */
  showSlug?: boolean;
  /** Reloads the sync status after `Sync now`. */
  onSynced: () => void;
}) {
  const { connector } = props;
  const preset = PRESET_NAMES[connector.preset ?? ""];
  const name = preset ? (props.showSlug ? `${preset} · ${connector.slug}` : preset) : connector.slug;
  return (
    <div className="flex flex-col gap-1">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p role="status">
          <Check aria-hidden className="inline size-4" />{" "}
          {connector.origin === "config" ? `${connector.slug} (set in config.toml)` : `Connected: ${name}`}
        </p>
        {connector.origin === "vault" && (
          <div className="flex gap-1">
            {props.onReplace && (
              <Button look="ghost" disabled={props.busy} onClick={props.onReplace}>
                Replace
              </Button>
            )}
            <Button look="ghost" disabled={props.busy} onClick={props.onDisconnect}>
              Disconnect
            </Button>
          </div>
        )}
      </div>
      <SyncLine connector={connector} onSynced={props.onSynced} />
    </div>
  );
}

export function PresetPicker<T extends string>(props: {
  options: { id: T; label: string }[];
  value: T;
  onChange: (id: T) => void;
  label: string;
}) {
  return (
    <div role="radiogroup" aria-label={props.label} className="flex gap-1">
      {props.options.map((option) => (
        <Button
          key={option.id}
          role="radio"
          aria-checked={props.value === option.id}
          look={props.value === option.id ? "primary" : "ghost"}
          onClick={() => props.onChange(option.id)}
        >
          {option.label}
        </Button>
      ))}
    </div>
  );
}
