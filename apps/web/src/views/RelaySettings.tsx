import { Radio } from "lucide-react";
import { useState } from "react";
import { api } from "../api";
import { Badge, Button, ErrorNote, Input } from "../components/ui";
import { useAction, useResource } from "../hooks";
import { checkRelayUrl, relayBadge } from "../relayUrl";

/**
 * Settings → Devices → Remote relay (Issue #42), on this machine only: the setup routes are not
 * part of the relay API. Saving applies at once; the daemon restarts its relay client, so "Pair a
 * device" works without a restart and without editing config.toml.
 */
export function RelaySettings({ onSaved }: { onSaved: () => void }) {
  const status = useResource(api.setupStatus);
  const action = useAction();
  /** What the user typed; `undefined` shows the relay in force. */
  const [draft, setDraft] = useState<string>();
  const [invalid, setInvalid] = useState<string>();

  const data = status.data;
  const current = data?.relay_url ?? null;
  const pinned = data?.relay_pinned ?? data?.managed_by_config.relay ?? false;
  const badge = relayBadge(data?.relay_state ?? (current ? "ready" : "not_configured"), pinned);
  const value = draft ?? current ?? "";
  const changed = value.trim().replace(/\/+$/, "") !== (current ?? "");

  function save(relayUrl: string) {
    setInvalid(undefined);
    void action.run(async () => {
      try {
        await api.saveSettings({ relay_url: relayUrl });
        setDraft(undefined);
        onSaved();
      } finally {
        await status.reload();
      }
    });
  }

  function submit() {
    const check = checkRelayUrl(value);
    if (!check.ok) {
      setInvalid(check.error);
      return;
    }
    setInvalid(undefined);
    save(check.url);
  }

  return (
    <div className="flex flex-col gap-3 rounded-xl border border-line bg-panel p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 font-medium">
          <Radio aria-hidden className="size-4 text-muted" />
          Remote relay
        </h3>
        {data && <Badge tone={badge.tone}>{badge.label}</Badge>}
      </div>
      <p className="max-w-prose text-muted">
        A relay lets your phone reach this computer from anywhere. Everything that passes through it
        is end-to-end encrypted, so the relay cannot read it. Use a <code>wss://</code> address.
      </p>
      {pinned ? (
        <div className="flex flex-col gap-1">
          <output className="font-mono text-sm wrap-anywhere">{current ?? "None"}</output>
          <p className="text-xs text-muted">
            Managed by config.toml or --local-relay, which take precedence. Change it there.
          </p>
        </div>
      ) : (
        <form
          noValidate
          className="flex flex-wrap gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            submit();
          }}
        >
          <label htmlFor="relay-url" className="sr-only">
            Relay address
          </label>
          <Input
            id="relay-url"
            type="url"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            placeholder="wss://relay.example.com"
            value={value}
            disabled={!data || action.busy}
            aria-invalid={invalid !== undefined}
            aria-describedby={invalid ? "relay-url-error" : undefined}
            onChange={(event) => {
              setDraft(event.target.value);
              setInvalid(undefined);
            }}
            className="grow basis-64 font-mono text-sm"
          />
          <Button type="submit" look="primary" disabled={!data || action.busy || !changed}>
            Save
          </Button>
          {current && (
            <Button look="danger" disabled={action.busy} onClick={() => save("")}>
              Remove
            </Button>
          )}
        </form>
      )}
      {invalid && (
        <p id="relay-url-error" role="alert" className="text-sm text-danger">
          {invalid}
        </p>
      )}
      <ErrorNote>{action.error ?? status.error}</ErrorNote>
    </div>
  );
}
