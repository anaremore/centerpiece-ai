import { KeyRound } from "lucide-react";
import { useState } from "react";
import { registerPasskey } from "../apiHardening";
import { Section } from "../components";
import { Button, ErrorNote, Input } from "../components/ui";
import { hardening } from "../hardeningClient";
import { useAction, useResource } from "../hooks";
import { formatDate } from "../labels";

/** Enrolled passkeys (label, date, Remove) and "Add passkey". Loaded only on `localhost`. */
export function PasskeyList({ onChange }: { onChange: () => void }) {
  const passkeys = useResource(hardening.listPasskeys);
  const [label, setLabel] = useState("");
  const action = useAction();
  const change = (work: () => Promise<unknown>) =>
    void action.run(async () => {
      await work();
      onChange();
      await passkeys.reload();
    });
  return (
    <Section
      title="Passkeys"
      description="Unlock this browser with Windows Hello, Touch ID or a security key instead of the access token. Only on this machine."
    >
      <ErrorNote>{action.error ?? passkeys.error}</ErrorNote>
      {passkeys.data && passkeys.data.length > 0 && (
        <ul className="flex flex-col divide-y divide-line rounded-xl border border-line bg-panel">
          {passkeys.data.map((passkey) => (
            <li key={passkey.id} className="flex items-center justify-between gap-3 px-4 py-2">
              <span className="min-w-0">
                <span className="block font-medium wrap-anywhere">{passkey.label}</span>
                <span className="text-xs text-muted">Added {formatDate(passkey.created_at)}</span>
              </span>
              <Button
                look="ghost"
                aria-label={`Remove passkey ${passkey.label}`}
                disabled={action.busy}
                onClick={() => change(() => hardening.deletePasskey(passkey.id))}
              >
                Remove
              </Button>
            </li>
          ))}
        </ul>
      )}
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          change(async () => {
            await registerPasskey(hardening, label);
            setLabel("");
          });
        }}
      >
        <Input
          aria-label="Passkey label"
          placeholder="Label (optional)"
          maxLength={64}
          value={label}
          onChange={(event) => setLabel(event.target.value)}
        />
        <Button type="submit" disabled={action.busy}>
          <KeyRound aria-hidden className="size-4" />
          Add passkey
        </Button>
      </form>
    </Section>
  );
}
