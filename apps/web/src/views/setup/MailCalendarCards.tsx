import { useState } from "react";
import { uniqueSlug } from "../../accountSlug";
import {
  api,
  type CaldavPreset,
  type ConfiguredConnector,
  type ImapPreset,
} from "../../api";
import { Button, ErrorNote, Input } from "../../components/ui";
import { useAction } from "../../hooks";
import { Connected, PresetPicker } from "./shared";

const MAIL_PRESETS: { id: ImapPreset; label: string; help: string; link: string }[] = [
  {
    id: "gmail",
    label: "Gmail",
    help: "Use a Google App Password (needs 2-Step Verification), not your account password.",
    link: "https://myaccount.google.com/apppasswords",
  },
  {
    id: "icloud",
    label: "iCloud",
    help: "Use an app-specific password from your Apple Account, not your Apple password.",
    link: "https://account.apple.com/account/manage",
  },
];

const CALENDAR_PRESETS: { id: CaldavPreset; label: string; help: string }[] = [
  {
    id: "google_ics",
    label: "Google",
    help: "Google Calendar → Settings → your calendar → “Secret address in iCal format”.",
  },
  {
    id: "icloud_ics",
    label: "iCloud",
    help: "Calendar → share the calendar as a Public Calendar and copy its link (webcal:// works).",
  },
];

/** The slug the daemon gives a mailbox of each preset when none is named. */
const MAIL_DEFAULT_SLUGS: Record<ImapPreset, string> = {
  gmail: "gmail",
  icloud: "icloud-mail",
  custom: "mail",
};

/**
 * Issue #20: every connected mailbox is listed with its own Disconnect (and Replace for those
 * added here); `+ Add another mailbox` adds one next to them under a new slug, never replacing.
 */
export function MailCard({ connectors, reload }: { connectors: ConfiguredConnector[]; reload: () => void }) {
  const [preset, setPreset] = useState<ImapPreset>("gmail");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [label, setLabel] = useState("");
  // `undefined`: no form; `null`: adding a mailbox; a connector: replacing that one.
  const [editing, setEditing] = useState<ConfiguredConnector | null>();
  const action = useAction();
  const choice = MAIL_PRESETS.find((p) => p.id === preset) ?? MAIL_PRESETS[0];
  const showForm = connectors.length === 0 || editing !== undefined;
  const replacing = editing ?? undefined;
  const close = () => {
    setEditing(undefined);
    setLabel("");
  };
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-panel p-3">
      <p className="font-medium">Email (Gmail / iCloud)</p>
      {connectors.length > 0 && (
        <ul className="flex flex-col gap-1">
          {connectors.map((connector) => (
            <li key={`${connector.kind}:${connector.slug}`}>
              <Connected
                connector={connector}
                busy={action.busy}
                onSynced={reload}
                showSlug={connectors.length > 1}
                onReplace={
                  connector.kind === "imap"
                    ? () => {
                        if (connector.preset === "gmail" || connector.preset === "icloud") {
                          setPreset(connector.preset);
                        }
                        setEditing(connector);
                      }
                    : undefined
                }
                onDisconnect={() =>
                  void action.run(async () => {
                    await api.disconnect(connector.kind, connector.slug);
                    if (editing?.slug === connector.slug) close();
                    reload();
                  })
                }
              />
            </li>
          ))}
        </ul>
      )}
      {showForm ? (
        <form
          className="flex flex-col gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            void action.run(async () => {
              const slug =
                replacing?.slug ??
                uniqueSlug(label, MAIL_DEFAULT_SLUGS[preset], connectors.map((c) => c.slug));
              await api.addMail(preset, email.trim(), password, Boolean(replacing), slug);
              setPassword("");
              close();
              reload();
            });
          }}
        >
          {replacing && <p className="text-muted">Replacing {replacing.slug}</p>}
          <PresetPicker label="Email provider" options={MAIL_PRESETS} value={preset} onChange={setPreset} />
          <p className="text-muted">
            {choice?.help}{" "}
            <a className="underline" href={choice?.link} target="_blank" rel="noopener noreferrer">
              Create one
            </a>
          </p>
          {connectors.length > 0 && !replacing && (
            <Input
              aria-label="Short name for this mailbox"
              autoComplete="off"
              maxLength={32}
              value={label}
              onChange={(event) => setLabel(event.target.value)}
              placeholder="Short name, e.g. work"
            />
          )}
          <div className="flex flex-wrap gap-2">
            <Input
              className="min-w-0 flex-1"
              type="email"
              aria-label="Email address"
              autoComplete="off"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="you@example.com"
            />
            <Input
              className="min-w-0 flex-1 font-mono"
              type="password"
              aria-label="App password"
              autoComplete="new-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder="App password"
            />
          </div>
          <div className="flex gap-2">
            <Button type="submit" disabled={action.busy || !email.trim() || !password.trim()}>
              {action.busy ? "Testing…" : replacing ? "Replace" : "Connect"}
            </Button>
            {editing !== undefined && (
              <Button look="ghost" disabled={action.busy} onClick={close}>
                Cancel
              </Button>
            )}
          </div>
        </form>
      ) : (
        <div>
          <Button look="ghost" disabled={action.busy} onClick={() => setEditing(null)}>
            + Add another mailbox
          </Button>
        </div>
      )}
      <ErrorNote>{action.error}</ErrorNote>
    </div>
  );
}

export function CalendarCard({
  connectors,
  reload,
}: {
  connectors: ConfiguredConnector[];
  reload: () => void;
}) {
  const [preset, setPreset] = useState<CaldavPreset>("google_ics");
  const [url, setUrl] = useState("");
  const [editing, setEditing] = useState(false);
  const action = useAction();
  const vault = connectors.find((c) => c.origin === "vault");
  const shown = vault ?? connectors[0];
  const choice = CALENDAR_PRESETS.find((p) => p.id === preset);
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-panel p-3">
      <p className="font-medium">Calendar (Google / iCloud)</p>
      {shown && !editing ? (
        <Connected
          connector={shown}
          busy={action.busy}
          onSynced={reload}
          onReplace={() => setEditing(true)}
          onDisconnect={() =>
            void action.run(async () => {
              await api.disconnect(shown.kind, shown.slug);
              reload();
            })
          }
        />
      ) : (
        <form
          className="flex flex-col gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            void action.run(async () => {
              const added = await api.addCalendar(preset, url.trim(), Boolean(vault));
              setUrl("");
              setEditing(false);
              if (vault && vault.slug !== added.slug) await api.disconnect(vault.kind, vault.slug);
              reload();
            });
          }}
        >
          <PresetPicker
            label="Calendar provider"
            options={CALENDAR_PRESETS}
            value={preset}
            onChange={setPreset}
          />
          <p className="text-muted">{choice?.help} The address is secret; it is never shown again.</p>
          <div className="flex flex-wrap gap-2">
            <Input
              className="min-w-0 flex-1 font-mono"
              type="password"
              aria-label="Secret calendar address"
              autoComplete="off"
              spellCheck={false}
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              placeholder="https://… or webcal://…"
            />
            <Button type="submit" disabled={action.busy || !url.trim()}>
              {action.busy ? "Testing…" : vault ? "Replace" : "Connect"}
            </Button>
            {editing && (
              <Button look="ghost" disabled={action.busy} onClick={() => setEditing(false)}>
                Cancel
              </Button>
            )}
          </div>
        </form>
      )}
      <ErrorNote>{action.error}</ErrorNote>
    </div>
  );
}
