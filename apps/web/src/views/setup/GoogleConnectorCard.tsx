import { Check } from "lucide-react";
import { lazy, Suspense, useEffect, useState } from "react";
import { uniqueSlug } from "../../accountSlug";
import {
  api,
  type ConfiguredConnector,
  type GoogleAccount,
  type GoogleScope,
} from "../../api";
import { Button, ErrorNote, Input } from "../../components/ui";
import { useAction, useResource } from "../../hooks";
import { useRemote } from "../../relay/remote";
import { SyncLine } from "./shared";
import {
  DEFAULT_GOOGLE_SCOPES,
  GOOGLE_READ_SCOPES,
  GOOGLE_WRITE_SCOPES,
  googleScopeLabel,
  isPendingAuthComplete,
  scopeSignature,
  type PendingGoogleAuth,
} from "../googleScopes";

const GooglePhotosImport = lazy(() =>
  import("../GooglePhotosImport").then((m) => ({ default: m.GooglePhotosImport })),
);

/** The scope checkboxes of a Google connect or re-authorization form. */
function ScopePicker(props: { scopes: GoogleScope[]; onChange: (scopes: GoogleScope[]) => void }) {
  const toggle = (id: GoogleScope, checked: boolean) =>
    props.onChange(
      checked
        ? props.scopes.includes(id)
          ? props.scopes
          : [...props.scopes, id]
        : props.scopes.filter((s) => s !== id),
    );
  return (
    <div className="flex flex-col gap-2">
      <div role="group" aria-label="Google data to read" className="flex flex-wrap gap-3">
        {GOOGLE_READ_SCOPES.map((scope) => (
          <label key={scope.id} className="flex items-center gap-1">
            <input
              type="checkbox"
              checked={props.scopes.includes(scope.id)}
              onChange={(event) => toggle(scope.id, event.target.checked)}
            />
            {scope.label}
          </label>
        ))}
      </div>
      <div
        role="group"
        aria-label="Optional write actions (approval required)"
        className="flex flex-col gap-1 border-t border-line pt-2 text-xs"
      >
        <span className="text-muted">Optional write permissions (unchecked by default):</span>
        <div className="flex flex-wrap gap-3">
          {GOOGLE_WRITE_SCOPES.map((scope) => (
            <label key={scope.id} className="flex items-center gap-1">
              <input
                type="checkbox"
                checked={props.scopes.includes(scope.id)}
                onChange={(event) => toggle(scope.id, event.target.checked)}
              />
              {scope.label}
            </label>
          ))}
        </div>
      </div>
    </div>
  );
}

/** Paste or choose a `client_secret.json`. */
function ClientSecretInput(props: { value: string; onChange: (text: string) => void }) {
  return (
    <>
      <input
        type="file"
        accept=".json,application/json"
        aria-label="client_secret.json file"
        onChange={(event) => void event.target.files?.[0]?.text().then(props.onChange)}
      />
      <textarea
        className="min-h-16 rounded-md border border-line bg-transparent p-2 font-mono text-xs"
        aria-label="client_secret.json contents"
        autoComplete="off"
        spellCheck={false}
        value={props.value}
        onChange={(event) => props.onChange(event.target.value)}
        placeholder='{"installed": {…}}'
      />
    </>
  );
}

const GOOGLE_STATUS_TEXT: Record<GoogleAccount["status"], string> = {
  active: "Connected",
  reauth_required: "Reconnect needed",
  client_only: "Not signed in",
};

/**
 * Google with the user's own Desktop OAuth client: read-only, revocable, scopes one by one.
 * Issue #20: every connected account is listed with its own controls; more can be added, reusing
 * an existing account's client by default.
 */
export function GoogleCard(props: { connectors: ConfiguredConnector[]; reloadSync: () => void }) {
  const status = useResource(api.googleStatus);
  // The Photos Picker routes exist on this machine only.
  const remote = useRemote();
  const [clientJson, setClientJson] = useState("");
  const [scopes, setScopes] = useState<GoogleScope[]>([...DEFAULT_GOOGLE_SCOPES]);
  const [label, setLabel] = useState("");
  const [reuse, setReuse] = useState(true);
  const [adding, setAdding] = useState(false);
  // Active account whose permissions the user is updating (re-authorizing with new scopes).
  const [editing, setEditing] = useState<{ slug: string; scopes: GoogleScope[] }>();
  // The account whose consent page is open, and its link.
  const [pending, setPending] = useState<PendingGoogleAuth>();
  const action = useAction();
  const accounts = status.data?.accounts ?? [];
  const reuseFrom = accounts.find((a) => a.has_client)?.slug;
  const pendingDone = isPendingAuthComplete(pending, accounts);
  const reload = status.reload;

  // Clear the pending banner once polling observes completion.
  useEffect(() => {
    if (pending && pendingDone) setPending(undefined);
  }, [pending, pendingDone]);

  // While Google's consent page is open, look for the result now and then (at most 10 minutes).
  useEffect(() => {
    if (!pending || pendingDone) return;
    const started = Date.now();
    const timer = setInterval(() => {
      if (Date.now() - started > 600_000) setPending(undefined);
      else void reload();
    }, 3000);
    return () => clearInterval(timer);
  }, [pending, pendingDone, reload]);

  const open = (slug: string, url: string, baselineScopes?: string) => {
    setPending({ slug, url, baselineScopes });
    window.open(url, "_blank", "noopener,noreferrer");
  };

  /** Sign in again with the account's own stored client. */
  const reconnect = (account: GoogleAccount) =>
    void action.run(async () => {
      const started = await api.startGoogle(
        account.scopes.length ? account.scopes : scopes,
        undefined,
        account.slug,
      );
      open(started.slug, started.authorize_url);
    });

  /** Re-authorize an existing account with updated (opt-in or narrowed) scopes. */
  const updatePermissions = (account: GoogleAccount, nextScopes: GoogleScope[]) =>
    void action.run(async () => {
      const started = await api.startGoogle(nextScopes, undefined, account.slug);
      setEditing(undefined);
      const baseline =
        account.status === "active" ? scopeSignature(account.scopes) : undefined;
      open(started.slug, started.authorize_url, baseline);
    });

  const showForm = accounts.length === 0 || adding;
  const reusing = accounts.length > 0 && reuse && Boolean(reuseFrom);
  const submit = () =>
    void action.run(async () => {
      const slug =
        accounts.length === 0 && !label.trim()
          ? undefined
          : uniqueSlug(label, "google", accounts.map((a) => a.slug));
      const started = await api.startGoogle(
        scopes,
        reusing ? undefined : clientJson.trim(),
        slug,
        reusing ? reuseFrom : undefined,
      );
      setClientJson("");
      setLabel("");
      // Issue #115b review (SF5): always reset to read-only defaults so opt-in write scopes from
      // one account never pre-check on a second account.
      setScopes([...DEFAULT_GOOGLE_SCOPES]);
      setAdding(false);
      open(started.slug, started.authorize_url);
    });

  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-panel p-3">
      <p className="font-medium">Google Accounts (OAuth)</p>
      {accounts.length > 0 && (
        <ul className="flex flex-col divide-y divide-line">
          {accounts.map((account) => (
            <li key={account.slug} className="flex flex-col gap-1 py-2 first:pt-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p role="status" className="min-w-0">
                  <span className="font-medium">{account.slug}</span>{" "}
                  <span className="text-muted">
                    {account.status === "active" && <Check aria-hidden className="inline size-4" />}{" "}
                    {GOOGLE_STATUS_TEXT[account.status]}
                  </span>
                </p>
                <div className="flex flex-wrap items-center gap-1">
                  {account.status === "active" && account.has_client && (
                    <Button
                      look="ghost"
                      disabled={action.busy}
                      onClick={() =>
                        setEditing((cur) =>
                          cur?.slug === account.slug
                            ? undefined
                            : { slug: account.slug, scopes: [...account.scopes] },
                        )
                      }
                    >
                      Permissions
                    </Button>
                  )}
                  {account.status !== "active" && account.has_client && (
                    <Button disabled={action.busy} onClick={() => reconnect(account)}>
                      Reconnect
                    </Button>
                  )}
                  {pending?.slug === account.slug && (
                    <>
                      <a className="underline" href={pending.url} target="_blank" rel="noopener noreferrer">
                        Open Google sign-in
                      </a>
                      <Button
                        look="ghost"
                        disabled={action.busy}
                        onClick={() =>
                          void action.run(async () => {
                            await reload();
                            setPending(undefined);
                          })
                        }
                      >
                        Refresh status
                      </Button>
                    </>
                  )}
                  <Button
                    look="ghost"
                    disabled={action.busy}
                    onClick={() =>
                      void action.run(async () => {
                        await api.disconnectGoogle(account.slug);
                        if (pending?.slug === account.slug) setPending(undefined);
                        await reload();
                      })
                    }
                  >
                    Disconnect
                  </Button>
                </div>
              </div>
              {account.status === "active" && (
                <SyncLine
                  connector={props.connectors.find((c) => c.slug === account.slug)}
                  onSynced={props.reloadSync}
                />
              )}
              {account.scopes.length > 0 && (
                <p className="text-xs text-muted">
                  {account.scopes.map(googleScopeLabel).join(" · ")}
                </p>
              )}
              {editing?.slug === account.slug && (
                <div className="mt-1 flex flex-col gap-2 rounded-md border border-line p-2">
                  <ScopePicker
                    scopes={editing.scopes}
                    onChange={(next) => setEditing({ slug: account.slug, scopes: next })}
                  />
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      disabled={action.busy || editing.scopes.length === 0}
                      onClick={() => updatePermissions(account, editing.scopes)}
                    >
                      Update permissions
                    </Button>
                    <Button look="ghost" disabled={action.busy} onClick={() => setEditing(undefined)}>
                      Cancel
                    </Button>
                  </div>
                </div>
              )}
              {account.status === "active" &&
                account.scopes.includes("photos_picker") &&
                remote.mode === "local" && (
                  <Suspense fallback={null}>
                    <GooglePhotosImport slug={account.slug} />
                  </Suspense>
                )}
            </li>
          ))}
        </ul>
      )}
      {showForm ? (
        <form
          className="flex flex-col gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            submit();
          }}
        >
          {accounts.length > 0 && (
            <Input
              aria-label="Short name for this account"
              autoComplete="off"
              maxLength={32}
              value={label}
              onChange={(event) => setLabel(event.target.value)}
              placeholder="Short name, e.g. work"
            />
          )}
          {reuseFrom && accounts.length > 0 && (
            <label className="flex items-center gap-1">
              <input type="checkbox" checked={reuse} onChange={(event) => setReuse(event.target.checked)} />
              Use the same client_secret.json as {reuseFrom}
            </label>
          )}
          {!reusing && (
            <>
              <p className="text-muted">
                Use your own Google Cloud “Desktop app” OAuth client. Paste or choose its
                client_secret.json; it stays encrypted on this machine. Read-only by default;
                optional write actions always require your 1-tap approval.
              </p>
              <ClientSecretInput value={clientJson} onChange={setClientJson} />
            </>
          )}
          <ScopePicker scopes={scopes} onChange={setScopes} />
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="submit"
              disabled={action.busy || scopes.length === 0 || (!reusing && !clientJson.trim())}
            >
              Connect Google
            </Button>
            {adding && (
              <Button
                look="ghost"
                disabled={action.busy}
                onClick={() => {
                  setScopes([...DEFAULT_GOOGLE_SCOPES]);
                  setAdding(false);
                }}
              >
                Cancel
              </Button>
            )}
          </div>
        </form>
      ) : (
        <div>
          <Button
            look="ghost"
            disabled={action.busy}
            onClick={() => {
              setScopes([...DEFAULT_GOOGLE_SCOPES]);
              setAdding(true);
            }}
          >
            + Add another Google account
          </Button>
        </div>
      )}
      {pending && !accounts.some((a) => a.slug === pending.slug) && (
        <a className="underline" href={pending.url} target="_blank" rel="noopener noreferrer">
          Open Google sign-in
        </a>
      )}
      <ErrorNote>{action.error ?? status.error}</ErrorNote>
    </div>
  );
}
