import { Check, Copy, Lightbulb, Music } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { uniqueSlug } from "../../accountSlug";
import {
  api,
  type ConfiguredConnector,
  type HueBridgeStatus,
  type HueDiscoveredBridge,
  type SpotifyAccount,
} from "../../api";
import { Button, ErrorNote, Input, toneText, type Tone } from "../../components/ui";
import { useAction, useResource } from "../../hooks";
import { useRemote } from "../../relay/remote";
import { SyncLine } from "./shared";

export function SimplefinCard({
  connected,
  connectors,
  reload,
}: {
  connected: boolean;
  connectors: ConfiguredConnector[];
  reload: () => void;
}) {
  const [token, setToken] = useState("");
  const [stored, setStored] = useState<string>();
  const [replacing, setReplacing] = useState(false);
  const claim = useAction();
  const alreadyConnected = connected && !stored;
  const showConnected = Boolean(stored) || (alreadyConnected && !replacing);
  return (
    <>
      <div className="flex flex-col gap-2 rounded-lg border border-line bg-panel p-3">
        <p className="font-medium">Bank accounts (SimpleFIN)</p>
        {stored ? (
          <p role="status">
            <Check aria-hidden className="inline size-4" /> Saved as “{stored}”. Syncing has
            started.
          </p>
        ) : showConnected ? (
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p role="status">
              <Check aria-hidden className="inline size-4" /> Already connected via SimpleFIN.
            </p>
            <Button look="ghost" onClick={() => setReplacing(true)}>
              Replace connection
            </Button>
          </div>
        ) : null}
        {showConnected &&
          connectors.map((connector) => (
            <SyncLine key={connector.slug} connector={connector} onSynced={reload} />
          ))}
        {!showConnected && (
          <>
            <p className="text-muted">
              {replacing
                ? "Paste a new SimpleFIN Setup Token to replace your saved connection. Your current connection stays intact if the new token fails."
                : "Paste a SimpleFIN Setup Token. It is exchanged once; the resulting access key stays encrypted on this machine and is never shown again."}
            </p>
            <form
              className="flex flex-wrap gap-2"
              onSubmit={(event) => {
                event.preventDefault();
                void claim.run(async () => {
                  const result = await api.claimSimplefin(token.trim(), replacing);
                  setToken("");
                  setReplacing(false);
                  setStored(result.slug);
                  reload();
                });
              }}
            >
              <Input
                className="min-w-0 flex-1 font-mono"
                aria-label="SimpleFIN Setup Token"
                autoComplete="off"
                spellCheck={false}
                value={token}
                onChange={(event) => setToken(event.target.value)}
                placeholder="Setup Token"
              />
              <Button type="submit" disabled={claim.busy || token.trim() === ""}>
                {replacing ? "Replace" : "Connect"}
              </Button>
              {replacing && (
                <Button look="ghost" disabled={claim.busy} onClick={() => setReplacing(false)}>
                  Cancel
                </Button>
              )}
            </form>
          </>
        )}
        <ErrorNote>{claim.error}</ErrorNote>
      </div>
    </>
  );
}

const SPOTIFY_DASHBOARD = "https://developer.spotify.com/dashboard";
const SPOTIFY_CLIENT_ID = /^[0-9a-f]{32}$/i;

/** Plain-English words for a Spotify account's state. */
export const SPOTIFY_STATUS_TEXT: Record<SpotifyAccount["status"], [string, Tone]> = {
  active: ["Connected", "local"],
  premium_required: [
    "Spotify Premium is needed for playback control — listening history still syncs",
    "ask",
  ],
  reauth_required: ["Spotify asked to sign in again", "ask"],
  client_only: ["Waiting for you to approve in Spotify", "neutral"],
};

/** Why a pasted Client ID will not work, or `undefined` when it looks right. */
export function spotifyClientIdProblem(raw: string): string | undefined {
  const id = raw.trim();
  if (!id) return undefined;
  if (SPOTIFY_CLIENT_ID.test(id)) return undefined;
  return "That doesn't look like a Client ID — it is 32 letters and numbers (0–9, a–f) from your app's Settings page.";
}

/**
 * The account's history-sync line. "Sync now" posts to `/connectors/spotify/sync`, which wakes
 * every Spotify account, so the slug it sends is always `spotify`.
 */
export function spotifySyncConnector(
  connectors: ConfiguredConnector[],
  account: string,
): ConfiguredConnector | undefined {
  const found = connectors.find((c) => c.slug === account);
  return found && { ...found, slug: "spotify" };
}

export function SpotifyCard(props: { connectors: ConfiguredConnector[]; reload: () => void }) {
  // Spotify sign-in and the preferred speaker are loopback-only on the local daemon.
  if (useRemote().mode === "remote") return null;
  return <SpotifyCardLocal {...props} />;
}

function SpotifyCardLocal(props: { connectors: ConfiguredConnector[]; reload: () => void }) {
  const status = useResource(api.spotifyStatus);
  const policy = useResource(api.policy);
  const reloadStatus = status.reload;
  const [clientId, setClientId] = useState("");
  const [copied, setCopied] = useState(false);
  const [pending, setPending] = useState(false);
  const action = useAction();
  const accounts = status.data?.accounts ?? [];
  const connected = accounts.filter((a) => a.status !== "client_only");
  const mediaPolicy = policy.data?.domain_policies.media;
  const needsMediaCloud = connected.length > 0 && mediaPolicy !== undefined && mediaPolicy !== "cloud_allowed";
  const redirectUri = status.data?.redirect_uri ?? "";
  const problem = spotifyClientIdProblem(clientId);

  const { reload } = props;
  // While Spotify's consent page is open, look again now and then and whenever this tab is back.
  useEffect(() => {
    if (!pending) return;
    if (connected.length > 0) {
      setPending(false);
      reload();
      return;
    }
    const started = Date.now();
    const look = () => {
      if (Date.now() - started > 600_000) setPending(false);
      else void reloadStatus();
    };
    const timer = setInterval(look, 3000);
    window.addEventListener("focus", look);
    return () => {
      clearInterval(timer);
      window.removeEventListener("focus", look);
    };
  }, [pending, connected.length, reloadStatus, reload]);

  const copy = () => {
    void navigator.clipboard?.writeText(redirectUri).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  };

  const connect = () =>
    void action.run(async () => {
      const id = clientId.trim();
      if (!SPOTIFY_CLIENT_ID.test(id)) throw new Error(spotifyClientIdProblem(id) ?? "Paste your Client ID first.");
      const started = await api.spotifyStart(id);
      setClientId("");
      setPending(true);
      window.open(started.auth_url, "_blank", "noopener,noreferrer");
    });

  const enableMediaCloud = () => {
    const current = policy.data;
    if (!current) return;
    void action.run(async () => {
      await api.savePolicy({
        ...current,
        domain_policies: {
          ...current.domain_policies,
          media: "cloud_allowed",
        },
      });
      await policy.reload();
    });
  };

  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-panel p-3">
      <p className="flex items-center gap-1.5 font-medium">
        <Music aria-hidden className="size-4 text-muted" /> Spotify
      </p>
      {connected.length > 0 ? (
        <>
          <ul className="flex flex-col divide-y divide-line">
            {connected.map((account) => (
              <SpotifyAccountRow
                key={account.slug}
                account={account}
                connector={spotifySyncConnector(props.connectors, account.slug)}
                busy={action.busy}
                onSynced={props.reload}
                onDisconnect={() =>
                  void action.run(async () => {
                    await api.spotifyDisconnect(account.slug);
                    await reloadStatus();
                    props.reload();
                  })
                }
              />
            ))}
          </ul>
          {needsMediaCloud && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line bg-bg px-2.5 py-2 text-xs">
              <p className="min-w-0 flex-1 text-muted">
                Allow <strong className="font-medium text-ink">Media</strong> to use Cloud so voice speakers and
                quick commands can control Spotify without asking every time.
              </p>
              <Button disabled={action.busy} onClick={enableMediaCloud}>
                Allow Media in Cloud
              </Button>
            </div>
          )}
        </>
      ) : (
        <>
          <p className="text-xs text-muted">
            Your own free Spotify app keeps this private — it takes under a minute.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <code className="min-w-0 break-all rounded bg-bg px-2 py-1 text-xs">{redirectUri || "…"}</code>
            <Button look="ghost" disabled={!redirectUri} onClick={copy}>
              {copied ? (
                <>
                  <Check aria-hidden className="inline size-3" /> Copied
                </>
              ) : (
                <>
                  <Copy aria-hidden className="inline size-3" /> Copy
                </>
              )}
            </Button>
          </div>
          <ol className="list-decimal pl-5 text-xs text-muted">
            <li>
              <a
                className="underline"
                href={SPOTIFY_DASHBOARD}
                target="_blank"
                rel="noopener noreferrer"
              >
                Create an app
              </a>{" "}
              &amp; paste the Redirect URI above (check Web API).
            </li>
            <li>Copy the Client ID — no secret needed.</li>
            <li>Paste below and click Connect Spotify.</li>
          </ol>
          <Input
            aria-label="Spotify Client ID"
            placeholder="Client ID"
            autoComplete="off"
            spellCheck={false}
            value={clientId}
            onChange={(e) => setClientId(e.target.value)}
          />
          {problem && (
            <p role="status" className="text-xs text-ask">
              {problem}
            </p>
          )}
          <Button disabled={action.busy || !SPOTIFY_CLIENT_ID.test(clientId.trim())} onClick={connect}>
            Connect Spotify
          </Button>
          {pending && (
            <p role="status" aria-live="polite" className="text-xs text-muted">
              Approve access in the Spotify tab, then come back here.
            </p>
          )}
        </>
      )}
      <ErrorNote>{action.error ?? status.error}</ErrorNote>
    </div>
  );
}

function SpotifyAccountRow(props: {
  account: SpotifyAccount;
  connector: ConfiguredConnector | undefined;
  busy: boolean;
  onSynced: () => void;
  onDisconnect: () => void;
}) {
  const [text, tone] = SPOTIFY_STATUS_TEXT[props.account.status];
  return (
    <li className="flex flex-col gap-1 py-2 first:pt-0">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p role="status" className={`min-w-0 text-sm ${toneText[tone]}`}>
          {text}
        </p>
        <Button look="ghost" disabled={props.busy} onClick={props.onDisconnect}>
          Disconnect
        </Button>
      </div>
      <PreferredSpeaker />
      <SyncLine connector={props.connector} onSynced={props.onSynced} />
    </li>
  );
}

/** The speaker "play …" uses when none is named; saved as soon as it is picked. */
function PreferredSpeaker() {
  const player = useResource(api.spotifyPlayer);
  const save = useAction();
  const [chosen, setChosen] = useState<string>();
  const devices = player.data?.devices ?? [];
  const current = chosen ?? player.data?.preferred_device_name ?? "";
  const names = [...new Set(devices.map((d) => d.name))];
  if (current && !names.includes(current)) names.unshift(current);
  return (
    <label className="flex flex-wrap items-center gap-2 text-xs text-muted">
      Preferred speaker
      <select
        className="min-w-0 rounded border border-line bg-bg px-2 py-1 text-text"
        value={current}
        disabled={save.busy}
        onChange={(e) => {
          const name = e.target.value;
          setChosen(name);
          void save.run(async () => {
            await api.spotifySetPreferredDevice(name || null);
          });
        }}
      >
        <option value="">Whichever is playing</option>
        {names.map((name) => (
          <option key={name} value={name}>
            {name}
          </option>
        ))}
      </select>
      {names.length === 0 && <span>Open Spotify on a speaker to list it here.</span>}
      <ErrorNote>{save.error ?? player.error}</ErrorNote>
    </label>
  );
}

/** How often a Hue pairing attempt is repeated while the user walks to the bridge. */
const HUE_PAIR_EVERY_MS = 2000;
/** How long the link button is waited for. */
const HUE_PAIR_FOR_MS = 30_000;

/** A short, readable bridge name: `Hue Bridge ·  …a1b2c3` (the ID's last six digits). */
function bridgeName(bridgeId: string): string {
  return `Hue Bridge · …${bridgeId.slice(-6)}`;
}

/**
 * Issue #25b: Philips Hue in under 30 s. The LAN is scanned at once (or the address is typed),
 * then a pairing attempt runs every 2 s while the user presses the bridge's round button, for up
 * to 30 s. Keys never reach the browser: the daemon seals them in the vault.
 */
export function HueCard() {
  // Hue pairing & bridge routes are loopback-only on the local daemon.
  if (useRemote().mode === "remote") return null;
  return <HueCardLocal />;
}

function HueCardLocal() {
  const status = useResource(api.hueStatus);
  const bridges = status.data?.bridges ?? [];
  const reloadStatus = status.reload;
  const [found, setFound] = useState<HueDiscoveredBridge[]>();
  const [manualIp, setManualIp] = useState("");
  const [adding, setAdding] = useState(false);
  // Seconds left while waiting for the link button, or `undefined` when not pairing.
  const [waiting, setWaiting] = useState<number>();
  const scan = useAction();
  const pairing = useAction();
  const removing = useAction();
  const cancelled = useRef(false);
  const cancelTimer = useRef<(() => void) | null>(null);
  const loaded = status.data !== undefined;
  const showForm = loaded && (bridges.length === 0 || adding);

  const stopPairing = () => {
    cancelled.current = true;
    cancelTimer.current?.();
    cancelTimer.current = null;
  };

  const runScan = scan.run;
  useEffect(() => {
    if (!showForm || found !== undefined) return;
    void runScan(async () => {
      const result = await api.hueDiscover();
      const paired = new Set(bridges.map((b) => b.bridge_id));
      setFound(result.bridges.filter((b) => !paired.has(b.bridge_id)));
    });
  }, [showForm, found, bridges, runScan]);
  // Leaving Setup stops polling and clears any pending sleep timer.
  useEffect(() => () => stopPairing(), []);

  const pair = (ip: string, bridgeId?: string) =>
    void pairing.run(async () => {
      cancelled.current = false;
      const slug = uniqueSlug("", "hue", bridges.map((b) => b.slug));
      const deadline = Date.now() + HUE_PAIR_FOR_MS;
      try {
        for (;;) {
          setWaiting(Math.max(0, Math.ceil((deadline - Date.now()) / 1000)));
          const result = await api.huePair(ip, bridgeId, slug);
          if (result.status === "connected") {
            setAdding(false);
            setFound(undefined);
            setManualIp("");
            await reloadStatus();
            return;
          }
          if (cancelled.current) return;
          if (Date.now() + HUE_PAIR_EVERY_MS > deadline) {
            throw new Error(
              "The button was not pressed within 30 seconds. Press it, then try again.",
            );
          }
          await new Promise<void>((resolve) => {
            const id = window.setTimeout(() => {
              cancelTimer.current = null;
              resolve();
            }, HUE_PAIR_EVERY_MS);
            cancelTimer.current = () => {
              window.clearTimeout(id);
              resolve();
            };
          });
          if (cancelled.current) return;
        }
      } finally {
        cancelTimer.current = null;
        setWaiting(undefined);
      }
    });

  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-panel p-3">
      <p className="flex items-center gap-1.5 font-medium">
        <Lightbulb aria-hidden className="size-4 text-muted" /> Philips Hue
      </p>
      {bridges.length > 0 && (
        <ul className="flex flex-col gap-1">
          {bridges.map((bridge) => (
            <HueBridgeRow
              key={bridge.slug}
              bridge={bridge}
              busy={removing.busy || pairing.busy}
              onDisconnect={() =>
                void removing.run(async () => {
                  await api.hueDisconnect(bridge.slug);
                  setFound(undefined);
                  await reloadStatus();
                })
              }
            />
          ))}
        </ul>
      )}
      {waiting !== undefined ? (
        <div role="status" className="flex flex-col gap-2 rounded-md bg-raised p-3">
          <p className="font-medium">Press the round button on top of your Hue Bridge</p>
          <p className="text-muted tabular-nums">Waiting for it… {waiting}s left</p>
          <div>
            <Button look="ghost" onClick={stopPairing}>
              Cancel
            </Button>
          </div>
        </div>
      ) : showForm ? (
        <div className="flex flex-col gap-2">
          <p className="text-muted">
            Lights stay on your home network: the bridge is reached on your LAN only, and its key
            is stored encrypted on this machine.
          </p>
          {scan.busy && <p className="text-muted">Looking for bridges on your network…</p>}
          {found && found.length > 0 && (
            <ul className="flex flex-col gap-1">
              {found.map((bridge) => (
                <li key={bridge.bridge_id} className="flex flex-wrap items-center justify-between gap-2">
                  <span>
                    {bridgeName(bridge.bridge_id)} <span className="text-muted">({bridge.ip})</span>
                  </span>
                  <Button disabled={pairing.busy} onClick={() => pair(bridge.ip, bridge.bridge_id)}>
                    Connect
                  </Button>
                </li>
              ))}
            </ul>
          )}
          {found && found.length === 0 && !scan.busy && (
            <div className="flex flex-wrap items-center gap-2 text-muted">
              <span>No bridge answered.</span>
              <Button look="ghost" disabled={scan.busy} onClick={() => setFound(undefined)}>
                Search again
              </Button>
            </div>
          )}
          <details className="text-muted">
            <summary className="cursor-pointer">Enter the bridge’s address instead</summary>
            <form
              className="mt-2 flex flex-wrap gap-2"
              onSubmit={(event) => {
                event.preventDefault();
                pair(manualIp.trim());
              }}
            >
              <Input
                className="min-w-0 flex-1 font-mono"
                aria-label="Hue Bridge IP address"
                autoComplete="off"
                spellCheck={false}
                inputMode="decimal"
                value={manualIp}
                onChange={(event) => setManualIp(event.target.value)}
                placeholder="192.168.1.20"
              />
              <Button type="submit" disabled={pairing.busy || manualIp.trim() === ""}>
                Connect
              </Button>
            </form>
          </details>
          {adding && (
            <div>
              <Button look="ghost" disabled={pairing.busy} onClick={() => setAdding(false)}>
                Cancel
              </Button>
            </div>
          )}
        </div>
      ) : (
        bridges.length > 0 && (
          <div>
            <Button look="ghost" disabled={pairing.busy} onClick={() => setAdding(true)}>
              + Add another bridge
            </Button>
          </div>
        )
      )}
      <ErrorNote>{pairing.error ?? removing.error ?? scan.error ?? status.error}</ErrorNote>
    </div>
  );
}

function HueBridgeRow(props: { bridge: HueBridgeStatus; busy: boolean; onDisconnect: () => void }) {
  const { bridge } = props;
  const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
  return (
    <li className="flex flex-wrap items-center justify-between gap-2">
      <p role="status">
        <Check aria-hidden className="inline size-4" /> Connected: {bridgeName(bridge.bridge_id)}
        <span className="text-muted">
          {" "}
          · {plural(bridge.rooms_count, "room")} · {plural(bridge.lights_count, "light")}
          {!bridge.connected && " · reconnecting"}
        </span>
      </p>
      <Button look="ghost" disabled={props.busy} onClick={props.onDisconnect}>
        Disconnect
      </Button>
    </li>
  );
}
