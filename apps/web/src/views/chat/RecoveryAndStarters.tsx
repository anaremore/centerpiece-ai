import {
  Calendar,
  Check,
  CheckSquare,
  Copy,
  Download,
  FileText,
  ImageIcon,
  Lightbulb,
  type LucideIcon,
  Mail,
  MessageCircle,
  Music,
  RotateCcw,
  Wallet,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, type LocalBackend, type PullStatus } from "../../api";
import { INK_WELL, kindInk } from "../../components/domainInk";
import { Button } from "../../components/ui";
import { message as errorMessage, openSettings, useResource } from "../../hooks";
import { useRemote } from "../../relay/remote";
import { type ConnectableDomain, connectedDomains, pickStarters, type StarterKind } from "../starters";

/**
 * Issue #66: what to do when the local model server is not running: send the prompt again, or (on
 * this machine) pick another model in Settings → Models & Voice.
 */
export function LocalServerRecovery({
  busy,
  isRemote,
  onRetry,
}: {
  busy: boolean;
  isRemote: boolean;
  onRetry?: () => void;
}) {
  if (!onRetry && isRemote) return null;
  return (
    <div role="group" aria-label="Recover from the local model error" className="flex flex-wrap gap-2">
      {onRetry && (
        <Button disabled={busy} onClick={onRetry}>
          <RotateCcw aria-hidden className="size-4" /> Retry
        </Button>
      )}
      {!isRemote && (
        <Button onClick={() => openSettings("models")}>Open Models &amp; Voice</Button>
      )}
    </div>
  );
}

/**
 * Issue #95: calm recovery under `<ErrorNote>` when an image turn fails with `vision_unsupported`.
 * Desktop loopback with Ollama offers an explicit, owner-clicked 1-click install of the
 * recommended local vision model (never automatic) plus Settings → Models & Voice; paired devices
 * show the exact `ollama pull` command to run on the hub computer with a copy button.
 */
export function VisionModelRecovery({
  isRemote,
  backend,
  recommendedModel,
  onInstalled,
}: {
  isRemote: boolean;
  backend?: LocalBackend;
  recommendedModel: string;
  onInstalled: () => void;
}) {
  const [pull, setPull] = useState<PullStatus | null>(null);
  const [pullBusy, setPullBusy] = useState(false);
  const [pullError, setPullError] = useState<string>();
  const [copied, setCopied] = useState(false);
  const onInstalledRef = useRef(onInstalled);
  onInstalledRef.current = onInstalled;

  useEffect(() => {
    if (pull?.state !== "running") return;
    let active = true;
    const timer = setInterval(() => {
      api.pullStatus().then(
        ({ pull: next }) => {
          if (!active) return;
          setPull(next);
          if (next?.state === "done") onInstalledRef.current();
        },
        () => {},
      );
    }, 1000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [pull?.state]);

  const command = `ollama pull ${recommendedModel}`;

  if (isRemote) {
    if (backend === "llama_server") {
      return (
        <div
          role="group"
          aria-label="Enable a local vision model on your computer"
          className="text-sm text-muted"
        >
          Load a vision-capable local model on your computer, then send the image again.
        </div>
      );
    }
    return (
      <div
        role="group"
        aria-label="Install a local vision model on your computer"
        className="flex flex-wrap items-center gap-2 text-sm text-muted"
      >
        <span>
          Run on your computer:{" "}
          <code className="rounded bg-raised px-1.5 py-0.5 font-mono text-xs text-text">
            {command}
          </code>
        </span>
        <Button
          onClick={() => {
            void navigator.clipboard?.writeText(command).then(
              () => {
                setCopied(true);
                setTimeout(() => setCopied(false), 2000);
              },
              () => {},
            );
          }}
        >
          {copied ? <Check aria-hidden className="size-4" /> : <Copy aria-hidden className="size-4" />}
          {copied ? "Copied" : "Copy command"}
        </Button>
      </div>
    );
  }

  const percent =
    pull?.total_bytes && pull.completed_bytes
      ? Math.round((100 * pull.completed_bytes) / pull.total_bytes)
      : null;

  async function installModel() {
    setPullBusy(true);
    setPullError(undefined);
    try {
      const { pull: started } = await api.pullModel(recommendedModel);
      setPull(started);
      if (started?.state === "done") onInstalledRef.current();
    } catch (cause) {
      setPullError(errorMessage(cause));
    } finally {
      setPullBusy(false);
    }
  }

  return (
    <div
      role="group"
      aria-label="Install a local vision model"
      className="flex flex-col items-start gap-2"
    >
      <div className="flex flex-wrap gap-2">
        {backend === "ollama" && (
          <Button
            disabled={pullBusy || pull?.state === "running" || pull?.state === "done"}
            onClick={() => void installModel()}
          >
            <Download aria-hidden className="size-4" />
            Install {recommendedModel}
          </Button>
        )}
        <Button onClick={() => openSettings("models")}>Open Models &amp; Voice</Button>
      </div>
      {pull?.state === "running" && (
        <p role="status" className="text-xs text-muted">
          Installing {pull.model}…
          {percent !== null ? ` ${percent}%` : pull.detail ? ` ${pull.detail}` : ""}
        </p>
      )}
      {pull?.state === "done" && (
        <p role="status" className="text-xs text-muted">
          Installed {pull.model}. Send your message again to view the image.
        </p>
      )}
      {(pullError || (pull?.state === "failed" && pull.detail)) && (
        <p role="alert" className="text-xs text-danger">
          {pullError ?? pull?.detail}
        </p>
      )}
    </div>
  );
}

const STARTER_ICONS: Record<StarterKind, LucideIcon> = {
  email: Mail,
  calendar: Calendar,
  finance: Wallet,
  smart_home: Lightbulb,
  media: Music,
  tasks: CheckSquare,
  notes: FileText,
  images: ImageIcon,
  general: MessageCircle,
};

/**
 * Issue #66: the domains connected on this hub, from the connection status routes. A route that
 * fails (or is not offered to a paired device) counts as nothing connected there.
 */
async function loadConnectedDomains(): Promise<Set<ConnectableDomain>> {
  const [connectors, google, hue, spotify] = await Promise.allSettled([
    api.connectorStatus(),
    api.googleStatus(),
    api.hueStatus(),
    api.spotifyStatus(),
  ]);
  const value = <T,>(result: PromiseSettledResult<T>) =>
    result.status === "fulfilled" ? result.value : undefined;
  return connectedDomains({
    connectors: value(connectors),
    google: value(google),
    hue: value(hue),
    spotify: value(spotify),
  });
}

/**
 * One-tap first questions for an empty chat. They are sent like any typed message. Issue #66: only
 * starters of connected domains, plus ones that work on any hub (shown once the status is read).
 */
export function StarterPrompts({ onPick }: { onPick: (prompt: string) => void }) {
  const isRemote = useRemote().mode === "remote";
  const connected = useResource(
    () => (isRemote ? Promise.resolve(new Set<ConnectableDomain>()) : loadConnectedDomains()),
    isRemote ? "remote" : "local",
    "starters",
  );
  const domains = isRemote ? new Set<ConnectableDomain>() : connected.data;
  if (!domains) return null;
  return (
    <ul aria-label="Suggestions" className="grid w-full grid-cols-1 gap-2 text-left sm:grid-cols-2">
      {pickStarters(domains).map(({ kind, label, prompt }) => {
        const Icon = STARTER_ICONS[kind];
        return (
          <li key={prompt}>
            <button
              type="button"
              onClick={() => onPick(prompt)}
              className="hairline-top flex w-full flex-col gap-1 rounded-xl border border-line bg-panel px-3.5 py-3 text-left transition-colors hover:border-line-strong hover:bg-raised"
            >
              <span className="flex items-center gap-1.5 text-xs font-medium text-muted">
                <span className={`grid size-5 shrink-0 place-items-center rounded-md ${INK_WELL[kindInk(kind)]}`}>
                  <Icon aria-hidden className="size-3.5" />
                </span>
                {label}
              </span>
              <span className="text-text">{prompt}</span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}
