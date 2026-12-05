import { HardDrive, RotateCcw, X } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { api, type CloudProfileHealth, type CooldownKind, type Failover } from "../api";
import { message as errorMessage, useAction } from "../hooks";

/**
 * Whether this page was opened on the daemon's own machine. Only there can a cooldown be ended
 * (the daemon refuses it from anywhere else), so only there is `[Retry]` offered.
 */
export function onThisMachine(): boolean {
  if (typeof window === "undefined") return false;
  if ("__TAURI_INTERNALS__" in window) return true;
  const host = window.location.hostname;
  return host === "localhost" || host === "[::1]" || host === "::1" || /^127\./.test(host);
}

const resetFormat = new Intl.DateTimeFormat(undefined, {
  weekday: "short",
  hour: "numeric",
  minute: "2-digit",
});

/** `Fri 11:00` */
function resetTime(iso: string): string {
  return resetFormat.format(new Date(iso));
}

const reasonText: Record<CooldownKind | "unavailable", string> = {
  session_window: "hit its 5-hour limit",
  weekly_cap: "hit its weekly cap",
  rate_limited: "is rate limited",
  auth_error: "needs signing in again",
  unavailable: "was unavailable",
};

const kindLabel: Record<CooldownKind, string> = {
  session_window: "5-hour limit",
  weekly_cap: "Weekly limit",
  rate_limited: "Rate limited",
  auth_error: "Needs sign-in",
};

/** `18h`, `42m`, `30s`: the largest unit, plus minutes under a day. */
export function formatWait(seconds: number): string {
  if (seconds <= 0) return "0s";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
  if (hours > 0) return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
  if (minutes > 0) return `${minutes}m`;
  return `${seconds}s`;
}

/**
 * The calm inline note after a turn moved to another backend:
 * `Claude-1 hit its weekly cap (resets Fri 11:00). Switched to Claude-2 — zero interruption. [Retry Claude-1]`
 */
export function FailoverBanner({
  failover,
  onDismiss,
}: {
  failover: Failover;
  onDismiss: () => void;
}) {
  const retry = useAction();
  const local = failover.to_backend === "local";
  const from = failover.from_profile;
  // After a fall back to the local model every profile is cooling down, so all of them are retried.
  const retryLabel = local ? "Retry cloud" : from && `Retry ${from}`;

  return (
    <div
      role="status"
      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ask/60 bg-ask/10 px-3 py-2 text-sm"
    >
      <p className="flex min-w-0 items-center gap-2">
        <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-ask" />
        <span className="min-w-0">
          {local ? (
            <>
              All cloud profiles are cooling down. Answering on this machine with{" "}
              <strong>{failover.to_model}</strong> — zero interruption.
            </>
          ) : (
            <>
              {from && failover.reason !== "cloud_exhausted" && (
                <>
                  <strong>{from}</strong> {reasonText[failover.reason]}
                  {failover.resets_at && ` (resets ${resetTime(failover.resets_at)})`}.{" "}
                </>
              )}
              Switched to <strong>{failover.to_profile}</strong>
              {failover.paid && " (pay-per-token)"} — zero interruption.
            </>
          )}
        </span>
      </p>
      <div className="flex shrink-0 items-center gap-1">
        {retryLabel && onThisMachine() && (
          <button
            type="button"
            className="rounded-md border border-line bg-panel px-2 py-1 text-xs hover:bg-raised disabled:opacity-50"
            disabled={retry.busy}
            onClick={() =>
              void retry.run(async () => {
                await api.retryCloud(local ? undefined : from);
                onDismiss();
              })
            }
          >
            {retryLabel}
          </button>
        )}
        <button
          type="button"
          aria-label="Dismiss"
          className="rounded-md p-1 text-muted hover:bg-raised hover:text-text"
          onClick={onDismiss}
        >
          <X aria-hidden className="size-3.5" />
        </button>
      </div>
      {retry.error && <p className="w-full text-xs text-danger">{retry.error}</p>}
    </div>
  );
}

/** The time now, ticking every second while `active`. */
function useNow(active: boolean): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!active) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [active]);
  return now;
}

function Pill({ tone, children }: { tone: "ok" | "warn" | "plain"; children: string }) {
  const look = {
    ok: "border-local/60 text-local",
    warn: "border-ask/60 bg-ask/10 text-ask",
    plain: "border-line text-muted",
  }[tone];
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium whitespace-nowrap ${look}`}
    >
      {children}
    </span>
  );
}

function Card({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1.5 rounded-lg border border-line bg-panel px-3 py-2.5">
      {children}
    </div>
  );
}

/**
 * Cloud & Local Pool Status: one card per cloud profile (`Active`, `Standby` or `Cooldown 18h`),
 * with `[Retry now]` for a profile that is cooling down, and the local model as the floor that is
 * always there. Render it only when there are cloud profiles.
 */
export function CloudPoolStrip({
  health,
  localModel,
  onChange,
}: {
  health: CloudProfileHealth[];
  /** The local model every turn can fall back to, once known. */
  localModel?: string;
  /** The pool after a retry, or `undefined` when a countdown ran out and it should be reloaded. */
  onChange: (health?: CloudProfileHealth[]) => void;
}) {
  const cooling = health.some((profile) => profile.state === "cooldown");
  const now = useNow(cooling);
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState<string>();
  const local = onThisMachine();

  // A cooldown that ran out: the daemon now counts that profile in again.
  const expired = health.some(
    (profile) => profile.cooldown_until && Date.parse(profile.cooldown_until) <= now,
  );
  const reported = useRef(false);
  useEffect(() => {
    if (expired && !reported.current) {
      reported.current = true;
      onChange();
    }
    if (!expired) reported.current = false;
  }, [expired, onChange]);

  async function retry(label: string) {
    setBusy(label);
    setError(undefined);
    try {
      onChange((await api.retryCloud(label)).cloud_health);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(undefined);
    }
  }

  let fallback = 0;
  return (
    <div className="flex flex-col gap-2">
      <div className="grid grid-cols-[repeat(auto-fit,minmax(10rem,1fr))] gap-2.5">
        {health.map((profile) => {
          const until = profile.cooldown_until;
          let pill: { tone: "ok" | "warn" | "plain"; text: string };
          let detail: string;
          if (profile.state === "cooldown" && until) {
            const left = Math.max(0, Math.ceil((Date.parse(until) - now) / 1000));
            const why = profile.kind ? kindLabel[profile.kind] : "Cooling down";
            pill = { tone: "warn", text: `Cooldown ${formatWait(left)}` };
            detail = `${why} · resets ${resetTime(until)}`;
          } else if (profile.state === "active") {
            pill = { tone: "ok", text: "Active" };
            detail = `Healthy · ${profile.model}`;
          } else {
            fallback += 1;
            pill = { tone: "plain", text: "Standby" };
            detail = profile.paid ? "Pay-per-token fallback" : `Fallback #${fallback}`;
          }
          return (
            <Card key={profile.label}>
              <div className="flex items-center justify-between gap-2">
                <strong className="min-w-0 truncate font-medium" title={profile.model}>
                  {profile.label}
                </strong>
                <Pill tone={pill.tone}>{pill.text}</Pill>
              </div>
              <p className="text-xs text-muted">{detail}</p>
              {profile.state === "cooldown" && local && (
                <button
                  type="button"
                  className="inline-flex w-fit items-center gap-1 rounded-md border border-line px-2 py-1 text-xs hover:bg-raised disabled:opacity-50"
                  disabled={busy !== undefined}
                  onClick={() => void retry(profile.label)}
                >
                  <RotateCcw aria-hidden className="size-3" />
                  Retry now
                </button>
              )}
            </Card>
          );
        })}
        <Card>
          <div className="flex items-center justify-between gap-2">
            <strong className="flex min-w-0 items-center gap-1.5 truncate font-medium">
              <HardDrive aria-hidden className="size-3.5 shrink-0 text-local" />
              {localModel ? `Local · ${localModel}` : "Local"}
            </strong>
            <Pill tone="ok">Always Ready</Pill>
          </div>
          <p className="text-xs text-muted">100% private floor</p>
        </Card>
      </div>
      {error && <p className="text-xs text-danger">{error}</p>}
    </div>
  );
}
