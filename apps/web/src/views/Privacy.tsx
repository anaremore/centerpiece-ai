import { Copy, QrCode, Smartphone, Unplug } from "lucide-react";
import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { renderSVG } from "uqr";
import {
  api,
  type AuditEvent,
  type Device,
  type Domain,
  type DomainPolicy,
  DOMAINS,
  type PinOffer,
  type PrivacyPolicy,
  type QrOffer,
} from "../api";
import { DEVICE_ROLES, type DeviceRole, type ForgetWindow, passkeysAvailable } from "../apiHardening";
import { type Column, DataTable, FilterBar, Section } from "../components";
import { BottomSheet } from "../components/BottomSheet";
import {
  Badge,
  Button,
  DomainBadge,
  ErrorNote,
  Input,
  Select,
  Skeleton,
  type Tone,
  toneText,
} from "../components/ui";
import { message, useAction, useDebounced, useResource, useSecondsLeft } from "../hooks";
import { domainLabel, formatDate, humanize, policyLabel } from "../labels";
import { hardening } from "../hardeningClient";
import { useRemote } from "../relay/remote";
import { TRANSPORT_LABEL, useTransportPath } from "../relay/transportPath";
import {
  AUDIT_SEARCH_DEBOUNCE_MS,
  type AuditLogState,
  MAX_AUDIT_QUERY_CHARS,
  applyAuditError,
  applyAuditLoadMore,
  applyAuditReload,
  auditEmptyMessage,
  beginAuditLoadMore,
  beginAuditReload,
  buildAuditQueryParams,
  cancelAuditRequests,
  createInitialAuditState,
} from "./auditModel";
import { webSearchStatusLine } from "./webSearchModel";

// WebAuthn's ceremony and the list load only where passkeys can be used.
const PasskeyList = lazy(() => import("./Passkeys").then((m) => ({ default: m.PasskeyList })));
// Issue #42: the relay is set on this machine only, so a paired device never downloads the card.
const RelaySettings = lazy(() =>
  import("./RelaySettings").then((m) => ({ default: m.RelaySettings })),
);
// Hardware Track PR 3: ESP32-S3 voice satellites UI loads lazily to keep the core bundle lean.
const SatellitesPanel = lazy(() =>
  import("./SatellitesPanel").then((m) => ({ default: m.SatellitesPanel })),
);
// Issue #106: loopback-only security self-audit card loads lazily so first-paint bytes stay flat.
const PrivacyDiagnosticsCard = lazy(() =>
  import("./PrivacyDiagnosticsCard").then((m) => ({ default: m.PrivacyDiagnosticsCard })),
);

const policyTone: Record<DomainPolicy, Tone> = {
  local_only: "local",
  ask_before_cloud: "ask",
  cloud_allowed: "cloud",
};

const outcomeTone: Record<string, Tone> = {
  routed_local: "local",
  routed_cloud: "cloud",
  consent_required: "ask",
  privacy_blocked: "danger",
  guardrail_rejected: "danger",
  tightened: "local",
  approved: "local",
  executed: "local",
  rejected: "danger",
  refused: "danger",
  failed: "danger",
};

const EVENT_TYPES = [
  "router_decision",
  "privacy_policy",
  "device_pairing",
  "device_revocation",
  "approval",
  "mcp_tool_call",
  "schedule",
  "privacy_forget_recent",
  "device_updated",
  "passkey",
  "voice_satellite",
  "satellite_turn",
];

type PresetId = "open_default" | "balanced_ask" | "strict_local";

const PRESET_DOMAINS: Record<PresetId, Record<Domain, DomainPolicy>> = {
  open_default: {
    audio: "local_only",
    health: "local_only",
    finance: "local_only",
    vision: "local_only",
    activity: "cloud_allowed",
    email: "cloud_allowed",
    calendar: "cloud_allowed",
    notes: "cloud_allowed",
    tasks: "cloud_allowed",
    smart_home: "cloud_allowed",
    media: "cloud_allowed",
    public: "cloud_allowed",
  },
  balanced_ask: {
    audio: "local_only",
    health: "local_only",
    finance: "local_only",
    vision: "local_only",
    activity: "local_only",
    email: "ask_before_cloud",
    calendar: "ask_before_cloud",
    notes: "ask_before_cloud",
    tasks: "ask_before_cloud",
    // Issue #25a: device state and control stay on this machine in the balanced preset.
    smart_home: "local_only",
    // Issue #26b: Spotify is a third party; playback asks first in the balanced preset.
    media: "ask_before_cloud",
    public: "cloud_allowed",
  },
  strict_local: {
    audio: "local_only",
    health: "local_only",
    finance: "local_only",
    vision: "local_only",
    activity: "local_only",
    email: "local_only",
    calendar: "local_only",
    notes: "local_only",
    tasks: "local_only",
    smart_home: "local_only",
    media: "local_only",
    public: "ask_before_cloud",
  },
};

function matchesPreset(policy: PrivacyPolicy, preset: PresetId): boolean {
  if (policy.background_allow_cloud) return false;
  const expected = PRESET_DOMAINS[preset];
  return DOMAINS.every((domain) => policy.domain_policies[domain] === expected[domain]);
}

const auditColumns: Column<AuditEvent>[] = [
  {
    id: "time",
    header: "Time",
    cell: (event) => (
      <time dateTime={event.created_at} className="text-muted tabular-nums">
        {formatDate(event.created_at)}
      </time>
    ),
  },
  {
    id: "event",
    header: "Event",
    secondary: true,
    cell: (event) => humanize(event.event_type),
  },
  {
    id: "outcome",
    header: "Outcome",
    cell: (event) => <Badge tone={outcomeTone[event.outcome]}>{humanize(event.outcome)}</Badge>,
  },
  {
    id: "domains",
    header: "Domains",
    grow: true,
    secondary: true,
    cell: (event) => (
      <span className="flex flex-wrap gap-1">
        {event.domains.map((domain) => (
          <DomainBadge key={domain} domain={domain} />
        ))}
      </span>
    ),
  },
  {
    id: "detail",
    header: "Details",
    secondary: true,
    cell: (event) => (
      <details>
        <summary className="cursor-pointer text-muted">Show</summary>
        <pre className="mt-2 max-w-md overflow-x-auto rounded-lg bg-raised p-2 font-mono text-xs">
          {formatDetailJson(event.detail_json)}
        </pre>
      </details>
    ),
  },
];

function formatDetailJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

/** Nothing to refresh: the audit log lives on the Devices tab and reloads when it opens. */
const noop = () => {};

/**
 * Settings → Privacy (Issue #34): the 1-tap forget buttons and Strict Local first, then the policy
 * and passkeys. Works on a paired device too.
 */
export function PrivacySection({ onChange = noop }: { onChange?: () => void }) {
  const isRemote = useRemote().mode !== "local";
  return (
    <>
      <ForgetRecent onChange={onChange} />
      <PolicyEditor onChange={onChange} />
      <Suspense fallback={<Skeleton label="Loading privacy diagnostics" />}>
        <PrivacyDiagnosticsCard isRemote={isRemote} />
      </Suspense>
      <Passkeys onChange={onChange} />
    </>
  );
}

function AuditMobileRow({ event }: { event: AuditEvent }) {
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium">{humanize(event.event_type)}</span>
        <Badge tone={outcomeTone[event.outcome]}>{humanize(event.outcome)}</Badge>
      </div>
      <time dateTime={event.created_at} className="text-xs text-muted tabular-nums">
        {formatDate(event.created_at)}
      </time>
      {event.domains.length > 0 && (
        <span className="flex flex-wrap gap-1">
          {event.domains.map((domain) => (
            <DomainBadge key={domain} domain={domain} />
          ))}
        </span>
      )}
      <details>
        <summary className="cursor-pointer text-xs text-muted">Show details</summary>
        <pre className="mt-2 overflow-x-auto rounded-lg bg-raised p-2 font-mono text-xs">
          {formatDetailJson(event.detail_json)}
        </pre>
      </details>
    </div>
  );
}

/** Settings → Devices (Issue #34, #117): paired devices, voice satellites and the audit log. */
export function DevicesSection() {
  const [eventType, setEventType] = useState("");
  const [searchText, setSearchText] = useState("");
  const debouncedQuery = useDebounced(searchText.trim(), AUDIT_SEARCH_DEBOUNCE_MS);
  const activeQuery = searchText.trim() === "" ? "" : debouncedQuery;

  const [audit, setAudit] = useState<AuditLogState<AuditEvent>>(() => createInitialAuditState());
  const auditRef = useRef(audit);
  const filterRef = useRef({ eventType, query: activeQuery });
  filterRef.current = { eventType, query: activeQuery };

  const commitAudit = useCallback((next: AuditLogState<AuditEvent>) => {
    auditRef.current = next;
    setAudit(next);
  }, []);

  const loadFirstPage = useCallback(
    async (filter: { eventType: string; query: string }) => {
      const started = beginAuditReload(auditRef.current);
      commitAudit(started.state);
      try {
        const page = await api.audit(buildAuditQueryParams(filter));
        commitAudit(applyAuditReload(auditRef.current, started.requestId, page));
      } catch (cause) {
        commitAudit(applyAuditError(auditRef.current, started.requestId, message(cause)));
      }
    },
    [commitAudit],
  );

  const reloadAudit = useCallback(() => {
    void loadFirstPage(filterRef.current);
  }, [loadFirstPage]);

  const loadMoreAudit = useCallback(async () => {
    const started = beginAuditLoadMore(auditRef.current);
    if (!started) return;
    commitAudit(started.state);
    try {
      const page = await api.audit(buildAuditQueryParams(filterRef.current, started.cursor));
      commitAudit(applyAuditLoadMore(auditRef.current, started.requestId, page));
    } catch (cause) {
      commitAudit(applyAuditError(auditRef.current, started.requestId, message(cause)));
    }
  }, [commitAudit]);

  const remote = useRemote();
  const isRemote = remote.mode !== "local";

  useEffect(() => {
    void loadFirstPage({ eventType, query: activeQuery });
    return () => {
      auditRef.current = cancelAuditRequests(auditRef.current);
    };
  }, [eventType, activeQuery, remote.mode, remote.epoch, loadFirstPage]);

  return (
    <>
      <Devices onChange={reloadAudit} />
      <Suspense fallback={<Skeleton label="Loading voice satellites" />}>
        <SatellitesPanel isRemote={isRemote} onChange={reloadAudit} />
      </Suspense>
      <Section
        title="Audit log"
        description="Every routing decision and every change made in Settings. Entries cannot be edited or removed."
        actions={
          <FilterBar
            search={{
              label: "Search audit log…",
              value: searchText,
              onChange: setSearchText,
              maxLength: MAX_AUDIT_QUERY_CHARS,
            }}
            filters={[
              {
                id: "type",
                label: "Event",
                value: eventType,
                options: EVENT_TYPES.map((value) => ({ value, label: humanize(value) })),
                onChange: setEventType,
              },
            ]}
          />
        }
      >
        <ErrorNote>{audit.error}</ErrorNote>
        <DataTable
          label="Audit log"
          columns={auditColumns}
          rows={audit.events}
          rowKey={(event) => event.id}
          empty={
            audit.hasMore && audit.nextCursor
              ? "No matches in the most recent entries — load older entries below."
              : auditEmptyMessage({ eventType, query: activeQuery })
          }
          mobileRow={(event) => <AuditMobileRow event={event} />}
        />
        {audit.hasMore && audit.nextCursor && (
          <div className="flex justify-center">
            <Button
              disabled={audit.loading || audit.loadingMore}
              onClick={() => void loadMoreAudit()}
            >
              {audit.loadingMore ? "Loading…" : "Load more"}
            </Button>
          </div>
        )}
      </Section>
    </>
  );
}

type PolicyPart = Domain | "background" | "web_search";

/** Issue #96 (`ADR-058`): the words of the web search switch. */
const WEB_SEARCH_TITLE = "Web search on public questions";
const WEB_SEARCH_HINT =
  "Off by default. Allows web search on Public questions only — by cloud CLIs, or by this app for local and API models — never on personal domains.";

function PolicyEditor({ onChange }: { onChange: () => void }) {
  const policy = useResource(api.policy, "", "policy");
  // Issue #96: the policy can only be loosened on this machine (`PUT /privacy/policy`).
  const onThisMachine = useRemote().mode === "local";
  const action = useAction();
  const current = policy.data;
  // Changes show at once. The whole policy is replaced on every save, so saves run one at a time
  // and changes made meanwhile are coalesced into the next one. Only the parts waiting are locked.
  const [pending, setPending] = useState<ReadonlySet<PolicyPart>>(() => new Set());
  const [saveError, setSaveError] = useState<string>();
  const confirmed = useRef<PrivacyPolicy>(undefined);
  const wanted = useRef<PrivacyPolicy>(undefined);
  const saving = useRef(false);

  async function flush() {
    if (saving.current) return;
    saving.current = true;
    try {
      while (wanted.current) {
        const body = wanted.current;
        wanted.current = undefined;
        const saved = await api.savePolicy(body);
        confirmed.current = saved;
        if (!wanted.current) policy.mutate(saved);
        onChange();
      }
    } catch (cause) {
      // Back to what the daemon last confirmed, e.g. after a 409 for a policy pinned in config.
      wanted.current = undefined;
      policy.mutate(confirmed.current);
      setSaveError(message(cause));
    } finally {
      saving.current = false;
      setPending(new Set());
    }
  }

  function change(parts: PolicyPart[], edit: (policy: PrivacyPolicy) => PrivacyPolicy) {
    if (!saving.current) confirmed.current = policy.data;
    const next = policy.mutate((prev) => prev && edit(prev));
    if (!next) return;
    wanted.current = next;
    setPending((now) => new Set([...now, ...parts]));
    setSaveError(undefined);
    void flush();
  }

  function applyPreset(preset: PresetId) {
    if (!current) return;
    if (preset === "strict_local") {
      setSaveError(undefined); // An earlier failed save must not stay on screen or hide this one.
      void action.run(async () => {
        policy.mutate(await api.tightenStrictLocal());
        onChange();
      });
      return;
    }
    change([...DOMAINS, "background"], (prev) => ({
      ...prev,
      domain_policies: { ...PRESET_DOMAINS[preset] },
      background_allow_cloud: false,
    }));
  }

  const locked = action.busy;
  const presetLocked = locked || pending.size > 0;

  const choice = (domain: Domain, stacked = false) =>
    current && (
      <PolicyChoice
        domain={domain}
        value={current.domain_policies[domain]}
        disabled={locked || pending.has(domain)}
        stacked={stacked}
        onChange={(next) =>
          change([domain], (prev) => ({
            ...prev,
            domain_policies: { ...prev.domain_policies, [domain]: next },
          }))
        }
      />
    );
  const columns: Column<Domain>[] = [
    { id: "domain", header: "Domain", grow: true, cell: (domain) => domainLabel[domain] },
    { id: "policy", header: "Where it may be processed", cell: (domain) => choice(domain) },
  ];

  const isStrict =
    current !== undefined &&
    !current.background_allow_cloud &&
    !current.allow_cloud_web_search &&
    DOMAINS.every((domain) =>
      domain === "public"
        ? current.domain_policies[domain] !== "cloud_allowed"
        : current.domain_policies[domain] === "local_only",
    );

  return (
    <Section
      title="Data domains"
      description="Changes apply to the next message. A chat that has touched local-only data stays local, even if you loosen that domain later."
      actions={
        current && (
          <>
            <Button
              look={matchesPreset(current, "open_default") ? "primary" : "secondary"}
              disabled={presetLocked}
              onClick={() => applyPreset("open_default")}
            >
              Open Default
            </Button>
            <Button
              look={matchesPreset(current, "balanced_ask") ? "primary" : "secondary"}
              disabled={presetLocked}
              onClick={() => applyPreset("balanced_ask")}
            >
              Balanced (Ask First)
            </Button>
            <Button
              look={isStrict ? "primary" : "secondary"}
              disabled={presetLocked}
              onClick={() => applyPreset("strict_local")}
            >
              Strict Local
            </Button>
          </>
        )
      }
    >
      <ErrorNote>{saveError ?? action.error ?? policy.error}</ErrorNote>
      <DataTable
        label="Data domains"
        columns={columns}
        rows={current && [...DOMAINS]}
        rowKey={(domain) => domain}
        empty=""
        // Issue #94: a phone stacks each domain above its full-width 3-way choice.
        mobileRow={(domain) => (
          <div className="flex flex-col gap-2">
            <span className="font-medium">{domainLabel[domain]}</span>
            {choice(domain, true)}
          </div>
        )}
      />
      {current && (
        <label className="flex items-start gap-3 rounded-xl border border-line bg-panel p-4">
          <input
            type="checkbox"
            role="switch"
            className="mt-0.5 size-4 shrink-0 accent-cloud"
            checked={current.background_allow_cloud}
            disabled={locked || pending.has("background")}
            onChange={(event) => {
              const allow = event.target.checked;
              change(["background"], (prev) => ({ ...prev, background_allow_cloud: allow }));
            }}
          />
          <span>
            <span className="font-medium">Let background jobs use the cloud</span>
            <span className="block text-muted">
              Off by default, so that nothing spends money or sends data while you are away. The
              domain rules above apply either way.
            </span>
          </span>
        </label>
      )}
      {current && (
        <label className="flex items-start gap-3 rounded-xl border border-line bg-panel p-4">
          <input
            type="checkbox"
            role="switch"
            className="mt-0.5 size-4 shrink-0 accent-cloud"
            checked={current.allow_cloud_web_search ?? false}
            disabled={!onThisMachine || locked || pending.has("web_search")}
            onChange={(event) => {
              const allow = event.target.checked;
              change(["web_search"], (prev) => ({ ...prev, allow_cloud_web_search: allow }));
            }}
          />
          <span>
            <span className="font-medium">{WEB_SEARCH_TITLE}</span>
            <span className="block text-muted">
              {WEB_SEARCH_HINT}
              {!onThisMachine && " Change it on the computer that runs the app."}
            </span>
            {onThisMachine && current.allow_cloud_web_search && <WebSearchProviderLine />}
          </span>
        </label>
      )}
    </Section>
  );
}

/**
 * Issue #97b: one quiet line naming the provider local and API models search with, or how to add
 * one. The status route is on this machine only, so a paired device never asks for it.
 */
function WebSearchProviderLine() {
  const status = useResource(api.webSearchStatus);
  const line = webSearchStatusLine(status.error ? undefined : status.data?.provider);
  if (!line) return null;
  return (
    <span role="status" className="mt-1 block text-xs text-muted">
      {line}
    </span>
  );
}

function PolicyChoice({
  domain,
  value,
  disabled,
  stacked = false,
  onChange,
}: {
  domain: Domain;
  value: DomainPolicy;
  disabled: boolean;
  /**
   * Issue #94: the phone's stacked row: full width, 44px segments, and its own radio group name
   * (the hidden table's copy of this choice is a separate group).
   */
  stacked?: boolean;
  onChange: (policy: DomainPolicy) => void;
}) {
  return (
    <fieldset
      disabled={disabled}
      className={`rounded-lg bg-raised p-0.5 ${stacked ? "flex w-full" : "inline-flex"}`}
    >
      <legend className="sr-only">{domainLabel[domain]}</legend>
      {(Object.keys(policyLabel) as DomainPolicy[]).map((policy) => (
        <label
          key={policy}
          className={`relative cursor-pointer rounded-md px-2 py-1.5 text-xs font-medium has-focus-visible:outline-2 sm:px-3 ${
            stacked ? "flex min-h-11 flex-1 items-center justify-center text-center" : ""
          } ${
            policy === value
              ? `bg-panel ${toneText[policyTone[policy]]}`
              : "text-muted hover:text-text"
          }`}
        >
          <input
            type="radio"
            className="sr-only"
            name={`policy-${stacked ? "stacked-" : ""}${domain}`}
            checked={policy === value}
            onChange={() => onChange(policy)}
          />
          {policyLabel[policy]}
        </label>
      ))}
    </fieldset>
  );
}

function Devices({ onChange }: { onChange: () => void }) {
  const devices = useResource(api.devices);
  const [qr, setQr] = useState<QrOffer>();
  const [pin, setPin] = useState<PinOffer>();
  const pairing = useAction();
  const revoking = useAction();
  /** The revocation waiting on a confirmation: one device, or every one. */
  const [confirming, setConfirming] = useState<Device | "all">();

  function revoke(request: () => Promise<unknown>) {
    setConfirming(undefined);
    void revoking.run(async () => {
      try {
        await request();
      } finally {
        // Also after a failure, which can come after the devices were cut off.
        onChange();
        await devices.reload();
      }
    });
  }

  // Renaming and roles are for this machine only: the relay API has no such route.
  const local = useRemote().mode === "local";
  const updated = () => {
    onChange();
    void devices.reload();
  };

  const columns: Column<Device>[] = [
    {
      id: "name",
      header: "Device",
      grow: true,
      cell: (device) =>
        local && !device.revoked_at ? (
          <DeviceName device={device} onSaved={updated} />
        ) : (
          <>
            <span className="block font-medium wrap-anywhere">{device.name}</span>
            <span className="text-xs text-muted">{device.platform}</span>
          </>
        ),
    },
    {
      id: "role",
      header: "Role",
      secondary: true,
      cell: (device) =>
        local && !device.revoked_at ? (
          <DeviceRoleChoice device={device} onSaved={updated} />
        ) : (
          <Badge>{ROLE_LABEL[device.role ?? "companion"]}</Badge>
        ),
    },
    {
      id: "seen",
      header: "Last seen",
      secondary: true,
      cell: (device) => (device.last_seen_at ? formatDate(device.last_seen_at) : "Never"),
    },
    {
      id: "state",
      header: "State",
      cell: (device) =>
        device.revoked_at ? <Badge>Revoked</Badge> : <Badge tone="local">Active</Badge>,
    },
    {
      id: "revoke",
      header: "Access",
      cell: (device) =>
        !device.revoked_at && (
          <Button
            look="danger"
            aria-label={`Revoke ${device.name}`}
            disabled={revoking.busy}
            onClick={() => setConfirming(device)}
          >
            Revoke
          </Button>
        ),
    },
  ];

  const relay = devices.data?.pairing.relay_url;
  return (
    <Section
      title="Devices"
      description="Paired devices connect end-to-end encrypted, through a relay that cannot read what passes."
      actions={
        <Button
          look="danger"
          disabled={revoking.busy}
          onClick={() => setConfirming("all")}
        >
          <Unplug aria-hidden className="size-4" />
          Revoke all / Disconnect remote
        </Button>
      }
    >
      <ErrorNote>{revoking.error ?? devices.error}</ErrorNote>
      {!local && <TransportNote />}
      <BottomSheet
        open={confirming !== undefined}
        onClose={() => setConfirming(undefined)}
        title={confirming === "all" ? "Revoke all devices?" : `Revoke ${confirming?.name ?? "device"}?`}
        description={
          confirming === "all"
            ? "Every paired device is cut off at once and remote access stops. Each one has to pair again to reconnect."
            : "This device is cut off at once and has to pair again to reconnect."
        }
        actions={
          <>
            <Button disabled={revoking.busy} onClick={() => setConfirming(undefined)}>
              Cancel
            </Button>
            <Button
              look="danger"
              disabled={revoking.busy}
              onClick={() => {
                if (confirming === "all") {
                  setQr(undefined);
                  setPin(undefined);
                  revoke(api.revokeAll);
                } else if (confirming) {
                  const id = confirming.id;
                  revoke(() => api.revoke(id));
                }
              }}
            >
              {confirming === "all" ? "Revoke all devices" : "Revoke"}
            </Button>
          </>
        }
      />
      <DataTable
        label="Paired devices"
        columns={columns}
        rows={devices.data?.devices}
        rowKey={(device) => device.id}
        empty="No device is paired."
      />
      {local && (
        <Suspense fallback={<div aria-busy="true" className="min-h-24" />}>
          <RelaySettings
            onSaved={() => {
              // A new relay closes open codes; pairing is ready again at once.
              setQr(undefined);
              setPin(undefined);
              onChange();
              void devices.reload();
            }}
          />
        </Suspense>
      )}
      <div className="flex flex-col gap-4 rounded-xl border border-line bg-panel p-4">
        <div>
          <h3 className="font-medium">Pair a device</h3>
          <p className="max-w-prose text-muted">
            {devices.data && !relay
              ? "Pairing needs a relay. Add one under Remote relay above, or start the daemon with --local-relay."
              : "Codes work once and expire quickly. Devices connect end-to-end encrypted through your configured relay."}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            disabled={!relay || pairing.busy}
            onClick={() =>
              void pairing.run(async () => {
                setQr(await api.pairQr());
                onChange();
              })
            }
          >
            <QrCode aria-hidden className="size-4" />
            Show QR code
          </Button>
          <Button
            disabled={!relay || pairing.busy}
            onClick={() =>
              void pairing.run(async () => {
                setPin(await api.pairPin());
                onChange();
              })
            }
          >
            <Smartphone aria-hidden className="size-4" />
            Show code to type
          </Button>
        </div>
        <ErrorNote>{pairing.error}</ErrorNote>
        {(qr || pin) && (
          <div className="grid gap-6 sm:grid-cols-2">
            {qr && <QrCard key={qr.url} offer={qr} />}
            {pin && <PinCard key={pin.code} offer={pin} />}
          </div>
        )}
      </div>
    </Section>
  );
}

/**
 * Issue #86: on a paired device, which path this connection took. Quiet on purpose: both are
 * end-to-end encrypted the same way, so it is information, not a warning.
 */
function TransportNote() {
  const path = useTransportPath();
  if (!path) return null;
  return (
    <p className="flex flex-wrap items-center gap-2 text-sm text-muted" aria-live="polite">
      This device is connected
      <Badge tone={path === "lan" ? "local" : "neutral"}>{TRANSPORT_LABEL[path]}</Badge>
    </p>
  );
}

const ROLE_LABEL: Record<DeviceRole, string> = {
  companion: "Companion",
  voice_satellite: "Voice satellite",
};

/** The device's name, with an inline rename. */
function DeviceName({ device, onSaved }: { device: Device; onSaved: () => void }) {
  const [draft, setDraft] = useState<string>();
  const action = useAction();
  if (draft === undefined) {
    return (
      <>
        <span className="flex min-w-0 flex-wrap items-center gap-1">
          <span className="min-w-0 font-medium wrap-anywhere">{device.name}</span>
          <Button
            look="ghost"
            className="min-h-7 px-2 text-xs"
            aria-label={`Rename ${device.name}`}
            onClick={() => setDraft(device.name)}
          >
            Rename
          </Button>
        </span>
        <span className="text-xs text-muted">{device.platform}</span>
      </>
    );
  }
  const name = draft.trim();
  return (
    <form
      className="flex flex-col gap-1"
      onSubmit={(event) => {
        event.preventDefault();
        if (!name || name === device.name) return setDraft(undefined);
        void action.run(async () => {
          await hardening.patchDevice(device.id, { name });
          setDraft(undefined);
          onSaved();
        });
      }}
    >
      <span className="flex min-w-0 flex-wrap items-center gap-1">
        <Input
          autoFocus
          aria-label="Device name"
          maxLength={64}
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={(event) => event.key === "Escape" && setDraft(undefined)}
        />
        <Button type="submit" disabled={action.busy || !name}>
          Save
        </Button>
        <Button look="ghost" onClick={() => setDraft(undefined)}>
          Cancel
        </Button>
      </span>
      <ErrorNote>{action.error}</ErrorNote>
    </form>
  );
}

function DeviceRoleChoice({ device, onSaved }: { device: Device; onSaved: () => void }) {
  const action = useAction();
  return (
    <>
      <Select
        aria-label={`Role of ${device.name}`}
        value={device.role ?? "companion"}
        disabled={action.busy}
        onChange={(event) => {
          const role = event.target.value as DeviceRole;
          void action.run(async () => {
            await hardening.patchDevice(device.id, { role });
            onSaved();
          });
        }}
      >
        {DEVICE_ROLES.map((role) => (
          <option key={role} value={role}>
            {ROLE_LABEL[role]}
          </option>
        ))}
      </Select>
      <ErrorNote>{action.error}</ErrorNote>
    </>
  );
}

const FORGET_LABEL: Record<ForgetWindow, string> = { "15m": "last 15 min", "1h": "last hour" };

/**
 * The panic control: wipes what was captured, stored or said in the window. Works from a paired
 * phone too. One extra tap to confirm, in a sheet that keeps Cancel apart from Forget.
 */
function ForgetRecent({ onChange }: { onChange: () => void }) {
  const [asking, setAsking] = useState<ForgetWindow>();
  const [done, setDone] = useState<string>();
  const action = useAction();
  const forget = (span: ForgetWindow) =>
    void action.run(async () => {
      const result = await hardening.forgetRecent(span);
      setAsking(undefined);
      setDone(
        `Forgot ${result.total} ${result.total === 1 ? "item" : "items"} from the ${FORGET_LABEL[span]}.`,
      );
      onChange();
    });
  return (
    <Section
      title="Forget recent"
      description="Deletes everything captured, saved or said in the chosen window, on this machine and every device."
    >
      <div className="flex flex-wrap items-center gap-2">
        {(Object.keys(FORGET_LABEL) as ForgetWindow[]).map((span) => (
          <Button
            key={span}
            look="danger"
            onClick={() => {
              setDone(undefined);
              setAsking(span);
            }}
          >
            Forget {FORGET_LABEL[span]}
          </Button>
        ))}
        {done && !asking && (
          <span role="status" className="text-muted">
            {done}
          </span>
        )}
      </div>
      {!asking && <ErrorNote>{action.error}</ErrorNote>}
      <BottomSheet
        open={asking !== undefined}
        onClose={() => setAsking(undefined)}
        title={`Forget the ${asking ? FORGET_LABEL[asking] : "recent window"}?`}
        description="Everything captured, saved or said in that window is deleted, on this machine and every device. This cannot be undone."
        actions={
          <>
            <Button disabled={action.busy} onClick={() => setAsking(undefined)}>
              Cancel
            </Button>
            <Button look="danger" disabled={action.busy} onClick={() => asking && forget(asking)}>
              Forget {asking && FORGET_LABEL[asking]}
            </Button>
          </>
        }
      >
        <ErrorNote>{action.error}</ErrorNote>
      </BottomSheet>
    </Section>
  );
}

/** Passkeys to unlock this browser on `localhost`. Hidden on paired devices and without WebAuthn. */
function Passkeys({ onChange }: { onChange: () => void }) {
  const local = useRemote().mode === "local";
  if (!local || !passkeysAvailable()) return null;
  return (
    <Suspense fallback={null}>
      <PasskeyList onChange={onChange} />
    </Suspense>
  );
}

export function QrCard({ offer }: { offer: QrOffer }) {
  const left = useSecondsLeft(offer.expires_at);
  const copy = useAction();
  if (left === 0) return <p className="text-muted">The QR code has expired.</p>;
  return (
    <div className="flex flex-col items-start gap-3">
      <img
        // Drawn in the browser, because the link contains the pairing secret.
        src={`data:image/svg+xml,${encodeURIComponent(renderSVG(offer.url, { border: 2 }))}`}
        alt="Pairing QR code"
        className="w-full max-w-60 rounded-lg bg-white"
      />
      <div className="flex flex-wrap items-center gap-3">
        <Button onClick={() => void copy.run(() => navigator.clipboard.writeText(offer.url))}>
          <Copy aria-hidden className="size-4" />
          Copy link
        </Button>
        <span className="text-muted tabular-nums">Expires in {left} s</span>
      </div>
      <ErrorNote>{copy.error}</ErrorNote>
    </div>
  );
}

function PinCard({ offer }: { offer: PinOffer }) {
  const left = useSecondsLeft(offer.expires_at);
  if (left === 0) return <p className="text-muted">The code has expired.</p>;
  return (
    <div className="flex flex-col gap-2">
      <output className="font-mono text-3xl font-medium tracking-wide">{offer.code}</output>
      <p className="text-muted">Type it on the new device. One attempt uses it up.</p>
      <span className="text-muted tabular-nums">Expires in {left} s</span>
    </div>
  );
}
