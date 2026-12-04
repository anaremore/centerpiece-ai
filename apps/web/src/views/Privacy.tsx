import { Copy, QrCode, Smartphone, Unplug } from "lucide-react";
import { useState } from "react";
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
import { type Column, DataTable, FilterBar, Section } from "../components";
import { Badge, Button, DomainBadge, ErrorNote, type Tone, toneText } from "../components/ui";
import { OPEN_SETUP_EVENT, useAction, useResource, useSecondsLeft } from "../hooks";
import { domainLabel, formatDate, humanize, policyLabel } from "../labels";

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
    smart_home: "ask_before_cloud",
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

export function Privacy() {
  const [eventType, setEventType] = useState("");
  const audit = useResource(() => api.audit(eventType || undefined), eventType);
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold tracking-tight">Privacy & Devices</h1>
        <Button look="ghost" onClick={() => window.dispatchEvent(new Event(OPEN_SETUP_EVENT))}>
          Run setup wizard
        </Button>
      </div>
      <PolicyEditor onChange={audit.reload} />
      <Devices onChange={audit.reload} />
      <Section
        title="Audit log"
        description="Every routing decision and every change made on this page. Entries cannot be edited or removed."
        actions={
          <FilterBar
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
          rows={audit.data}
          rowKey={(event) => event.id}
          empty="Nothing recorded yet."
        />
      </Section>
    </>
  );
}

function PolicyEditor({ onChange }: { onChange: () => void }) {
  const policy = useResource(api.policy);
  const action = useAction();
  const current = policy.data;

  // The whole policy is replaced at once, so the next change has to wait for this one.
  function save(next: PrivacyPolicy) {
    void action.run(async () => {
      policy.setData(await api.savePolicy(next));
      onChange();
    });
  }

  function applyPreset(preset: PresetId) {
    if (!current) return;
    if (preset === "strict_local") {
      void action.run(async () => {
        policy.setData(await api.tightenStrictLocal());
        onChange();
      });
      return;
    }
    save({
      ...current,
      domain_policies: { ...PRESET_DOMAINS[preset] },
      background_allow_cloud: false,
    });
  }

  const columns: Column<Domain>[] = [
    { id: "domain", header: "Domain", grow: true, cell: (domain) => domainLabel[domain] },
    {
      id: "policy",
      header: "Where it may be processed",
      cell: (domain) =>
        current && (
          <PolicyChoice
            domain={domain}
            value={current.domain_policies[domain]}
            disabled={action.busy}
            onChange={(choice) =>
              save({
                ...current,
                domain_policies: { ...current.domain_policies, [domain]: choice },
              })
            }
          />
        ),
    },
  ];

  const isStrict =
    current !== undefined &&
    !current.background_allow_cloud &&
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
              disabled={action.busy}
              onClick={() => applyPreset("open_default")}
            >
              Open Default
            </Button>
            <Button
              look={matchesPreset(current, "balanced_ask") ? "primary" : "secondary"}
              disabled={action.busy}
              onClick={() => applyPreset("balanced_ask")}
            >
              Balanced (Ask First)
            </Button>
            <Button
              look={isStrict ? "primary" : "secondary"}
              disabled={action.busy}
              onClick={() => applyPreset("strict_local")}
            >
              Strict Local
            </Button>
          </>
        )
      }
    >
      <ErrorNote>{action.error ?? policy.error}</ErrorNote>
      <DataTable
        label="Data domains"
        columns={columns}
        rows={current && [...DOMAINS]}
        rowKey={(domain) => domain}
        empty=""
      />
      {current && (
        <label className="flex items-start gap-3 rounded-xl border border-line bg-panel p-4">
          <input
            type="checkbox"
            role="switch"
            className="mt-0.5 size-4 shrink-0 accent-cloud"
            checked={current.background_allow_cloud}
            disabled={action.busy}
            onChange={(event) => save({ ...current, background_allow_cloud: event.target.checked })}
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
    </Section>
  );
}

function PolicyChoice({
  domain,
  value,
  disabled,
  onChange,
}: {
  domain: Domain;
  value: DomainPolicy;
  disabled: boolean;
  onChange: (policy: DomainPolicy) => void;
}) {
  return (
    <fieldset disabled={disabled} className="inline-flex rounded-lg bg-raised p-0.5">
      <legend className="sr-only">{domainLabel[domain]}</legend>
      {(Object.keys(policyLabel) as DomainPolicy[]).map((policy) => (
        <label
          key={policy}
          className={`relative cursor-pointer rounded-md px-2 py-1.5 text-xs font-medium has-focus-visible:outline-2 sm:px-3 ${
            policy === value
              ? `bg-panel ${toneText[policyTone[policy]]}`
              : "text-muted hover:text-text"
          }`}
        >
          <input
            type="radio"
            className="sr-only"
            name={`policy-${domain}`}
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

  function revoke(request: () => Promise<unknown>) {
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

  const columns: Column<Device>[] = [
    {
      id: "name",
      header: "Device",
      grow: true,
      cell: (device) => (
        <>
          <span className="block font-medium wrap-anywhere">{device.name}</span>
          <span className="text-xs text-muted">{device.platform}</span>
        </>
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
            onClick={() => revoke(() => api.revoke(device.id))}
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
          onClick={() => {
            setQr(undefined);
            setPin(undefined);
            revoke(api.revokeAll);
          }}
        >
          <Unplug aria-hidden className="size-4" />
          Revoke all / Disconnect remote
        </Button>
      }
    >
      <ErrorNote>{revoking.error ?? devices.error}</ErrorNote>
      <DataTable
        label="Paired devices"
        columns={columns}
        rows={devices.data?.devices}
        rowKey={(device) => device.id}
        empty="No device is paired."
      />
      <div className="flex flex-col gap-4 rounded-xl border border-line bg-panel p-4">
        <div>
          <h3 className="font-medium">Pair a device</h3>
          <p className="max-w-prose text-muted">
            {devices.data && !relay
              ? "Pairing needs a relay. Set relay_url in the configuration or start the daemon with --local-relay."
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
      <div className="flex items-center gap-3">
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
