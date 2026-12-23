import { Bell, Plus, Radio, Search, Trash2, Volume2 } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import {
  api,
  type DiscoveredVoiceSatellite,
  type SpotifyDevice,
  type VoiceSatellite,
} from "../api";
import { Section } from "../components";
import { BottomSheet } from "../components/BottomSheet";
import { Badge, Button, ErrorNote, Input } from "../components/ui";
import { message, useAction, useResource } from "../hooks";
import {
  bridgeSpeakerName,
  buildRoomSpeakerPatch,
  builtInSpotifyBridgeHint,
  canManageSatellites,
  canTestSatelliteMedia,
  dedupeDiscoveredSatellites,
  formatMac,
  humanizeInstanceName,
  LIBRESPOT_MISSING_NOTE,
  type PairingDraft,
  type PairingField,
  REMOTE_SATELLITES_NOTE,
  resolveRoomSpeakerSelection,
  SATELLITE_BRIDGE_OPTION,
  SATELLITE_DEFAULT_PORT,
  SATELLITE_MAX_NAME_LEN,
  SATELLITE_MAX_ROOM_LEN,
  satelliteStatusInfo,
  type StatusAccent,
  validatePairingForm,
  validateSatelliteRoom,
} from "./satellitesModel";

const EMPTY_DRAFT: PairingDraft = {
  name: "",
  room: "",
  host_ip: "",
  port: String(SATELLITE_DEFAULT_PORT),
  mac: "",
  psk: "",
};

const STATUS_DOT: Record<StatusAccent, string> = {
  lamp: "bg-lamp",
  accent: "bg-accent motion-safe:animate-pulse",
  neutral: "bg-muted",
  danger: "bg-danger",
};

const STATUS_TEXT: Record<StatusAccent, string> = {
  lamp: "text-lamp",
  accent: "text-accent",
  neutral: "text-muted",
  danger: "text-danger",
};

/**
 * Settings → Devices → Voice satellites (lazy-loaded).
 * On paired devices (`isRemote`), renders a calm read-only note and makes zero `/satellites*` calls.
 */
export function SatellitesPanel({
  isRemote,
  onChange,
}: {
  isRemote: boolean;
  onChange?: () => void;
}) {
  if (!canManageSatellites(isRemote)) {
    return (
      <Section
        title="Voice satellites"
        description="ESP32-S3 wake-word satellites on your local network."
      >
        <p className="rounded-xl border border-line bg-panel px-4 py-3 text-sm text-muted">
          {REMOTE_SATELLITES_NOTE}
        </p>
      </Section>
    );
  }
  return <SatellitesLocal onChange={onChange} />;
}

function SatellitesLocal({ onChange }: { onChange?: () => void }) {
  const list = useResource(api.satellitesList, "", "satellites");
  const satellites = list.data?.satellites ?? [];
  const librespotAvailable = Boolean(list.data?.librespot_available);
  const spotify = useResource(api.spotifyPlayer, "", "spotify-player-satellites");
  const spotifyDevices: SpotifyDevice[] = spotify.data?.connected ? spotify.data.devices : [];
  const scan = useAction();
  const pairing = useAction();
  const removing = useAction();

  const [discovered, setDiscovered] = useState<DiscoveredVoiceSatellite[]>();
  const [formOpen, setFormOpen] = useState(false);
  const [draft, setDraft] = useState<PairingDraft>(EMPTY_DRAFT);
  const [fieldErrors, setFieldErrors] = useState<Partial<Record<PairingField, string>>>({});
  const [confirmRemove, setConfirmRemove] = useState<VoiceSatellite>();
  const pskInputRef = useRef<HTMLInputElement>(null);
  const macInputRef = useRef<HTMLInputElement>(null);
  const formId = useId();

  // Gently poll live supervisor status while satellites are configured and the tab is visible.
  const anyPending = satellites.some((sat) => {
    const state = satelliteStatusInfo(sat).state;
    return state === "connecting" || state === "disconnected" || state === "error";
  });
  const count = satellites.length;
  const reload = list.reload;
  useEffect(() => {
    if (count === 0) return;
    const intervalMs = anyPending ? 4000 : 15000;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void reload();
    }, intervalMs);
    return () => clearInterval(timer);
  }, [count, anyPending, reload]);

  // Ensure no PSK lingers if the panel unmounts mid-entry.
  useEffect(() => {
    return () => {
      setDraft(EMPTY_DRAFT);
    };
  }, []);

  const candidates = discovered ? dedupeDiscoveredSatellites(discovered, satellites) : undefined;

  function openManualForm() {
    setDraft(EMPTY_DRAFT);
    setFieldErrors({});
    setFormOpen(true);
  }

  function prefillDiscovered(device: DiscoveredVoiceSatellite) {
    setDraft({
      name: humanizeInstanceName(device.instance),
      room: "",
      host_ip: device.host_ip,
      port: String(device.port),
      mac: device.mac ? formatMac(device.mac) : "",
      psk: "",
    });
    setFieldErrors({});
    setFormOpen(true);
    requestAnimationFrame(() => {
      if (device.mac) pskInputRef.current?.focus();
      else macInputRef.current?.focus();
    });
  }

  function cancelForm() {
    // Clear the PSK from React state immediately on cancel.
    setDraft(EMPTY_DRAFT);
    setFieldErrors({});
    setFormOpen(false);
  }

  function updateField<K extends PairingField>(field: K, value: PairingDraft[K]) {
    setDraft((prev) => ({ ...prev, [field]: value }));
    setFieldErrors((prev) => {
      if (!(field in prev)) return prev;
      const next = { ...prev };
      delete next[field];
      return next;
    });
  }

  function submitPair() {
    const check = validatePairingForm(draft);
    // Always clear the PSK from React state immediately on submit.
    setDraft((prev) => ({ ...prev, psk: "" }));
    if (!check.ok) {
      setFieldErrors(check.errors);
      return;
    }
    setFieldErrors({});
    const payload = check.payload;
    void pairing.run(async () => {
      await api.pairSatellite(payload);
      setDraft(EMPTY_DRAFT);
      setFormOpen(false);
      await list.reload();
      onChange?.();
    });
  }

  function runScan() {
    void scan.run(async () => {
      setDiscovered(await api.discoverSatellites());
    });
  }

  function confirmDelete(sat: VoiceSatellite) {
    setConfirmRemove(undefined);
    void removing.run(async () => {
      try {
        await api.removeSatellite(sat.id);
      } finally {
        await list.reload();
        onChange?.();
      }
    });
  }

  return (
    <Section
      title="Voice satellites"
      description="ESP32-S3 wake-word satellites on your local network. Room audio stays in RAM on this hub and never leaves your LAN."
      actions={
        <>
          <Button disabled={scan.busy} onClick={runScan}>
            <Search aria-hidden className="size-4" />
            {scan.busy ? "Scanning LAN…" : "Scan LAN"}
          </Button>
          <Button
            look={formOpen ? "ghost" : "secondary"}
            onClick={() => (formOpen ? cancelForm() : openManualForm())}
          >
            <Plus aria-hidden className="size-4" />
            {formOpen ? "Close form" : "Add by IP"}
          </Button>
        </>
      }
    >
      <ErrorNote>{list.error ?? scan.error ?? removing.error}</ErrorNote>

      <BottomSheet
        open={confirmRemove !== undefined}
        onClose={() => setConfirmRemove(undefined)}
        title={`Remove ${confirmRemove?.name ?? "satellite"}?`}
        description="The hub disconnects from this satellite at once and erases its encryption key from the vault. You can pair it again later."
        actions={
          <>
            <Button disabled={removing.busy} onClick={() => setConfirmRemove(undefined)}>
              Cancel
            </Button>
            <Button
              look="danger"
              disabled={removing.busy}
              onClick={() => confirmRemove && confirmDelete(confirmRemove)}
            >
              Remove satellite
            </Button>
          </>
        }
      />

      {candidates !== undefined && (
        <div className="flex flex-col gap-3 rounded-xl border border-line bg-panel p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-medium">Discovered on LAN</h3>
            <Button
              look="ghost"
              className="min-h-8 px-2 text-xs"
              onClick={() => setDiscovered(undefined)}
            >
              Dismiss
            </Button>
          </div>
          {candidates.length === 0 ? (
            <p className="text-sm text-muted">
              No new ESPHome satellites found on this network. Make sure the device is powered on,
              or use Add by IP for a separate VLAN or subnet.
            </p>
          ) : (
            <ul className="flex flex-col gap-2">
              {candidates.map((device) => (
                <li
                  key={`${device.instance}-${device.host_ip}-${device.port}`}
                  className="flex flex-col gap-2 rounded-lg border border-line bg-raised/50 p-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium wrap-anywhere">
                        {humanizeInstanceName(device.instance)}
                      </span>
                      {!device.noise && (
                        <Badge tone="danger">Encryption off</Badge>
                      )}
                    </div>
                    <p className="font-mono text-xs text-muted wrap-anywhere">
                      {device.host_ip}:{device.port}
                      {device.mac ? ` · ${formatMac(device.mac)}` : " · MAC not advertised"}
                    </p>
                  </div>
                  <Button
                    look="primary"
                    className="shrink-0"
                    disabled={!device.noise}
                    title={!device.noise ? "Enable Noise API encryption in ESPHome YAML before pairing" : undefined}
                    onClick={() => prefillDiscovered(device)}
                  >
                    Pair
                  </Button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {formOpen && (
        <form
          noValidate
          className="flex flex-col gap-4 rounded-xl border border-line bg-panel p-4"
          onSubmit={(event) => {
            event.preventDefault();
            submitPair();
          }}
        >
          <div>
            <h3 className="font-medium">Pair a voice satellite</h3>
            <p className="text-sm text-muted">
              Connects over ESPHome&apos;s encrypted Noise API on your LAN. The key is sealed in the
              vault and never displayed again.
            </p>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1">
              <label htmlFor={`${formId}-name`} className="text-xs font-medium text-muted">
                Name
              </label>
              <Input
                id={`${formId}-name`}
                maxLength={SATELLITE_MAX_NAME_LEN}
                placeholder="Kitchen Satellite"
                value={draft.name}
                disabled={pairing.busy}
                aria-invalid={fieldErrors.name !== undefined}
                onChange={(event) => updateField("name", event.target.value)}
              />
              {fieldErrors.name && (
                <p role="alert" className="text-xs text-danger">
                  {fieldErrors.name}
                </p>
              )}
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor={`${formId}-room`} className="text-xs font-medium text-muted">
                Room (optional)
              </label>
              <Input
                id={`${formId}-room`}
                maxLength={SATELLITE_MAX_ROOM_LEN}
                placeholder="Kitchen"
                value={draft.room}
                disabled={pairing.busy}
                aria-invalid={fieldErrors.room !== undefined}
                onChange={(event) => updateField("room", event.target.value)}
              />
              <span className="text-xs text-muted">
                Used for bare room commands like &ldquo;turn off the lights&rdquo;.
              </span>
              {fieldErrors.room && (
                <p role="alert" className="text-xs text-danger">
                  {fieldErrors.room}
                </p>
              )}
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor={`${formId}-ip`} className="text-xs font-medium text-muted">
                LAN IP address
              </label>
              <Input
                id={`${formId}-ip`}
                inputMode="url"
                autoComplete="off"
                spellCheck={false}
                placeholder="192.168.1.40"
                className="font-mono text-sm"
                value={draft.host_ip}
                disabled={pairing.busy}
                aria-invalid={fieldErrors.host_ip !== undefined}
                onChange={(event) => updateField("host_ip", event.target.value)}
              />
              {fieldErrors.host_ip && (
                <p role="alert" className="text-xs text-danger">
                  {fieldErrors.host_ip}
                </p>
              )}
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor={`${formId}-port`} className="text-xs font-medium text-muted">
                Port
              </label>
              <Input
                id={`${formId}-port`}
                inputMode="numeric"
                autoComplete="off"
                placeholder={String(SATELLITE_DEFAULT_PORT)}
                className="font-mono text-sm"
                value={draft.port}
                disabled={pairing.busy}
                aria-invalid={fieldErrors.port !== undefined}
                onChange={(event) => updateField("port", event.target.value)}
              />
              {fieldErrors.port && (
                <p role="alert" className="text-xs text-danger">
                  {fieldErrors.port}
                </p>
              )}
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor={`${formId}-mac`} className="text-xs font-medium text-muted">
                MAC address
              </label>
              <Input
                ref={macInputRef}
                id={`${formId}-mac`}
                autoComplete="off"
                spellCheck={false}
                placeholder="aa:bb:cc:dd:ee:ff"
                className="font-mono text-sm"
                value={draft.mac}
                disabled={pairing.busy}
                aria-invalid={fieldErrors.mac !== undefined}
                onChange={(event) => updateField("mac", event.target.value)}
              />
              <span className="text-xs text-muted">
                Verified inside the encrypted session on every reconnect.
              </span>
              {fieldErrors.mac && (
                <p role="alert" className="text-xs text-danger">
                  {fieldErrors.mac}
                </p>
              )}
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor={`${formId}-psk`} className="text-xs font-medium text-muted">
                Noise encryption key (PSK)
              </label>
              <Input
                ref={pskInputRef}
                id={`${formId}-psk`}
                type="password"
                autoComplete="new-password"
                data-1p-ignore
                data-lpignore="true"
                spellCheck={false}
                placeholder="44-character base64 key"
                className="font-mono text-sm"
                value={draft.psk}
                disabled={pairing.busy}
                aria-invalid={fieldErrors.psk !== undefined}
                onChange={(event) => updateField("psk", event.target.value)}
              />
              <span className="text-xs text-muted">
                From ESPHome YAML <code>api.encryption.key</code>
              </span>
              {fieldErrors.psk && (
                <p role="alert" className="text-xs text-danger">
                  {fieldErrors.psk}
                </p>
              )}
            </div>
          </div>
          <ErrorNote>{pairing.error}</ErrorNote>
          <div className="flex flex-wrap justify-end gap-2">
            <Button disabled={pairing.busy} onClick={cancelForm}>
              Cancel
            </Button>
            <Button type="submit" look="primary" disabled={pairing.busy}>
              {pairing.busy ? "Pairing…" : "Pair satellite"}
            </Button>
          </div>
        </form>
      )}

      {list.data !== undefined && satellites.length === 0 && !formOpen && candidates === undefined ? (
        <div className="flex items-start gap-3 rounded-xl border border-line bg-panel p-4">
          <Radio aria-hidden className="mt-0.5 size-4 shrink-0 text-lamp" />
          <div className="flex flex-col gap-1">
            <p className="font-medium">No voice satellites paired yet.</p>
            <p className="max-w-prose text-sm text-muted">
              Click Scan LAN to find ESPHome voice satellites on your Wi-Fi, or Add by IP if your
              satellites live on another subnet.
            </p>
          </div>
        </div>
      ) : (
        satellites.length > 0 && (
          <ul className="flex flex-col gap-3">
            {satellites.map((satellite) => (
              <SatelliteRow
                key={satellite.id}
                satellite={satellite}
                librespotAvailable={satellite.librespot_available ?? librespotAvailable}
                spotifyDevices={spotifyDevices}
                removing={removing.busy}
                onUpdated={async () => {
                  await list.reload();
                  onChange?.();
                }}
                onRemove={() => setConfirmRemove(satellite)}
              />
            ))}
          </ul>
        )
      )}
    </Section>
  );
}

function SatelliteRow({
  satellite,
  librespotAvailable,
  spotifyDevices,
  removing,
  onUpdated,
  onRemove,
}: {
  satellite: VoiceSatellite;
  librespotAvailable: boolean;
  spotifyDevices: SpotifyDevice[];
  removing: boolean;
  onUpdated: () => Promise<void>;
  onRemove: () => void;
}) {
  const status = satelliteStatusInfo(satellite);
  const canTestSpeaker = canTestSatelliteMedia(satellite);
  const speakerLabel = bridgeSpeakerName(satellite);
  const currentSpeaker = resolveRoomSpeakerSelection(satellite);
  const currentVaultAccess = satellite.vault_access ?? "household";
  const speakerSelectId = useId();
  const vaultSelectId = useId();
  const [editingRoom, setEditingRoom] = useState(false);
  const [roomDraft, setRoomDraft] = useState(satellite.room ?? "");
  const [roomError, setRoomError] = useState<string>();
  const roomAction = useAction();
  const speakerAction = useAction();
  const vaultAction = useAction();

  const chimeAction = useAction();
  const mediaAction = useAction();
  const [chimeFeedback, setChimeFeedback] = useState<string>();
  const feedbackTimer = useRef<ReturnType<typeof setTimeout>>(undefined);

  useEffect(() => {
    return () => {
      if (feedbackTimer.current) clearTimeout(feedbackTimer.current);
    };
  }, []);

  function startRoomEdit() {
    setRoomDraft(satellite.room ?? "");
    setRoomError(undefined);
    setEditingRoom(true);
  }

  function saveRoom(nextRaw: string) {
    const check = validateSatelliteRoom(nextRaw);
    if (!check.ok) {
      setRoomError(check.error);
      return;
    }
    setRoomError(undefined);
    if (check.value === satellite.room) {
      setEditingRoom(false);
      return;
    }
    void roomAction.run(async () => {
      await api.updateSatellite(satellite.id, { room: check.value });
      setEditingRoom(false);
      await onUpdated();
    });
  }

  function playChime() {
    setChimeFeedback(undefined);
    if (feedbackTimer.current) clearTimeout(feedbackTimer.current);
    void chimeAction.run(async () => {
      await api.testSatelliteChime(satellite.id);
      setChimeFeedback("Chime played");
      feedbackTimer.current = setTimeout(() => setChimeFeedback(undefined), 4000);
    });
  }

  function playTestSpeaker() {
    setChimeFeedback(undefined);
    if (feedbackTimer.current) clearTimeout(feedbackTimer.current);
    void mediaAction.run(async () => {
      await api.testSatelliteMedia(satellite.id);
      setChimeFeedback("Speaker chime played");
      feedbackTimer.current = setTimeout(() => setChimeFeedback(undefined), 4000);
    });
  }

  function saveRoomSpeaker(selection: string) {
    if (selection === currentSpeaker) return;
    const patch = buildRoomSpeakerPatch(selection);
    void speakerAction.run(async () => {
      await api.updateSatellite(satellite.id, patch);
      await onUpdated();
    });
  }

  function saveVaultAccess(next: "household" | "personal") {
    if (next === currentVaultAccess) return;
    void vaultAction.run(async () => {
      await api.updateSatellite(satellite.id, { vault_access: next });
      await onUpdated();
    });
  }

  const chimeErr = chimeAction.error ? message(chimeAction.error) : undefined;
  const mediaErr = mediaAction.error ? message(mediaAction.error) : undefined;
  const speakerErr = speakerAction.error ? message(speakerAction.error) : undefined;
  const vaultErr = vaultAction.error ? message(vaultAction.error) : undefined;

  // Preserve a saved device name even if that Spotify speaker is currently asleep.
  const deviceOptions = spotifyDevices
    .map((device) => device.name.trim())
    .filter((name, index, arr) => name.length > 0 && name !== speakerLabel && arr.indexOf(name) === index);
  const savedExternal =
    currentSpeaker && currentSpeaker !== SATELLITE_BRIDGE_OPTION && !deviceOptions.includes(currentSpeaker)
      ? currentSpeaker
      : undefined;

  return (
    <li className="cv-row flex flex-col gap-3 rounded-xl border border-line bg-panel p-4">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium wrap-anywhere">{satellite.name}</span>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border border-line bg-raised px-2.5 py-0.5 text-xs font-medium ${STATUS_TEXT[status.accent]}`}
            >
              <span
                aria-hidden
                className={`size-1.5 rounded-full ${STATUS_DOT[status.accent]}`}
              />
              {status.label}
            </span>
            {satellite.media_player_ready && (
              <span className="inline-flex items-center gap-1 rounded-full border border-line bg-raised px-2.5 py-0.5 text-xs font-medium text-lamp">
                Media player ready
              </span>
            )}
            {!editingRoom && (
              satellite.room ? (
                <Badge>{satellite.room}</Badge>
              ) : (
                <span className="text-xs text-muted">No room</span>
              )
            )}
            {!editingRoom && (
              <Button
                look="ghost"
                className="min-h-7 px-2 text-xs"
                aria-label={`Edit room for ${satellite.name}`}
                onClick={startRoomEdit}
              >
                {satellite.room ? "Edit room" : "Assign room"}
              </Button>
            )}
          </div>
          <p className="font-mono text-xs text-muted wrap-anywhere">
            {satellite.host_ip}:{satellite.port} · {formatMac(satellite.mac)}
          </p>
          {status.detail && (
            <p role="status" className="text-xs text-danger">
              {status.detail}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {satellite.media_player_ready && (
            <Button
              disabled={!canTestSpeaker || mediaAction.busy || removing}
              aria-label={`Test speaker on ${satellite.name}`}
              onClick={playTestSpeaker}
            >
              <Volume2 aria-hidden className="size-4" />
              {mediaAction.busy ? "Testing…" : "Test speaker"}
            </Button>
          )}
          <Button
            disabled={!status.canChime || chimeAction.busy || removing}
            aria-label={`Chime / Test ${satellite.name}`}
            onClick={playChime}
          >
            <Bell aria-hidden className="size-4" />
            {chimeAction.busy ? "Chiming…" : "Chime / Test"}
          </Button>
          <Button
            look="danger"
            disabled={removing}
            aria-label={`Remove ${satellite.name}`}
            onClick={onRemove}
          >
            <Trash2 aria-hidden className="size-4" />
            Remove
          </Button>
        </div>
      </div>

      {chimeFeedback && (
        <p role="status" aria-live="polite" className="text-xs text-lamp">
          {chimeFeedback}
        </p>
      )}
      {chimeErr && <ErrorNote>{chimeErr}</ErrorNote>}
      {mediaErr && <ErrorNote>{mediaErr}</ErrorNote>}

      <div className="flex flex-col gap-1.5 border-t border-line pt-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label htmlFor={speakerSelectId} className="text-xs font-medium text-muted">
            Room Spotify speaker
          </label>
          <select
            id={speakerSelectId}
            aria-label={`Room Spotify speaker for ${satellite.name}`}
            className="min-h-9 rounded-lg border border-line bg-raised px-2.5 py-1.5 text-sm text-ink focus:border-accent focus:outline-none disabled:opacity-50"
            value={currentSpeaker}
            disabled={speakerAction.busy || removing}
            onChange={(event) => saveRoomSpeaker(event.target.value)}
          >
            <option value="">Global preferred speaker (default)</option>
            <option value={SATELLITE_BRIDGE_OPTION}>
              On-device ESP32 speaker ({speakerLabel})
            </option>
            {savedExternal && <option value={savedExternal}>{savedExternal} (offline)</option>}
            {deviceOptions.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </select>
        </div>
        {currentSpeaker === SATELLITE_BRIDGE_OPTION && (
          <p className="text-xs text-muted">
            {librespotAvailable ? builtInSpotifyBridgeHint(speakerLabel) : LIBRESPOT_MISSING_NOTE}
          </p>
        )}
        {speakerErr && <ErrorNote>{speakerErr}</ErrorNote>}
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor={vaultSelectId} className="text-xs font-medium text-muted">
            Vault access
          </label>
          <select
            id={vaultSelectId}
            aria-label={`Vault access for ${satellite.name}`}
            className="min-h-9 rounded-lg border border-line bg-raised px-2.5 py-1.5 text-sm text-ink focus:border-accent focus:outline-none disabled:opacity-50"
            value={currentVaultAccess}
            disabled={vaultAction.busy || removing}
            onChange={(event) =>
              saveVaultAccess(event.target.value === "personal" ? "personal" : "household")
            }
          >
            <option value="household">Household only (lights, music, timers, weather)</option>
            <option value="personal">Personal vault (notes, tasks, calendar, email)</option>
          </select>
        </div>
        {vaultErr && <ErrorNote>{vaultErr}</ErrorNote>}
      </div>

      {editingRoom && (
        <form
          noValidate
          className="flex flex-col gap-2 border-t border-line pt-3"
          onSubmit={(event) => {
            event.preventDefault();
            saveRoom(roomDraft);
          }}
        >
          <div className="flex flex-wrap items-center gap-2">
            <Input
              autoFocus
              aria-label={`Room for ${satellite.name}`}
              maxLength={SATELLITE_MAX_ROOM_LEN}
              placeholder="Kitchen, Living Room…"
              value={roomDraft}
              disabled={roomAction.busy}
              onChange={(event) => {
                setRoomDraft(event.target.value);
                setRoomError(undefined);
              }}
              onKeyDown={(event) => event.key === "Escape" && setEditingRoom(false)}
              className="grow basis-48"
            />
            <Button type="submit" look="primary" disabled={roomAction.busy}>
              Save room
            </Button>
            {satellite.room && (
              <Button
                look="ghost"
                disabled={roomAction.busy}
                onClick={() => saveRoom("")}
              >
                Clear
              </Button>
            )}
            <Button
              look="ghost"
              disabled={roomAction.busy}
              onClick={() => setEditingRoom(false)}
            >
              Cancel
            </Button>
          </div>
          {(roomError ?? roomAction.error) && (
            <ErrorNote>{roomError ?? roomAction.error}</ErrorNote>
          )}
        </form>
      )}
    </li>
  );
}
