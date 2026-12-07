import { useEffect, useState, type ReactNode } from "react";
import { api, type NotificationPrefsPatch, type NotificationSettings, type RuleMode } from "../api";
import { isNativeCapacitor } from "../boot";
import { useBrand } from "../brand";
import { Section } from "../components";
import { Button, ErrorNote, Input, Select } from "../components/ui";
import { useAction, useResource } from "../hooks";
import { readDeviceMute, writeDeviceMute } from "../lib/deviceMute";
import { isClockTime, isValidCap, privacyPreview, RULE_MODES, ruleModePatch } from "./notificationsModel";

/**
 * Issue #72: Settings → Notifications. When the tray and paired phones may notify about Pulse:
 * the master switch, urgent only, quiet hours, a daily cap and a choice per rule, saved in the
 * daemon's vault through `PUT /notifications/prefs` (a field at a time). Lazy-loaded. What a
 * notification says is fixed (the privacy line below) and is not a setting.
 */
export default function NotificationsPanel() {
  const brand = useBrand();
  const settings = useResource(api.notificationPrefs, "", "notification-prefs");
  const save = useAction();
  const data = settings.data;

  const update = (patch: NotificationPrefsPatch) =>
    save.run(async () => settings.setData(await api.updateNotificationPrefs(patch)));
  const undo = (ruleId: string) =>
    save.run(async () => {
      await api.undoNotificationFatigue(ruleId);
      await settings.reload();
    });

  return (
    <Section title="Notifications" description={privacyPreview(brand.display_name)}>
      <ErrorNote>{save.error ?? settings.error}</ErrorNote>
      {data && <PrefsForm data={data} busy={save.busy} update={update} undo={undo} />}
      {isNativeCapacitor(globalThis) ? (
        <DeviceMute />
      ) : (
        <p className="text-sm text-muted">On a computer, mute its own notifications from the tray menu.</p>
      )}
    </Section>
  );
}

function Toggle({
  checked,
  disabled,
  onChange,
  children,
}: {
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
  children: ReactNode;
}) {
  return (
    <label className="flex items-start gap-3 rounded-xl border border-line bg-panel p-4">
      <input
        type="checkbox"
        role="switch"
        className="mt-0.5 size-4 shrink-0 accent-local"
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
      />
      <span className="min-w-0">{children}</span>
    </label>
  );
}

function PrefsForm({
  data,
  busy,
  update,
  undo,
}: {
  data: NotificationSettings;
  busy: boolean;
  update: (patch: NotificationPrefsPatch) => void;
  undo: (ruleId: string) => void;
}) {
  const { prefs, policy, rules } = data;
  const [quietStart, setQuietStart] = useState(prefs.quiet_start);
  const [quietEnd, setQuietEnd] = useState(prefs.quiet_end);
  const [cap, setCap] = useState(String(prefs.daily_cap));
  useEffect(() => {
    setQuietStart(prefs.quiet_start);
    setQuietEnd(prefs.quiet_end);
    setCap(String(prefs.daily_cap));
  }, [prefs.quiet_start, prefs.quiet_end, prefs.daily_cap]);
  const off = !prefs.enabled;

  const saveTime = (field: "quiet_start" | "quiet_end", value: string) => {
    if (isClockTime(value)) {
      if (value !== prefs[field]) update({ [field]: value });
    } else if (field === "quiet_start") {
      setQuietStart(prefs.quiet_start);
    } else {
      setQuietEnd(prefs.quiet_end);
    }
  };
  const saveCap = () => {
    const value = Number(cap);
    if (isValidCap(value, policy.daily_cap_min, policy.daily_cap_max)) {
      if (value !== prefs.daily_cap) update({ daily_cap: value });
    } else {
      setCap(String(prefs.daily_cap));
    }
  };

  return (
    <>
      <Toggle checked={prefs.enabled} disabled={busy} onChange={(enabled) => update({ enabled })}>
        Notify me about Pulse on the tray and paired phones
      </Toggle>
      <Toggle checked={prefs.urgent_only} disabled={busy || off} onChange={(urgent_only) => update({ urgent_only })}>
        Only urgent items
      </Toggle>
      <Toggle
        checked={prefs.quiet_hours_enabled}
        disabled={busy || off}
        onChange={(quiet_hours_enabled) => update({ quiet_hours_enabled })}
      >
        Quiet hours
        <span className="mt-2 flex flex-wrap items-center gap-2 text-sm text-muted">
          <Input
            type="time"
            aria-label="Quiet hours start"
            value={quietStart}
            disabled={busy || off || !prefs.quiet_hours_enabled}
            onChange={(event) => setQuietStart(event.target.value)}
            onBlur={(event) => saveTime("quiet_start", event.target.value)}
          />
          to
          <Input
            type="time"
            aria-label="Quiet hours end"
            value={quietEnd}
            disabled={busy || off || !prefs.quiet_hours_enabled}
            onChange={(event) => setQuietEnd(event.target.value)}
            onBlur={(event) => saveTime("quiet_end", event.target.value)}
          />
        </span>
      </Toggle>
      <Toggle
        checked={prefs.allow_urgent_in_quiet}
        disabled={busy || off || !prefs.quiet_hours_enabled}
        onChange={(allow_urgent_in_quiet) => update({ allow_urgent_in_quiet })}
      >
        Urgent items may still notify during quiet hours
      </Toggle>
      <label className="flex flex-wrap items-center gap-2 text-sm">
        At most
        <Input
          type="number"
          inputMode="numeric"
          aria-label="Notifications per day"
          min={policy.daily_cap_min}
          max={policy.daily_cap_max}
          value={cap}
          disabled={busy || off}
          onChange={(event) => setCap(event.target.value)}
          onBlur={saveCap}
        />
        notifications a day ({policy.min_gap_minutes} min apart; urgent ones always get through)
      </label>
      <ul className="flex flex-col gap-2" aria-label="Rules">
        {rules.map((rule) => (
          <li key={rule.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-panel p-4">
            <span className="min-w-0">
              {rule.name}
              {rule.demoted_at && !rule.override && (
                <span className="block text-sm text-muted">
                  Pulse only after {data.policy.fatigue_dismissals} dismissals in a row
                </span>
              )}
            </span>
            <span className="flex flex-wrap items-center gap-2">
              {rule.demoted_at && !rule.override && (
                <Button look="ghost" disabled={busy} onClick={() => undo(rule.id)}>
                  Undo
                </Button>
              )}
              <Select
                aria-label={`When to notify: ${rule.name}`}
                value={rule.override ?? "auto"}
                disabled={busy || off}
                onChange={(event) => update(ruleModePatch(rule.id, event.target.value as RuleMode))}
              >
                {RULE_MODES.map((mode) => (
                  <option key={mode.value} value={mode.value}>
                    {mode.value === "digest" ? `${mode.label} (${policy.digest_time})` : mode.label}
                  </option>
                ))}
              </Select>
            </span>
          </li>
        ))}
      </ul>
    </>
  );
}

/** This phone's own mute: the daemon's preferences stay as they are for every other device. */
function DeviceMute() {
  const [muted, setMuted] = useState(() => readDeviceMute(globalThis.localStorage));
  return (
    <Toggle
      checked={muted}
      onChange={(next) => {
        if (writeDeviceMute(globalThis.localStorage, next)) setMuted(next);
      }}
    >
      Mute on this device
    </Toggle>
  );
}
