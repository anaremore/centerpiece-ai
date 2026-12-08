import {
  ArrowDown,
  ArrowUp,
  Check,
  Copy,
  Download,
  Image,
  Lightbulb,
  Mic,
  Music,
  RefreshCw,
  Volume2,
} from "lucide-react";
import { lazy, type ReactNode, Suspense, useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  desktop,
  type ManagedVoiceStatus,
  type VoiceComponents,
  type VoiceInstallProgress,
  type VoiceStatus,
  type CaldavPreset,
  type ConfiguredConnector,
  type GoogleAccount,
  type GoogleScope,
  type HueBridgeStatus,
  type HueDiscoveredBridge,
  type ImapPreset,
  type Discovery,
  type PrivacyPreset,
  type PullStatus,
  type QrOffer,
  type SetupSettings,
  type SetupStatus,
  type SpotifyAccount,
  type WebSearchStatus,
} from "../api";
import { uniqueSlug } from "../accountSlug";
import { useBrand } from "../brand";
import { relativeAge } from "../components/cardModel";
import { Badge, Button, ErrorNote, Input, toneText, type Tone } from "../components/ui";
import { message, useAction, useResource } from "../hooks";
import { useRemote } from "../relay/remote";
import { QrCard } from "./Privacy";
import {
  enabledProfiles,
  modelChoices,
  type LocalChoice,
  MAX_CLI_PROFILES,
  preselect,
  type ProfileRow,
  profileRows,
} from "./setupModel";
import { searxngUrlProblem } from "./webSearchModel";
import {
  encodeMono16kWav,
  externalAudioOptions,
  formatVoiceMb,
  initialAudioChoice,
  MANAGED_VOICE_CHOICE,
  MIC_TEST_SECONDS,
  micErrorText,
  trackVoiceFiles,
  type VoiceCardState,
  voiceCardState,
  voiceInstallErrorText,
  voiceProgressView,
  wizardAudioField,
} from "./voiceModel";

const GooglePhotosImport = lazy(() =>
  import("./GooglePhotosImport").then((m) => ({ default: m.GooglePhotosImport })),
);
// Issue #76: one-drop bank statement import, off the core bundle.
const FinanceImport = lazy(() =>
  import("./FinanceImport").then((m) => ({ default: m.FinanceImport })),
);

const STEPS = ["Models & Voice", "Privacy", "Connect", "Pair phone"] as const;

const PRESETS: { id: PrivacyPreset; title: string; text: string }[] = [
  {
    id: "open_default",
    title: "Open Default",
    text: "Everyday topics may use the cloud model without asking. Health, finance, audio and vision stay on this machine.",
  },
  {
    id: "balanced_ask",
    title: "Balanced (Ask First)",
    text: "Asks you every time before personal data would leave this machine.",
  },
  {
    id: "strict_local",
    title: "Strict Local",
    text: "Nothing personal ever leaves this machine. Public questions go to the cloud only with your consent.",
  },
];

function ManagedBadge() {
  return <Badge tone="ask">Managed by config.toml</Badge>;
}

/**
 * The first-run setup: four skippable steps. Settings are saved and applied after step 2, again
 * each time step 2 is left forward, so changes made after going back are never lost.
 */
export function SetupWizard({ status, onDone }: { status: SetupStatus; onDone: () => void }) {
  const brand = useBrand();
  const managed = status.managed_by_config;
  const [step, setStep] = useState(0);
  const [saved, setSaved] = useState(false);
  const discovery = useResource(() => api.discovery());
  const { local, setLocal, profiles, setProfiles, stt, setStt, tts, setTts, touched } =
    useModelChoices(status, discovery.data);
  // Starts from the policy in force; it is only sent once the user picks a preset, so clicking
  // through never loosens a stricter or custom policy.
  const [preset, setPreset] = useState<PrivacyPreset | undefined>(
    status.active_preset === "custom" ? undefined : status.active_preset,
  );
  const [presetChosen, setPresetChosen] = useState(false);
  const finish = useAction();

  const settings = (): SetupSettings => {
    const out: SetupSettings = {};
    if (!managed.local_model && local) {
      out.local_llm_backend = local.backend;
      out.local_llm_base_url = local.base_url;
      out.local_llm_model = local.model;
    }
    if (!managed.cloud && profiles) out.cloud_cli_profiles = enabledProfiles(profiles);
    if (!managed.privacy && presetChosen && preset) out.privacy_preset = preset;
    if (!managed.audio) {
      // Never the built-in voice's ephemeral URL, and never an untouched "Off" that would turn
      // off a built-in voice installed during this wizard.
      const sttUrl = wizardAudioField(stt ?? "", touched.stt);
      const ttsUrl = wizardAudioField(tts ?? "", touched.tts);
      if (sttUrl !== undefined) out.audio_stt_base_url = sttUrl;
      if (ttsUrl !== undefined) out.audio_tts_base_url = ttsUrl;
    }
    return out;
  };

  const next = () =>
    void finish.run(async () => {
      if (step === 1) {
        await api.completeSetup(settings());
        setSaved(true);
      }
      if (step === STEPS.length - 1) onDone();
      else setStep(step + 1);
    });

  const skip = () =>
    void finish.run(async () => {
      if (!saved) await api.completeSetup({});
      onDone();
    });

  return (
    <div className="safe-pt safe-px safe-pb fixed inset-0 z-50 overflow-y-auto bg-bg">
      <div className="mx-auto flex min-h-full max-w-2xl flex-col gap-6 px-4 py-8 md:py-12">
        <header className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <h1 className="text-xl font-semibold">Welcome to {brand.display_name}</h1>
            <p className="text-muted">Four quick steps. Everything can be changed later.</p>
          </div>
          <Button look="ghost" onClick={skip} disabled={finish.busy}>
            Skip
          </Button>
        </header>
        <ol className="grid grid-cols-2 gap-2 text-xs min-[420px]:grid-cols-4" aria-label="Setup steps">
          {STEPS.map((label, index) => (
            <li
              key={label}
              aria-current={index === step ? "step" : undefined}
              className={`border-t-2 pt-2 ${index <= step ? "border-text text-text" : "border-line text-muted"}`}
            >
              {index + 1}. {label}
            </li>
          ))}
        </ol>

        <section className="flex flex-col gap-5">
          {step === 0 && (
            <ModelsStep
              discovery={discovery}
              managed={managed}
              status={status}
              onVoiceChanged={() => void discovery.reload()}
              local={local}
              setLocal={setLocal}
              profiles={profiles ?? []}
              setProfiles={setProfiles}
              stt={stt ?? ""}
              setStt={setStt}
              tts={tts ?? ""}
              setTts={setTts}
            />
          )}
          {step === 1 && (
            <PrivacyStep
              preset={preset}
              custom={status.active_preset === "custom"}
              setPreset={(next) => {
                setPreset(next);
                setPresetChosen(true);
              }}
              managed={managed.privacy}
            />
          )}
          {step === 2 && <ConnectStep simplefinConnected={Boolean(status.simplefin_connected)} />}
          {step === 3 && <PairStep relay={status.relay_configured} />}
        </section>

        <ErrorNote>{finish.error}</ErrorNote>
        <footer className="mt-auto flex items-center justify-between gap-3 border-t border-line pt-4">
          <Button
            look="ghost"
            disabled={step === 0 || finish.busy}
            onClick={() => setStep(step - 1)}
          >
            Back
          </Button>
          <Button look="primary" onClick={next} disabled={finish.busy}>
            {step === STEPS.length - 1 ? "Start chatting" : step === 1 ? "Save & continue" : "Next"}
          </Button>
        </footer>
      </div>
    </div>
  );
}

/**
 * The Models & Voice choices, preselected once from what discovery found and what the daemon
 * already uses (so finishing setup, or opening Settings, never turns anything off).
 */
function useModelChoices(status: SetupStatus, found: Discovery | undefined) {
  const [local, setLocal] = useState<LocalChoice>();
  const [profiles, setProfiles] = useState<ProfileRow[]>();
  const [stt, rawSetStt] = useState<string>();
  const [tts, rawSetTts] = useState<string>();
  // A role the user has not picked follows discovery, so a built-in voice installed or turned
  // off meanwhile shows as it is (and is never saved over).
  const [touched, setTouched] = useState({ stt: false, tts: false });
  useEffect(() => {
    if (!found) return;
    if (local === undefined) setLocal(preselect(found, status));
    if (profiles === undefined) setProfiles(profileRows(found, status));
    const voice = found.voice;
    const detected = (role: "stt" | "tts") =>
      found.audio_servers.find((s) => s.openai_compatible && s.role_hint === role)?.base_url;
    if (stt === undefined || !touched.stt) {
      rawSetStt(
        initialAudioChoice(voice?.stt_endpoint, voice?.stt_source, status.completed, detected("stt")),
      );
    }
    if (tts === undefined || !touched.tts) {
      rawSetTts(
        initialAudioChoice(voice?.tts_endpoint, voice?.tts_source, status.completed, detected("tts")),
      );
    }
  }, [found]);
  const setStt = (url: string | undefined) => {
    rawSetStt(url);
    setTouched((prev) => ({ ...prev, stt: true }));
  };
  const setTts = (url: string | undefined) => {
    rawSetTts(url);
    setTouched((prev) => ({ ...prev, tts: true }));
  };
  return { local, setLocal, profiles, setProfiles, stt, setStt, tts, setTts, touched };
}

/**
 * Settings → Connections (Issue #34): the wizard's connector cards without its chrome. Loopback
 * only; Settings never shows it on a paired device.
 */
export function ConnectionsSection() {
  const status = useResource(api.setupStatus);
  return (
    <section className="flex flex-col gap-5">
      <ConnectStep simplefinConnected={Boolean(status.data?.simplefin_connected)} />
      <Suspense fallback={null}>
        <FinanceImport />
      </Suspense>
    </section>
  );
}

/**
 * Settings → Models & Voice (Issue #34): the wizard's first step without its chrome. Every change
 * is saved at once with `PUT /setup/settings`, carrying only the field that changed, so nothing
 * else (and never a setting pinned by config.toml) is rewritten.
 */
export function ModelsVoiceSection() {
  const status = useResource(api.setupStatus);
  if (!status.data) {
    return status.error ? (
      <ErrorNote>{status.error}</ErrorNote>
    ) : (
      <p className="text-muted">Loading your current settings…</p>
    );
  }
  return <ModelsVoiceEditor status={status.data} />;
}

function ModelsVoiceEditor({ status }: { status: SetupStatus }) {
  const managed = status.managed_by_config;
  const discovery = useResource(() => api.discovery());
  const choices = useModelChoices(status, discovery.data);
  const saver = useSerialSave();

  const setLocal = (choice: LocalChoice) => {
    const prev = choices.local;
    choices.setLocal(choice);
    if (managed.local_model) return;
    saver.save(
      {
        local_llm_backend: choice.backend,
        local_llm_base_url: choice.base_url,
        local_llm_model: choice.model,
      },
      () => choices.setLocal(prev),
    );
  };
  const setProfiles = (rows: ProfileRow[]) => {
    const prev = choices.profiles;
    choices.setProfiles(rows);
    if (!managed.cloud) saver.save({ cloud_cli_profiles: enabledProfiles(rows) }, () => choices.setProfiles(prev));
  };
  const setStt = (url: string) => {
    const prev = choices.stt;
    choices.setStt(url);
    if (!managed.audio && url !== MANAGED_VOICE_CHOICE) {
      saver.save({ audio_stt_base_url: url }, () => choices.setStt(prev));
    }
  };
  const setTts = (url: string) => {
    const prev = choices.tts;
    choices.setTts(url);
    if (!managed.audio && url !== MANAGED_VOICE_CHOICE) {
      saver.save({ audio_tts_base_url: url }, () => choices.setTts(prev));
    }
  };

  return (
    <section className="flex flex-col gap-5">
      <p role="status" aria-live="polite" className="min-h-5 text-sm text-muted">
        {saver.state === "saving" ? "Saving…" : saver.state === "saved" ? "Saved" : ""}
      </p>
      <ErrorNote>{saver.error}</ErrorNote>
      <ModelsStep
        discovery={discovery}
        managed={managed}
        status={status}
        onVoiceChanged={() => void discovery.reload()}
        local={choices.local}
        setLocal={setLocal}
        profiles={choices.profiles ?? []}
        setProfiles={setProfiles}
        stt={choices.stt ?? ""}
        setStt={setStt}
        tts={choices.tts ?? ""}
        setTts={setTts}
      />
    </section>
  );
}

/**
 * Saves partial settings one request at a time, in the order they were made, so a quick second
 * change is never lost behind the first and the last one wins. A rejected save rolls its field
 * back and keeps the error visible instead of flashing "Saved".
 */
function useSerialSave() {
  const queue = useRef<Promise<void>>(Promise.resolve());
  const waiting = useRef(0);
  const failedInBatch = useRef(false);
  const [state, setState] = useState<"idle" | "saving" | "saved">("idle");
  const [error, setError] = useState<string>();
  const save = (settings: SetupSettings, rollback?: () => void) => {
    if (waiting.current === 0) failedInBatch.current = false;
    waiting.current += 1;
    setState("saving");
    if (!failedInBatch.current) setError(undefined);
    queue.current = queue.current.then(async () => {
      try {
        await api.saveSettings(settings);
        if (waiting.current === 1) setState(failedInBatch.current ? "idle" : "saved");
      } catch (cause) {
        rollback?.();
        failedInBatch.current = true;
        setError(message(cause));
        if (waiting.current === 1) setState("idle");
      } finally {
        waiting.current -= 1;
      }
    });
  };
  return { state, error, save };
}

function formatGib(bytes: number | null): string {
  return bytes ? `${(bytes / 1024 ** 3).toFixed(1)} GB` : "";
}

function ModelsStep(props: {
  discovery: ReturnType<typeof useResource<Discovery>>;
  managed: SetupStatus["managed_by_config"];
  status: SetupStatus;
  onVoiceChanged: () => void;
  local: LocalChoice | undefined;
  setLocal: (choice: LocalChoice) => void;
  profiles: ProfileRow[];
  setProfiles: (rows: ProfileRow[]) => void;
  stt: string;
  setStt: (url: string) => void;
  tts: string;
  setTts: (url: string) => void;
}) {
  const { discovery, managed, local, setLocal, profiles, setProfiles } = props;
  const found = discovery.data;
  if (!found) {
    return discovery.error ? (
      <ErrorNote>{discovery.error}</ErrorNote>
    ) : (
      <p className="text-muted">Looking at what this machine already has…</p>
    );
  }
  const reachable = found.local_servers.filter((server) => server.reachable);
  const enabledCount = profiles.filter((row) => row.enabled).length;
  const voice = found.voice;
  const audioOptions = externalAudioOptions(
    voice,
    found.audio_servers
      .filter((s) => s.openai_compatible && s.role_hint !== "llm")
      .map((s) => s.base_url),
  );
  const ollama = reachable.find((server) => server.kind === "ollama");
  const recommended = found.recommendation.models;
  const firstRecommended = recommended[0];
  const hasRecommended =
    ollama?.models.some((model) => recommended.includes(model.name)) ?? false;
  const hw = found.hardware;
  const move = (index: number, by: number) => {
    const rows = [...profiles];
    const [row] = rows.splice(index, 1);
    if (row) rows.splice(index + by, 0, row);
    setProfiles(rows);
  };

  return (
    <>
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
          <h2 className="font-medium">Local model</h2>
          {managed.local_model ? (
            <ManagedBadge />
          ) : (
            <Button look="ghost" onClick={() => void discovery.reload()}>
              <RefreshCw aria-hidden className="size-4" />
              Scan again
            </Button>
          )}
        </div>
        {managed.local_model ? (
          <p className="text-muted">
            {props.status.effective.local_llm_model} at {props.status.effective.local_llm_base_url}
          </p>
        ) : reachable.length === 0 ? (
          <div className="rounded-lg border border-line bg-panel p-3">
            <p>No local model server is running.</p>
            <p className="text-muted">
              Install{" "}
              <a
                className="underline"
                href="https://ollama.com/download"
                target="_blank"
                rel="noopener noreferrer"
              >
                Ollama
              </a>{" "}
              and press <em>Scan again</em>
              {profiles.some((row) => row.enabled)
                ? ", or start chatting right away with your signed-in CLI accounts below."
                : "."}
            </p>
          </div>
        ) : (
          <div className="flex flex-col gap-1">
            {reachable.flatMap((server) =>
              server.models.map((model) => {
                const checked =
                  local?.base_url === server.base_url && local.model === model.name;
                return (
                  <label
                    key={`${server.kind}:${model.name}`}
                    className="flex min-h-10 cursor-pointer items-center gap-3 rounded-lg px-2 hover:bg-raised"
                  >
                    <input
                      type="radio"
                      name="local-model"
                      checked={checked}
                      onChange={() =>
                        setLocal({
                          backend: server.backend,
                          base_url: server.base_url,
                          model: model.name,
                        })
                      }
                    />
                    <span className="font-mono">{model.name}</span>
                    <span className="text-muted">
                      {server.label} {formatGib(model.size_bytes)}
                    </span>
                    {recommended.includes(model.name) && <Badge tone="local">Recommended</Badge>}
                  </label>
                );
              }),
            )}
          </div>
        )}
        {!managed.local_model && ollama && !hasRecommended && firstRecommended && (
          <PullOffer
            model={firstRecommended}
            hardware={
              hw.gpu_name && hw.memory_gib ? `${hw.gpu_name} (${hw.memory_gib} GB)` : null
            }
            onInstalled={() => {
              setLocal({
                backend: ollama.backend,
                base_url: ollama.base_url,
                model: firstRecommended,
              });
              void discovery.reload();
            }}
          />
        )}
      </div>

      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
          <h2 className="font-medium">Cloud model (signed-in CLI accounts)</h2>
          {managed.cloud && <ManagedBadge />}
        </div>
        {managed.cloud ? null : profiles.length === 0 ? (
          <p className="text-muted">
            No Claude, Codex or Gemini CLI sign-in was found. You can add one later.
          </p>
        ) : (
          <ol className="flex flex-col gap-1">
            {profiles.map((row, index) => (
              <li key={row.key} className="flex min-h-10 items-center gap-3 rounded-lg px-2">
                <input
                  type="checkbox"
                  aria-label={`Use ${row.folder}`}
                  checked={row.enabled}
                  disabled={!row.enabled && enabledCount >= MAX_CLI_PROFILES}
                  onChange={() =>
                    setProfiles(
                      profiles.map((other) =>
                        other.key === row.key ? { ...other, enabled: !other.enabled } : other,
                      ),
                    )
                  }
                />
                <span className="font-mono">~/{row.folder}</span>
                <span className="text-muted">{row.provider}</span>
                <select
                  aria-label={`Model for ${row.folder}`}
                  className="ml-auto min-h-8 max-w-40 rounded-md border border-line bg-panel px-2 text-sm"
                  value={row.model ?? ""}
                  onChange={(event) => {
                    const model = event.target.value || null;
                    setProfiles(
                      profiles.map((other) => (other.key === row.key ? { ...other, model } : other)),
                    );
                  }}
                >
                  {modelChoices(row.provider, row.model).map((model) => (
                    <option key={model} value={model}>
                      {model || "Default model"}
                    </option>
                  ))}
                </select>
                <span className="flex">
                  <Button
                    look="ghost"
                    aria-label="Earlier in failover order"
                    disabled={index === 0}
                    onClick={() => move(index, -1)}
                  >
                    <ArrowUp aria-hidden className="size-4" />
                  </Button>
                  <Button
                    look="ghost"
                    aria-label="Later in failover order"
                    disabled={index === profiles.length - 1}
                    onClick={() => move(index, 1)}
                  >
                    <ArrowDown aria-hidden className="size-4" />
                  </Button>
                </span>
              </li>
            ))}
          </ol>
        )}
      </div>

      <VoiceCard
        managedByConfig={managed.audio}
        voice={voice}
        initial={found.managed_voice}
        onChanged={props.onVoiceChanged}
        pickers={
          <div className="grid gap-3 sm:grid-cols-2">
            <AudioPick
              label="Speech-to-text"
              value={props.stt}
              onChange={props.setStt}
              options={audioOptions}
            />
            <AudioPick
              label="Text-to-speech"
              value={props.tts}
              onChange={props.setTts}
              options={audioOptions}
            />
          </div>
        }
      />
    </>
  );
}

/**
 * The Voice card (Issue #35b): the built-in local voice in one of its states, a server of the
 * user's own behind "Use an existing local server instead", and two 1-click checks. Same in the
 * first-run wizard and Settings; every action here applies at once.
 */
function VoiceCard(props: {
  managedByConfig: boolean;
  voice: VoiceStatus | undefined;
  /** `discovery.managed_voice`, until `GET /setup/voice/status` answers. */
  initial: ManagedVoiceStatus | undefined;
  /** The voice in use changed: discovery should be fetched again. */
  onChanged: () => void;
  pickers: ReactNode;
}) {
  const [status, setStatus] = useState<ManagedVoiceStatus | undefined>(props.initial);
  // The install stream this card started; `null` when it is not listening to one.
  const [live, setLive] = useState<VoiceInstallProgress | null>(null);
  const [files, setFiles] = useState<string[]>([]);
  const [installError, setInstallError] = useState<string>();
  const stream = useRef<AbortController | undefined>(undefined);
  const mounted = useRef(true);
  const wasRunning = useRef(false);
  const onChanged = useRef(props.onChanged);
  onChanged.current = props.onChanged;
  const toggle = useAction();
  const cancel = useAction();

  const refresh = useCallback(async () => {
    let next: ManagedVoiceStatus;
    try {
      next = await api.voiceInstallStatus();
    } catch {
      return; // An older daemon without the managed voice: discovery's view stays.
    }
    if (!mounted.current) return;
    setStatus(next);
    const running = next.install.state === "running";
    if (running) setFiles((seen) => trackVoiceFiles(seen, next.install.file));
    // An install this card was only polling (after a reload) has just ended.
    if (wasRunning.current && !running && !stream.current) {
      if (next.install.state === "failed" || next.install.state === "cancelled") {
        setInstallError(voiceInstallErrorText(next.install.error));
      }
      onChanged.current();
    }
    wasRunning.current = running;
  }, []);

  useEffect(() => {
    mounted.current = true;
    void refresh();
    return () => {
      mounted.current = false;
      // Stops listening only: the install itself goes on and the next visit picks it up.
      stream.current?.abort();
    };
  }, [refresh]);

  const polling = status?.install.state === "running" && live === null;
  const starting =
    !!status?.managed_installed && status.managed_enabled && !status.managed_running;
  useEffect(() => {
    if (!polling && !starting) return;
    let left = polling ? Infinity : 15;
    const timer = setInterval(() => {
      left -= 1;
      if (left < 0) clearInterval(timer);
      else void refresh();
    }, polling ? 1000 : 2000);
    return () => clearInterval(timer);
  }, [polling, starting, refresh]);

  const install = (components: VoiceComponents) => {
    if (stream.current) return;
    const controller = new AbortController();
    stream.current = controller;
    setInstallError(undefined);
    setFiles([]);
    setLive({
      state: "running",
      components,
      file: null,
      completed_bytes: 0,
      total_bytes: status?.installable_bytes[components] ?? 0,
      error: null,
    });
    void api
      .startVoiceInstall(
        components,
        (event) => {
          if (!mounted.current) return;
          if (event.type === "progress") {
            setLive(event.data);
            setFiles((seen) => trackVoiceFiles(seen, event.data.file));
          } else if (event.type === "error") {
            setInstallError(voiceInstallErrorText(event.data.code, event.data.message));
          }
        },
        controller.signal,
      )
      .catch((cause: unknown) => {
        if (!controller.signal.aborted && mounted.current) setInstallError(message(cause));
      })
      .finally(() => {
        if (stream.current === controller) stream.current = undefined;
        if (!mounted.current) return;
        setLive(null);
        // A stream that ended without `ready` or `error` (a dropped connection) leaves the
        // install running: the status then shows it and polling takes over.
        wasRunning.current = false;
        void refresh().then(() => onChanged.current());
      });
  };

  const setEnabled = (on: boolean) =>
    void toggle.run(async () => {
      setInstallError(undefined);
      await api.saveSettings({ voice_managed_enabled: on });
      await refresh();
      onChanged.current();
    });

  const state: VoiceCardState = voiceCardState({
    managedByConfig: props.managedByConfig,
    voice: props.voice,
    managed: status,
    installing: live !== null,
  });
  const progress = live ?? status?.install;
  const installed = status?.installed;
  const builtInName = `Built-in local voice (${
    [installed?.stt && "Parakeet", installed?.tts && "Kokoro"].filter(Boolean).join(" + ") ||
    "Parakeet + Kokoro"
  })`;
  const bothBytes = status?.installable_bytes.both ?? 0;
  const externalName =
    props.voice?.stt_server ?? props.voice?.tts_server ?? "Your local speech server";
  const canTest =
    state === "ready_managed" ||
    state === "ready_external" ||
    (state === "ready_disabled" && !!(props.voice?.stt_available || props.voice?.tts_available));

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <h2 className="font-medium">Voice</h2>
        {state === "managed_by_config" ? (
          <ManagedBadge />
        ) : state === "ready_managed" ? (
          <Badge tone={status?.managed_running ? "local" : "neutral"}>
            {status?.managed_running ? "Ready" : "Starting…"}
          </Badge>
        ) : state === "ready_external" ? (
          <Badge tone="local">Ready</Badge>
        ) : state === "ready_disabled" ? (
          <Badge>Built-in voice off</Badge>
        ) : null}
      </div>

      <div className="flex flex-col gap-3 rounded-lg border border-line bg-panel p-3">
        {state === "managed_by_config" && <VoiceStatusLine voice={props.voice} />}

        {(state === "uninstalled" || state === "unavailable") && (
          <>
            <p className="text-sm">
              Built-in local voice (Parakeet speech-to-text + Kokoro text-to-speech) — runs
              privately on your CPU, keeps GPU memory free.
            </p>
            {state === "uninstalled" ? (
              <div>
                <Button
                  look="primary"
                  className="py-2 text-left"
                  onClick={() => install("both")}
                >
                  <Download aria-hidden className="size-4 shrink-0" />
                  <span className="whitespace-normal">
                    {bothBytes > 0
                      ? `Download & enable voice (~${formatVoiceMb(bothBytes)})`
                      : "Download & enable voice"}
                  </span>
                </Button>
              </div>
            ) : (
              <p className="text-sm text-muted">
                The built-in voice is not available for this machine. A local speech server of your
                own still works.
              </p>
            )}
          </>
        )}

        {state === "installing" && progress && (
          <InstallProgress
            progress={progress}
            filesSeen={files.length}
            cancelling={cancel.busy}
            onCancel={() =>
              void cancel.run(async () => {
                await api.cancelVoiceInstall();
                if (!stream.current) await refresh();
              })
            }
          />
        )}

        {state === "ready_managed" && (
          <p className="text-sm">
            <span className="font-medium">{builtInName}</span>
            <span className="text-muted"> — runs privately on your CPU.</span>
          </p>
        )}
        {state === "ready_external" && (
          <>
            <p className="text-sm font-medium">{externalName}</p>
            <VoiceStatusLine voice={props.voice} />
          </>
        )}
        {state === "ready_disabled" && (
          <p className="text-sm text-muted">
            {builtInName} is installed but turned off, so it uses no memory.
          </p>
        )}

        {(state === "ready_managed" || state === "ready_disabled") && (
          <label className="flex items-start gap-3">
            <input
              type="checkbox"
              role="switch"
              className="mt-0.5 size-4 shrink-0 accent-local"
              checked={state === "ready_managed"}
              disabled={toggle.busy}
              onChange={(event) => setEnabled(event.target.checked)}
            />
            <span className="text-sm">
              <span className="font-medium">Built-in voice</span>
              <span className="block text-muted">
                Turning it off stops it and frees about 1.1 GB of memory.
              </span>
            </span>
          </label>
        )}
        {state === "ready_managed" && bothBytes > 0 && (
          <div>
            <Button className="py-2 text-left" onClick={() => install("both")}>
              <Download aria-hidden className="size-4 shrink-0" />
              <span className="whitespace-normal">
                {`Add the missing part (~${formatVoiceMb(bothBytes)})`}
              </span>
            </Button>
          </div>
        )}

        {canTest && <VoiceChecks />}
        <ErrorNote>{installError ?? toggle.error ?? cancel.error}</ErrorNote>
      </div>

      {state !== "managed_by_config" && (
        <details className="group" open={state === "ready_external"}>
          <summary className="cursor-pointer text-sm text-muted hover:text-text">
            Use an existing local server instead
          </summary>
          <div className="mt-3 flex flex-col gap-2">
            <p className="text-sm text-muted">
              Speaches, whisper.cpp or Kokoro-FastAPI running on this machine is detected
              automatically. A server picked here is used instead of the built-in voice.
            </p>
            {props.pickers}
          </div>
        </details>
      )}
    </div>
  );
}

function InstallProgress(props: {
  progress: VoiceInstallProgress;
  filesSeen: number;
  cancelling: boolean;
  onCancel: () => void;
}) {
  const view = voiceProgressView(props.progress, props.filesSeen);
  return (
    <div className="flex flex-col gap-2" role="status" aria-live="polite">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 text-sm">
        <span className="font-medium">Downloading the built-in voice</span>
        <span className="text-muted tabular-nums">{view.detail}</span>
      </div>
      <progress
        className="h-2 w-full overflow-hidden rounded-full accent-local"
        max={1}
        value={view.fraction ?? undefined}
        aria-label="Voice download progress"
      />
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="min-w-0 truncate text-sm text-muted">{view.step}</span>
        <Button look="ghost" onClick={props.onCancel} disabled={props.cancelling}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

const SPEAKER_TEST_TEXT = "Local voice is ready.";

/** `[Test speaker]` and `[Test mic (3s)]`: nothing either sends or hears is stored. */
function VoiceChecks() {
  const speaker = useAction();
  const mic = useAction();
  const [heard, setHeard] = useState<string>();
  const [micError, setMicError] = useState<string>();
  const [listening, setListening] = useState(false);
  const playing = useRef<{ audio: HTMLAudioElement; url: string } | undefined>(undefined);
  const speakAbort = useRef<AbortController | undefined>(undefined);
  const capture = useRef<AbortController | undefined>(undefined);

  const release = () => {
    const current = playing.current;
    if (!current) return;
    playing.current = undefined;
    current.audio.onended = null;
    current.audio.onerror = null;
    current.audio.pause();
    URL.revokeObjectURL(current.url);
  };
  useEffect(
    () => () => {
      speakAbort.current?.abort();
      release();
      capture.current?.abort();
    },
    [],
  );

  const testSpeaker = () =>
    void speaker.run(async () => {
      speakAbort.current?.abort();
      release();
      const controller = new AbortController();
      speakAbort.current = controller;
      try {
        const wav = await api.testVoiceTts(SPEAKER_TEST_TEXT, controller.signal);
        if (controller.signal.aborted) return;
        const url = URL.createObjectURL(new Blob([wav], { type: "audio/wav" }));
        const audio = new Audio(url);
        playing.current = { audio, url };
        audio.onended = release;
        audio.onerror = release;
        try {
          await audio.play();
        } catch (cause) {
          release();
          throw cause;
        }
      } catch (cause) {
        if (!controller.signal.aborted) throw cause;
      } finally {
        if (speakAbort.current === controller) speakAbort.current = undefined;
      }
    });

  const testMic = () =>
    void mic.run(async () => {
      setHeard(undefined);
      setMicError(undefined);
      const controller = new AbortController();
      capture.current = controller;
      setListening(true);
      try {
        let text: string;
        if (desktop.isDesktop) {
          await desktop.pttStart();
          // The native recording is always stopped, even when the card goes away meanwhile.
          const waited = await sleep(MIC_TEST_SECONDS * 1000, controller.signal).then(
            () => true,
            () => false,
          );
          if (!controller.signal.aborted) setListening(false);
          const result = await desktop.pttStop().catch((cause: unknown) => {
            if (waited) throw cause;
            return null;
          });
          if (!waited || !result) return;
          text = result.text;
        } else {
          const wav = await captureMicWav(MIC_TEST_SECONDS, controller.signal);
          try {
            if (!controller.signal.aborted) setListening(false);
            text = (await api.transcribeEphemeral(wav, controller.signal)).text;
          } finally {
            wav.fill(0);
          }
        }
        if (!controller.signal.aborted) setHeard(text.trim());
      } catch (cause) {
        if (!controller.signal.aborted) setMicError(micErrorText(cause));
      } finally {
        if (capture.current === controller) capture.current = undefined;
        if (!controller.signal.aborted) setListening(false);
      }
    });

  return (
    <div className="flex flex-col gap-2 border-t border-line pt-3">
      <div className="flex flex-wrap gap-2">
        <Button onClick={testSpeaker} disabled={speaker.busy}>
          <Volume2 aria-hidden className="size-4" />
          {speaker.busy ? "Speaking…" : "Test speaker"}
        </Button>
        <Button onClick={testMic} disabled={mic.busy}>
          <Mic aria-hidden className="size-4" />
          {listening ? "Listening…" : mic.busy ? "Transcribing…" : `Test mic (${MIC_TEST_SECONDS}s)`}
        </Button>
      </div>
      {heard !== undefined && (
        <p className="text-sm" role="status">
          {heard ? (
            <>
              Heard: <q>{heard}</q>
            </>
          ) : (
            "Heard nothing. Try speaking a little closer to the microphone."
          )}
        </p>
      )}
      <ErrorNote>{speaker.error ?? micError}</ErrorNote>
    </div>
  );
}

/** Resolves after `ms`, or rejects at once when `signal` aborts. */
function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(new DOMException("Aborted", "AbortError"));
    const timer = setTimeout(resolve, ms);
    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(timer);
        reject(new DOMException("Aborted", "AbortError"));
      },
      { once: true },
    );
  });
}

/**
 * Records `seconds` of the microphone into RAM and returns it as a 16 kHz mono 16-bit PCM WAV.
 * The tracks are stopped and the audio context closed whatever happens.
 */
async function captureMicWav(seconds: number, signal: AbortSignal): Promise<Uint8Array<ArrayBuffer>> {
  if (!navigator.mediaDevices?.getUserMedia) {
    throw new Error("The microphone needs a secure page (HTTPS or localhost).");
  }
  const media = await navigator.mediaDevices.getUserMedia({
    audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true },
  });
  let context: AudioContext | undefined;
  const chunks: Float32Array[] = [];
  try {
    if (signal.aborted) throw new DOMException("Aborted", "AbortError");
    context = new AudioContext();
    if (context.state === "suspended") await context.resume();
    const source = context.createMediaStreamSource(media);
    // A ScriptProcessor needs no worklet module, which a strict CSP may refuse to load.
    const processor = context.createScriptProcessor(4096, 1, 1);
    const silent = context.createGain();
    silent.gain.value = 0;
    processor.onaudioprocess = (event) => {
      chunks.push(Float32Array.from(event.inputBuffer.getChannelData(0)));
    };
    source.connect(processor);
    processor.connect(silent);
    silent.connect(context.destination);
    await sleep(seconds * 1000, signal);
    processor.onaudioprocess = null;
    source.disconnect();
    processor.disconnect();
    return encodeMono16kWav(chunks, context.sampleRate);
  } finally {
    for (const chunk of chunks) chunk.fill(0);
    for (const track of media.getTracks()) track.stop();
    void context?.close();
  }
}

/** One calm line on the local speech servers. Never asks the user to edit a file. */
function VoiceStatusLine(props: { voice: VoiceStatus | undefined }) {
  const { voice } = props;
  if (!voice) return null;
  if (!voice.stt_available && !voice.tts_available) {
    return <p className="text-sm text-muted">Local voice: off.</p>;
  }
  const part = (
    label: string,
    available: boolean,
    endpoint: string | null,
    source: VoiceStatus["stt_source"],
    server: string | null | undefined,
  ) => {
    if (!available || !endpoint) return `${label}: off`;
    if (source === "managed") return `${label}: built-in`;
    const origin =
      source === "auto_detected"
        ? `detected${server ? ` (${server})` : ""}`
        : source === "config"
          ? "set by the daemon's configuration"
          : "chosen here";
    return `${label}: ${endpoint}, ${origin}`;
  };
  return (
    <p className="text-sm text-muted">
      Local voice —{" "}
      {part(
        "speech-to-text",
        voice.stt_available,
        voice.stt_endpoint,
        voice.stt_source,
        voice.stt_server,
      )}
      {" · "}
      {part(
        "text-to-speech",
        voice.tts_available,
        voice.tts_endpoint,
        voice.tts_source,
        voice.tts_server,
      )}
    </p>
  );
}

function AudioPick(props: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: string[];
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-muted">{props.label}</span>
      <select
        className="min-h-9 rounded-lg border border-line bg-panel px-2"
        value={props.value}
        onChange={(event) => props.onChange(event.target.value)}
      >
        {props.value === MANAGED_VOICE_CHOICE && (
          <option value={MANAGED_VOICE_CHOICE}>Built-in local voice</option>
        )}
        <option value="">Off</option>
        {props.options.map((url) => (
          <option key={url} value={url}>
            {url}
          </option>
        ))}
      </select>
    </label>
  );
}

/** Installs a model into the local Ollama, only when the user presses the button. */
function PullOffer(props: { model: string; hardware: string | null; onInstalled: () => void }) {
  const [pull, setPull] = useState<PullStatus | null>(null);
  const start = useAction();
  useEffect(() => {
    if (pull?.state !== "running") return;
    const timer = setInterval(() => {
      api.pullStatus().then(({ pull: next }) => {
        setPull(next);
        if (next?.state === "done") props.onInstalled();
      }, () => {});
    }, 1000);
    return () => clearInterval(timer);
  }, [pull?.state]);
  const percent =
    pull?.total_bytes && pull.completed_bytes
      ? Math.round((100 * pull.completed_bytes) / pull.total_bytes)
      : null;
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-panel p-3">
      <p>
        {props.hardware ? `Recommended for your ${props.hardware}: ` : "Recommended: "}
        <span className="font-mono">{props.model}</span>
      </p>
      {pull ? (
        <p className="text-muted" role="status">
          {pull.state === "done" ? (
            <>
              <Check aria-hidden className="inline size-4" /> Installed
            </>
          ) : pull.state === "failed" ? (
            `Not installed: ${pull.detail ?? "Ollama refused"}`
          ) : (
            `${pull.detail ?? "Starting"}${percent === null ? "" : ` ${percent}%`}`
          )}
        </p>
      ) : (
        <div>
          <Button
            disabled={start.busy}
            onClick={() =>
              void start.run(async () => setPull((await api.pullModel(props.model)).pull))
            }
          >
            <Download aria-hidden className="size-4" />
            Install with Ollama
          </Button>
        </div>
      )}
      <ErrorNote>{start.error}</ErrorNote>
    </div>
  );
}

function PrivacyStep(props: {
  preset: PrivacyPreset | undefined;
  custom: boolean;
  setPreset: (preset: PrivacyPreset) => void;
  managed: boolean;
}) {
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <h2 className="font-medium">How private should answers be?</h2>
        {props.managed && <ManagedBadge />}
      </div>
      {props.custom && !props.managed && (
        <p className="text-muted">
          Your current policy is customized. It stays as it is unless you choose a preset here.
        </p>
      )}
      <div className="flex flex-col gap-2">
        {PRESETS.map((preset) => (
          <label
            key={preset.id}
            className={`flex cursor-pointer gap-3 rounded-lg border p-3 ${props.preset === preset.id ? "border-text" : "border-line"} ${props.managed ? "opacity-50" : ""}`}
          >
            <input
              type="radio"
              name="preset"
              disabled={props.managed}
              checked={props.preset === preset.id}
              onChange={() => props.setPreset(preset.id)}
            />
            <span>
              <span className="font-medium">{preset.title}</span>
              <span className="block text-muted">{preset.text}</span>
            </span>
          </label>
        ))}
      </div>
    </>
  );
}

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

const PRESET_NAMES: Record<string, string> = {
  gmail: "Gmail",
  icloud: "iCloud Mail",
  google_ics: "Google Calendar",
  icloud_ics: "iCloud Calendar",
};

function ConnectStep({ simplefinConnected }: { simplefinConnected: boolean }) {
  const status = useResource(api.connectorStatus);
  const configured = status.data?.configured ?? [];
  const reloadStatus = status.reload;
  const reload = () => void reloadStatus();
  // While a source syncs, look again now and then so "Syncing…" turns into the outcome.
  const syncing = configured.some((c) => c.syncing);
  useEffect(() => {
    if (!syncing) return;
    const timer = setInterval(() => void reloadStatus(), 4000);
    return () => clearInterval(timer);
  }, [syncing, reloadStatus]);
  const simplefin = configured.filter((c) => c.kind === "simplefin");
  return (
    <>
      <h2 className="font-medium">Connect your data (optional)</h2>
      <p className="text-muted">
        Everything you connect is stored encrypted on this machine and synced read-only.
      </p>
      <GoogleCard connectors={configured.filter((c) => c.kind === "google")} reloadSync={reload} />
      <MailCard connectors={configured.filter((c) => c.kind === "imap" || c.kind === "jmap")} reload={reload} />
      <CalendarCard connectors={configured.filter((c) => c.kind === "caldav")} reload={reload} />
      <SimplefinCard
        connected={simplefinConnected || simplefin.length > 0}
        connectors={simplefin}
        reload={reload}
      />
      <HueCard />
      <SpotifyCard connectors={configured.filter((c) => c.kind === "spotify")} reload={reload} />
      <BraveSearchCard />
      <ErrorNote>{status.error}</ErrorNote>
    </>
  );
}

const GOOGLE_SCOPES: { id: GoogleScope; label: string }[] = [
  { id: "gmail_readonly", label: "Gmail" },
  { id: "calendar_readonly", label: "Calendar" },
  { id: "tasks_readonly", label: "Tasks" },
  { id: "contacts_readonly", label: "Contacts" },
  // Opt-in (Issue #13d): Pixel Watch / Fitbit data, and photos the user picks one session at a time.
  { id: "health_readonly", label: "Health" },
  { id: "photos_picker", label: "Photos" },
];

/** The scope checkboxes of a Google connect form. */
function ScopePicker(props: { scopes: GoogleScope[]; onChange: (scopes: GoogleScope[]) => void }) {
  return (
    <div role="group" aria-label="Google data to read" className="flex flex-wrap gap-3">
      {GOOGLE_SCOPES.map((scope) => (
        <label key={scope.id} className="flex items-center gap-1">
          <input
            type="checkbox"
            checked={props.scopes.includes(scope.id)}
            onChange={(event) =>
              props.onChange(
                event.target.checked
                  ? [...props.scopes, scope.id]
                  : props.scopes.filter((id) => id !== scope.id),
              )
            }
          />
          {scope.label}
        </label>
      ))}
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
function GoogleCard(props: { connectors: ConfiguredConnector[]; reloadSync: () => void }) {
  const status = useResource(api.googleStatus);
  // The Photos Picker routes exist on this machine only.
  const remote = useRemote();
  const [clientJson, setClientJson] = useState("");
  const [scopes, setScopes] = useState<GoogleScope[]>(["gmail_readonly", "calendar_readonly"]);
  const [label, setLabel] = useState("");
  const [reuse, setReuse] = useState(true);
  const [adding, setAdding] = useState(false);
  // The account whose consent page is open, and its link.
  const [pending, setPending] = useState<{ slug: string; url: string }>();
  const action = useAction();
  const accounts = status.data?.accounts ?? [];
  const reuseFrom = accounts.find((a) => a.has_client)?.slug;
  const pendingDone = accounts.some((a) => a.slug === pending?.slug && a.status === "active");
  const reload = status.reload;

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

  const open = (slug: string, url: string) => {
    setPending({ slug, url });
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
                  {account.status !== "active" && account.has_client && (
                    <Button disabled={action.busy} onClick={() => reconnect(account)}>
                      Reconnect
                    </Button>
                  )}
                  {pending?.slug === account.slug && account.status !== "active" && (
                    <a className="underline" href={pending.url} target="_blank" rel="noopener noreferrer">
                      Open Google sign-in
                    </a>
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
                  {account.scopes
                    .map((id) => GOOGLE_SCOPES.find((s) => s.id === id)?.label ?? id)
                    .join(" · ")}
                </p>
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
                client_secret.json; it stays encrypted on this machine. Access is read-only.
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
              <Button look="ghost" disabled={action.busy} onClick={() => setAdding(false)}>
                Cancel
              </Button>
            )}
          </div>
        </form>
      ) : (
        <div>
          <Button look="ghost" disabled={action.busy} onClick={() => setAdding(true)}>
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

/**
 * Issue #24: a connector's live sync state (`Synced 3m ago`, `Syncing…`, `Never synced yet`, or
 * its plain-English last error in amber) and a `Sync now` button, which exists on this machine
 * only. Renders nothing for daemons that do not report sync health.
 */
function SyncLine(props: { connector: ConfiguredConnector | undefined; onSynced: () => void }) {
  const remote = useRemote();
  const action = useAction();
  const { connector } = props;
  if (!connector || (connector.syncing === undefined && connector.last_synced_at === undefined)) {
    return null;
  }
  const [text, tone] = connector.syncing
    ? ["Syncing…", "text-muted"]
    : connector.last_error
      ? [connector.last_error, "text-ask"]
      : connector.last_synced_at
        ? [`Synced ${relativeAge(connector.last_synced_at)}`, "text-muted"]
        : ["Never synced yet", "text-muted"];
  const canSync = remote.mode === "local" && connector.running && !connector.syncing;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
      <p role="status" aria-live="polite" className={`min-w-0 ${tone}`}>
        {text}
      </p>
      {canSync && (
        <Button
          look="ghost"
          disabled={action.busy}
          onClick={() =>
            void action.run(async () => {
              await api.syncConnector(connector.slug);
              props.onSynced();
              // The sync runs in the background; look again once it has likely finished.
              window.setTimeout(props.onSynced, 2500);
            })
          }
        >
          <RefreshCw aria-hidden className="inline size-3" /> Sync now
        </Button>
      )}
      {action.error && <p className="w-full text-danger">{action.error}</p>}
    </div>
  );
}

/** Connected state of a card: what is connected, and Replace / Disconnect for vault connectors. */
function Connected(props: {
  connector: ConfiguredConnector;
  busy: boolean;
  /** Left out where the connector cannot be replaced from this card. */
  onReplace?: () => void;
  onDisconnect: () => void;
  /** Name the slug too, to tell several connectors of one provider apart. */
  showSlug?: boolean;
  /** Reloads the sync status after `Sync now`. */
  onSynced: () => void;
}) {
  const { connector } = props;
  const preset = PRESET_NAMES[connector.preset ?? ""];
  const name = preset ? (props.showSlug ? `${preset} · ${connector.slug}` : preset) : connector.slug;
  return (
    <div className="flex flex-col gap-1">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p role="status">
          <Check aria-hidden className="inline size-4" />{" "}
          {connector.origin === "config" ? `${connector.slug} (set in config.toml)` : `Connected: ${name}`}
        </p>
        {connector.origin === "vault" && (
          <div className="flex gap-1">
            {props.onReplace && (
              <Button look="ghost" disabled={props.busy} onClick={props.onReplace}>
                Replace
              </Button>
            )}
            <Button look="ghost" disabled={props.busy} onClick={props.onDisconnect}>
              Disconnect
            </Button>
          </div>
        )}
      </div>
      <SyncLine connector={connector} onSynced={props.onSynced} />
    </div>
  );
}

function PresetPicker<T extends string>(props: {
  options: { id: T; label: string }[];
  value: T;
  onChange: (id: T) => void;
  label: string;
}) {
  return (
    <div role="radiogroup" aria-label={props.label} className="flex gap-1">
      {props.options.map((option) => (
        <Button
          key={option.id}
          role="radio"
          aria-checked={props.value === option.id}
          look={props.value === option.id ? "primary" : "ghost"}
          onClick={() => props.onChange(option.id)}
        >
          {option.label}
        </Button>
      ))}
    </div>
  );
}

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
function MailCard({ connectors, reload }: { connectors: ConfiguredConnector[]; reload: () => void }) {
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

function CalendarCard({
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

function SimplefinCard({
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

function SpotifyCard(props: { connectors: ConfiguredConnector[]; reload: () => void }) {
  // Spotify sign-in and the preferred speaker are loopback-only on the local daemon.
  if (useRemote().mode === "remote") return null;
  return <SpotifyCardLocal {...props} />;
}

function SpotifyCardLocal(props: { connectors: ConfiguredConnector[]; reload: () => void }) {
  const status = useResource(api.spotifyStatus);
  const reloadStatus = status.reload;
  const [clientId, setClientId] = useState("");
  const [copied, setCopied] = useState(false);
  const [pending, setPending] = useState(false);
  const action = useAction();
  const accounts = status.data?.accounts ?? [];
  const connected = accounts.filter((a) => a.status !== "client_only");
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

  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-panel p-3">
      <p className="flex items-center gap-1.5 font-medium">
        <Music aria-hidden className="size-4 text-muted" /> Spotify
      </p>
      {connected.length > 0 ? (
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

function HueCard() {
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

function BraveSearchCard() {
  // The Brave Search key routes are loopback-only on the local daemon (Issue #39a).
  if (useRemote().mode === "remote") return null;
  return <BraveSearchCardLocal />;
}

/**
 * Optional Brave Search key for web image search (Issue #39b) and, Issue #97b, the web search of
 * local and API models, which can also use a self-hosted SearXNG instead. The key lives only in
 * this component's state until it is sent, then encrypted in the daemon's vault; it is never stored
 * in the browser or shown again.
 */
function BraveSearchCardLocal() {
  const status = useResource(api.braveSearchStatus);
  const webSearch = useResource(api.webSearchStatus);
  const braveConfigured = status.data?.configured === true;
  const anyConfigured = braveConfigured || webSearch.data?.searxng.configured === true;
  const [key, setKey] = useState("");
  const save = useAction();
  const remove = useAction();
  const busy = save.busy || remove.busy;
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-panel p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="flex items-center gap-1.5 font-medium">
          <Image aria-hidden className="size-4 text-muted" /> Web & image search (optional)
        </p>
        {status.data !== undefined && (
          <Badge tone={anyConfigured ? "local" : "neutral"}>
            {anyConfigured ? "Connected" : "Not configured"}
          </Badge>
        )}
      </div>
      <p className="text-muted">
        Ask for pictures in chat and they are found on Wikimedia Commons and Openverse for free, with
        no key needed. Adding your own Brave Search API key broadens the results and lets local and
        API models search the web on public questions. The key is stored encrypted on this machine
        and never shown again.
      </p>
      {status.data === undefined && status.error === undefined ? (
        <p className="text-muted">Checking status…</p>
      ) : braveConfigured ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p role="status">
            <Check aria-hidden className="inline size-4" /> Brave Search key saved.
          </p>
          <Button
            look="ghost"
            disabled={busy}
            onClick={() =>
              void remove.run(async () => {
                await api.deleteBraveSearchKey();
                await Promise.all([status.reload(), webSearch.reload()]);
              })
            }
          >
            Remove key
          </Button>
        </div>
      ) : (
        <form
          className="flex flex-wrap gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            const apiKey = key.trim();
            if (!apiKey) return;
            void save.run(async () => {
              await api.saveBraveSearchKey(apiKey);
              setKey("");
              await Promise.all([status.reload(), webSearch.reload()]);
            });
          }}
        >
          <Input
            type="password"
            className="min-w-0 flex-1 font-mono"
            aria-label="Brave Search API key"
            autoComplete="off"
            spellCheck={false}
            value={key}
            onChange={(event) => setKey(event.target.value)}
            placeholder="Brave Search API key"
          />
          <Button type="submit" disabled={busy || key.trim() === ""}>
            Save
          </Button>
        </form>
      )}
      <ErrorNote>{status.error ?? save.error ?? remove.error}</ErrorNote>
      <SearxngSettings status={webSearch.data} onChange={() => void webSearch.reload()} />
      <ErrorNote>{webSearch.error}</ErrorNote>
    </div>
  );
}

/**
 * Issue #97b: an optional self-hosted SearXNG for the web search of local and API models. Only an
 * address on this computer or a private LAN IP with its port; the daemon checks it again and never
 * echoes it. When set, it is used instead of Brave Search for web search (never both).
 */
function SearxngSettings({ status, onChange }: { status?: WebSearchStatus; onChange: () => void }) {
  const [url, setUrl] = useState("");
  const [problem, setProblem] = useState<string>();
  const save = useAction();
  const remove = useAction();
  const busy = save.busy || remove.busy;
  if (status === undefined) return null;
  const searxng = status.searxng;
  return (
    <div className="flex flex-col gap-2 border-t border-line pt-2">
      <p className="text-muted">
        Or use your own SearXNG for web search: on this computer (http://127.0.0.1:8888) or a private
        LAN address. When set, local and API models search there instead of Brave.
      </p>
      {searxng.from_config ? (
        <p role="status">
          <Check aria-hidden className="inline size-4" /> SearXNG is set in config.toml.
        </p>
      ) : searxng.configured ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p role="status">
            <Check aria-hidden className="inline size-4" /> SearXNG address saved.
          </p>
          <Button
            look="ghost"
            disabled={busy}
            onClick={() =>
              void remove.run(async () => {
                await api.deleteSearxngUrl();
                onChange();
              })
            }
          >
            Remove
          </Button>
        </div>
      ) : (
        <form
          className="flex flex-wrap gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            const typed = url.trim();
            const why = searxngUrlProblem(typed);
            setProblem(why ?? undefined);
            if (why) return;
            void save.run(async () => {
              await api.saveSearxngUrl(typed);
              setUrl("");
              onChange();
            });
          }}
        >
          <Input
            type="url"
            inputMode="url"
            className="min-w-0 flex-1 font-mono"
            aria-label="SearXNG address"
            autoComplete="off"
            spellCheck={false}
            value={url}
            onChange={(event) => {
              setUrl(event.target.value);
              setProblem(undefined);
            }}
            placeholder="http://127.0.0.1:8888"
          />
          <Button type="submit" disabled={busy || url.trim() === ""}>
            Save
          </Button>
        </form>
      )}
      <ErrorNote>{problem ?? save.error ?? remove.error}</ErrorNote>
    </div>
  );
}

function PairStep({ relay }: { relay: boolean }) {
  const [qr, setQr] = useState<QrOffer>();
  const pairing = useAction();
  return (
    <>
      <h2 className="font-medium">Pair your phone (optional)</h2>
      {relay ? (
        <>
          <p className="text-muted">Scan the code with your phone. It works once.</p>
          {qr ? (
            <QrCard key={qr.url} offer={qr} />
          ) : (
            <div>
              <Button
                disabled={pairing.busy}
                onClick={() => void pairing.run(async () => setQr(await api.pairQr()))}
              >
                Show QR code
              </Button>
            </div>
          )}
          <ErrorNote>{pairing.error}</ErrorNote>
        </>
      ) : (
        <p className="text-muted">
          Pairing needs a relay, which is not configured yet. You can add one and pair later under
          Settings → Devices → Remote relay.
        </p>
      )}
    </>
  );
}
