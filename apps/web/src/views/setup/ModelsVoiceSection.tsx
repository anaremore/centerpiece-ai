import { ArrowDown, ArrowUp, Check, Download, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
  api,
  type Discovery,
  type PullStatus,
  type SetupSettings,
  type SetupStatus,
} from "../../api";
import { Badge, Button, ErrorNote } from "../../components/ui";
import { message, useAction, useResource } from "../../hooks";
import {
  enabledProfiles,
  modelChoices,
  type LocalChoice,
  MAX_CLI_PROFILES,
  preselect,
  type ProfileRow,
  profileRows,
} from "../setupModel";
import { externalAudioOptions, initialAudioChoice, MANAGED_VOICE_CHOICE } from "../voiceModel";
import { ManagedBadge } from "./shared";
import { AudioPick, VoiceCard } from "./VoiceCard";

/**
 * The Models & Voice choices, preselected once from what discovery found and what the daemon
 * already uses (so finishing setup, or opening Settings, never turns anything off).
 */
export function useModelChoices(status: SetupStatus, found: Discovery | undefined) {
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

export function ModelsStep(props: {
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
