import { Download, Mic, Volume2 } from "lucide-react";
import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  desktop,
  type ManagedVoiceStatus,
  type VoiceComponents,
  type VoiceInstallProgress,
  type VoiceStatus,
} from "../../api";
import { Badge, Button, ErrorNote } from "../../components/ui";
import { message, useAction } from "../../hooks";
import {
  clampTtsSpeed,
  encodeMono16kWav,
  FALLBACK_KOKORO_VOICES,
  formatTtsSpeed,
  formatVoiceMb,
  MANAGED_VOICE_CHOICE,
  MAX_TTS_SPEED,
  MIC_TEST_SECONDS,
  MIN_TTS_SPEED,
  micErrorText,
  resolveVoiceChoice,
  testSpeakerOptions,
  trackVoiceFiles,
  TTS_SPEED_PRESETS,
  TTS_SPEED_STEP,
  type VoiceCardState,
  voiceCardState,
  voiceInstallErrorText,
  voicePrefsPayload,
  voiceProgressView,
} from "../voiceModel";
import { ManagedBadge } from "./shared";

/**
 * The Voice card (Issue #35b): the built-in local voice in one of its states, a server of the
 * user's own behind "Use an existing local server instead", and two 1-click checks. Same in the
 * first-run wizard and Settings; every action here applies at once.
 */
export function VoiceCard(props: {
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
  const initialVoices = props.initial?.voices?.length
    ? props.initial.voices
    : FALLBACK_KOKORO_VOICES;
  const [selectedVoice, setSelectedVoice] = useState<string>(() =>
    resolveVoiceChoice(props.initial?.tts_voice, initialVoices),
  );
  const [selectedSpeed, setSelectedSpeed] = useState<number>(() =>
    clampTtsSpeed(props.initial?.tts_speed),
  );
  const [prefsSaveState, setPrefsSaveState] = useState<"idle" | "saving" | "saved">("idle");
  const [prefsError, setPrefsError] = useState<string>();
  const savedVoice = useRef(selectedVoice);
  const savedSpeed = useRef(selectedSpeed);
  const touchedPrefs = useRef({ voice: false, speed: false });
  const prefsQueue = useRef<Promise<void>>(Promise.resolve());
  const prefsWaiting = useRef(0);
  const prefsFailed = useRef(false);
  const speedDebounce = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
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
    const catalog = next.voices?.length ? next.voices : FALLBACK_KOKORO_VOICES;
    if (!touchedPrefs.current.voice) {
      const voiceId = resolveVoiceChoice(next.tts_voice, catalog);
      setSelectedVoice(voiceId);
      savedVoice.current = voiceId;
    }
    if (!touchedPrefs.current.speed) {
      const speed = clampTtsSpeed(next.tts_speed);
      setSelectedSpeed(speed);
      savedSpeed.current = speed;
    }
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
      if (speedDebounce.current) clearTimeout(speedDebounce.current);
      // Stops listening only: the install itself goes on and the next visit picks it up.
      stream.current?.abort();
    };
  }, [refresh]);

  const queuePrefSave = useCallback(
    (patch: { voice?: string; speed?: number }, onCommit: () => void, onRollback: () => void) => {
      if (prefsWaiting.current === 0) prefsFailed.current = false;
      prefsWaiting.current += 1;
      setPrefsSaveState("saving");
      if (!prefsFailed.current) setPrefsError(undefined);
      prefsQueue.current = prefsQueue.current.then(async () => {
        try {
          await api.saveSettings(voicePrefsPayload(patch));
          if (!mounted.current) return;
          onCommit();
          if (prefsWaiting.current === 1) {
            setPrefsSaveState(prefsFailed.current ? "idle" : "saved");
          }
        } catch (cause) {
          if (!mounted.current) return;
          onRollback();
          prefsFailed.current = true;
          setPrefsError(message(cause));
          if (prefsWaiting.current === 1) setPrefsSaveState("idle");
        } finally {
          prefsWaiting.current -= 1;
        }
      });
    },
    [],
  );

  const chooseVoice = (next: string) => {
    touchedPrefs.current.voice = true;
    const rollbackTo = savedVoice.current;
    setSelectedVoice(next);
    queuePrefSave(
      { voice: next },
      () => {
        savedVoice.current = next;
      },
      () => {
        setSelectedVoice(rollbackTo);
      },
    );
  };

  const commitSpeed = useCallback(
    (next: number) => {
      const clamped = clampTtsSpeed(next);
      const rollbackTo = savedSpeed.current;
      queuePrefSave(
        { speed: clamped },
        () => {
          savedSpeed.current = clamped;
        },
        () => {
          setSelectedSpeed(rollbackTo);
        },
      );
    },
    [queuePrefSave],
  );

  const chooseSpeedImmediate = (next: number) => {
    if (speedDebounce.current) {
      clearTimeout(speedDebounce.current);
      speedDebounce.current = undefined;
    }
    const clamped = clampTtsSpeed(next);
    touchedPrefs.current.speed = true;
    setSelectedSpeed(clamped);
    commitSpeed(clamped);
  };

  const slideSpeed = (next: number) => {
    const clamped = clampTtsSpeed(next);
    touchedPrefs.current.speed = true;
    setSelectedSpeed(clamped);
    if (speedDebounce.current) clearTimeout(speedDebounce.current);
    speedDebounce.current = setTimeout(() => {
      speedDebounce.current = undefined;
      commitSpeed(clamped);
    }, 150);
  };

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
  const voices = status?.voices?.length ? status.voices : FALLBACK_KOKORO_VOICES;
  const activeVoice = resolveVoiceChoice(selectedVoice, voices);
  const showVoicePrefs =
    (state === "ready_managed" && status?.installed.tts !== false) ||
    (state === "ready_external" && !!props.voice?.tts_available);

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

        {showVoicePrefs && (
          <div className="flex flex-col gap-3 border-t border-line pt-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-sm font-medium">Speaking voice &amp; speed</span>
              <span role="status" aria-live="polite" className="text-xs text-muted">
                {prefsSaveState === "saving"
                  ? "Saving…"
                  : prefsSaveState === "saved"
                    ? "Saved"
                    : ""}
              </span>
            </div>
            <label className="flex flex-col gap-1 text-sm">
              <span className="text-muted">Voice</span>
              <select
                aria-label="Speaking voice"
                className="min-h-9 rounded-lg border border-line bg-bg px-2 text-sm"
                value={activeVoice}
                onChange={(event) => chooseVoice(event.target.value)}
              >
                {voices.map((voice) => (
                  <option key={voice.id} value={voice.id}>
                    {voice.label}
                  </option>
                ))}
              </select>
            </label>
            <div className="flex flex-col gap-2 text-sm">
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="voice-speed-slider" className="text-muted">
                  Speaking speed
                </label>
                <span className="font-mono text-xs tabular-nums">
                  {formatTtsSpeed(selectedSpeed)}
                </span>
              </div>
              <input
                id="voice-speed-slider"
                type="range"
                aria-label="Speaking speed"
                min={MIN_TTS_SPEED}
                max={MAX_TTS_SPEED}
                step={TTS_SPEED_STEP}
                value={selectedSpeed}
                onChange={(event) => slideSpeed(Number(event.target.value))}
                className="w-full accent-local"
              />
              <div className="flex flex-wrap gap-1.5" role="group" aria-label="Speed presets">
                {TTS_SPEED_PRESETS.map((preset) => {
                  const active = Math.abs(selectedSpeed - preset) < 0.001;
                  return (
                    <button
                      key={preset}
                      type="button"
                      aria-pressed={active}
                      onClick={() => chooseSpeedImmediate(preset)}
                      className={`rounded-md border px-2 py-1 font-mono text-xs tabular-nums transition-colors ${
                        active
                          ? "border-local bg-local/10 text-text"
                          : "border-line bg-bg text-muted hover:text-text"
                      }`}
                    >
                      {formatTtsSpeed(preset)}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        {canTest && (
          <VoiceChecks
            voice={showVoicePrefs ? activeVoice : undefined}
            speed={showVoicePrefs ? selectedSpeed : undefined}
          />
        )}
        <ErrorNote>{installError ?? prefsError ?? toggle.error ?? cancel.error}</ErrorNote>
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
function VoiceChecks(props: { voice?: string; speed?: number }) {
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
        const wav = await api.testVoiceTts(
          SPEAKER_TEST_TEXT,
          controller.signal,
          testSpeakerOptions(props.voice, props.speed),
        );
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

export function AudioPick(props: {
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
