import { FileAudio, Mic, Square, X } from "lucide-react";
import { type ReactNode, type RefObject, useEffect, useRef, useState } from "react";
import { api, desktop } from "../../api";
import { Button } from "../../components/ui";
import {
  browserMicDeps,
  createStreamingSttClient,
  formatElapsed,
  localStreamSttUrl,
  type MicRecording,
  micRecorderErrorText,
  startMicRecording,
  type StreamingSttClient,
} from "../../micRecorder";
import { remoteState } from "../../relay/remote";
import { replyPlayer } from "./replyPlayer";
import type { MemoState } from "./types";

type MicPhase =
  | { kind: "idle" }
  | { kind: "starting" }
  | { kind: "recording"; startedAt: number; speaking: boolean }
  | { kind: "transcribing" };

/**
 * Tap-to-speak (Issue #44 + Issue #108b): tap to record into RAM with adaptive silence auto-stop.
 * On local loopback transport, streams 16 kHz PCM16 frames over `/api/v1/audio/transcribe/stream`
 * (gracefully falling back to `POST /api/v1/audio/transcribe` on the E2EE relay or if WebSocket is
 * unavailable). Nothing is stored; the mic is released and all sample buffers are zeroed on stop,
 * cancel, error, `visibilitychange`, and unmount.
 */
export function LiveMicButton({
  active,
  autoStop = true,
  startRef,
  onTranscript,
  onError,
}: {
  active: boolean;
  /** Issue #108b: auto-stop after trailing silence (~850 ms after speech onset). Defaults to true. */
  autoStop?: boolean;
  /** Issue #64: lets `Speak` on the chat list start recording within its own tap. */
  startRef?: RefObject<(() => void) | null>;
  onTranscript: (text: string) => void;
  onError: (message: string) => void;
}) {
  const [phase, setPhase] = useState<MicPhase>({ kind: "idle" });
  const [now, setNow] = useState(0);
  const recording = useRef<MicRecording | undefined>(undefined);
  const stream = useRef<StreamingSttClient | undefined>(undefined);
  const fallbackWav = useRef<Uint8Array<ArrayBuffer> | undefined>(undefined);
  const upload = useRef<AbortController | undefined>(undefined);
  const mounted = useRef(true);
  const activeRef = useRef(active);
  activeRef.current = active;
  // Synchronous guard + generation token so rapid double-taps or tab switches can never leak a
  // MediaStream/AudioContext or un-wiped RAM buffers before React commits the next render.
  const busyRef = useRef(false);
  const gen = useRef(0);
  const callbacks = useRef({ onTranscript, onError });
  callbacks.current = { onTranscript, onError };

  function wipeFallbackWav() {
    if (fallbackWav.current) {
      fallbackWav.current.fill(0);
      fallbackWav.current = undefined;
    }
  }

  function resetLive() {
    gen.current += 1;
    busyRef.current = false;
    stream.current?.cancel();
    stream.current = undefined;
    recording.current?.cancel();
    recording.current = undefined;
    wipeFallbackWav();
    upload.current?.abort();
    upload.current = undefined;
  }

  useEffect(() => {
    mounted.current = true;
    const onVisibility = () => {
      if (!document.hidden) return;
      resetLive();
      if (mounted.current) setPhase({ kind: "idle" });
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      mounted.current = false;
      resetLive();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);

  useEffect(() => {
    if (active) return;
    resetLive();
    setPhase({ kind: "idle" });
  }, [active]);

  const startedAt = phase.kind === "recording" ? phase.startedAt : undefined;
  useEffect(() => {
    if (startedAt === undefined) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(timer);
  }, [startedAt]);

  function completeSession(myGen: number, text?: string, errorText?: string) {
    if (gen.current !== myGen) return;
    // Advance generation so any still-pending `startMicRecording()` resolves into cancellation
    // rather than leaving the microphone active underneath an error banner.
    gen.current += 1;
    stream.current = undefined;
    recording.current?.cancel();
    recording.current = undefined;
    wipeFallbackWav();
    busyRef.current = false;
    if (mounted.current) setPhase({ kind: "idle" });
    if (errorText) {
      callbacks.current.onError(errorText);
    } else if (text?.trim()) {
      callbacks.current.onTranscript(text);
    } else {
      callbacks.current.onError("No speech was heard. Try again a little closer to the mic.");
    }
  }

  async function uploadWavFallback(wav: Uint8Array<ArrayBuffer>, myGen: number) {
    const controller = new AbortController();
    upload.current = controller;
    if (mounted.current) setPhase({ kind: "transcribing" });
    try {
      const result = await api.transcribeEphemeral(wav, controller.signal);
      if (controller.signal.aborted || gen.current !== myGen) return;
      if (result.text.trim()) callbacks.current.onTranscript(result.text);
      else callbacks.current.onError("No speech was heard. Try again a little closer to the mic.");
    } catch (cause) {
      if (!controller.signal.aborted && gen.current === myGen) {
        callbacks.current.onError(micRecorderErrorText(cause));
      }
    } finally {
      wav.fill(0);
      if (fallbackWav.current === wav) fallbackWav.current = undefined;
      if (upload.current === controller) upload.current = undefined;
      if (gen.current === myGen) {
        busyRef.current = false;
        if (mounted.current) setPhase({ kind: "idle" });
      }
    }
  }

  async function finish(reason?: "no_speech") {
    const current = recording.current;
    if (!current) return;
    const myGen = gen.current;
    recording.current = undefined;
    if (reason === "no_speech") {
      current.cancel();
      stream.current?.cancel();
      stream.current = undefined;
      completeSession(myGen, "");
      return;
    }
    const wav = current.stop();
    const activeStream = stream.current;
    if (activeStream?.usable && activeStream.stop()) {
      fallbackWav.current = wav;
      if (mounted.current) setPhase({ kind: "transcribing" });
      return;
    }
    stream.current = undefined;
    await uploadWavFallback(wav, myGen);
  }

  async function start() {
    if (busyRef.current || !activeRef.current) return;
    busyRef.current = true;
    const myGen = ++gen.current;
    replyPlayer.stop();
    setPhase({ kind: "starting" });
    let wsClient: StreamingSttClient | undefined;
    const wsUrl =
      remoteState().mode === "local" && !desktop.isDesktop ? localStreamSttUrl() : null;
    if (wsUrl) {
      wsClient = createStreamingSttClient({
        url: wsUrl,
        autoStop,
        onSpeechStart: () => {
          if (gen.current !== myGen || !mounted.current) return;
          setPhase((prev) => (prev.kind === "recording" ? { ...prev, speaking: true } : prev));
        },
        onServerEndpoint: (reason) => {
          if (gen.current !== myGen) return;
          const current = recording.current;
          recording.current = undefined;
          if (reason === "no_speech") {
            current?.cancel();
            return;
          }
          if (current) fallbackWav.current = current.stop();
          if (mounted.current) setPhase({ kind: "transcribing" });
        },
        onTranscript: (text) => {
          completeSession(myGen, text);
        },
        onError: (cause) => {
          completeSession(myGen, undefined, micRecorderErrorText(cause));
        },
        onFallbackNeeded: () => {
          if (gen.current !== myGen) return;
          stream.current = undefined;
          const wav = fallbackWav.current;
          fallbackWav.current = undefined;
          if (wav) {
            void uploadWavFallback(wav, myGen);
          } else {
            completeSession(myGen, undefined, "The recording could not be transcribed.");
          }
        },
      });
    }
    try {
      const started = await startMicRecording(browserMicDeps(), {
        autoStop,
        onLimit: () => void finish(),
        onSpeechStart: () => {
          if (gen.current !== myGen || !mounted.current) return;
          setPhase((prev) => (prev.kind === "recording" ? { ...prev, speaking: true } : prev));
        },
        onAutoStop: (reason) => void finish(reason === "no_speech" ? "no_speech" : undefined),
        onPcm16Frame: wsClient ? (frame) => wsClient.pushPcm16(frame) : undefined,
      });
      if (!mounted.current || !activeRef.current || gen.current !== myGen) {
        started.cancel();
        wsClient?.cancel();
        return;
      }
      recording.current = started;
      stream.current = wsClient;
      setPhase({ kind: "recording", startedAt: Date.now(), speaking: false });
    } catch (cause) {
      wsClient?.cancel();
      if (gen.current !== myGen) return;
      busyRef.current = false;
      if (!mounted.current) return;
      setPhase({ kind: "idle" });
      callbacks.current.onError(micRecorderErrorText(cause));
    }
  }

  function cancel() {
    resetLive();
    setPhase({ kind: "idle" });
  }
  if (startRef) startRef.current = () => void start();

  if (phase.kind === "recording") {
    const statusLabel = phase.speaking ? "Speaking" : "Listening";
    return (
      <div className="flex items-center gap-0.5" role="group" aria-label={statusLabel}>
        <button
          type="button"
          aria-label="Cancel recording"
          title="Cancel recording"
          onClick={cancel}
          className="inline-flex size-8 items-center justify-center rounded-full text-muted transition-colors hover:bg-raised hover:text-text"
        >
          <X aria-hidden className="size-4" />
        </button>
        <span
          role="timer"
          aria-label={`${statusLabel} ${formatElapsed(now - phase.startedAt)}`}
          className={`flex items-center gap-1 px-1 font-mono text-xs tabular-nums ${
            phase.speaking ? "text-local" : "text-danger"
          }`}
        >
          <span
            aria-hidden
            className={`size-1.5 rounded-full motion-safe:animate-pulse ${
              phase.speaking ? "bg-local" : "bg-danger"
            }`}
          />
          <span className="hidden text-[11px] font-sans sm:inline">{statusLabel}</span>
          {formatElapsed(now - phase.startedAt)}
        </span>
        <button
          type="button"
          aria-label="Stop recording and transcribe"
          title="Stop and transcribe"
          onClick={() => void finish()}
          className="inline-flex size-8 items-center justify-center rounded-full border border-danger/60 text-danger transition-colors hover:bg-danger/10"
        >
          <Square aria-hidden className="size-3 fill-current" />
        </button>
      </div>
    );
  }
  const busy = phase.kind !== "idle";
  const label = phase.kind === "transcribing" ? "Transcribing…" : "Record a voice message";
  return (
    <button
      type="button"
      aria-label={label}
      title={
        busy
          ? label
          : autoStop
            ? "Tap to speak — stops automatically when you pause"
            : "Tap to speak; tap again to transcribe on your computer"
      }
      disabled={busy}
      onClick={() => void start()}
      className="inline-flex size-8 items-center justify-center rounded-full text-muted transition-colors hover:bg-raised hover:text-text disabled:opacity-60"
    >
      <Mic aria-hidden className={`size-4 ${busy ? "motion-safe:animate-pulse" : ""}`} />
    </button>
  );
}

/** Picks a WAV file and hands it over. */
export function MemoButton({
  busy,
  onFile,
  wide = false,
}: {
  busy: boolean;
  onFile: (file: File) => void;
  /** Issue #94: a labelled 44px row of the phone's options sheet. */
  wide?: boolean;
}) {
  const input = useRef<HTMLInputElement>(null);
  return (
    <>
      <input
        ref={input}
        type="file"
        accept="audio/wav,audio/x-wav,.wav"
        hidden
        onChange={(event) => {
          const file = event.target.files?.[0];
          event.target.value = "";
          if (file) onFile(file);
        }}
      />
      <button
        type="button"
        aria-label="Transcribe a voice memo (WAV)"
        title="Transcribe a voice memo (WAV, up to 2 MiB) on this machine"
        disabled={busy}
        onClick={() => input.current?.click()}
        className={
          wide
            ? "flex min-h-11 w-full items-center gap-3 text-left text-sm text-text disabled:opacity-50"
            : "inline-flex size-8 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text disabled:opacity-50"
        }
      >
        <FileAudio aria-hidden className="size-4 shrink-0 text-muted" />
        {wide && "Transcribe a voice memo"}
      </button>
    </>
  );
}

export function MemoNote({ memo, onClose }: { memo: MemoState; onClose: () => void }) {
  let body: ReactNode;
  if (memo.kind === "uploading") {
    body = <p className="text-muted motion-safe:animate-pulse">Transcribing {memo.name}…</p>;
  } else if (memo.kind === "failed") {
    body = <p className="text-danger">{memo.message}</p>;
  } else {
    const { result } = memo;
    const seconds = (result.decoded_duration_ms / 1000).toFixed(1);
    body = (
      <>
        <p className="text-muted">
          {seconds} s, {result.captures_persisted} capture
          {result.captures_persisted === 1 ? "" : "s"} saved
          {result.asr_errors > 0 ? `, ${result.asr_errors} segment(s) failed` : ""}
        </p>
        <p className="mt-1 whitespace-pre-wrap wrap-anywhere">
          {result.transcript || <span className="text-muted">No speech found.</span>}
        </p>
      </>
    );
  }
  return (
    <section aria-label="Voice memo" className="rounded-xl border border-line bg-panel p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 font-medium">
          <Mic aria-hidden className="size-4 text-local" />
          Voice memo
        </h2>
        {memo.kind !== "uploading" && (
          <Button look="ghost" onClick={onClose}>
            Dismiss
          </Button>
        )}
      </div>
      <div className="mt-1">{body}</div>
    </section>
  );
}
