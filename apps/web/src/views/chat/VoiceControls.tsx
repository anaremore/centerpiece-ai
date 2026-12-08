import { FileAudio, Mic, Square, X } from "lucide-react";
import { type ReactNode, type RefObject, useEffect, useRef, useState } from "react";
import { api } from "../../api";
import { Button } from "../../components/ui";
import {
  browserMicDeps,
  formatElapsed,
  type MicRecording,
  micRecorderErrorText,
  startMicRecording,
} from "../../micRecorder";
import { replyPlayer } from "./replyPlayer";
import type { MemoState } from "./types";

type MicPhase =
  | { kind: "idle" }
  | { kind: "starting" }
  | { kind: "recording"; startedAt: number }
  | { kind: "transcribing" };

/**
 * Tap-to-speak (Issue #44): tap to record into RAM, tap again to transcribe it on the user's own
 * computer (loopback or the E2EE relay) and put the words into the draft for review. Nothing is
 * stored; the mic is released and the samples zeroed on stop, cancel, error and unmount.
 */
export function LiveMicButton({
  active,
  startRef,
  onTranscript,
  onError,
}: {
  active: boolean;
  /** Issue #64: lets `Speak` on the chat list start recording within its own tap. */
  startRef?: RefObject<(() => void) | null>;
  onTranscript: (text: string) => void;
  onError: (message: string) => void;
}) {
  const [phase, setPhase] = useState<MicPhase>({ kind: "idle" });
  const [now, setNow] = useState(0);
  const recording = useRef<MicRecording | undefined>(undefined);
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

  function resetLive() {
    gen.current += 1;
    busyRef.current = false;
    recording.current?.cancel();
    recording.current = undefined;
    upload.current?.abort();
    upload.current = undefined;
  }

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      resetLive();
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

  async function finish() {
    const current = recording.current;
    if (!current) return;
    const myGen = gen.current;
    recording.current = undefined;
    const wav = current.stop();
    const controller = new AbortController();
    upload.current = controller;
    setPhase({ kind: "transcribing" });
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
      if (upload.current === controller) upload.current = undefined;
      if (gen.current === myGen) {
        busyRef.current = false;
        if (mounted.current) setPhase({ kind: "idle" });
      }
    }
  }

  async function start() {
    if (busyRef.current || !activeRef.current) return;
    busyRef.current = true;
    const myGen = ++gen.current;
    replyPlayer.stop();
    setPhase({ kind: "starting" });
    try {
      const started = await startMicRecording(browserMicDeps(), { onLimit: () => void finish() });
      if (!mounted.current || !activeRef.current || gen.current !== myGen) {
        started.cancel();
        return;
      }
      recording.current = started;
      setPhase({ kind: "recording", startedAt: Date.now() });
    } catch (cause) {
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
    return (
      <div className="flex items-center gap-0.5" role="group" aria-label="Recording">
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
          aria-label="Recording time"
          className="flex items-center gap-1 px-1 font-mono text-xs text-danger tabular-nums"
        >
          <span aria-hidden className="size-1.5 rounded-full bg-danger motion-safe:animate-pulse" />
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
      title={busy ? label : "Tap to speak; tap again to transcribe on your computer"}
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
