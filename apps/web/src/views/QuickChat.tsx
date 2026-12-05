import { ArrowUp, ExternalLink, Mic, Plus, Square, Volume2, VolumeX } from "lucide-react";
import { type KeyboardEvent, useEffect, useRef, useState } from "react";
import {
  api,
  ApiError,
  type ApprovalQuestion,
  type ChatRequest,
  type Failover,
  desktop,
  type Message,
  type RouteTarget,
  streamChat,
  type Thread,
} from "../api";
import { useBrand } from "../brand";
import { SentenceChunker } from "../speech";
import { DomainCards } from "../components/cards";
import { cardsFromEvent } from "../components/cardModel";
import { FailoverBanner } from "../components/failover";
import { Markdown } from "../components/Markdown";
import { ShortcutRecorder } from "../components/ShortcutRecorder";
import { ProfileUpdatePill, ProposalStrip, useProfileInline } from "../components/profile";
import { Button, ErrorNote, Select } from "../components/ui";
import { message as errorMessage, useResource } from "../hooks";
import { useRemote } from "../relay/remote";
import {
  ApprovalNotice,
  Bubble,
  ConsentCard,
  LocalModelSelect,
  PrivacyPill,
  Reasoning,
  Transcript,
  type Turn,
} from "./Chat";

type PttState = "idle" | "recording" | "transcribing";

/** How often the live preview asks for a transcript of the recording so far. */
const PREVIEW_EVERY_MS = 1300;
/** Recordings shorter than this get no live preview. */
const MIN_PREVIEW_MS = 1500;
/** Where the spoken-reply choice is remembered (this device only). */
const SPEAK_KEY = "quick-chat.speak-replies";
const BAR_WEIGHTS = [0.55, 0.8, 1, 0.75, 0.5];

function readSpeakChoice(): boolean {
  try {
    return localStorage.getItem(SPEAK_KEY) === "on";
  } catch {
    return false;
  }
}

function saveSpeakChoice(on: boolean) {
  try {
    localStorage.setItem(SPEAK_KEY, on ? "on" : "off");
  } catch {
    // Not remembered; still applies until the window reloads.
  }
}

/** A small, calm voice level indicator: five bars following the microphone level. */
function LevelBars({ level }: { level: number }) {
  return (
    <span aria-hidden className="flex h-3.5 items-center gap-[2px]">
      {BAR_WEIGHTS.map((weight, index) => (
        <span
          key={index}
          className="w-[3px] rounded-full bg-current transition-[height] duration-75 ease-out"
          style={{ height: `${Math.round(22 + 78 * Math.min(1, level * weight * 1.2))}%` }}
        />
      ))}
    </span>
  );
}

/** Compact global-shortcut spotlight view shared between the native desktop popover and `#/quick-chat`. */
export function QuickChat() {
  const brand = useBrand();
  const pulse = useResource(api.pulse);
  const localModels = useResource(api.localModels);

  const [thread, setThread] = useState<Thread>();
  const [messages, setMessages] = useState<Message[]>([]);
  const [turn, setTurn] = useState<Turn>();
  const [error, setError] = useState<string>();
  // Setup changes connectors over loopback only; a paired device is told where to go instead.
  const isRemote = useRemote().mode === "remote";
  const [approvals, setApprovals] = useState<ApprovalQuestion[]>([]);
  /** The last backend switch, until dismissed or the next turn starts. */
  const [failover, setFailover] = useState<Failover>();

  const [draft, setDraft] = useState("");
  const [target, setTarget] = useState<RouteTarget>("auto");
  const [localModel, setLocalModel] = useState("");
  const [ptt, setPtt] = useState<PttState>("idle");
  const [level, setLevel] = useState(0);
  const [partial, setPartial] = useState("");
  const [speakReplies, setSpeakReplies] = useState(readSpeakChoice);
  const profile = useProfileInline();

  const inputRef = useRef<HTMLTextAreaElement>(null);
  const shown = useRef(new AbortController());
  /** Mirrors `ptt` for event handlers and async loops, which would otherwise see a stale value. */
  const pttRef = useRef<PttState>("idle");
  /** Bumped by every new recording and every cancel: late results of older ones are dropped. */
  const pttGen = useRef(0);
  const pttStarting = useRef<Promise<void>>(undefined);
  /** The draft came from the microphone: speak the reply even with spoken replies off. */
  const voiceDraft = useRef(false);
  /** Whether the turn being streamed is spoken. */
  const speakTurn = useRef(false);

  function setPttState(next: PttState) {
    pttRef.current = next;
    setPtt(next);
  }

  /** Abandons the recording in progress (Escape, hide): its audio is wiped in the companion. */
  function cancelPtt() {
    pttGen.current += 1;
    setPttState("idle");
    setLevel(0);
    setPartial("");
  }

  useEffect(() => {
    shown.current = new AbortController();
    return () => shown.current.abort();
  }, []);

  // Autofocus the composer whenever the pre-warmed spotlight window is shown.
  useEffect(() => {
    inputRef.current?.focus();
    const onFocus = () => {
      inputRef.current?.focus();
    };
    const onVisibility = () => {
      if (document.hidden && pttRef.current !== "idle") cancelPtt();
    };
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        cancelPtt();
        // Hiding also stops speaking and releases the microphone in the companion.
        void desktop.hideQuickChat();
      }
    };
    addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibility);
    addEventListener("keydown", onKeyDown);
    return () => {
      removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisibility);
      removeEventListener("keydown", onKeyDown);
    };
  }, []);

  function leave(): AbortSignal {
    void desktop.stopSpeaking();
    shown.current.abort();
    shown.current = new AbortController();
    setTurn(undefined);
    setError(undefined);
    setApprovals([]);
    setFailover(undefined);
    return shown.current.signal;
  }

  function startClean() {
    leave();
    setThread(undefined);
    setMessages([]);
    inputRef.current?.focus();
  }

  async function refresh(id: string, signal: AbortSignal): Promise<Message[]> {
    try {
      const loaded = await api.messages(id);
      if (signal.aborted) return [];
      setThread(loaded.thread);
      setMessages(loaded.messages);
      return loaded.messages;
    } catch (cause) {
      if (!signal.aborted) setError(errorMessage(cause));
      return [];
    }
  }

  function takeBack(request: ChatRequest) {
    setTurn(undefined);
    setDraft(request.message);
  }

  async function submit() {
    const text = draft.trim();
    if (!text || turn) return;
    const signal = shown.current.signal;
    const request: ChatRequest = {
      thread_id: thread?.id ?? "",
      message: text,
      target: thread?.locked_local ? "force_local" : target,
      use_memory: true,
      local_model: localModel || undefined,
      // Quick lookups: the daemon answers fast unless the words ask for more.
      effort: "auto",
      surface: "quick",
    };
    setDraft("");
    speakTurn.current = desktop.isDesktop && (speakReplies || voiceDraft.current);
    voiceDraft.current = false;
    profile.setUpdate(undefined);
    setError(undefined);
    setTurn({ request, answer: "" });
    if (!thread) {
      try {
        const created = await api.createThread(text.replace(/\s+/g, " ").slice(0, 60));
        if (signal.aborted) return;
        request.thread_id = created.id;
        setThread(created);
      } catch (cause) {
        if (signal.aborted) return;
        setError(errorMessage(cause));
        takeBack(request);
        return;
      }
    }
    await run(request);
  }

  async function run(request: ChatRequest) {
    const signal = shown.current.signal;
    let failure: string | undefined;
    // Sentence-pipelined speech: each finished sentence is synthesized while the next streams.
    const chunker = speakTurn.current ? new SentenceChunker() : undefined;
    const say = (sentences: Iterable<string>) => {
      for (const sentence of sentences) {
        if (!signal.aborted) void desktop.speak(sentence);
      }
    };
    if (chunker) void desktop.stopSpeaking();
    setError(undefined);
    setApprovals([]);
    setFailover(undefined);
    setTurn({ request, answer: "" });
    try {
      for await (const event of streamChat(request, signal)) {
        if (signal.aborted) return;
        switch (event.type) {
          case "profile_updated":
            profile.setUpdate(event.data);
            break;
          case "start":
            setTurn((current) => current && { ...current, start: event.data });
            break;
          case "cards": {
            const next = cardsFromEvent(event.data);
            setTurn((current) => current && { ...current, cards: next });
            break;
          }
          case "failover": {
            const switched = event.data;
            setFailover(switched);
            // The answer comes from the new backend: label it so.
            setTurn(
              (current) =>
                current?.start
                  ? {
                      ...current,
                      start: {
                        ...current.start,
                        model: switched.to_model,
                        backend: switched.to_backend,
                      },
                    }
                  : current,
            );
            break;
          }
          case "delta":
            setTurn(
              (current) => current && { ...current, answer: current.answer + event.data.text },
            );
            if (chunker) say(chunker.push(event.data.text));
            break;
          case "reasoning":
            setTurn(
              (current) =>
                current && {
                  ...current,
                  reasoning: ((current.reasoning ?? "") + event.data.text).slice(-4000),
                },
            );
            break;
          case "consent_required":
            setTurn({ request, answer: "", question: event.data });
            return;
          case "approval_required":
            setApprovals((current) => [...current, event.data]);
            break;
          case "error":
            failure = event.data.message;
            break;
          case "done": {
            const model = event.data.model;
            if (model) {
              setTurn((current) =>
                current?.start ? { ...current, start: { ...current.start, model } } : current,
              );
            }
            break;
          }
        }
      }
    } catch (cause) {
      if (signal.aborted) return;
      failure = cause instanceof ApiError ? cause.message : "The connection to the daemon was lost.";
    }
    const rest = chunker?.finish();
    if (rest) say([rest]);
    const stored = await refresh(request.thread_id, signal);
    if (signal.aborted) return;
    setTurn(undefined);
    void profile.refresh();
    if (failure) {
      setError(failure);
      const last = stored.findLast((message) => message.role === "user");
      if (last?.content !== request.message) takeBack(request);
    }
  }

  async function stop(id: string) {
    const signal = leave();
    await new Promise((resolve) => setTimeout(resolve, 300));
    await refresh(id, signal);
  }

  function answerConsent({ request, question }: Turn, allow: boolean) {
    void run(
      allow
        ? { ...request, consent_token: question?.consent_token }
        : { ...request, consent_token: undefined, target: "force_local" },
    );
  }

  async function startPtt() {
    if (pttRef.current !== "idle" || !desktop.isDesktop) return;
    const gen = ++pttGen.current;
    const live = () => gen === pttGen.current && pttRef.current === "recording";
    setError(undefined);
    setPartial("");
    setLevel(0);
    setPttState("recording");
    const startedAt = performance.now();
    // Starting to talk interrupts the assistant (the companion stops speaking too).
    const starting = desktop.pttStart((next) => {
      if (live()) setLevel((current) => Math.max(next.level, current * 0.7));
    });
    pttStarting.current = starting.catch(() => {});
    try {
      await starting;
    } catch (cause) {
      if (gen !== pttGen.current) return;
      setPttState("idle");
      setError(errorMessage(cause));
      return;
    }
    // Live preview: at most one request in flight; late answers are dropped.
    while (live()) {
      await new Promise((resolve) => setTimeout(resolve, PREVIEW_EVERY_MS));
      if (!live()) return;
      if (performance.now() - startedAt < MIN_PREVIEW_MS) continue;
      const preview = await desktop.pttPreview();
      if (!live()) return;
      const text = preview?.text.trim();
      if (text) setPartial(text);
    }
  }

  async function stopPtt() {
    if (pttRef.current !== "recording") return;
    const gen = pttGen.current;
    setPttState("transcribing");
    setLevel(0);
    try {
      // A quick tap may release before the microphone has opened.
      await pttStarting.current;
      const result = await desktop.pttStop();
      if (gen !== pttGen.current) return;
      const spoken = result.text.trim();
      if (spoken) {
        voiceDraft.current = true;
        setDraft((current) => (current.trim() ? `${current.trimEnd()} ${spoken}` : spoken));
      }
    } catch (cause) {
      if (gen !== pttGen.current) return;
      const msg =
        cause instanceof ApiError && cause.code === "audio_unavailable"
          ? "Push-to-Talk needs a local speech-to-text server (for example, Speaches or whisper.cpp running locally). Open Setup to check voice status."
          : errorMessage(cause);
      setError(msg);
    } finally {
      if (gen === pttGen.current) {
        setPttState("idle");
        setPartial("");
        inputRef.current?.focus();
      }
    }
  }

  function toggleSpeak() {
    const next = !speakReplies;
    setSpeakReplies(next);
    saveSpeakChoice(next);
    if (!next) void desktop.stopSpeaking();
  }

  function openControlPlane() {
    if (desktop.isDesktop) {
      void desktop.openControlPlane().catch((cause) => setError(errorMessage(cause)));
    } else {
      location.assign("/pulse");
    }
  }

  /** Setup lives in the full window: the desktop opens it there, a browser goes to Privacy. */
  function openSetup() {
    if (desktop.isDesktop) {
      void desktop.openControlPlane().catch((cause) => setError(errorMessage(cause)));
    } else {
      location.assign("/privacy");
    }
  }

  function onComposerKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      void submit();
    }
  }

  const cloudModel = pulse.data?.cloud_model ?? null;
  const cloudModels = pulse.data?.cloud_models ?? [];
  const lastModel = messages.findLast((message) => message.role === "assistant")?.model_used;

  return (
    <div className="flex h-dvh flex-col overflow-hidden bg-bg text-text">
      <header
        data-tauri-drag-region
        className="flex min-h-11 shrink-0 items-center justify-between gap-2 border-b border-line bg-panel px-3 py-1.5 select-none"
      >
        <div data-tauri-drag-region className="flex min-w-0 items-center gap-2">
          <img src="/icon.svg" alt="" className="size-5 shrink-0" />
          <span className="truncate text-sm font-semibold">{brand.display_name}</span>
          <PrivacyPill
            locked={turn?.start?.locked_local || thread?.locked_local || false}
            start={turn?.start}
            lastModel={lastModel}
            cloudModel={cloudModel}
            cloudModels={cloudModels}
            target={target}
          />
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <ShortcutRecorder />
          <Button
            look="ghost"
            className="min-h-8 px-2 text-xs"
            aria-label="New quick chat"
            title="New quick chat"
            onClick={startClean}
          >
            <Plus aria-hidden className="size-3.5" />
            New
          </Button>
          <Button
            look="ghost"
            className="min-h-8 px-2 text-xs"
            onClick={openControlPlane}
            title="Open the full control plane in your default browser"
          >
            <ExternalLink aria-hidden className="size-3.5" />
            Open Control Plane
          </Button>
        </div>
      </header>

      <Transcript active length={messages.length + (turn ? 1 + turn.answer.length : 0)}>
        {messages.length === 0 && !turn && !error && (
          <div className="m-auto max-w-sm text-center text-muted">
            <p className="text-sm font-medium text-text">Quick Chat</p>
            <p className="mt-1 text-xs">
              {desktop.isDesktop
                ? "Type a question or hold the mic to speak. Press Esc to hide."
                : "Type a question. Everything stays local unless you allow otherwise."}
            </p>
          </div>
        )}
        {messages.map((message) => (
          <Bubble key={message.id} mine={message.role === "user"} note={message.model_used}>
            {message.role === "user" ? (
              message.content
            ) : (
              <>
                <DomainCards cards={message.cards} isRemote={isRemote} compact onOpenSetup={openSetup} />
                <Markdown text={message.content} />
              </>
            )}
          </Bubble>
        ))}
        {turn && (
          <>
            <Bubble mine>{turn.request.message}</Bubble>
            {turn.question ? (
              <ConsentCard
                question={turn.question}
                onAnswer={(allow) => answerConsent(turn, allow)}
                onCancel={() => takeBack(turn.request)}
              />
            ) : (
              <Bubble note={turn.start?.model}>
                <DomainCards cards={turn.cards} isRemote={isRemote} compact onOpenSetup={openSetup} />
                {turn.reasoning && <Reasoning text={turn.reasoning} thinking={!turn.answer} />}
                {turn.answer ? (
                  <Markdown text={turn.answer} />
                ) : (
                  !turn.reasoning &&
                  !turn.cards?.length && (
                    <span className="text-muted motion-safe:animate-pulse">Thinking…</span>
                  )
                )}
              </Bubble>
            )}
          </>
        )}
        {profile.update && (
          <ProfileUpdatePill
            update={profile.update}
            busy={profile.busy}
            onUndo={() => void profile.undo()}
          />
        )}
        {failover && (
          <FailoverBanner failover={failover} onDismiss={() => setFailover(undefined)} />
        )}
        {approvals.length > 0 && (
          <ApprovalNotice approvals={approvals} onOpen={openControlPlane} />
        )}
        <ErrorNote>{error}</ErrorNote>
      </Transcript>

      {profile.proposal && (
        <ProposalStrip
          proposal={profile.proposal}
          busy={profile.busy}
          onDecide={(decision) =>
            profile.proposal && void profile.decide(profile.proposal.id, decision)
          }
        />
      )}

      <form
        className="shrink-0 border-t border-line bg-panel px-3 py-2"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <div className="rounded-xl border border-line bg-bg p-1.5 focus-within:border-muted">
          {ptt !== "idle" && partial && (
            <p aria-live="polite" className="line-clamp-2 px-2 pt-1 text-sm text-muted">
              {partial}
            </p>
          )}
          <textarea
            ref={inputRef}
            aria-label="Quick message"
            placeholder={
              ptt === "recording" ? "Listening…" : ptt === "transcribing" ? "Transcribing…" : "Ask anything…"
            }
            rows={2}
            className="field-sizing-content max-h-28 w-full resize-none bg-transparent px-2 py-1 text-sm outline-none placeholder:text-muted"
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            onKeyDown={onComposerKeyDown}
          />
          <div className="flex flex-wrap items-center gap-1.5 pt-1">
            <Select
              aria-label="Model"
              className="min-h-8 text-xs"
              value={thread?.locked_local ? "force_local" : target}
              disabled={thread?.locked_local}
              onChange={(event) => setTarget(event.target.value as RouteTarget)}
            >
              <option value="auto">Auto</option>
              <option value="force_local">Local</option>
              <option value="force_cloud" disabled={!cloudModel}>
                Cloud
              </option>
            </Select>
            <LocalModelSelect
              models={localModels.data}
              value={localModel}
              onChange={setLocalModel}
              hidden={target === "force_cloud" && !thread?.locked_local}
            />
            <Button
              look={ptt === "recording" ? "danger" : "ghost"}
              className="min-h-8 px-2 text-xs"
              aria-label={
                ptt === "recording"
                  ? "Release to finish"
                  : ptt === "transcribing"
                    ? "Transcribing"
                    : "Hold to speak"
              }
              title={
                desktop.isDesktop ? "Hold to speak" : "Push-to-Talk needs the desktop companion"
              }
              disabled={!desktop.isDesktop || ptt === "transcribing"}
              onPointerDown={(event) => {
                event.currentTarget.setPointerCapture(event.pointerId);
                void startPtt();
              }}
              onPointerUp={() => void stopPtt()}
              onPointerCancel={() => void stopPtt()}
            >
              <Mic aria-hidden className="size-3.5" />
              {ptt === "recording" ? (
                <LevelBars level={level} />
              ) : ptt === "transcribing" ? (
                "Transcribing…"
              ) : (
                "Hold"
              )}
            </Button>
            {desktop.isDesktop && (
              <Button
                look="ghost"
                className="min-h-8 px-2 text-muted"
                aria-pressed={speakReplies}
                aria-label={speakReplies ? "Spoken replies on" : "Spoken replies off"}
                title={
                  speakReplies
                    ? "Replies are read aloud. Click to mute."
                    : "Read replies aloud (replies to spoken questions are always read)"
                }
                onClick={toggleSpeak}
              >
                {speakReplies ? (
                  <Volume2 aria-hidden className="size-3.5" />
                ) : (
                  <VolumeX aria-hidden className="size-3.5" />
                )}
              </Button>
            )}
            {turn && thread && !turn.question ? (
              <Button
                key="stop"
                aria-label="Stop"
                className="ml-auto min-h-8 px-2.5"
                onClick={() => void stop(thread.id)}
              >
                <Square aria-hidden className="size-3.5" />
              </Button>
            ) : (
              <Button
                key="send"
                type="submit"
                look="primary"
                aria-label="Send"
                className="ml-auto min-h-8 px-2.5"
                disabled={Boolean(turn) || !draft.trim()}
              >
                <ArrowUp aria-hidden className="size-3.5" />
              </Button>
            )}
          </div>
        </div>
      </form>
    </div>
  );
}
