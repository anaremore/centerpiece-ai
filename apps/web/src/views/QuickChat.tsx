import { ExternalLink, Mic, Plus, Send, Volume2, VolumeX } from "lucide-react";
import { type KeyboardEvent, useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  ApiError,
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
import { cardsFromEvent } from "../components/cardModel";
import { FailoverBanner } from "../components/failover";
import { InlineApprovals } from "../components/InlineApproval";
import {
  type ApprovalPrompt,
  mergeDraft,
  parseAutoSend,
  PTT_AUTO_SEND_KEY,
  pttReleaseAction,
} from "../components/inlineApprovalModel";
import { ShortcutRecorder } from "../components/ShortcutRecorder";
import { ProfileUpdatePill, ProposalStrip, useProfileInline } from "../components/profile";
import { Button, ErrorNote, Select } from "../components/ui";
import { message as errorMessage, useResource } from "../hooks";
import { useRemote } from "../relay/remote";
import { createStreamStore } from "../streamStore";
import { composerRoute } from "./turnRouting";
import { shouldRotateIdleThread } from "./quickChatIdle";
import {
  Bubble,
  ConsentCard,
  followKey,
  HistoryMessage,
  LocalModelSelect,
  PrivacyPill,
  SendButton,
  StreamingReply,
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

function readAutoSend(): boolean {
  try {
    return parseAutoSend(localStorage.getItem(PTT_AUTO_SEND_KEY));
  } catch {
    return true;
  }
}

function saveAutoSend(on: boolean) {
  try {
    localStorage.setItem(PTT_AUTO_SEND_KEY, on ? "on" : "off");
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
  // Settings changes connectors over loopback only; a paired device is told where to go instead.
  const isRemote = useRemote().mode === "remote";
  /** The text of the answer streaming in. Tokens never touch this component's state. */
  const [stream] = useState(() => createStreamStore());
  const [approvals, setApprovals] = useState<ApprovalPrompt[]>([]);
  /** The last backend switch, until dismissed or the next turn starts. */
  const [failover, setFailover] = useState<Failover>();

  const [draft, setDraft] = useState("");
  const [target, setTarget] = useState<RouteTarget>("auto");
  const [localModel, setLocalModel] = useState("");
  const [ptt, setPtt] = useState<PttState>("idle");
  const [level, setLevel] = useState(0);
  const [partial, setPartial] = useState("");
  const [speakReplies, setSpeakReplies] = useState(readSpeakChoice);
  /** Hands-free (Issue #30): a finished recording is sent at once unless Shift is held. */
  const [autoSend, setAutoSend] = useState(readAutoSend);
  /** A transcript to send at once, picked up by the effect below. */
  const [voiceSend, setVoiceSend] = useState<string>();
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
  /** The composer held text when the current recording started: then it is never auto-sent. */
  const hadDraftAtPtt = useRef(false);
  /** Mirrors `turn` for the end of a recording, which resolves after later renders. */
  const busyRef = useRef(false);
  busyRef.current = Boolean(turn);
  /** Mirrors `thread` for the window's focus handler. */
  const threadRef = useRef<Thread>(undefined);
  threadRef.current = thread;
  /** When a message was last sent or an answer last finished (Issue #50). */
  const lastActivityAt = useRef<number>(undefined);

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
      rotateIfIdle();
      inputRef.current?.focus();
    };
    const onVisibility = () => {
      if (document.hidden && pttRef.current !== "idle") cancelPtt();
      if (!document.hidden) rotateIfIdle();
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

  useEffect(() => {
    if (voiceSend === undefined) return;
    setVoiceSend(undefined);
    // A turn began meanwhile: nothing is lost, the words wait in the composer.
    if (turn) setDraft((current) => mergeDraft(current, voiceSend));
    else void submit(voiceSend);
    // Runs only for a new transcript; `submit` is this render's.
  }, [voiceSend]);

  function leave(): AbortSignal {
    void desktop.stopSpeaking();
    shown.current.abort();
    shown.current = new AbortController();
    stream.reset();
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
    lastActivityAt.current = undefined;
    inputRef.current?.focus();
  }

  /**
   * Issue #50: after 30 minutes idle, opening Quick Chat or sending starts a fresh thread, as `+ New`
   * does (the draft stays). Never while a turn streams or waits for consent. Reads refs only, so
   * the window's focus handler can call it. Whether it did.
   */
  function rotateIfIdle(): boolean {
    if (!threadRef.current || busyRef.current) return false;
    if (!shouldRotateIdleThread(lastActivityAt.current, Date.now())) return false;
    threadRef.current = undefined;
    startClean();
    return true;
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

  async function submit(spoken?: string) {
    const text = (spoken ?? draft).trim();
    if (!text || turn) return;
    // A stale thread is set aside before anything is sent (and before the signal is taken).
    const active = rotateIfIdle() ? undefined : thread;
    lastActivityAt.current = Date.now();
    const signal = shown.current.signal;
    const request: ChatRequest = {
      thread_id: active?.id ?? "",
      message: text,
      target: composerRoute(target).target,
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
    stream.reset();
    setTurn({ request });
    if (!active) {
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
    stream.reset();
    setTurn({ request });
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
            stream.appendAnswer(event.data.text);
            // Speech follows the raw tokens, not the frame-batched screen.
            if (chunker) say(chunker.push(event.data.text));
            break;
          case "status":
            // Shown until the first chunk, which clears it (a cold local model loading).
            stream.setStatus(event.data);
            break;
          case "reasoning":
            stream.appendReasoning(event.data.text);
            break;
          case "consent_required":
            stream.reset();
            setTurn({ request, question: event.data });
            return;
          case "approval_required":
            setApprovals((current) => [...current, event.data]);
            break;
          case "error":
            failure = event.data.message;
            break;
          case "done": {
            stream.flush();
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
    // What arrived stays visible while the stored conversation loads.
    stream.flush();
    const stored = await refresh(request.thread_id, signal);
    if (signal.aborted) return;
    lastActivityAt.current = Date.now();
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
    hadDraftAtPtt.current = draft.trim() !== "";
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

  /** Ends the recording. `review`: put the words in the composer even when auto-send is on. */
  async function stopPtt(review = false) {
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
      const action = pttReleaseAction({
        spoken,
        hadDraft: hadDraftAtPtt.current,
        autoSend,
        shiftHeld: review,
        busy: busyRef.current,
      });
      if (action !== "nothing") voiceDraft.current = true;
      // Zero-bounce: the reply (and any ducked playback) does not wait for Enter. Sent from an
      // effect, so it sees this moment's thread and turn rather than those of the release.
      if (action === "send") setVoiceSend(spoken);
      if (action === "draft") setDraft((current) => mergeDraft(current, spoken));
    } catch (cause) {
      if (gen !== pttGen.current) return;
      const msg =
        cause instanceof ApiError && cause.code === "audio_unavailable"
          ? "Push-to-Talk needs a local speech-to-text server (for example, Speaches or whisper.cpp running locally). Open Settings to check voice status."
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

  function toggleAutoSend() {
    const next = !autoSend;
    setAutoSend(next);
    saveAutoSend(next);
  }

  function openControlPlane() {
    if (desktop.isDesktop) {
      void desktop.openControlPlane().catch((cause) => setError(errorMessage(cause)));
    } else {
      location.assign("/pulse");
    }
  }

  /**
   * Settings lives in the full window: the desktop opens it there, a browser goes to
   * Settings → Connections.
   * Stable across renders, so memoized messages are not re-rendered for a new callback.
   */
  const openConnections = useCallback(() => {
    if (desktop.isDesktop) {
      void desktop.openControlPlane().catch((cause) => setError(errorMessage(cause)));
    } else {
      location.assign("/settings?tab=connections");
    }
  }, []);

  function onComposerKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      void submit();
    }
  }

  const cloudModel = pulse.data?.cloud_model ?? null;
  const cloudModels = pulse.data?.cloud_models ?? [];
  const lastModel = messages.findLast((message) => message.role === "assistant")?.model_used;
  const route = composerRoute(target, turn?.start);

  return (
    <div className="@container flex h-dvh min-w-0 flex-col overflow-hidden overflow-x-hidden bg-bg text-text">
      <header
        data-tauri-drag-region
        className="flex min-h-11 min-w-0 shrink-0 flex-nowrap items-center justify-between gap-1.5 border-b border-line bg-panel px-2 py-1.5 select-none @[520px]:gap-2 @[520px]:px-3"
      >
        <div data-tauri-drag-region className="flex min-w-0 items-center gap-1.5 @[520px]:gap-2">
          <img src="/icon.svg" alt="" className="size-5 shrink-0" />
          {/* Never truncated: a squeezed header used to show the brand as "C.". */}
          <span className="shrink-0 text-sm font-semibold whitespace-nowrap">{brand.display_name}</span>
          <PrivacyPill
            locked={route.pillLocked}
            start={turn?.start}
            lastModel={lastModel}
            cloudModel={cloudModel}
            cloudModels={cloudModels}
            target={target}
            compact
          />
        </div>
        {/* Labels appear as the window widens: at the 420px minimum every control is an icon or a
            short pill on one row; full labels from 560px (New) and 680px (Open Control Plane). */}
        <div className="flex shrink-0 items-center gap-0.5 @[520px]:gap-1">
          <span className="hidden @[420px]:contents">
            <ShortcutRecorder />
          </span>
          <Button
            look="ghost"
            className="min-h-8 px-1.5! text-xs @[560px]:px-2!"
            aria-label="New quick chat"
            title="New quick chat"
            onClick={startClean}
          >
            <Plus aria-hidden className="size-3.5" />
            <span className="hidden @[560px]:inline">New</span>
          </Button>
          <Button
            look="ghost"
            className="min-h-8 px-1.5! text-xs @[560px]:px-2!"
            aria-label="Open Control Plane"
            onClick={openControlPlane}
            title="Open the full control plane in your default browser"
          >
            <ExternalLink aria-hidden className="size-3.5" />
            <span className="hidden whitespace-nowrap @[680px]:inline">Open Control Plane</span>
          </Button>
        </div>
      </header>

      <Transcript active follow={followKey(thread?.id, messages, turn)}>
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
          <HistoryMessage
            key={message.id}
            message={message}
            isRemote={isRemote}
            compact
            onOpenSettings={openConnections}
          />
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
              <StreamingReply
                store={stream}
                note={turn.start?.model}
                cards={turn.cards}
                isRemote={isRemote}
                compact
                onOpenSettings={openConnections}
              />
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
          <InlineApprovals approvals={approvals} onOpenPulse={openControlPlane} />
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
        className="shrink-0 px-3 pt-1 pb-3"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <div className="rounded-2xl border border-line bg-panel p-1.5 shadow-lg transition-colors focus-within:border-text/30">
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
            className="field-sizing-content max-h-28 w-full resize-none bg-transparent px-2 py-1 text-sm leading-[1.6] outline-none placeholder:text-muted"
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            onKeyDown={onComposerKeyDown}
          />
          <div className="flex min-w-0 flex-wrap items-center gap-0.5 pt-1">
            <Select
              look="ghost"
              aria-label="Model"
              value={route.target}
              disabled={route.pickerDisabled}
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
              hidden={target === "force_cloud"}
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
              onPointerUp={(event) => void stopPtt(event.shiftKey)}
              onPointerCancel={() => void stopPtt(true)}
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
                className={`min-h-11 px-2 md:min-h-9 ${autoSend ? "text-text" : "text-muted"}`}
                aria-pressed={autoSend}
                aria-label={autoSend ? "Send speech at once: on" : "Send speech at once: off"}
                title={
                  autoSend
                    ? "Speech is sent when you release. Hold Shift on release to edit first. Click to review every time."
                    : "Speech goes to the composer for review. Click to send it when you release."
                }
                onClick={toggleAutoSend}
              >
                <Send aria-hidden className="size-3.5" />
              </Button>
            )}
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
            <SendButton
              small
              onStop={turn && thread && !turn.question ? () => void stop(thread.id) : undefined}
              disabled={Boolean(turn) || !draft.trim()}
            />
          </div>
        </div>
      </form>
    </div>
  );
}
