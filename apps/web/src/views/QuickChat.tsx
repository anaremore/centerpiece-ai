import {
  ExternalLink,
  Lock,
  Mic,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  Send,
  Volume2,
  VolumeX,
} from "lucide-react";
import {
  type ClipboardEvent,
  type KeyboardEvent,
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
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
import {
  ATTACHMENT_ONLY_PROMPT,
  encodeAttachments,
  formatSize,
  pastedFiles,
  type PendingAttachment,
  sortFiles,
} from "../attachments";
import { useBrand } from "../brand";
import { appendTranscript, micRecorderErrorText, speakErrorText } from "../micRecorder";
import { SentenceStream } from "../lib/sentenceStream";
import { createSpeechQueue, type SpeechQueue } from "../lib/speechQueue";
import { cardsFromEvent } from "../components/cardModel";
import { recencyGroups } from "../components/commandPaletteModel";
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
  type PttPhase,
  showSpaceHint,
  spaceDownAction,
  spacePttFocus,
  spaceUpAction,
} from "./keyboardPtt";
import { isConnectionLoss, reconcile } from "./reconnect";
import {
  HISTORY_DOCKED_MIN_PX,
  openFromHistory,
  quickChatEscape,
  relativeAge,
} from "./quickChatHistory";
import {
  AttachButton,
  AttachmentChips,
  DropOverlay,
  SentFiles,
  useAttachmentTray,
  useFileDrop,
} from "./chat/Attachments";
import { Bubble, HistoryMessage, StreamingReply } from "./chat/MessageList";
import { ConsentCard, LocalModelSelect, PrivacyPill, SendButton } from "./chat/PrivacyControls";
import { followKey, Transcript } from "./chat/Transcript";
import { LiveMicButton } from "./chat/VoiceControls";
import type { Turn } from "./chat/types";

type PttState = PttPhase;

/** How often the live preview asks for a transcript of the recording so far. */
const PREVIEW_EVERY_MS = 1300;
/** Recordings shorter than this get no live preview. */
const MIN_PREVIEW_MS = 1500;
/** Where the spoken-reply choice is remembered (this device only). */
const SPEAK_KEY = "quick-chat.speak-replies";
const BAR_WEIGHTS = [0.55, 0.8, 1, 0.75, 0.5];
/** Why a message with files can't go out while the Cloud model is chosen. */
const FILES_STAY_LOCAL =
  "Attached files stay on this machine, so this message can't go to the cloud model. Choose Auto or Local.";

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

/** Whether the window is wide enough for the history drawer to dock beside the conversation. */
function historyDocked(): boolean {
  try {
    return matchMedia(`(min-width: ${HISTORY_DOCKED_MIN_PX}px)`).matches;
  } catch {
    return false;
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
  /** Files attached to the next message (Issue #51, as in the full Chat since #45). */
  const { tray, files } = useAttachmentTray();
  /** Why a dropped, pasted or picked file was not added. */
  const [fileNote, setFileNote] = useState<string>();
  /** A `.wav` memo being transcribed into the draft, or why it could not be. */
  const [memoNote, setMemoNote] = useState<string>();
  /** Set while the files of a message are read, so a second Enter does not send them twice. */
  const encoding = useRef(false);
  const drop = useFileDrop(addFiles);

  const inputRef = useRef<HTMLTextAreaElement>(null);
  const shown = useRef(new AbortController());
  /** Mirrors `ptt` for event handlers and async loops, which would otherwise see a stale value. */
  const pttRef = useRef<PttState>("idle");
  /** Bumped by every new recording and every cancel: late results of older ones are dropped. */
  const pttGen = useRef(0);
  const pttStarting = useRef<Promise<void>>(undefined);
  /** Issue #70: the recording in progress was started by holding Space, which is still down. */
  const spaceHeld = useRef(false);
  /** The draft came from the microphone: speak the reply even with spoken replies off. */
  const voiceDraft = useRef(false);
  /** Whether the turn being streamed is spoken. */
  const speakTurn = useRef(false);
  /**
   * Issue #56: spoken replies outside the desktop companion. Each finished sentence is
   * synthesized by the daemon (Kokoro) and played in order while the next one streams.
   */
  const speechQueue = useRef<SpeechQueue>(undefined);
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
  /**
   * Issue #60: the chat history drawer. Always starts closed, so Quick Chat opens as a clean
   * spotlight; chats are fetched only once it is opened.
   */
  const [historyOpen, setHistoryOpen] = useState(false);
  /** Mirrors `historyOpen` for the window's key handler. */
  const historyOpenRef = useRef(false);
  historyOpenRef.current = historyOpen;
  const [history, setHistory] = useState<Thread[]>();
  const [historyError, setHistoryError] = useState<string>();
  /** Bumped by every load and every close: late answers of older loads are dropped. */
  const historyGen = useRef(0);

  function setPttState(next: PttState) {
    pttRef.current = next;
    setPtt(next);
  }

  /** Abandons the recording in progress (Escape, hide): its audio is wiped in the companion. */
  function cancelPtt() {
    pttGen.current += 1;
    spaceHeld.current = false;
    setPttState("idle");
    setLevel(0);
    setPartial("");
  }

  useEffect(() => {
    shown.current = new AbortController();
    return () => shown.current.abort();
  }, []);

  // Unmounting stops speech: the request in flight is aborted and every clip's URL revoked.
  useEffect(() => () => speechQueue.current?.cancel(), []);

  /** Stops speaking at once and drops everything queued, in the companion and in this page. */
  function stopSpeech() {
    void desktop.stopSpeaking();
    speechQueue.current?.cancel();
  }

  /** Speaks one sentence: through the companion's player, or the daemon's TTS and `<audio>`. */
  function speakSentence(sentence: string) {
    if (desktop.isDesktop) {
      void desktop.speak(sentence);
      return;
    }
    speechQueue.current ??= createSpeechQueue({
      speak: (text, signal) => api.speakReply(text, signal),
      createUrl: (blob) => URL.createObjectURL(blob),
      revokeUrl: (url) => URL.revokeObjectURL(url),
      createAudio: (url) => new Audio(url),
      onError: (cause) => setError(speakErrorText(cause)),
    });
    speechQueue.current.push(sentence);
  }

  // Autofocus the composer whenever the pre-warmed spotlight window is shown.
  useEffect(() => {
    inputRef.current?.focus();
    const onFocus = () => {
      rotateIfIdle();
      inputRef.current?.focus();
    };
    const onVisibility = () => {
      if (document.hidden && pttRef.current !== "idle") cancelPtt();
      // A hidden spotlight comes back clean: the drawer never reopens on its own.
      if (document.hidden) closeHistory();
      if (!document.hidden) rotateIfIdle();
    };
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        // An open history drawer closes first; the next Escape hides the window.
        if (quickChatEscape(historyOpenRef.current) === "close-history") {
          closeHistory();
          inputRef.current?.focus();
          return;
        }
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

  // Issue #70: hold Space to talk. The window's listeners call this render's handlers.
  const spaceKeys = useRef({
    down: (_event: globalThis.KeyboardEvent) => {},
    up: (_event: globalThis.KeyboardEvent) => {},
    blur: () => {},
  });
  spaceKeys.current = {
    down(event) {
      // Another handler already gave this Space a meaning.
      if (event.defaultPrevented && !spaceHeld.current) return;
      const action = spaceDownAction(event, {
        focus: spacePttFocus(event.target as Element | null, inputRef.current),
        composerEmpty: draft === "",
        blocked:
          pttBlocked ||
          document.querySelector('dialog[open], [role="dialog"], [role="alertdialog"]') !== null,
        micAvailable: desktop.isDesktop,
        ptt: pttRef.current,
        heldBySpace: spaceHeld.current,
      });
      if (action === "ignore") return;
      // No space is typed into the composer, for the press or its repeats.
      event.preventDefault();
      if (action === "start") {
        spaceHeld.current = true;
        void startPtt();
      }
    },
    up(event) {
      const action = spaceUpAction(event, spaceHeld.current);
      if (action === "ignore") return;
      event.preventDefault();
      spaceHeld.current = false;
      void stopPtt(action === "review");
    },
    // The keyup may never come once the window lost focus: the words go to the composer.
    blur() {
      if (!spaceHeld.current) return;
      spaceHeld.current = false;
      void stopPtt(true);
    },
  };
  useEffect(() => {
    const down = (event: globalThis.KeyboardEvent) => spaceKeys.current.down(event);
    const up = (event: globalThis.KeyboardEvent) => spaceKeys.current.up(event);
    const blur = () => spaceKeys.current.blur();
    addEventListener("keydown", down);
    addEventListener("keyup", up);
    addEventListener("blur", blur);
    return () => {
      removeEventListener("keydown", down);
      removeEventListener("keyup", up);
      removeEventListener("blur", blur);
    };
  }, []);

  useEffect(() => {
    if (voiceSend === undefined) return;
    setVoiceSend(undefined);
    // A turn began meanwhile, or files block cloud/are still encoding: nothing is lost, wait in composer.
    if (turn || filesBlocked || encoding.current) setDraft((current) => mergeDraft(current, voiceSend));
    else void submit(voiceSend);
    // Runs only for a new transcript; `submit` is this render's.
  }, [voiceSend]);

  /** Attaches images and text files; `.wav` memos are transcribed in RAM into the draft instead. */
  function addFiles(list: readonly File[]) {
    if (list.length === 0) return;
    const { attach, wav, rejected } = sortFiles(list);
    const refused = [...rejected, ...tray.add(attach).rejected];
    setFileNote(refused.length > 0 ? refused.join(" ") : undefined);
    for (const file of wav) void transcribeWav(file);
  }

  /** A dropped, pasted or picked `.wav`: its words join the draft. Nothing is stored. */
  async function transcribeWav(file: File) {
    setMemoNote(`Transcribing ${file.name}…`);
    let wav: Uint8Array<ArrayBuffer> | undefined;
    try {
      wav = new Uint8Array(await file.arrayBuffer());
      const result = await api.transcribeEphemeral(wav);
      if (result.text.trim()) {
        setDraft((current) => appendTranscript(current, result.text));
        setMemoNote(undefined);
        inputRef.current?.focus();
      } else {
        setMemoNote(`No speech was heard in ${file.name}.`);
      }
    } catch (cause) {
      // Not a microphone: only the daemon's answers have a specific line.
      setMemoNote(
        cause instanceof ApiError ? micRecorderErrorText(cause) : `${file.name} could not be transcribed.`,
      );
    } finally {
      wav?.fill(0);
    }
  }

  /** Only a paste of files (a screenshot, a copied image or file) attaches; text pastes as usual. */
  function onComposerPaste(event: ClipboardEvent<HTMLTextAreaElement>) {
    const pasted = pastedFiles(event.clipboardData);
    if (pasted.length === 0) return;
    event.preventDefault();
    addFiles(pasted);
  }

  /**
   * Drops what belongs to the conversation on screen. The files waiting in the composer go too
   * (their thumbnails revoked) unless `keepFiles`: Stop, and a send that rotates an idle thread.
   */
  function leave({ keepFiles = false }: { keepFiles?: boolean } = {}): AbortSignal {
    stopSpeech();
    shown.current.abort();
    shown.current = new AbortController();
    stream.reset();
    setTurn(undefined);
    setError(undefined);
    setApprovals([]);
    setFailover(undefined);
    if (!keepFiles) {
      tray.clear();
      setFileNote(undefined);
      setMemoNote(undefined);
    }
    return shown.current.signal;
  }

  function startClean({ keepFiles = false }: { keepFiles?: boolean } = {}) {
    leave({ keepFiles });
    setThread(undefined);
    setMessages([]);
    lastActivityAt.current = undefined;
    inputRef.current?.focus();
  }

  /**
   * Issue #50: after 30 minutes idle, opening Quick Chat or sending starts a fresh thread, as `+ New`
   * does (the draft stays; attached files go, unless `keepFiles`: they are being sent). Never while
   * a turn streams or waits for consent. Reads refs only, so the window's focus handler can call
   * it. Whether it did.
   */
  function rotateIfIdle({ keepFiles = false }: { keepFiles?: boolean } = {}): boolean {
    if (!threadRef.current || busyRef.current) return false;
    if (!shouldRotateIdleThread(lastActivityAt.current, Date.now())) return false;
    threadRef.current = undefined;
    startClean({ keepFiles });
    return true;
  }

  /** Closes the history drawer. Reads refs and setters only, so the window's handlers can call it. */
  function closeHistory() {
    historyGen.current += 1;
    historyOpenRef.current = false;
    setHistoryOpen(false);
  }

  function toggleHistory() {
    if (historyOpenRef.current) {
      closeHistory();
      return;
    }
    historyOpenRef.current = true;
    setHistoryOpen(true);
  }

  /** The drawer covers the conversation below {@link HISTORY_DOCKED_MIN_PX}: then it gets out of the way. */
  function dismissHistoryIfOverlay() {
    if (!historyDocked()) closeHistory();
  }

  async function loadHistory() {
    const gen = ++historyGen.current;
    setHistoryError(undefined);
    try {
      const list = await api.threads();
      if (gen === historyGen.current) setHistory(list);
    } catch (cause) {
      if (gen === historyGen.current) setHistoryError(errorMessage(cause));
    }
  }

  // Fetched when the drawer opens, and again while it is open as chats are opened or answered.
  useEffect(() => {
    if (historyOpen) void loadHistory();
  }, [historyOpen, thread?.id, messages.length]);

  /** Opens a chat from the drawer: what was playing or streaming stops, its messages load. */
  function openHistoryThread(item: Thread) {
    void openFromHistory(item, {
      currentId: thread?.id,
      leave: () => leave(),
      show: (next) => {
        setThread(next);
        setMessages([]);
      },
      refresh,
      touch: () => {
        lastActivityAt.current = Date.now();
      },
      dismiss: dismissHistoryIfOverlay,
      focus: () => inputRef.current?.focus(),
    });
  }

  /** The stored history, now on screen; `null` if it could not be loaded. */
  async function refresh(id: string, signal: AbortSignal): Promise<Message[] | null> {
    try {
      const loaded = await api.messages(id);
      if (signal.aborted) return null;
      setThread(loaded.thread);
      setMessages(loaded.messages);
      return loaded.messages;
    } catch (cause) {
      if (!signal.aborted) setError(errorMessage(cause));
      return null;
    }
  }

  /** Puts a message that was not stored back into the composer, with its files. */
  function takeBack(request: ChatRequest, sent?: readonly PendingAttachment[]) {
    setTurn(undefined);
    setDraft(request.message);
    if (sent?.length) tray.add(sent);
  }

  async function submit(spoken?: string) {
    const text = (spoken ?? draft).trim();
    const sent = tray.getSnapshot();
    // Files alone may start a turn: the daemon then asks about them with ATTACHMENT_ONLY_PROMPT.
    if ((!text && sent.length === 0) || turn || filesBlocked || encoding.current) return;
    // A stale thread is set aside before anything is sent (and before the signal is taken).
    const active = rotateIfIdle({ keepFiles: true }) ? undefined : thread;
    lastActivityAt.current = Date.now();
    const signal = shown.current.signal;
    let attachments;
    if (sent.length > 0) {
      encoding.current = true;
      try {
        attachments = await encodeAttachments(sent);
      } catch {
        setFileNote("A file could not be read. Remove it and attach it again.");
        return;
      } finally {
        encoding.current = false;
      }
      if (signal.aborted) return;
      // Their thumbnails' object URLs are revoked now; files added meanwhile stay for the next one.
      for (const file of sent) tray.remove(file.id);
      setFileNote(undefined);
    }
    const files = sent.length > 0 ? sent : undefined;
    const request: ChatRequest = {
      thread_id: active?.id ?? "",
      message: text,
      target: composerRoute(target).target,
      use_memory: true,
      local_model: localModel || undefined,
      // Quick lookups: the daemon answers fast unless the words ask for more.
      effort: "auto",
      surface: "quick",
      attachments,
    };
    setDraft("");
    speakTurn.current = speakReplies || voiceDraft.current;
    voiceDraft.current = false;
    profile.setUpdate(undefined);
    setError(undefined);
    stream.reset();
    setTurn({ request, files });
    if (!active) {
      const title = text || sent.map((file) => file.name).join(", ");
      try {
        const created = await api.createThread(title.replace(/\s+/g, " ").slice(0, 60));
        if (signal.aborted) return;
        request.thread_id = created.id;
        setThread(created);
      } catch (cause) {
        if (signal.aborted) return;
        setError(errorMessage(cause));
        takeBack(request, files);
        return;
      }
    }
    await run(request, files);
  }

  async function run(request: ChatRequest, files?: readonly PendingAttachment[]) {
    const signal = shown.current.signal;
    let failure: string | undefined;
    let lost = false;
    // Sentence-pipelined speech (Issue #56): each finished sentence is synthesized while the
    // next streams. A new turn always stops what the last one was still saying.
    const sentences = speakTurn.current ? new SentenceStream() : undefined;
    /** Issue #56: a reflex reply (no model) is one complete delta, spoken at once. */
    let reflexReply = false;
    const say = (list: Iterable<string>) => {
      for (const sentence of list) {
        if (!signal.aborted && speakTurn.current) speakSentence(sentence);
      }
    };
    stopSpeech();
    setError(undefined);
    setFileNote(undefined);
    setApprovals([]);
    setFailover(undefined);
    stream.reset();
    setTurn({ request, files });
    try {
      for await (const event of streamChat(request, signal)) {
        if (signal.aborted) return;
        switch (event.type) {
          case "profile_updated":
            profile.setUpdate(event.data);
            break;
          case "start":
            reflexReply = event.data.reflex === true;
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
            if (sentences) say(sentences.push(event.data.text));
            // Not after the refreshed card settles: the confirmation is the whole reply.
            if (sentences && reflexReply) say(sentences.flush());
            break;
          case "status":
            // Shown until the next chunk: a cold model loading, or a tool running (Issue #70).
            stream.setStatus(event.data);
            break;
          case "reasoning":
            stream.appendReasoning(event.data.text);
            break;
          case "consent_required":
            stream.reset();
            setTurn({ request, question: event.data, files });
            return;
          case "approval_required":
            setApprovals((current) => [...current, event.data]);
            break;
          case "error":
            failure = event.data.message;
            break;
          case "done": {
            stream.setStatus(null);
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
      lost = isConnectionLoss(cause);
      failure = cause instanceof ApiError ? cause.message : "The connection to the daemon was lost.";
    } finally {
      // The encoded files are not needed once sent; the daemon keeps only a badge per file.
      request.attachments = undefined;
    }
    if (sentences) say(sentences.flush());
    // What arrived stays visible while the stored conversation loads.
    stream.flush();
    const stored = await refresh(request.thread_id, signal);
    if (signal.aborted) return;
    lastActivityAt.current = Date.now();
    setTurn(undefined);
    void profile.refresh();
    if (failure) {
      setError(failure);
      // Some refusals come before anything is stored. Then the message goes back for another try,
      // but only once the stored history confirms it (Issue #67): after a lost stream, a failed
      // reload proves nothing, and the hub finishes and stores the answer.
      const sentText = request.message || (files ? ATTACHMENT_ONLY_PROMPT : "");
      if (reconcile(stored, sentText, lost, true) === "take_back") takeBack(request, files);
    }
  }

  async function stop(id: string) {
    // Issue #67: closing the stream no longer stops the hub's answer; this does.
    const cancelled = api.cancelThread(id).catch(() => undefined);
    const signal = leave({ keepFiles: true });
    await cancelled;
    await new Promise((resolve) => setTimeout(resolve, 300));
    await refresh(id, signal);
  }

  function answerConsent({ request, question, files }: Turn, allow: boolean) {
    void run(
      allow
        ? { ...request, consent_token: question?.consent_token }
        : { ...request, consent_token: undefined, target: "force_local" },
      files,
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
    if (!next) {
      speakTurn.current = false;
      stopSpeech();
    }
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
  // Attached files keep the message on this machine: the header says so before it is sent.
  const filesLocal = files.length > 0 && !turn;
  const filesBlocked = files.length > 0 && target === "force_cloud";
  const notice = filesBlocked ? FILES_STAY_LOCAL : (fileNote ?? memoNote);
  /** Space never starts a recording while something waits for an answer (Issue #70). */
  const pttBlocked = Boolean(turn?.question) || approvals.length > 0 || historyOpen;
  const spaceHint = showSpaceHint({
    composerEmpty: draft === "",
    blocked: pttBlocked,
    micAvailable: desktop.isDesktop,
    ptt,
  });
  const historyGroups = historyOpen ? recencyGroups(history ?? []) : [];
  const now = Date.now();

  return (
    <div
      className="@container relative flex h-dvh min-w-0 flex-col overflow-hidden overflow-x-hidden bg-bg text-text"
      {...drop.handlers}
    >
      {drop.dropping && <DropOverlay />}
      <header
        data-tauri-drag-region
        className="flex min-h-11 min-w-0 shrink-0 flex-nowrap items-center justify-between gap-1.5 border-b border-line bg-panel px-2 py-1.5 select-none @[520px]:gap-2 @[520px]:px-3"
      >
        <div data-tauri-drag-region className="flex min-w-0 items-center gap-1.5 @[520px]:gap-2">
          <Button
            look="ghost"
            className={`min-h-8 shrink-0 px-1.5! ${historyOpen ? "text-text" : "text-muted"}`}
            aria-label="Chat history"
            aria-expanded={historyOpen}
            aria-controls="quick-chat-history"
            title={historyOpen ? "Hide chat history" : "Show chat history"}
            onClick={toggleHistory}
          >
            {historyOpen ? (
              <PanelLeftClose aria-hidden className="size-3.5" />
            ) : (
              <PanelLeftOpen aria-hidden className="size-3.5" />
            )}
          </Button>
          <img src="/icon.svg" alt="" className="size-5 shrink-0" />
          {/* Never truncated: a squeezed header used to show the brand as "C.". */}
          <span className="shrink-0 text-sm font-semibold whitespace-nowrap">{brand.display_name}</span>
          {/* With files attached nothing is decided yet, and the turn can only stay here. */}
          <PrivacyPill
            locked={route.pillLocked}
            start={turn?.start}
            lastModel={filesLocal ? undefined : lastModel}
            cloudModel={cloudModel}
            cloudModels={cloudModels}
            target={filesLocal ? "force_local" : target}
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
            onClick={() => startClean()}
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

      <div className="relative flex min-h-0 flex-1">
        {historyOpen && (
          <>
            {/* Below the docking width the drawer covers the conversation: a click beside it closes it. */}
            <button
              type="button"
              tabIndex={-1}
              aria-label="Close chat history"
              className="absolute inset-0 z-20 bg-black/30 @[640px]:hidden"
              onClick={closeHistory}
            />
            <aside
              id="quick-chat-history"
              aria-label="Chat history"
              className="absolute inset-y-0 left-0 z-30 flex w-60 max-w-[85%] flex-col border-r border-line bg-panel shadow-xl @[640px]:static @[640px]:z-auto @[640px]:max-w-none @[640px]:shrink-0 @[640px]:shadow-none"
            >
              <div className="shrink-0 p-2">
                <Button
                  look="ghost"
                  className="min-h-8 w-full justify-start px-2! text-xs"
                  onClick={() => {
                    startClean();
                    dismissHistoryIfOverlay();
                  }}
                >
                  <Plus aria-hidden className="size-3.5" />
                  New chat
                </Button>
              </div>
              <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto px-2 pb-2">
                {historyError ? (
                  <div className="px-1">
                    <ErrorNote>{historyError}</ErrorNote>
                    <Button
                      look="ghost"
                      className="mt-1 min-h-8 px-2! text-xs"
                      onClick={() => void loadHistory()}
                    >
                      Try again
                    </Button>
                  </div>
                ) : history === undefined ? (
                  <p role="status" className="px-2 text-xs text-muted">
                    Loading chats…
                  </p>
                ) : history.length === 0 ? (
                  <p className="px-2 text-xs text-muted">No chats yet.</p>
                ) : (
                  historyGroups.map((group) => (
                    <section key={group.label} aria-label={group.label}>
                      <h2 className="px-2 pb-1 text-[11px] font-medium tracking-wide text-muted/80 uppercase">
                        {group.label}
                      </h2>
                      <ul aria-label={`Chats, ${group.label}`} className="flex flex-col gap-px">
                        {group.items.map((item) => (
                          <li key={item.id}>
                            <button
                              type="button"
                              aria-current={item.id === thread?.id ? "true" : undefined}
                              title={item.title}
                              onClick={() => openHistoryThread(item)}
                              className="flex min-h-8 w-full items-center gap-2 rounded-lg px-2 text-left text-xs text-muted transition-colors hover:bg-raised/60 hover:text-text aria-[current]:bg-raised aria-[current]:text-text"
                            >
                              <span className="min-w-0 grow truncate">{item.title}</span>
                              {item.locked_local && (
                                <Lock
                                  role="img"
                                  aria-label="Locked to this machine"
                                  className="size-3 shrink-0 text-local"
                                />
                              )}
                              <span className="shrink-0 text-[10px] text-muted/80 tabular-nums">
                                {relativeAge(item.updated_at, now)}
                              </span>
                            </button>
                          </li>
                        ))}
                      </ul>
                    </section>
                  ))
                )}
              </div>
            </aside>
          </>
        )}
        <div className="flex min-w-0 flex-1 flex-col">
          <Transcript active follow={followKey(thread?.id, messages, turn)}>
            {messages.length === 0 && !turn && !error && (
              <div className="m-auto max-w-sm text-center text-muted">
                <p className="text-sm font-medium text-text">Quick Chat</p>
                <p className="mt-1 text-xs">
                  {desktop.isDesktop
                    ? "Type a question, or hold Space or the mic to speak. Press Esc to hide."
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
                <Bubble mine>
                  {turn.request.message}
                  {turn.files && (
                    <SentFiles
                      files={turn.files.map((file) => ({ name: file.name, size: formatSize(file.size) }))}
                    />
                  )}
                </Bubble>
                {turn.question ? (
                  <ConsentCard
                    question={turn.question}
                    onAnswer={(allow) => answerConsent(turn, allow)}
                    onCancel={() => takeBack(turn.request, turn.files)}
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
            {notice && (
              <p role="status" className="mb-1 px-2 text-xs text-ask">
                {notice}
              </p>
            )}
            <div className="rounded-2xl border border-line bg-panel p-1.5 shadow-lg transition-colors focus-within:border-text/30">
              <AttachmentChips files={files} onRemove={(id) => tray.remove(id)} className="px-1 pb-1" />
              {ptt !== "idle" && partial && (
                <p aria-live="polite" className="line-clamp-2 px-2 pt-1 text-sm text-muted">
                  {partial}
                </p>
              )}
              <textarea
                ref={inputRef}
                aria-label="Quick message"
                placeholder={
                  ptt === "recording"
                    ? "Listening…"
                    : ptt === "transcribing"
                      ? "Transcribing…"
                      : spaceHint
                        ? "Ask anything, or hold Space to talk…"
                        : "Ask anything…"
                }
                rows={2}
                className="field-sizing-content max-h-28 w-full resize-none bg-transparent px-2 py-1 text-sm leading-[1.6] outline-none placeholder:text-muted"
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                onKeyDown={onComposerKeyDown}
                onPaste={onComposerPaste}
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
                <AttachButton onFiles={addFiles} />
                {desktop.isDesktop ? (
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
                    aria-keyshortcuts="Space"
                    title="Hold to speak, or hold Space while the message box is empty"
                    disabled={ptt === "transcribing"}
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
                ) : (
                  <LiveMicButton
                    active={!pttBlocked}
                    autoStop
                    onTranscript={(text) => {
                      const spoken = text.trim();
                      if (!spoken) return;
                      voiceDraft.current = true;
                      if (autoSend && draft.trim() === "" && !busyRef.current) {
                        setVoiceSend(spoken);
                      } else {
                        setDraft((current) => appendTranscript(current, spoken));
                        inputRef.current?.focus();
                      }
                    }}
                    onError={(message) => setError(message)}
                  />
                )}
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
                <Button
                  look="ghost"
                  className="min-h-8 px-2 text-muted"
                  aria-pressed={speakReplies}
                  aria-label={speakReplies ? "Spoken replies on" : "Spoken replies off"}
                  title={
                    speakReplies
                      ? "Replies are read aloud. Click to mute."
                      : desktop.isDesktop
                        ? "Read replies aloud (replies to spoken questions are always read)"
                        : "Read replies aloud"
                  }
                  onClick={toggleSpeak}
                >
                  {speakReplies ? (
                    <Volume2 aria-hidden className="size-3.5" />
                  ) : (
                    <VolumeX aria-hidden className="size-3.5" />
                  )}
                </Button>
                <SendButton
                  small
                  onStop={turn && thread && !turn.question ? () => void stop(thread.id) : undefined}
                  disabled={Boolean(turn) || (!draft.trim() && files.length === 0) || filesBlocked}
                />
              </div>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
