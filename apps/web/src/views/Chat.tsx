import {
  Activity,
  Archive,
  ArchiveRestore,
  ArrowDown,
  ArrowLeft,
  ArrowUp,
  Brain,
  Calendar,
  Check,
  CheckSquare,
  ChevronDown,
  Command as CommandIcon,
  Copy,
  Cloud,
  Download,
  Ellipsis,
  FileAudio,
  FileText,
  HardDrive,
  HeartPulse,
  ImageIcon,
  Lightbulb,
  ListChecks,
  Lock,
  type LucideIcon,
  Mail,
  MessageCircle,
  Mic,
  Music,
  PanelLeftClose,
  PanelLeftOpen,
  Paperclip,
  Pencil,
  Plus,
  RotateCcw,
  Search,
  Share2,
  Square,
  Trash2,
  Volume2,
  Wallet,
  X,
} from "lucide-react";
import {
  type DragEvent,
  Fragment,
  type KeyboardEvent,
  memo,
  type MouseEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
  type RefObject,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { flushSync } from "react-dom";
import {
  api,
  ApiError,
  type ChatRequest,
  type Failover,
  type ConsentQuestion,
  type HydratedCard,
  type Domain,
  DOMAINS,
  type DomainPolicy,
  type EffortSupport,
  type LocalBackend,
  type LocalModels,
  type Message,
  type PrivacyPolicy,
  type PullStatus,
  type ReasoningEffort,
  type RecalledItem,
  type RouteTarget,
  type SearchHit,
  streamChat,
  type Thread,
  type ThreadArchiveFilter,
  type TurnStart,
  type VoiceMemoResult,
} from "../api";
import { useBrand } from "../brand";
import { previewTopic } from "../classify";
import { DomainCards } from "../components/cards";
import { DOMAIN_INK, INK_WELL, kindInk } from "../components/domainInk";
import { BottomSheet } from "../components/BottomSheet";
import {
  clearFocusMessage,
  createDebouncedSearch,
  FOCUS_MESSAGE_EVENT,
  requestFocusMessage,
  takeFocusMessage,
} from "../components/chatSearch";
import {
  ARCHIVE_CHAT_EVENT,
  NEW_CHAT_EVENT,
  OPEN_PALETTE_EVENT,
  OPEN_THREAD_EVENT,
  recencyGroups,
  takePendingOpenThread,
} from "../components/commandPaletteModel";
import { Highlight } from "../components/PaletteChatSearch";
import { cardsFromEvent } from "../components/cardModel";
import { FailoverBanner } from "../components/failover";
import { InlineApprovals } from "../components/InlineApproval";
import type { ApprovalPrompt } from "../components/inlineApprovalModel";
import { Markdown } from "../components/Markdown";
import { ProfileUpdatePill, ProposalStrip, useProfileInline } from "../components/profile";
import {
  Badge,
  Button,
  DomainBadge,
  ErrorNote,
  Input,
  Select,
  type Tone,
  toneText,
} from "../components/ui";
import { message as errorMessage, openSettings, useResource, useSecondsLeft } from "../hooks";
import { domainLabel } from "../labels";
import { formatMessageForCopy, formatThreadAsMarkdown, markdownFileName } from "../lib/exportModel";
import { canNativeShare, downloadText, shareText } from "../lib/share";
import { useRemote } from "../relay/remote";
import { cameFromChatList, type ChatRoute } from "../settingsRoute";
import { createStreamStore, statusLabel, type StreamStore } from "../streamStore";
import {
  CHAT_FILTERS,
  type ChatFilter,
  filterThreads,
  mergeThreadPages,
  relativeTime,
  threadTopics,
  visibleHits,
  withoutThread,
} from "./chatListModel";
import {
  acceptsPointer,
  browserHapticEnv,
  crossedDeep,
  hapticTick,
  moveSwipe,
  pxOf,
  releaseSwipe,
  restingOffset,
  SNAP_PX,
  type SwipeState,
  startSwipe,
} from "./chatSwipeModel";
import { composerRoute } from "./turnRouting";
import { createUndoSlot } from "./archiveUndo";
import { INTERACTIVE_SELECTOR, tapTogglesActions, touchActionsShown } from "./messageActionsModel";
import { type ConnectableDomain, connectedDomains, pickStarters, type StarterKind } from "./starters";
import {
  isConnectionLoss,
  RECONCILE_EVERY_MS,
  RECONCILE_FOR_MS,
  type Reconcile,
  reconcile,
} from "./reconnect";
import {
  activityFromMessage,
  activityFromTurn,
  activityRows,
  activitySummary,
  canForget,
  canAskCloud,
  canRetryOnCloud,
  canStartTurn,
  editableText,
  hasActivity,
  isRetryablePrompt,
  lastUserMessage,
  originNote,
  promptBefore,
  recallsLastMessage,
  retryTarget,
  splitActionBreadcrumbs,
  stayedLocal,
  type TurnActivity,
  type TurnOrigin,
} from "./turnActivity";
import {
  ATTACHMENT_ONLY_PROMPT,
  attachmentDomains,
  createAttachmentTray,
  createDragCounter,
  DROP_HINT,
  dragHasFiles,
  encodeAttachments,
  filesOf,
  formatSize,
  pastedFiles,
  type PendingAttachment,
  sortFiles,
  splitAttachmentBadges,
} from "../attachments";
import {
  appendTranscript,
  browserMicDeps,
  createReplyPlayer,
  formatElapsed,
  type MicRecording,
  micRecorderErrorText,
  startMicRecording,
} from "../micRecorder";

/**
 * A message that has been sent and is not part of the stored conversation yet. Only its rare
 * lifecycle events live here; the streaming answer and reasoning go to a `StreamStore`, so that
 * tokens re-render the live reply alone (see `StreamingReply`).
 */
export interface Turn {
  request: ChatRequest;
  start?: TurnStart;
  question?: ConsentQuestion;
  /** Structured domain cards (`event: cards`), shown above the answer. */
  cards?: HydratedCard[];
  /** Set when a message action (Retry) started the turn, for a subtle note on its live bubble. */
  origin?: TurnOrigin;
  /** Files sent with the message (Issue #45), put back in the composer if it is not stored. */
  files?: readonly PendingAttachment[];
  /** Issue #67: the stream was lost; the bubble stays until the stored history settles it. */
  reconnecting?: boolean;
}

/** Issue #67: a turn whose stream ended badly, until the stored history settles it. */
interface Unsettled {
  request: ChatRequest;
  origin?: TurnOrigin;
  files?: readonly PendingAttachment[];
  /** The text the stored user message has if it was kept. */
  sent: string;
  failure?: string;
  failureCode?: string;
  /** Cut off, rather than ended by the hub. */
  lost: boolean;
  since: number;
  signal: AbortSignal;
}

const LOST_TEXT = "The connection to the daemon was lost.";

/** The browser's own idea of whether it is online. */
function subscribeOnline(onChange: () => void) {
  window.addEventListener("online", onChange);
  window.addEventListener("offline", onChange);
  return () => {
    window.removeEventListener("online", onChange);
    window.removeEventListener("offline", onChange);
  };
}

/** What a message's action row asks the view to do (Issue #46). */
export type MessageAction =
  | { kind: "edit"; message: Message }
  | { kind: "retry"; message: Message; origin: TurnOrigin };

const NO_MODELS: readonly string[] = [];

/**
 * Read aloud (Issue #44): one spoken reply at a time for the whole view, fetched over the active
 * transport (loopback or the E2EE relay) and played from an object URL that is always revoked.
 */
const replyPlayer = createReplyPlayer({
  speak: (text, signal) => api.speakReply(text, signal),
  createUrl: (blob) => URL.createObjectURL(blob),
  revokeUrl: (url) => URL.revokeObjectURL(url),
  createAudio: (url) => new Audio(url),
});

/** The last voice memo sent from this view. */
type MemoState =
  | { kind: "uploading"; name: string }
  | { kind: "done"; name: string; result: VoiceMemoResult }
  | { kind: "failed"; name: string; message: string };

/** Issue #68: the first page of active chats; older pages load on demand (`Load more`). */
const loadActiveThreads = () => api.threadPage();
const loadArchivedThreads = () => api.threads({ archived: true });

/**
 * Issue #68: chat search as the user types (debounced, latest query only). An empty or one-letter
 * query has no hits.
 */
function useChatSearch(query: string, archived?: ThreadArchiveFilter) {
  const [found, setFound] = useState<{ query: string; hits: SearchHit[] }>({ query: "", hits: [] });
  const searcher = useMemo(
    () =>
      createDebouncedSearch(
        (text) => api.searchThreads(text, archived === undefined ? undefined : { archived }),
        (text, hits: SearchHit[]) => setFound({ query: text, hits }),
      ),
    [archived],
  );
  useEffect(() => {
    searcher.update(query);
  }, [query, searcher]);
  useEffect(() => searcher.cancel, [searcher]);
  return found;
}

/**
 * Issue #68: how a message a search hit opened is marked for a moment (existing utilities). Issue
 * #93: in terracotta, since a found message is not waiting on a decision.
 */
const FLASH = ["bg-accent/12", "ring-1", "ring-accent/35", "rounded-lg", "motion-safe:animate-pulse"];

/**
 * Issue #68: scrolls a message into the middle of the transcript and marks it briefly. After two
 * frames, so the transcript's own snap to the bottom on load has happened first. The jump is
 * instant (no smooth scroll to sit through), and the mark pulses only where motion is welcome.
 * Returns a cleanup that cancels any pending frame/timer and strips the highlight classes.
 */
function flashMessage(id: string): () => void {
  let frame1 = 0;
  let frame2 = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let marked: HTMLElement | null = null;
  frame1 = requestAnimationFrame(() => {
    frame2 = requestAnimationFrame(() => {
      const element = document.getElementById(`msg-${id}`);
      if (!element) return;
      marked = element;
      element.scrollIntoView({ block: "center" });
      element.classList.add(...FLASH);
      timer = setTimeout(() => {
        element.classList.remove(...FLASH);
        marked = null;
      }, 2400);
    });
  });
  return () => {
    cancelAnimationFrame(frame1);
    cancelAnimationFrame(frame2);
    if (timer !== undefined) clearTimeout(timer);
    marked?.classList.remove(...FLASH);
  };
}

export function Chat({
  active,
  route: chatRoute,
  onRoute,
  openApprovals,
}: {
  active: boolean;
  /**
   * Issue #64: `undefined` for the chat list, `"new"` or a thread id for a conversation. Below `md`
   * they are two screens (Level 1 and Level 2); from `md` up one split view shows both, by CSS
   * alone, so resizing never remounts anything or loses a draft.
   */
  route: ChatRoute;
  onRoute: (chat: ChatRoute, replace?: boolean) => void;
  openApprovals: () => void;
}) {
  const threads = useResource(loadActiveThreads);
  /**
   * Issue #68: active chats past the first page (`Load more`), and where the next page starts.
   * `undefined` until a second page is asked for.
   */
  const [older, setOlder] = useState<{ threads: Thread[]; cursor: string | null }>();
  const [loadingMore, setLoadingMore] = useState(false);
  const activeThreads = mergeThreadPages(threads.data?.threads ?? [], older?.threads ?? []);
  // The latest first page, for reloads started by handlers that finish after an await.
  const firstPage = useRef<readonly Thread[]>([]);
  firstPage.current = threads.data?.threads ?? [];
  const moreCursor = older ? older.cursor : (threads.data?.next_cursor ?? null);
  /** Archived chats, for the `Archived (N)` drawer at the bottom of the rail. */
  const archived = useResource(loadArchivedThreads);
  const [archivedOpen, setArchivedOpen] = useState(false);
  /** Issue #68: the desktop rail's search box. */
  const [railQuery, setRailQuery] = useState("");
  const railSearch = useChatSearch(railQuery);
  /** The chat whose title is being edited in place. */
  const [renaming, setRenaming] = useState<string>();
  /** The chat waiting for the permanent-delete confirmation. */
  const [deleting, setDeleting] = useState<Thread>();
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [railError, setRailError] = useState<string>();
  /** Issue #70: the chat just archived, while `[Undo]` is offered. */
  const [archivedUndo, setArchivedUndo] = useState<Thread>();
  const [undoSlot] = useState(() => createUndoSlot<Thread>(setArchivedUndo));
  useEffect(() => () => undoSlot.clear(), [undoSlot]);
  /** The chat whose `⋯` actions sheet (Rename, Archive, Delete) is open, on phones. */
  const [actionsFor, setActionsFor] = useState<Thread>();
  // Always the latest, for handlers that finish after an await.
  const routeRef = useRef(chatRoute);
  routeRef.current = chatRoute;
  const onRouteRef = useRef(onRoute);
  onRouteRef.current = onRoute;
  /** The thread on screen or loading (`undefined`: a new chat), so the address never reloads it. */
  const shownId = useRef<string | undefined>(undefined);
  /** Starts tap-to-speak in the phone's composer, inside the tap that asked for it. */
  const micStart = useRef<(() => void) | null>(null);
  // For the name of the cloud model, which tells cloud answers from local ones.
  const pulse = useResource(api.pulse);
  // Installed local models, so a turn can use another one than the daemon's default.
  const localModels = useResource(api.localModels);
  // For the topic chip's guess at where a message would go.
  const policy = useResource(api.policy);
  const [thread, setThread] = useState<Thread>();
  const [messages, setMessages] = useState<Message[]>([]);
  const [turn, setTurn] = useState<Turn>();
  const [error, setError] = useState<string>();
  /**
   * Issue #66: a turn the local model server could not take (it is not running). Kept with the
   * request so `[Retry]` can send it again once the server is back.
   */
  const [unreachable, setUnreachable] = useState<{ request: ChatRequest; canRetry: boolean }>();
  /** Issue #95: an image turn failed because the active local model is text-only. */
  const [visionRecovery, setVisionRecovery] = useState(false);
  // Settings changes connectors over loopback only; a paired device is told where to go instead.
  const isRemote = useRemote().mode === "remote";
  const brand = useBrand();
  const online = useSyncExternalStore(subscribeOnline, () => navigator.onLine);
  const unsettled = useRef<Unsettled>(undefined);
  const checking = useRef(false);
  /** The text of the answer streaming in. Tokens never touch this component's state. */
  const [stream] = useState(() => createStreamStore());
  // A reply read aloud stops when the view is hidden or goes away; its object URL is revoked.
  useEffect(() => {
    if (!active) replyPlayer.stop();
  }, [active]);
  useEffect(() => () => replyPlayer.stop(), []);
  // Tool calls of the latest turn that wait for a decision in Pulse.
  const [approvals, setApprovals] = useState<ApprovalPrompt[]>([]);
  /** The last backend switch, until dismissed or the next turn starts. */
  const [failover, setFailover] = useState<Failover>();
  const [memo, setMemo] = useState<MemoState>();

  const [draft, setDraft] = useState("");
  /** "Edit & resend": the draft from before an earlier message was loaded, for Cancel. */
  const [editing, setEditing] = useState<{ previousDraft: string }>();
  const composerInput = useRef<HTMLTextAreaElement>(null);
  /**
   * What turns run in this view did behind the scenes, by stored reply id. In memory for this view
   * only: the daemon stores no trace, so older replies show their route alone.
   */
  const [activities, setActivities] = useState<ReadonlyMap<string, TurnActivity>>(() => new Map());
  /** The user's choice for the next message only. `undefined`: the daemon decides. */
  const [override, setOverride] = useState<Domain>();
  const [target, setTarget] = useState<RouteTarget>("auto");
  const [useMemory, setUseMemory] = useState(true);
  /** "" stands for the daemon's default local model. */
  const [localModel, setLocalModel] = useState("");
  /** For the next message only: back to `auto` once it is sent. */
  const [effort, setEffort] = useState<ReasoningEffort>("auto");
  const [threadsHidden, setThreadsHidden] = useState(() => {
    try {
      return localStorage.getItem("cp.threads_collapsed") === "1";
    } catch {
      return false;
    }
  });
  const toggleThreads = () =>
    setThreadsHidden((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("cp.threads_collapsed", next ? "1" : "0");
      } catch {
        // Ignore storage errors in private mode.
      }
      return next;
    });
  const profile = useProfileInline();

  /** Files attached to the next message (Issue #45). */
  const { tray, files } = useAttachmentTray();
  /** Why a dropped, pasted or picked file was not added. */
  const [fileNote, setFileNote] = useState<string>();
  /** Set while the files of a message are read, so a second Enter does not send them twice. */
  const encoding = useRef(false);
  const drop = useFileDrop(addFiles);

  /** Attaches images and text files; `.wav` memos are transcribed in RAM into the draft instead. */
  function addFiles(list: readonly File[]) {
    if (list.length === 0) return;
    const { attach, wav, rejected } = sortFiles(list);
    const refused = [...rejected, ...tray.add(attach).rejected];
    setFileNote(refused.length > 0 ? refused.join(" ") : undefined);
    for (const file of wav) void transcribeWav(file);
  }

  async function transcribeWav(file: File) {
    setMemo({ kind: "uploading", name: file.name });
    try {
      const result = await api.transcribeEphemeral(new Blob([file], { type: "audio/wav" }));
      if (result.text.trim()) {
        setDraft((current) => appendTranscript(current, result.text));
        setMemo(undefined);
      } else {
        setMemo({ kind: "failed", name: file.name, message: `No speech was heard in ${file.name}.` });
      }
    } catch (cause) {
      setMemo({ kind: "failed", name: file.name, message: micRecorderErrorText(cause) });
    }
  }

  // Stands for what is on screen. Anything that belongs to an earlier one is dropped on arrival.
  const shown = useRef(new AbortController());
  useEffect(() => {
    shown.current = new AbortController();
    return () => shown.current.abort();
  }, []);

  /**
   * Drops what belongs to the chat on screen. The files waiting in the composer go too (their
   * thumbnails revoked) unless `keepFiles`: Stop stays in the same chat.
   */
  function leave({ keepFiles = false }: { keepFiles?: boolean } = {}): AbortSignal {
    shown.current.abort();
    shown.current = new AbortController();
    unsettled.current = undefined;
    stream.reset();
    setTurn(undefined);
    setError(undefined);
    setUnreachable(undefined);
    setVisionRecovery(false);
    setApprovals([]);
    setFailover(undefined);
    setEditing(undefined);
    if (!keepFiles) {
      tray.clear();
      setFileNote(undefined);
    }
    return shown.current.signal;
  }

  function startClean() {
    clearFocusMessage();
    leave();
    shownId.current = undefined;
    setThread(undefined);
    setMessages([]);
  }

  /**
   * Issue #64: `+ New chat` and `Speak`. The address and the screen change synchronously
   * (`flushSync`), so the composer can take focus, or the mic start, inside the user's own tap:
   * the phone's keyboard opens on the first tap and `getUserMedia` sees a user gesture.
   */
  function newChat(speak = false) {
    flushSync(() => {
      if (thread || turn) startClean();
      onRoute("new");
    });
    if (speak) micStart.current?.();
    else composerInput.current?.focus();
  }

  /** Opens a chat from a list. The one on screen (maybe still replying) is shown again, not reloaded. */
  function openFromList(item: Thread) {
    if (item.id !== shownId.current) void openThread(item);
    onRoute(item.id);
  }

  /**
   * The phone's `←`: back to the list without `leave()`, so an answer keeps streaming (its row says
   * `Replying…`) and tapping the chat again shows it where it is.
   */
  function backToList() {
    if (cameFromChatList(history.state)) history.back();
    else onRoute(undefined, true);
  }

  /** After the chat on screen was archived or deleted: a phone goes back to the list. */
  function leftChat(id: string) {
    if (routeRef.current === id) onRouteRef.current(undefined, true);
  }

  // "New clean chat" from the command palette. A ref, so the listener always calls the latest.
  const startCleanRef = useRef(startClean);
  startCleanRef.current = startClean;
  useEffect(() => {
    const onNew = () => startCleanRef.current();
    window.addEventListener(NEW_CHAT_EVENT, onNew);
    return () => window.removeEventListener(NEW_CHAT_EVENT, onNew);
  }, []);

  /**
   * Issue #68: reloads the first page. Chats it no longer holds (pushed down by newer ones) stay
   * with the older pages already loaded, so nothing the user scrolled to disappears.
   */
  function reloadThreads() {
    const first = firstPage.current;
    setOlder((prev) => prev && { ...prev, threads: mergeThreadPages(first, prev.threads) });
    void threads.reload();
  }

  function reloadRail() {
    reloadThreads();
    void archived.reload();
  }

  /** Issue #68: the next page of older chats. */
  async function loadMore() {
    if (!moreCursor || loadingMore) return;
    setLoadingMore(true);
    setRailError(undefined);
    try {
      const page = await api.threadPage({ before: moreCursor });
      setOlder((prev) => ({
        threads: mergeThreadPages(prev?.threads ?? [], page.threads),
        cursor: page.next_cursor,
      }));
    } catch (cause) {
      setRailError(errorMessage(cause));
    } finally {
      setLoadingMore(false);
    }
  }

  /** Takes a chat off the active list, from every page loaded. */
  function dropActive(id: string) {
    firstPage.current = withoutThread(firstPage.current, id);
    threads.mutate((page) => page && { ...page, threads: withoutThread(page.threads, id) });
    setOlder((prev) => prev && { ...prev, threads: withoutThread(prev.threads, id) });
  }

  /**
   * Issue #68: opens a search hit's chat, scrolled to its message (a title hit just opens it).
   */
  function openHit(hit: SearchHit) {
    if (hit.message_id) requestFocusMessage(hit.thread_id, hit.message_id);
    else clearFocusMessage();
    if (hit.thread_id !== shownId.current) openByIdRef.current(hit.thread_id);
    onRoute(hit.thread_id);
  }

  /** One click, no question: archiving is undone with the toast's `[Undo]`, or Unarchive. */
  async function archiveThread(item: Thread) {
    setRailError(undefined);
    dropActive(item.id);
    if (item.id === thread?.id) startClean();
    leftChat(item.id);
    try {
      await api.updateThread(item.id, { archived: true });
      undoSlot.offer(item);
    } catch (cause) {
      setRailError(errorMessage(cause));
    }
    reloadRail();
  }

  /** `[Undo]` on the toast (Issue #70): the chat is back in the list at once. */
  function undoArchive() {
    const item = undoSlot.take();
    if (!item) return;
    threads.mutate((page) =>
      page
        ? { ...page, threads: [item, ...withoutThread(page.threads, item.id)] }
        : { threads: [item], next_cursor: null, has_more: false },
    );
    void unarchiveThread(item);
  }

  /** A toast about `id` is stale once that chat is unarchived or deleted another way. */
  function dropUndoFor(id: string) {
    if (undoSlot.current()?.id === id) undoSlot.clear();
  }

  async function unarchiveThread(item: Thread) {
    dropUndoFor(item.id);
    setRailError(undefined);
    archived.mutate((list) => list?.filter((other) => other.id !== item.id) ?? []);
    try {
      const restored = await api.updateThread(item.id, { archived: false });
      if (restored.id === thread?.id) setThread(restored);
    } catch (cause) {
      setRailError(errorMessage(cause));
    }
    reloadRail();
  }

  async function renameThread(item: Thread, title: string) {
    setRenaming(undefined);
    const next = title.trim();
    if (!next || next === item.title) return;
    setRailError(undefined);
    try {
      const renamed = await api.updateThread(item.id, { title: next });
      if (renamed.id === thread?.id) setThread(renamed);
      setOlder(
        (prev) =>
          prev && {
            ...prev,
            threads: prev.threads.map((t) => (t.id === renamed.id ? renamed : t)),
          },
      );
    } catch (cause) {
      setRailError(errorMessage(cause));
    }
    reloadRail();
  }

  async function deleteThread(item: Thread) {
    dropUndoFor(item.id);
    setDeleteBusy(true);
    setRailError(undefined);
    try {
      await api.deleteThread(item.id);
      dropActive(item.id);
      if (item.id === thread?.id) {
        const ids = new Set(messages.map((m) => m.id));
        if (ids.size > 0) {
          setActivities((prev) => {
            const next = new Map(prev);
            for (const id of ids) next.delete(id);
            return next;
          });
        }
        startClean();
      }
      leftChat(item.id);
    } catch (cause) {
      setRailError(errorMessage(cause));
    } finally {
      setDeleting(undefined);
      setDeleteBusy(false);
    }
    reloadRail();
  }

  /** The chat on screen with its stored history loaded, or `undefined`. */
  function loadedChat(item: Thread): { thread: Thread; messages: Message[] } | undefined {
    return item.id === thread?.id && messages.length > 0 ? { thread, messages } : undefined;
  }

  /**
   * Issue #71: saves a chat as Markdown, entirely in the browser. The chat on screen is exported
   * as loaded; any other is fetched first.
   */
  async function exportThread(item: Thread) {
    const current = item.id === thread?.id;
    const report = current ? setError : setRailError;
    report(undefined);
    try {
      const chat = loadedChat(item) ?? (await api.messages(item.id));
      downloadText(
        markdownFileName(chat.thread.title),
        formatThreadAsMarkdown(chat.thread, chat.messages, brand.display_name),
      );
    } catch (cause) {
      report(errorMessage(cause));
    }
  }

  /**
   * Issue #71: hands the chat on screen to the system share sheet, as Markdown. Only for a loaded
   * chat: the sheet must open inside the tap, with nothing awaited first.
   */
  function shareThread(item: Thread) {
    const chat = loadedChat(item);
    if (!chat) return;
    shareText({
      title: chat.thread.title,
      text: formatThreadAsMarkdown(chat.thread, chat.messages, brand.display_name),
    }).catch((cause: unknown) => setError(errorMessage(cause)));
  }

  // "Archive current chat" from the command palette.
  const archiveCurrentRef = useRef(() => {});
  archiveCurrentRef.current = () => {
    if (thread) void archiveThread(thread);
  };
  useEffect(() => {
    const onArchive = () => archiveCurrentRef.current();
    window.addEventListener(ARCHIVE_CHAT_EVENT, onArchive);
    return () => window.removeEventListener(ARCHIVE_CHAT_EVENT, onArchive);
  }, []);

  // "Open in Chat" from elsewhere, e.g. a briefing just run on Pulse (Issue #22). The thread may be
  // new, so the rail is reloaded too.
  const openByIdRef = useRef((_id: string) => {});
  openByIdRef.current = (id: string) => {
    const signal = leave();
    shownId.current = id;
    setThread(activeThreads.find((t) => t.id === id) ?? archived.data?.find((t) => t.id === id));
    setMessages([]);
    void refresh(id, signal);
    reloadRail();
  };

  // Issue #68: a search hit asked for a message; once its chat's messages are on screen, scroll
  // to it and highlight it. The event covers a hit in the chat already shown.
  const [focusTick, setFocusTick] = useState(0);
  useEffect(() => {
    const onFocus = () => setFocusTick((tick) => tick + 1);
    window.addEventListener(FOCUS_MESSAGE_EVENT, onFocus);
    return () => window.removeEventListener(FOCUS_MESSAGE_EVENT, onFocus);
  }, []);
  useEffect(() => {
    const id = takeFocusMessage(
      thread?.id,
      messages.map((message) => message.id),
    );
    if (id) return flashMessage(id);
  }, [thread?.id, messages, focusTick]);
  useEffect(() => {
    const pending = takePendingOpenThread();
    if (pending) openByIdRef.current(pending);
    const onOpen = (event: Event) => {
      const id = takePendingOpenThread() ?? (event as CustomEvent<unknown>).detail;
      if (typeof id === "string" && id) openByIdRef.current(id);
    };
    window.addEventListener(OPEN_THREAD_EVENT, onOpen);
    return () => window.removeEventListener(OPEN_THREAD_EVENT, onOpen);
  }, []);

  // Issue #64: the address names the chat (`/chat/<id>`, `/chat/new`): a deep link, Back/Forward
  // or Pulse's "Open in Chat" opens it. The list (`/chat`) leaves the chat on screen alone.
  useEffect(() => {
    if (chatRoute === undefined) return;
    if (chatRoute === "new") {
      if (shownId.current !== undefined) startCleanRef.current();
    } else if (chatRoute !== shownId.current) {
      openByIdRef.current(chatRoute);
    }
  }, [chatRoute]);

  async function openThread(next: Thread) {
    clearFocusMessage();
    const signal = leave();
    shownId.current = next.id;
    setThread(next);
    setMessages([]);
    await refresh(next.id, signal);
  }

  /** The stored history, now on screen; `null` if it could not be loaded (Issue #67: offline). */
  async function refresh(id: string, signal: AbortSignal, quiet = false): Promise<Message[] | null> {
    try {
      const loaded = await api.messages(id);
      if (signal.aborted) return null;
      setThread(loaded.thread);
      setMessages(loaded.messages);
      return loaded.messages;
    } catch (cause) {
      if (!signal.aborted && !quiet) setError(errorMessage(cause));
      return null;
    }
  }

  /**
   * Puts a message that was not stored back into the composer, with its files. A retry's prompt
   * never replaces what the user is typing: it is still in the chat above (and never has files).
   */
  function takeBack(
    request: ChatRequest,
    origin?: TurnOrigin,
    sent?: readonly PendingAttachment[],
  ) {
    setTurn(undefined);
    if (origin) {
      setDraft((current) => (current.trim() ? current : request.message));
      return;
    }
    setDraft(request.message);
    setOverride(request.domains?.[0]);
    if (sent?.length) tray.add(sent);
  }

  /** Sends the draft, or `prompt` (a starter) when given, with the attached files. */
  async function submit(prompt?: string) {
    const text = (prompt ?? draft).trim();
    const sent = tray.getSnapshot();
    // Files alone may start a turn: the daemon then asks about them with ATTACHMENT_ONLY_PROMPT.
    const sending = text || (sent.length > 0 ? ATTACHMENT_ONLY_PROMPT : "");
    if (!canStartTurn(Boolean(turn), sending) || filesBlocked || encoding.current) return;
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
    const request: ChatRequest = {
      thread_id: thread?.id ?? "",
      message: text,
      domains: override ? [override] : undefined,
      target: composerRoute(target).target,
      use_memory: useMemory,
      local_model: localModel || undefined,
      effort,
      surface: "full",
      attachments,
    };
    setDraft("");
    setEditing(undefined);
    // A one-off "High" must not linger and spend quota on the messages after it.
    setEffort("auto");
    // A choice like "Public" is about one message and must not cover the next one by accident.
    setOverride(undefined);
    await begin(request, undefined, sent.length > 0 ? sent : undefined);
  }

  /** Starts a turn: creates the chat first when there is none yet. */
  async function begin(
    request: ChatRequest,
    origin?: TurnOrigin,
    files?: readonly PendingAttachment[],
  ) {
    const text = request.message;
    const signal = shown.current.signal;
    profile.setUpdate(undefined);
    setError(undefined);
    setUnreachable(undefined);
    setVisionRecovery(false);
    stream.reset();
    setTurn({ request, origin, files });
    if (!thread) {
      const title = text || (files ?? []).map((file) => file.name).join(", ");
      try {
        const created = await api.createThread(title.replace(/\s+/g, " ").slice(0, 60));
        if (signal.aborted) return;
        request.thread_id = created.id;
        shownId.current = created.id;
        setThread(created);
        threads.mutate((page) => ({
          threads: [created, ...withoutThread(page?.threads ?? [], created.id)],
          next_cursor: page?.next_cursor ?? null,
          has_more: page?.has_more ?? false,
        }));
        // `/chat/new` becomes `/chat/<id>` in place, so Back returns to the list in one step.
        if (routeRef.current === "new") onRouteRef.current(created.id, true);
      } catch (cause) {
        if (signal.aborted) return;
        setError(errorMessage(cause));
        takeBack(request, origin, files);
        return;
      }
    }
    await run(request, origin, files);
  }

  /**
   * Retry locally / on cloud (Issue #46): sends the prompt before `reply` again as a new turn, with
   * the route forced for this turn only. The composer's own choices (route, topic, thinking) are
   * left alone, and the daemon's privacy router still has the final say on where it goes.
   *
   * Never for a prompt that had files (Issue #45): they are not stored, so a retry would send only
   * the text and the badge lines, not what the model was asked to look at.
   */
  function retry(reply: Message, origin: TurnOrigin) {
    if (!thread) return;
    const prompt = promptBefore(messages, messages.findIndex((m) => m.id === reply.id));
    if (!prompt || !canStartTurn(Boolean(turn), prompt.content)) return;
    if (!isRetryablePrompt(prompt)) return;
    if (
      origin === "retry_cloud" &&
      !canRetryOnCloud({
        cloudModel,
        prompt,
        reply,
        activity: activities.get(reply.id),
        policy: policy.data,
      })
    ) {
      return;
    }
    void begin(
      {
        thread_id: thread.id,
        message: prompt.content,
        target: retryTarget[origin],
        use_memory: useMemory,
        local_model: origin === "retry_local" ? localModel || undefined : undefined,
        effort: "auto",
        surface: "full",
      },
      origin,
    );
  }

  /**
   * Edit & resend: loads an earlier message into the composer to change and send as a new message.
   * Stored history is never rewritten (it is authenticated on this machine); Cancel restores the
   * draft that was there before. Only what the user typed comes back: the `[Attached: …]` badge
   * lines of its files are not text to resend.
   */
  function editAndResend(message: Message) {
    if (turn) return;
    setEditing((current) => current ?? { previousDraft: draft });
    setDraft(editableText(message));
    requestAnimationFrame(() => {
      const input = composerInput.current;
      if (!input) return;
      input.focus();
      input.setSelectionRange(input.value.length, input.value.length);
    });
  }

  function cancelEdit() {
    if (!editing) return;
    setDraft(editing.previousDraft);
    setEditing(undefined);
  }

  // Stable for the memoized messages; always calls the latest handlers.
  const messageActionRef = useRef<(action: MessageAction) => void>(() => {});
  messageActionRef.current = (action) => {
    if (action.kind === "edit") editAndResend(action.message);
    else retry(action.message, action.origin);
  };
  const [onMessageAction] = useState(
    () => (action: MessageAction) => messageActionRef.current(action),
  );

  async function run(
    request: ChatRequest,
    origin?: TurnOrigin,
    files?: readonly PendingAttachment[],
  ) {
    const signal = shown.current.signal;
    let failure: string | undefined;
    let failureCode: string | undefined;
    let lost = false;
    // What the turn did, for its activity pill once the reply is stored.
    let started: TurnStart | undefined;
    let switched: Failover | undefined;
    let replyId: string | undefined;
    let shownCards: HydratedCard[] | undefined;
    const asked: ApprovalPrompt[] = [];
    setError(undefined);
    setUnreachable(undefined);
    setVisionRecovery(false);
    setApprovals([]);
    setFailover(undefined);
    stream.reset();
    setTurn({ request, origin, files });
    try {
      for await (const event of streamChat(request, signal)) {
        if (signal.aborted) return;
        switch (event.type) {
          case "profile_updated":
            profile.setUpdate(event.data);
            break;
          case "start":
            started = event.data;
            setTurn((current) => current && { ...current, start: event.data });
            break;
          case "cards": {
            const next = cardsFromEvent(event.data);
            shownCards = next;
            setTurn((current) => current && { ...current, cards: next });
            break;
          }
          case "failover": {
            switched = event.data;
            const to = switched;
            if (started) started = { ...started, model: to.to_model, backend: to.to_backend };
            setFailover(to);
            // The answer comes from the new backend: label it so.
            setTurn(
              (current) =>
                current?.start
                  ? {
                      ...current,
                      start: {
                        ...current.start,
                        model: to.to_model,
                        backend: to.to_backend,
                      },
                    }
                  : current,
            );
            break;
          }
          case "delta":
            stream.appendAnswer(event.data.text);
            break;
          case "status":
            // Shown until the next chunk, which clears it: a cold local model loading, or a tool
            // running between the model's rounds (Issue #70).
            stream.setStatus(event.data);
            break;
          case "reasoning":
            // Only the tail is ever shown, so the store keeps only that.
            stream.appendReasoning(event.data.text);
            break;
          case "consent_required":
            stream.reset();
            setTurn({ request, origin, files, question: event.data });
            reloadThreads();
            return;
          case "approval_required":
            asked.push(event.data);
            setApprovals((current) => [...current, event.data]);
            break;
          case "error":
            failure = event.data.message;
            failureCode = event.data.code;
            break;
          case "done": {
            // The whole answer on screen now, not a frame later, and no tool still "running".
            stream.setStatus(null);
            stream.flush();
            // Failover may have moved the turn to another model after `start`.
            const model = event.data.model;
            replyId = event.data.message_id;
            if (model && started) started = { ...started, model };
            if (model) {
              setTurn(
                (current) =>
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
      failure = cause instanceof ApiError ? cause.message : LOST_TEXT;
    } finally {
      // The encoded files are not needed once sent; the daemon keeps only a badge per file.
      request.attachments = undefined;
    }
    // Issue #67: a stream that ended with neither an answer nor an error was cut off too.
    if (!replyId && !failure) {
      lost = true;
      failure = LOST_TEXT;
    }
    // What arrived stays visible while the stored conversation loads.
    stream.flush();
    const reasoning = stream.getSnapshot().reasoning;
    const stored = await refresh(request.thread_id, signal, Boolean(failure));
    if (signal.aborted) return;
    const reply = replyId
      ? stored?.find((message) => message.id === replyId && message.role === "assistant")
      : undefined;
    if (started && reply) {
      const activity = activityFromTurn(started, {
        approvals: asked,
        reasoning,
        failover: switched,
        cards: shownCards,
        actions: splitActionBreadcrumbs(reply.content).actions,
      });
      setActivities((current) => new Map(current).set(reply.id, activity));
    }
    const unsettledTurn: Unsettled = {
      request,
      origin,
      files,
      sent: request.message || (files ? ATTACHMENT_ONLY_PROMPT : ""),
      failure,
      failureCode,
      lost,
      since: Date.now(),
      signal,
    };
    const outcome = failure ? reconcile(stored, unsettledTurn.sent, lost, false) : "answered";
    if (outcome === "wait") {
      // Issue #67: never put the message back unverified; sending it again would duplicate it.
      unsettled.current = unsettledTurn;
      setTurn((current) => current && { ...current, reconnecting: true });
      return;
    }
    settle(unsettledTurn, outcome);
  }

  /** Ends a turn once the stored history has settled what became of it. */
  function settle(ended: Unsettled, outcome: Exclude<Reconcile, "wait">) {
    unsettled.current = undefined;
    setTurn(undefined);
    reloadThreads();
    void profile.refresh();
    // An answer the hub finished while the stream was gone needs no error.
    if (ended.failure && !(ended.lost && outcome === "answered")) {
      setError(ended.failure);
      // Issue #66: the local model server is not running. A text prompt can be sent again as it
      // was once the server is back; files are not kept, so a turn with files goes back by hand.
      if (ended.failureCode === "local_server_unreachable") {
        setUnreachable({
          request: { ...ended.request, attachments: undefined },
          canRetry: !ended.files?.length,
        });
      }
      if (ended.failureCode === "vision_unsupported") {
        setVisionRecovery(true);
      }
    }
    // Some refusals come before anything is stored. Then the text goes back for another try.
    if (outcome === "take_back") takeBack(ended.request, ended.origin, ended.files);
  }

  /** Issue #67: reloads the history of a turn whose stream was lost, and settles it if it can. */
  async function checkNow() {
    const waiting = unsettled.current;
    if (!waiting || checking.current) return;
    checking.current = true;
    const stored = await refresh(waiting.request.thread_id, waiting.signal, true);
    checking.current = false;
    if (waiting !== unsettled.current || waiting.signal.aborted) return;
    const expired = Date.now() - waiting.since > RECONCILE_FOR_MS;
    const outcome = reconcile(stored, waiting.sent, waiting.lost, expired);
    if (outcome !== "wait") settle(waiting, outcome);
  }
  const checkNowRef = useRef(checkNow);
  checkNowRef.current = checkNow;
  const reconnecting = Boolean(turn?.reconnecting);
  // Checks when the phone is back (online, shown again, Capacitor's `resume`), and every few
  // seconds for a while, as the hub may still be finishing the answer.
  useEffect(() => {
    if (!reconnecting) return;
    const check = () => void checkNowRef.current();
    const onVisible = () => {
      if (document.visibilityState === "visible") check();
    };
    const until = Date.now() + RECONCILE_FOR_MS + RECONCILE_EVERY_MS;
    const timer = setInterval(() => {
      if (Date.now() > until) clearInterval(timer);
      else onVisible();
    }, RECONCILE_EVERY_MS);
    window.addEventListener("online", check);
    document.addEventListener("visibilitychange", onVisible);
    document.addEventListener("resume", check);
    return () => {
      clearInterval(timer);
      window.removeEventListener("online", check);
      document.removeEventListener("visibilitychange", onVisible);
      document.removeEventListener("resume", check);
    };
  }, [reconnecting]);

  async function stop(id: string) {
    // Issue #67: closing the stream no longer stops the hub's answer; this does. If it cannot
    // reach the hub, the answer is finished and stored instead.
    const cancelled = api.cancelThread(id).catch(() => undefined);
    const signal = leave({ keepFiles: true });
    await cancelled;
    // Gives the daemon a moment to notice and to store what was written so far.
    await new Promise((resolve) => setTimeout(resolve, 300));
    await refresh(id, signal);
    reloadThreads();
  }

  async function sendMemo(file: File) {
    setMemo({ kind: "uploading", name: file.name });
    try {
      const result = await api.uploadVoiceMemo(file);
      setMemo({ kind: "done", name: file.name, result });
    } catch (cause) {
      const message =
        cause instanceof ApiError && cause.code === "audio_unavailable"
          ? "Voice memos need a local speech-to-text server (for example, Speaches or whisper.cpp running locally). Open Settings to check voice status."
          : errorMessage(cause);
      setMemo({ kind: "failed", name: file.name, message });
    }
  }

  function answerConsent({ request, question, origin, files }: Turn, allow: boolean) {
    void run(
      allow
        ? { ...request, consent_token: question?.consent_token }
        : { ...request, consent_token: undefined, target: "force_local" },
      origin,
      files,
    );
  }

  const cloudModel = pulse.data?.cloud_model ?? null;
  const composer = composerRoute(target, turn?.start);
  const route = composer.target;
  const localSupport = localModel
    ? localModels.data?.models.find((model) => model.name === localModel)?.effort_support
    : localModels.data?.effort_support;
  const effortSupport =
    route === "force_local" || !cloudModel
      ? localSupport
      : route === "force_cloud"
        ? pulse.data?.cloud_effort_support
        : richer(localSupport, pulse.data?.cloud_effort_support);
  const cloudModels = pulse.data?.cloud_models ?? NO_MODELS;
  const busy = Boolean(turn);
  // The live turn's pill: what is known so far (its thinking streams in its own line).
  const liveActivity = turn?.start
    ? activityFromTurn(turn.start, { approvals, failover, cards: turn.cards })
    : undefined;
  const lastModel = messages.findLast((message) => message.role === "assistant")?.model_used;
  const railShown = filterThreads(activeThreads, [], "all", railQuery);
  const groups = recencyGroups(railShown);
  // Issue #68: archived chats too, as the rail's drawer holds them.
  const railHits = visibleHits(railSearch.hits, undefined, railShown);
  // Attached files keep the message on this machine: the preview says so before it is sent.
  const attachedDomains = attachmentDomains(files);
  const filesBlocked = files.length > 0 && target === "force_cloud";

  const replyingId = turn && !turn.question ? thread?.id : undefined;
  // Issue #94: a touchscreen shows the action row of this reply alone until another is tapped.
  const latestReply = messages.findLastIndex((message) => message.role === "assistant");
  const privacyPill = (
    <PrivacyPill
      locked={composer.pillLocked || (!turn && files.length > 0)}
      start={turn?.start}
      lastModel={lastModel}
      cloudModel={cloudModel}
      cloudModels={cloudModels}
      target={target}
    />
  );
  // Below `md` the list and the conversation are two screens; from `md` up, one split view.
  const onList = chatRoute === undefined;

  return (
    <div className="flex h-full flex-col md:flex-row">
      <aside
        className={`hidden shrink-0 flex-col items-stretch gap-2 border-r border-line p-3 md:w-60 ${threadsHidden ? "" : "md:flex"}`}
      >
        <Button onClick={() => newChat()}>
          <Plus aria-hidden className="size-4" />
          New clean chat
        </Button>
        <Input
          type="search"
          aria-label="Search chats"
          placeholder="Search chats"
          value={railQuery}
          onChange={(event) => setRailQuery(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Escape") setRailQuery("");
          }}
          className="min-h-9 text-sm"
        />
        <div className="-mx-1 flex min-h-0 flex-col gap-3 overflow-y-auto px-1">
          {railQuery.trim() && groups.length === 0 && railHits.length === 0 && (
            <p className="px-2.5 py-6 text-center text-sm text-muted">No chats match.</p>
          )}
          {groups.map((group) => (
            <section key={group.label} aria-label={group.label}>
              <h2 className="px-2.5 pb-1 text-[11px] font-medium tracking-wide text-muted/80 uppercase">
                {group.label}
              </h2>
              <ul aria-label={`Chats, ${group.label}`} className="flex flex-col gap-px">
                {group.items.map((item) => (
                  <ThreadRow
                    key={item.id}
                    item={item}
                    current={item.id === thread?.id}
                    renaming={renaming === item.id}
                    onOpen={() => openFromList(item)}
                    onStartRename={() => setRenaming(item.id)}
                    onRename={(title) => void renameThread(item, title)}
                    onCancelRename={() => setRenaming(undefined)}
                    onArchive={() => void archiveThread(item)}
                    onDelete={() => setDeleting(item)}
                  />
                ))}
              </ul>
            </section>
          ))}
          <SearchHits hits={railHits} query={railSearch.query} onOpen={openHit} />
          {moreCursor && !railQuery.trim() && (
            <LoadMoreButton busy={loadingMore} onClick={() => void loadMore()} />
          )}
          {(archived.data?.length ?? 0) > 0 && (
            <section aria-label="Archived" className="mt-auto border-t border-line pt-2">
              <button
                type="button"
                aria-expanded={archivedOpen}
                onClick={() => setArchivedOpen((open) => !open)}
                className="flex min-h-8 w-full items-center gap-1.5 rounded-lg px-2.5 text-left text-[11px] font-medium tracking-wide text-muted/80 uppercase transition-colors hover:bg-raised/60 hover:text-text"
              >
                <ChevronDown
                  aria-hidden
                  className={`size-3.5 transition-transform ${archivedOpen ? "" : "-rotate-90"}`}
                />
                Archived ({archived.data?.length ?? 0})
              </button>
              {archivedOpen && (
                <ul aria-label="Archived chats" className="flex flex-col gap-px pt-1">
                  {archived.data?.map((item) => (
                    <ThreadRow
                      key={item.id}
                      item={item}
                      current={item.id === thread?.id}
                      renaming={renaming === item.id}
                      onOpen={() => openFromList(item)}
                      onStartRename={() => setRenaming(item.id)}
                      onRename={(title) => void renameThread(item, title)}
                      onCancelRename={() => setRenaming(undefined)}
                      onUnarchive={() => void unarchiveThread(item)}
                      onDelete={() => setDeleting(item)}
                    />
                  ))}
                </ul>
              )}
            </section>
          )}
        </div>
        <ErrorNote>{threads.error ?? railError}</ErrorNote>
      </aside>
      <ChatList
        className={onList ? "flex md:hidden" : "hidden"}
        active={activeThreads}
        canLoadMore={Boolean(moreCursor)}
        loadingMore={loadingMore}
        onLoadMore={() => void loadMore()}
        onOpenHit={openHit}
        archived={archived.data ?? []}
        currentId={thread?.id}
        replyingId={replyingId}
        error={threads.error ?? railError}
        onOpen={openFromList}
        onMore={setActionsFor}
        onArchive={(item) => void (item.archived_at ? unarchiveThread(item) : archiveThread(item))}
        onDelete={setDeleting}
        onNew={() => newChat()}
        onSpeak={() => newChat(true)}
      />
      <ThreadActionsSheet
        key={actionsFor?.id ?? ""}
        item={actionsFor}
        onClose={() => setActionsFor(undefined)}
        onRename={(item, title) => {
          setActionsFor(undefined);
          void renameThread(item, title);
        }}
        onArchive={(item) => {
          setActionsFor(undefined);
          void (item.archived_at ? unarchiveThread(item) : archiveThread(item));
        }}
        onExport={(item) => {
          setActionsFor(undefined);
          void exportThread(item);
        }}
        onShare={
          actionsFor && loadedChat(actionsFor) && canNativeShare()
            ? (item) => {
                setActionsFor(undefined);
                shareThread(item);
              }
            : undefined
        }
        onDelete={(item) => {
          setActionsFor(undefined);
          setDeleting(item);
        }}
      />
      <BottomSheet
        open={deleting !== undefined}
        onClose={() => !deleteBusy && setDeleting(undefined)}
        title="Delete this chat permanently?"
        description="Deletes this chat and its messages permanently. Any memories or tasks already extracted stay in Tasks & Memory."
        actions={
          <>
            <Button disabled={deleteBusy} onClick={() => setDeleting(undefined)}>
              Cancel
            </Button>
            <Button
              look="danger"
              disabled={deleteBusy}
              onClick={() => deleting && void deleteThread(deleting)}
            >
              Delete permanently
            </Button>
          </>
        }
      />

      <section
        aria-label="Conversation"
        className={`relative flex min-h-0 min-w-0 flex-1 flex-col ${onList ? "max-md:hidden" : ""}`}
        {...drop.handlers}
      >
        {drop.dropping && <DropOverlay />}
        <header className="flex min-h-12 min-w-0 items-center justify-between gap-3 border-b border-line px-3 py-1.5 sm:px-4">
          <div className="flex min-w-0 items-center gap-2">
            <button
              type="button"
              onClick={backToList}
              aria-label="Back to chats"
              title="Back to chats"
              className="-ml-1.5 flex size-11 shrink-0 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text md:hidden"
            >
              <ArrowLeft aria-hidden className="size-5" />
            </button>
            <button
              type="button"
              onClick={toggleThreads}
              aria-label={threadsHidden ? "Show chat list" : "Hide chat list"}
              title={threadsHidden ? "Show chat list" : "Hide chat list"}
              className="hidden size-8 shrink-0 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text md:flex"
            >
              {threadsHidden ? (
                <PanelLeftOpen aria-hidden className="size-4" />
              ) : (
                <PanelLeftClose aria-hidden className="size-4" />
              )}
            </button>
            {threadsHidden && (
              <button
                type="button"
                onClick={() => newChat()}
                aria-label="New clean chat"
                title="New clean chat"
                className="hidden size-8 shrink-0 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text md:flex"
              >
                <Plus aria-hidden className="size-4" />
              </button>
            )}
            <div className="flex min-w-0 flex-col">
              <h1 className="min-w-0 truncate font-medium">{thread?.title ?? "New chat"}</h1>
              {/* Phones: where the chat goes, under its title, clear of Back and the actions. */}
              <div className="flex min-w-0 text-xs md:hidden">{privacyPill}</div>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1">
            {isRemote && (!online || reconnecting) && (
              <span role="status" className="px-1 text-xs text-muted">
                {online ? "Reconnecting…" : "Offline"}
              </span>
            )}
            <div className="max-md:hidden">{privacyPill}</div>
            {thread && messages.length > 0 && (
              <button
                type="button"
                onClick={() => void exportThread(thread)}
                aria-label={`Export ${thread.title} as Markdown`}
                title="Export Markdown (.md)"
                className="hidden size-8 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text md:flex"
              >
                <Download aria-hidden className="size-4" />
              </button>
            )}
            {thread && (
              <button
                type="button"
                onClick={() => setActionsFor(thread)}
                aria-label={`Actions for ${thread.title}`}
                aria-haspopup="dialog"
                title="Chat actions"
                className="flex size-11 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text md:hidden"
              >
                <Ellipsis aria-hidden className="size-5" />
              </button>
            )}
          </div>
        </header>

        <Transcript active={active} follow={followKey(thread?.id, messages, turn)}>
          {messages.length === 0 && !turn && !error && (
            <>
            {/* Issue #93: the empty canvas's faint brass light, behind the welcome. */}
            <div aria-hidden className="lamp-wash pointer-events-none absolute inset-x-0 top-0 h-[560px] max-h-full" />
            <div className="relative m-auto flex w-full max-w-xl flex-col items-center gap-6 text-center text-muted">
              <div>
                <p className="text-lg font-medium tracking-tight text-text">What is on your mind?</p>
                <p className="mt-1">
                  {cloudModel
                    ? "Personal topics stay on this machine unless you allow otherwise."
                    : "No cloud model is configured, so everything stays on this machine."}
                </p>
              </div>
              <StarterPrompts onPick={(prompt) => void submit(prompt)} />
            </div>
            </>
          )}
          {messages.map((message, index) => {
            const prompt =
              message.role === "assistant" ? promptBefore(messages, index) : undefined;
            const activity = activities.get(message.id);
            const cloudRetry = {
              cloudModel,
              prompt,
              reply: message,
              activity,
              policy: policy.data,
            };
            return (
              <HistoryMessage
                key={message.id}
                message={message}
                isRemote={isRemote}
                onOpenSettings={openConnections}
                activity={activity}
                cloudModels={cloudModels}
                busy={busy}
                canRetry={isRetryablePrompt(prompt)}
                canRetryCloud={canRetryOnCloud(cloudRetry)}
                askCloud={canAskCloud({
                  ...cloudRetry,
                  latest: index === messages.length - 1,
                  threadLocked: thread?.locked_local,
                  cloudModels,
                })}
                onAction={onMessageAction}
                latest={!turn && index === latestReply}
              />
            );
          })}
          {turn && (
            <>
              {!(turn.reconnecting && messages[messages.length - 1]?.role === "user") && (
                <>
                  <Bubble mine>
                    {turn.request.message}
                    {turn.files && (
                      <SentFiles
                        files={turn.files.map((file) => ({ name: file.name, size: formatSize(file.size) }))}
                      />
                    )}
                  </Bubble>
                  {turn.origin && (
                    <p className="-mt-5 self-end text-xs text-muted">{originNote[turn.origin]}</p>
                  )}
                </>
              )}
              {turn.question ? (
                <ConsentCard
                  question={turn.question}
                  onAnswer={(allow) => answerConsent(turn, allow)}
                  onCancel={() => takeBack(turn.request, turn.origin, turn.files)}
                />
              ) : (
                <StreamingReply
                  store={stream}
                  note={turn.start?.model}
                  activity={liveActivity}
                  cards={turn.cards}
                  isRemote={isRemote}
                  onOpenSettings={openConnections}
                />
              )}
              {turn.reconnecting && (
                <p role="status" className="-mt-3 flex flex-wrap items-center gap-x-2 text-sm text-muted">
                  Connection lost — waiting to reconnect…
                  <button
                    type="button"
                    onClick={() => void checkNow()}
                    className="min-h-11 rounded-lg px-2 font-medium text-text transition-colors hover:bg-raised md:min-h-8"
                  >
                    Check now
                  </button>
                </p>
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
            <InlineApprovals approvals={approvals} onOpenPulse={openApprovals} />
          )}
          {memo && <MemoNote memo={memo} onClose={() => setMemo(undefined)} />}
          <ErrorNote>{error}</ErrorNote>
          {error && unreachable && (
            <LocalServerRecovery
              busy={Boolean(turn)}
              isRemote={isRemote}
              onRetry={
                unreachable.canRetry
                  ? () => {
                      const { request } = unreachable;
                      void begin({ ...request, consent_token: undefined });
                    }
                  : undefined
              }
            />
          )}
          {error && visionRecovery && (
            <VisionModelRecovery
              isRemote={isRemote}
              backend={localModels.data?.backend}
              recommendedModel={localModels.data?.recommended_vision_model || "gemma3:4b"}
              onInstalled={() => void localModels.reload()}
            />
          )}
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

        <Composer
          draft={draft}
          onDraft={setDraft}
          inputRef={composerInput}
          editing={Boolean(editing)}
          onCancelEdit={cancelEdit}
          onRecallLast={() => {
            const last = lastUserMessage(messages);
            if (!last) return false;
            editAndResend(last);
            return true;
          }}
          onSubmit={() => void submit()}
          onStop={turn && thread && !turn.question ? () => void stop(thread.id) : undefined}
          waiting={Boolean(turn)}
          files={files}
          onRemoveFile={(id) => tray.remove(id)}
          onFiles={addFiles}
          canSend={(Boolean(draft.trim()) || files.length > 0) && !filesBlocked}
          notice={
            filesBlocked
              ? "Attached files stay on this machine, so this message can't go to the cloud model. Choose Auto or Local model."
              : fileNote
          }
          trailing={(mobile) => (
            <LiveMicButton
              // A phone's mic is in the conversation screen: back on the list it is released.
              active={mobile ? active && !onList : active}
              startRef={mobile ? micStart : undefined}
              onTranscript={(text) => setDraft((current) => appendTranscript(current, text))}
              onError={(message) => setMemo({ kind: "failed", name: "recording", message })}
            />
          )}
          options={(close) => (
            <>
              <OptionRow label="Topic">
                <Select
                  className="max-w-[60%]"
                  value={override ?? ""}
                  onChange={(event) => setOverride((event.target.value || undefined) as Domain | undefined)}
                >
                  <option value="">Auto</option>
                  {DOMAINS.map((domain) => (
                    <option key={domain} value={domain}>
                      {domainLabel[domain]}
                    </option>
                  ))}
                </Select>
              </OptionRow>
              <OptionRow label="Search saved memories & records">
                <input
                  type="checkbox"
                  className="size-5 shrink-0 accent-local"
                  checked={useMemory}
                  onChange={(event) => setUseMemory(event.target.checked)}
                />
              </OptionRow>
              <OptionRow label="Model">
                <Select
                  className="max-w-[60%]"
                  value={composer.target}
                  disabled={composer.pickerDisabled}
                  onChange={(event) => setTarget(event.target.value as RouteTarget)}
                >
                  <option value="auto">Auto</option>
                  <option value="force_local">Local model</option>
                  <option value="force_cloud" disabled={!cloudModel}>
                    Cloud model
                  </option>
                </Select>
              </OptionRow>
              <LocalModelSelect
                models={localModels.data}
                value={localModel}
                onChange={setLocalModel}
                hidden={target === "force_cloud"}
                wrap={(select) => <OptionRow label="Local model">{select}</OptionRow>}
              />
              <EffortSelect
                support={effortSupport}
                value={effort}
                onChange={setEffort}
                wrap={(select) => <OptionRow label="Thinking">{select}</OptionRow>}
              />
              <MemoButton
                wide
                busy={memo?.kind === "uploading"}
                onFile={(file) => {
                  close();
                  void sendMemo(file);
                }}
              />
            </>
          )}
        >
          <MemoButton busy={memo?.kind === "uploading"} onFile={(file) => void sendMemo(file)} />
          <TopicPill
            draft={draft}
            start={turn?.start}
            override={override}
            onOverride={setOverride}
            useMemory={useMemory}
            onUseMemory={setUseMemory}
            policy={policy.data}
            local={target === "force_local" || !cloudModel || attachedDomains.length > 0}
            attached={attachedDomains}
          />
          <Select
            look="ghost"
            aria-label="Model"
            value={composer.target}
            disabled={composer.pickerDisabled}
            onChange={(event) => setTarget(event.target.value as RouteTarget)}
          >
            <option value="auto">Auto</option>
            <option value="force_local">Local model</option>
            <option value="force_cloud" disabled={!cloudModel}>
              Cloud model
            </option>
          </Select>
          <LocalModelSelect
            models={localModels.data}
            value={localModel}
            onChange={setLocalModel}
            hidden={target === "force_cloud"}
          />
          <EffortSelect support={effortSupport} value={effort} onChange={setEffort} />
        </Composer>
      </section>
      {/* Issue #70: always mounted, so a screen reader hears the toast when it appears. */}
      <div
        aria-live="polite"
        className="pointer-events-none fixed inset-x-0 bottom-20 z-40 flex justify-center px-4 md:bottom-6"
      >
        {archivedUndo && (
          <div className="pointer-events-auto flex max-w-full items-center gap-2 rounded-xl border border-line bg-panel py-1 pr-1 pl-3 text-sm shadow-lg">
            <span>Chat archived.</span>
            <Button look="ghost" className="min-h-8 px-2 font-medium" onClick={undoArchive}>
              Undo
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * Issue #64: a phone's chat list (Level 1), the first screen of the app. The product name, a
 * search, `All | Local | Archived`, chats by Today / Yesterday / Earlier, and `+ New chat` with a
 * `Speak` button in thumb reach. Each row's `⋯` opens Rename, Archive and Delete.
 *
 * Issue #93: a row also swipes left (touch only) onto Archive and Delete…, and a deep swipe
 * archives. One row is open at a time; scrolling, a new filter or search, or a tap closes it.
 */
function ChatList({
  className,
  active,
  archived,
  currentId,
  replyingId,
  error,
  onOpen,
  onMore,
  onArchive,
  onDelete,
  onNew,
  onSpeak,
  canLoadMore,
  loadingMore,
  onLoadMore,
  onOpenHit,
}: {
  className: string;
  active: readonly Thread[];
  archived: readonly Thread[];
  /** Issue #68: older active chats can be loaded. */
  canLoadMore: boolean;
  loadingMore: boolean;
  onLoadMore: () => void;
  /** Issue #68: opens a search hit, at its message. */
  onOpenHit: (hit: SearchHit) => void;
  currentId?: string;
  /** The chat whose answer is streaming in this view, if any. */
  replyingId?: string;
  error?: string;
  onOpen: (item: Thread) => void;
  onMore: (item: Thread) => void;
  /** Archive, or Unarchive for an archived chat; the swipe's commit and its round button. */
  onArchive: (item: Thread) => void;
  /** Asks first, in the permanent-delete sheet. */
  onDelete: (item: Thread) => void;
  onNew: () => void;
  onSpeak: () => void;
}) {
  const brand = useBrand();
  const [filter, setFilter] = useState<ChatFilter>("all");
  const [searching, setSearching] = useState(false);
  const [query, setQuery] = useState("");
  /** Issue #93: the one row swiped open, if any. */
  const [swipedId, setSwipedId] = useState<string>();
  const closeSwipe = () => setSwipedId(undefined);
  const shown = filterThreads(active, archived, filter, searching ? query : "");
  const groups = recencyGroups(shown);
  const found = useChatSearch(searching ? query : "", filter === "archived" ? true : false);
  const hits = visibleHits(found.hits, filter, shown);
  const now = Date.now();
  const closeSearch = () => {
    closeSwipe();
    setSearching(false);
    setQuery("");
  };
  return (
    <div aria-label="Chats" role="region" className={`relative min-h-0 flex-1 flex-col ${className}`}>
      <div className="flex shrink-0 flex-col gap-2 border-b border-line px-4 pt-2 pb-2.5">
        <div className="flex min-h-11 items-center gap-2">
          {searching ? (
            <Input
              type="search"
              aria-label="Search chats"
              placeholder="Search chats"
              autoFocus
              value={query}
              onChange={(event) => {
                closeSwipe();
                setQuery(event.target.value);
              }}
              onKeyDown={(event) => {
                if (event.key === "Escape") closeSearch();
              }}
              className="grow"
            />
          ) : (
            <h1 className="min-w-0 grow truncate text-lg font-semibold">
              {brand.display_name}
            </h1>
          )}
          {!searching && (
            // Issue #82: the phone's way into the `⌘K` palette (actions, places, recent chats).
            <button
              type="button"
              onClick={() => window.dispatchEvent(new Event(OPEN_PALETTE_EVENT))}
              aria-label="Quick actions"
              aria-haspopup="dialog"
              className="flex size-11 shrink-0 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text"
            >
              <CommandIcon aria-hidden className="size-5" />
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              closeSwipe();
              if (searching) closeSearch();
              else setSearching(true);
            }}
            aria-label={searching ? "Close search" : "Search chats"}
            className="flex size-11 shrink-0 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text"
          >
            {searching ? <X aria-hidden className="size-5" /> : <Search aria-hidden className="size-5" />}
          </button>
        </div>
        <div role="group" aria-label="Show" className="flex gap-1.5">
          {CHAT_FILTERS.map((choice) => (
            <button
              key={choice.id}
              type="button"
              aria-pressed={filter === choice.id}
              onClick={() => {
                closeSwipe();
                setFilter(choice.id);
              }}
              className="inline-flex min-h-8 items-center rounded-full border border-line px-3 text-xs font-medium text-muted transition-colors hover:text-text aria-pressed:border-transparent aria-pressed:bg-text aria-pressed:text-bg"
            >
              {choice.label}
              {choice.id === "archived" && archived.length > 0 && ` (${archived.length})`}
            </button>
          ))}
        </div>
      </div>
      <div
        onScroll={() => swipedId !== undefined && closeSwipe()}
        className="min-h-0 flex-1 overflow-y-auto px-2 pt-2 pb-36"
      >
        {groups.length === 0 && hits.length === 0 && (
          <p className="px-3 py-10 text-center text-muted">
            {query.trim() && searching
              ? "No chats match."
              : filter === "archived"
                ? "No archived chats."
                : filter === "local"
                  ? "No chats are locked to this machine."
                  : "No chats yet. Start one below."}
          </p>
        )}
        {groups.map((group) => (
          <section key={group.label} aria-label={group.label} className="pb-2">
            <h2 className="px-3 pt-1 pb-1 text-[11px] font-medium tracking-wide text-muted/80 uppercase">
              {group.label}
            </h2>
            <ul aria-label={`Chats, ${group.label}`} className="flex flex-col">
              {group.items.map((item) => (
                <ChatListRow
                  key={item.id}
                  item={item}
                  current={item.id === currentId}
                  replying={item.id === replyingId}
                  time={relativeTime(item.updated_at, now)}
                  open={swipedId === item.id}
                  // A tap while a row is open only closes it.
                  onOpen={() => (swipedId === undefined ? onOpen(item) : closeSwipe())}
                  onMore={() => (swipedId === undefined ? onMore(item) : closeSwipe())}
                  onSwipeStart={() => swipedId !== undefined && swipedId !== item.id && closeSwipe()}
                  onSwipeOpen={() => setSwipedId(item.id)}
                  onSwipeClose={() => swipedId === item.id && closeSwipe()}
                  onArchive={() => {
                    closeSwipe();
                    onArchive(item);
                  }}
                  onDelete={() => {
                    closeSwipe();
                    onDelete(item);
                  }}
                />
              ))}
            </ul>
          </section>
        ))}
        <SearchHits hits={hits} query={found.query} onOpen={onOpenHit} />
        {canLoadMore && filter !== "archived" && !(searching && query.trim()) && (
          <LoadMoreButton busy={loadingMore} onClick={onLoadMore} />
        )}
        <ErrorNote>{error}</ErrorNote>
      </div>
      {/* In `main`, above the tab bar: the actions a thumb reaches first. */}
      <div className="absolute right-4 bottom-4 flex items-center gap-3">
        <button
          type="button"
          onClick={onSpeak}
          aria-label="Speak a new message"
          title="Speak"
          className="flex size-12 items-center justify-center rounded-full border border-line-strong bg-panel text-text shadow-lg transition-colors hover:bg-raised"
        >
          <Mic aria-hidden className="size-5" />
        </button>
        <button
          type="button"
          onClick={onNew}
          className="inline-flex min-h-14 items-center gap-2 rounded-full bg-text px-5 font-medium text-bg shadow-lg transition-opacity hover:opacity-90"
        >
          <Plus aria-hidden className="size-5" />
          New chat
        </button>
      </div>
    </div>
  );
}

/**
 * Issue #68: what the daemon's search found beyond the chat titles loaded here: older chats whose
 * title matches, and messages, each with a snippet (plain text, the query's words marked).
 */
function SearchHits({
  hits,
  query,
  onOpen,
}: {
  hits: readonly SearchHit[];
  query: string;
  onOpen: (hit: SearchHit) => void;
}) {
  if (hits.length === 0) return null;
  return (
    <section aria-label="Found in chats" className="pb-2">
      <h2 className="px-2.5 pt-1 pb-1 text-[11px] font-medium tracking-wide text-muted/80 uppercase">
        Found in chats
      </h2>
      <ul aria-label="Search results" className="flex flex-col gap-px">
        {hits.map((hit) => (
          <li key={hit.message_id ?? hit.thread_id}>
            <button
              type="button"
              onClick={() => onOpen(hit)}
              className="flex min-h-11 w-full min-w-0 flex-col justify-center gap-0.5 rounded-lg px-2.5 py-1.5 text-left transition-colors hover:bg-raised active:bg-raised"
            >
              <span className="flex min-w-0 items-center gap-1.5 text-sm font-medium">
                <span className="min-w-0 truncate">
                  <Highlight text={hit.thread_title} query={query} />
                </span>
                {hit.archived && <Archive aria-label="Archived" className="size-3.5 shrink-0 text-muted" />}
              </span>
              {hit.message_id && (
                <span className="line-clamp-2 text-xs text-muted">
                  {hit.role === "user" ? "You: " : ""}
                  <Highlight text={hit.snippet} query={query} />
                </span>
              )}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Issue #68: the next page of older chats. */
function LoadMoreButton({ busy, onClick }: { busy: boolean; onClick: () => void }) {
  return (
    <button
      type="button"
      disabled={busy}
      onClick={onClick}
      className="mx-auto inline-flex min-h-9 items-center rounded-full border border-line px-4 text-xs font-medium text-muted transition-colors hover:text-text disabled:opacity-60"
    >
      {busy ? "Loading…" : "Load more"}
    </button>
  );
}

/** Issue #93: a domain's glyph in a chat row's squircle. */
const DOMAIN_ICON: Record<Domain, LucideIcon> = {
  calendar: Calendar,
  tasks: CheckSquare,
  finance: Wallet,
  health: HeartPulse,
  smart_home: Lightbulb,
  media: Music,
  notes: FileText,
  audio: FileAudio,
  email: Mail,
  vision: ImageIcon,
  activity: Activity,
  public: MessageCircle,
};

/**
 * Issue #93: a 20×20 low-chroma squircle for a chat's main topic, in its mineral ink, so a list
 * scans at a glance. A general chat gets the neutral mark.
 */
function DomainSquircle({ domain = "public" }: { domain?: Domain }) {
  const Icon = DOMAIN_ICON[domain];
  return (
    <span
      aria-hidden
      data-ink={DOMAIN_INK[domain]}
      className={`grid size-5 shrink-0 place-items-center rounded-[6px] ${INK_WELL[DOMAIN_INK[domain]]}`}
    >
      <Icon className="size-3" />
    </span>
  );
}

/** The current safe-area inset on one side, in px (0 off a phone). */
function safeInset(side: "left" | "right"): number {
  return pxOf(getComputedStyle(document.documentElement).getPropertyValue(`--safe-${side}`));
}

/**
 * One chat on a phone's list: its topic squircle, title, time, lock, topics, `Replying…`, and its
 * `⋯` actions. Issue #93: it swipes left onto Archive (Unarchive) and Delete… (`chatSwipeModel`).
 * The drag writes the row's transform directly, so it never re-renders mid-swipe; only a release
 * that opens, closes or archives tells the list.
 */
function ChatListRow({
  item,
  current,
  replying,
  time,
  open,
  onOpen,
  onMore,
  onSwipeStart,
  onSwipeOpen,
  onSwipeClose,
  onArchive,
  onDelete,
}: {
  item: Thread;
  current: boolean;
  replying: boolean;
  time: string;
  /** Swiped open on its two round actions. */
  open: boolean;
  onOpen: () => void;
  onMore: () => void;
  onSwipeStart: () => void;
  onSwipeOpen: () => void;
  onSwipeClose: () => void;
  onArchive: () => void;
  onDelete: () => void;
}) {
  const topics = threadTopics(item);
  const archived = Boolean(item.archived_at);
  const ArchiveIcon = archived ? ArchiveRestore : Archive;
  const archiveLabel = archived ? "Unarchive" : "Archive";
  const rowRef = useRef<HTMLLIElement>(null);
  const slideRef = useRef<HTMLDivElement>(null);
  const drag = useRef<{ pointer: number; state: SwipeState } | null>(null);
  /** Set once a touch became a swipe: the click that may follow it must not open the chat. */
  const swallowClick = useRef(false);

  function paint(offset: number, deep: boolean, animate: boolean) {
    const row = rowRef.current;
    const slide = slideRef.current;
    if (!row || !slide) return;
    slide.style.transition = animate ? "transform 200ms cubic-bezier(0.2, 0.8, 0.2, 1)" : "none";
    slide.style.transform = offset === 0 ? "" : `translate3d(${offset}px, 0, 0)`;
    row.style.setProperty("--swipe", `${-offset}px`);
    row.toggleAttribute("data-deep", deep);
  }

  useEffect(() => {
    if (!drag.current) paint(open ? -SNAP_PX : 0, false, true);
  }, [open]);

  function finish(pointer: number, release: ReturnType<typeof releaseSwipe>, state: SwipeState) {
    if (drag.current?.pointer !== pointer) return;
    drag.current = null;
    rowRef.current?.removeAttribute("data-dragging");
    if (release === "none") return;
    paint(restingOffset(release, state), release === "commit", true);
    if (release === "commit") {
      // Synchronously, so the row leaves the list before it could paint back at rest.
      flushSync(onArchive);
      paint(0, false, false);
    } else if (release === "open") onSwipeOpen();
    else onSwipeClose();
  }

  return (
    <li
      ref={rowRef}
      aria-current={current ? "true" : undefined}
      className="group relative overflow-hidden rounded-xl"
    >
      {/* Under the row: revealed as it slides left. Hidden from AT and Tab while closed. */}
      <div
        aria-hidden={!open}
        className="absolute inset-y-0 right-0 flex w-[var(--swipe,0px)] items-center justify-end gap-3 overflow-hidden px-3 transition-[width] duration-200 group-data-[dragging]:transition-none"
      >
        <button
          type="button"
          tabIndex={open ? 0 : -1}
          onClick={onDelete}
          aria-label={`Delete ${item.title}…`}
          title="Delete…"
          className="grid size-11 shrink-0 place-items-center rounded-full bg-danger/15 text-danger group-data-[deep]:hidden"
        >
          <Trash2 aria-hidden className="size-5" />
        </button>
        <button
          type="button"
          tabIndex={open ? 0 : -1}
          onClick={onArchive}
          aria-label={`${archiveLabel} ${item.title}`}
          title={archiveLabel}
          className="flex h-11 min-w-11 shrink-0 items-center justify-center gap-2 rounded-full bg-raised text-text ring-1 ring-line ring-inset group-data-[deep]:grow group-data-[deep]:justify-start group-data-[deep]:bg-text group-data-[deep]:px-4 group-data-[deep]:text-bg group-data-[deep]:ring-0"
        >
          <ArchiveIcon aria-hidden className="size-5 shrink-0" />
          <span className="hidden text-sm font-medium group-data-[deep]:inline">{archiveLabel}</span>
        </button>
      </div>
      <div
        ref={slideRef}
        className="relative flex touch-pan-y items-stretch rounded-xl bg-bg group-aria-[current]:bg-raised"
        onPointerDown={(event) => {
          swallowClick.current = false;
          if (!event.isPrimary) return;
          const viewport = {
            innerWidth: window.innerWidth,
            safeLeft: safeInset("left"),
            safeRight: safeInset("right"),
          };
          if (!acceptsPointer(event, viewport)) return;
          drag.current = {
            pointer: event.pointerId,
            state: startSwipe(event.clientX, event.clientY, event.timeStamp, event.currentTarget.offsetWidth, open),
          };
        }}
        onPointerMove={(event) => {
          const held = drag.current;
          if (!held || held.pointer !== event.pointerId) return;
          const next = moveSwipe(held.state, event.clientX, event.clientY, event.timeStamp);
          if (next.phase === "scroll") {
            drag.current = null;
            return;
          }
          if (next.phase === "swipe") {
            if (held.state.phase === "pending") {
              onSwipeStart();
              swallowClick.current = true;
              event.currentTarget.setPointerCapture?.(event.pointerId);
              rowRef.current?.setAttribute("data-dragging", "");
            }
            if (crossedDeep(held.state, next)) hapticTick(browserHapticEnv());
            paint(next.offset, next.deep, false);
          }
          held.state = next;
        }}
        onPointerUp={(event) => {
          const held = drag.current;
          if (!held || held.pointer !== event.pointerId) return;
          const moved = event.clientX !== held.state.lastX;
          const last = moved ? moveSwipe(held.state, event.clientX, event.clientY, event.timeStamp) : held.state;
          if (last.phase === "swipe") {
            if (held.state.phase === "pending") onSwipeStart();
            swallowClick.current = true;
            window.setTimeout(() => {
              swallowClick.current = false;
            }, 400);
          }
          finish(event.pointerId, releaseSwipe(last, event.timeStamp), last);
        }}
        onPointerCancel={(event) => {
          const held = drag.current;
          if (!held || held.pointer !== event.pointerId) return;
          // The browser took the touch: settle back where the row rested.
          finish(event.pointerId, held.state.phase === "swipe" ? (open ? "open" : "close") : "none", held.state);
        }}
        onClickCapture={(event) => {
          if (!swallowClick.current) return;
          swallowClick.current = false;
          event.preventDefault();
          event.stopPropagation();
        }}
      >
        <button
          type="button"
          onClick={onOpen}
          className="flex min-h-14 min-w-0 grow items-center gap-3 rounded-xl py-2 pl-3 text-left transition-colors active:bg-raised"
        >
          <DomainSquircle domain={topics[0]} />
          <span className="flex min-w-0 grow flex-col justify-center gap-0.5">
            <span className="flex min-w-0 items-center gap-2">
              <span className="min-w-0 grow truncate font-medium">{item.title}</span>
              <span className="shrink-0 text-xs text-muted tabular-nums">{time}</span>
            </span>
            <span className="flex min-w-0 items-center gap-1.5 text-xs text-muted">
              {replying && (
                <span role="status" className="shrink-0 font-medium text-text motion-safe:animate-pulse">
                  Replying…
                </span>
              )}
              {item.locked_local && (
                <Badge tone="local" className="shrink-0">
                  <Lock aria-hidden className="size-3" />
                  Local
                </Badge>
              )}
              {topics.map((domain) => (
                <span key={domain} className="shrink-0 rounded-md bg-panel px-1.5 py-px ring-1 ring-line ring-inset">
                  {domainLabel[domain]}
                </span>
              ))}
            </span>
          </span>
        </button>
        <button
          type="button"
          onClick={onMore}
          aria-label={`Actions for ${item.title}`}
          aria-haspopup="dialog"
          className="flex w-11 shrink-0 items-center justify-center rounded-xl text-muted transition-colors hover:text-text active:bg-raised"
        >
          <Ellipsis aria-hidden className="size-5" />
        </button>
      </div>
    </li>
  );
}

/**
 * A chat's actions on a phone, in a bottom sheet: Rename (in place), Archive or Unarchive, and
 * Delete (which asks again in its own sheet). Keyed by the chat, so Rename starts fresh each time.
 */
function ThreadActionsSheet({
  item,
  onClose,
  onRename,
  onArchive,
  onExport,
  onShare,
  onDelete,
}: {
  item?: Thread;
  onClose: () => void;
  onRename: (item: Thread, title: string) => void;
  onArchive: (item: Thread) => void;
  /** Issue #71: saves the chat as a `.md` file. */
  onExport: (item: Thread) => void;
  /** Issue #71: the system share sheet; only for the loaded chat, where the browser has one. */
  onShare?: (item: Thread) => void;
  onDelete: (item: Thread) => void;
}) {
  const [renaming, setRenaming] = useState(false);
  const formId = useId();
  if (renaming && item) {
    return (
      <BottomSheet
        open
        onClose={onClose}
        title="Rename chat"
        actions={
          <>
            <Button onClick={() => setRenaming(false)}>Cancel</Button>
            <Button look="primary" type="submit" form={formId}>
              Save
            </Button>
          </>
        }
      >
        <form
          id={formId}
          onSubmit={(event) => {
            event.preventDefault();
            const title = new FormData(event.currentTarget).get("title");
            onRename(item, typeof title === "string" ? title : "");
          }}
        >
          <Input
            name="title"
            aria-label="Chat title"
            defaultValue={item.title}
            maxLength={160}
            autoFocus
            onFocus={(event) => event.currentTarget.select()}
            className="w-full"
          />
        </form>
      </BottomSheet>
    );
  }
  return (
    <BottomSheet
      open={item !== undefined}
      onClose={onClose}
      title={item?.title ?? ""}
      actions={
        item && (
          <>
            <Button onClick={onClose}>Cancel</Button>
            <Button look="danger" onClick={() => onDelete(item)}>
              <Trash2 aria-hidden className="size-4" />
              Delete…
            </Button>
            <Button onClick={() => onArchive(item)}>
              {item.archived_at ? (
                <ArchiveRestore aria-hidden className="size-4" />
              ) : (
                <Archive aria-hidden className="size-4" />
              )}
              {item.archived_at ? "Unarchive" : "Archive"}
            </Button>
            <Button onClick={() => onExport(item)}>
              <Download aria-hidden className="size-4" />
              Export Markdown
            </Button>
            {onShare && (
              <Button onClick={() => onShare(item)}>
                <Share2 aria-hidden className="size-4" />
                Share
              </Button>
            )}
            <Button onClick={() => setRenaming(true)}>
              <Pencil aria-hidden className="size-4" />
              Rename
            </Button>
          </>
        )
      }
    />
  );
}

/** Quiet icon buttons of a rail row: hidden until the row is hovered or focused. */
const rowAction =
  "flex size-7 items-center justify-center rounded-md text-muted transition-colors hover:bg-panel hover:text-text focus-visible:text-text";

/**
 * One chat in the rail. Rename, Archive (or Unarchive) and Delete appear on hover and on keyboard
 * focus; Archive acts at once, Delete asks first (in the parent's sheet).
 */
function ThreadRow({
  item,
  current,
  renaming,
  onOpen,
  onStartRename,
  onRename,
  onCancelRename,
  onArchive,
  onUnarchive,
  onDelete,
}: {
  item: Thread;
  current: boolean;
  renaming: boolean;
  onOpen: () => void;
  onStartRename: () => void;
  onRename: (title: string) => void;
  onCancelRename: () => void;
  onArchive?: () => void;
  onUnarchive?: () => void;
  onDelete: () => void;
}) {
  if (renaming) {
    return (
      <li>
        <input
          aria-label="Chat title"
          defaultValue={item.title}
          maxLength={160}
          autoFocus
          onFocus={(event) => event.currentTarget.select()}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.preventDefault();
              onRename(event.currentTarget.value);
            } else if (event.key === "Escape") {
              event.preventDefault();
              event.stopPropagation();
              onCancelRename();
            }
          }}
          onBlur={onCancelRename}
          className="min-h-8 w-full rounded-lg border border-line-strong bg-panel px-2.5 text-text outline-none"
        />
      </li>
    );
  }
  return (
    <li className="group relative">
      <button
        type="button"
        aria-current={current ? "true" : undefined}
        onClick={onOpen}
        onDoubleClick={onStartRename}
        className="flex min-h-8 w-full items-center gap-2 rounded-lg px-2.5 text-left text-muted transition-colors group-focus-within:pr-24 group-hover:bg-raised/60 group-hover:pr-24 hover:text-text aria-[current]:bg-raised aria-[current]:text-text aria-[current]:shadow-[inset_0_0_0_1px_var(--line)]"
      >
        <span className="min-w-0 grow truncate">{item.title}</span>
        {item.locked_local && (
          <Lock
            role="img"
            aria-label="Locked to this machine"
            className="size-3.5 shrink-0 text-local"
          />
        )}
      </button>
      <div className="absolute inset-y-0 right-1 hidden items-center gap-0.5 group-focus-within:flex group-hover:flex">
        <button
          type="button"
          onClick={onStartRename}
          aria-label={`Rename ${item.title}`}
          title="Rename"
          className={rowAction}
        >
          <Pencil aria-hidden className="size-3.5" />
        </button>
        {onArchive && (
          <button
            type="button"
            onClick={onArchive}
            aria-label={`Archive ${item.title}`}
            title="Archive"
            className={rowAction}
          >
            <Archive aria-hidden className="size-3.5" />
          </button>
        )}
        {onUnarchive && (
          <button
            type="button"
            onClick={onUnarchive}
            aria-label={`Unarchive ${item.title}`}
            title="Unarchive"
            className={rowAction}
          >
            <ArchiveRestore aria-hidden className="size-3.5" />
          </button>
        )}
        <button
          type="button"
          onClick={onDelete}
          aria-label={`Delete ${item.title} permanently`}
          title="Delete permanently"
          className={`${rowAction} hover:text-danger`}
        >
          <Trash2 aria-hidden className="size-3.5" />
        </button>
      </div>
    </li>
  );
}

/** Top-level, so the memoized messages that receive it never re-render for a new callback. */
function openConnections() {
  openSettings("connections");
}

/**
 * A stored message. Memoized: typing in the composer or a streaming answer never re-renders the
 * conversation above it.
 */
export const HistoryMessage = memo(function HistoryMessage({
  message,
  isRemote,
  compact,
  onOpenSettings,
  activity,
  cloudModels = NO_MODELS,
  busy = false,
  canRetry = false,
  canRetryCloud = false,
  askCloud = false,
  latest = true,
  onAction,
}: {
  message: Message;
  isRemote: boolean;
  compact?: boolean;
  /** Must be stable (not a new function every render), or the memo is moot. */
  onOpenSettings: () => void;
  /** What the turn did, when it ran in this view. Older replies show their route alone. */
  activity?: TurnActivity;
  cloudModels?: readonly string[];
  /** A turn is streaming or waiting: actions that send are disabled. */
  busy?: boolean;
  /** There is a prompt before this reply to send again. */
  canRetry?: boolean;
  /** "Retry on cloud" is allowed for this turn (see `canRetryOnCloud`). */
  canRetryCloud?: boolean;
  /** Issue #54: the 1-click "Ask Cloud" chip is allowed for this reply (see `canAskCloud`). */
  askCloud?: boolean;
  /** Issue #94: the newest reply, whose action row a touchscreen shows without a tap. */
  latest?: boolean;
  /** Message actions (Issue #46). Must be stable. Without it there are none (Quick Chat). */
  onAction?: (action: MessageAction) => void;
}) {
  const mine = message.role === "user";
  // Issue #50: the daemon's `[Action run: …]` lines belong in the activity pill, not the bubble.
  const replyText = mine ? message.content : splitActionBreadcrumbs(message.content).text;
  const shownActivity =
    mine || !onAction ? undefined : (activity ?? activityFromMessage(message, cloudModels));
  let actions: ReactNode;
  if (onAction && mine) {
    actions = (
      <MessageActionButton
        label="Edit & resend"
        title="Edit & resend as a new message"
        disabled={busy}
        onClick={() => onAction({ kind: "edit", message })}
      >
        <Pencil aria-hidden className="size-3.5" />
      </MessageActionButton>
    );
  } else if (onAction && canRetry) {
    actions = (
      <>
        <MessageActionButton
          label="Retry locally"
          title="Retry on this machine"
          disabled={busy}
          onClick={() => onAction({ kind: "retry", message, origin: "retry_local" })}
        >
          <RotateCcw aria-hidden className="size-3.5" />
        </MessageActionButton>
        {askCloud ? (
          <AskCloudChip
            disabled={busy}
            onClick={() => onAction({ kind: "retry", message, origin: "retry_cloud" })}
          />
        ) : (
          canRetryCloud && (
            <MessageActionButton
              label="Retry on cloud"
              title="Retry on the cloud model"
              disabled={busy}
              onClick={() => onAction({ kind: "retry", message, origin: "retry_cloud" })}
            >
              <Cloud aria-hidden className="size-3.5" />
            </MessageActionButton>
          )
        )}
      </>
    );
  }
  return (
    <Bubble
      anchor={`msg-${message.id}`}
      mine={mine}
      note={message.model_used}
      // Issue #71: Copy and Share carry the reply's cards too; Read aloud reads the answer alone.
      copyText={
        mine
          ? onAction
            ? editableText(message)
            : undefined
          : formatMessageForCopy(message.content, message.cards)
      }
      speakText={mine ? undefined : replyText}
      // Read aloud is for the main Chat view; the desktop Quick Chat speaks replies natively.
      speakKey={mine || compact ? undefined : message.id}
      actions={actions}
      latest={latest}
      header={
        hasActivity(shownActivity) ? <TurnActivityPill activity={shownActivity} /> : undefined
      }
    >
      {mine ? (
        <UserText content={message.content} />
      ) : (
        <>
          <DomainCards
            cards={message.cards}
            isRemote={isRemote}
            compact={compact}
            onOpenSettings={onOpenSettings}
          />
          <Markdown text={replyText} />
        </>
      )}
    </Bubble>
  );
});

/** What the user wrote, with the daemon's `[Attached: …]` badge lines shown as file chips. */
export function UserText({ content }: { content: string }) {
  const { text, badges } = splitAttachmentBadges(content);
  return (
    <>
      {text}
      {badges.length > 0 && <SentFiles files={badges} />}
    </>
  );
}

/** The files sent with a message: names and sizes only, the content never comes back. */
export function SentFiles({ files }: { files: readonly { name: string; size: string }[] }) {
  return (
    <ul aria-label="Attached files" className="mt-1.5 flex flex-wrap gap-1.5 whitespace-normal">
      {files.map((file, n) => (
        <li
          key={`${n}:${file.name}`}
          className="inline-flex max-w-full items-center gap-1 rounded-md bg-panel px-1.5 py-0.5 text-xs text-muted ring-1 ring-line ring-inset"
        >
          <Paperclip aria-hidden className="size-3 shrink-0" />
          <span className="min-w-0 truncate">{file.name}</span>
          <span className="shrink-0 tabular-nums">{file.size}</span>
        </li>
      ))}
    </ul>
  );
}

/**
 * The answer streaming in. The only component subscribed to the `StreamStore`: it re-renders at
 * most once per animation frame, and nothing else in the view does.
 */
export function StreamingReply({
  store,
  note,
  activity,
  cards,
  isRemote,
  compact,
  onOpenSettings,
}: {
  store: StreamStore;
  note?: string | null;
  /** What the turn has done so far, for its activity pill. */
  activity?: TurnActivity;
  cards?: HydratedCard[];
  isRemote: boolean;
  compact?: boolean;
  onOpenSettings: () => void;
}) {
  const { answer, reasoning, status } = useSyncExternalStore(
    store.subscribe,
    store.getSnapshot,
    store.getSnapshot,
  );
  const waiting = !answer && !reasoning;
  return (
    <Bubble
      note={note}
      header={hasActivity(activity) ? <TurnActivityPill activity={activity} /> : undefined}
    >
      <DomainCards cards={cards} isRemote={isRemote} compact={compact} onOpenSettings={onOpenSettings} />
      {reasoning && <Reasoning text={reasoning} thinking={!answer} />}
      {answer ? (
        <Markdown text={answer} streaming />
      ) : waiting && status ? (
        <span className="text-muted motion-safe:animate-pulse" role="status">
          {statusLabel(status)}
        </span>
      ) : (
        waiting &&
        !cards?.length && <span className="text-muted motion-safe:animate-pulse">Thinking…</span>
      )}
      {/* Issue #70: a tool runs after the model's first words. */}
      {!waiting && status && (
        <span className="block text-xs text-muted motion-safe:animate-pulse" role="status">
          {statusLabel(status)}
        </span>
      )}
    </Bubble>
  );
}

const routeTone: Record<DomainPolicy, Tone> = {
  local_only: "local",
  ask_before_cloud: "ask",
  cloud_allowed: "cloud",
};
const routeLabel: Record<DomainPolicy, string> = {
  local_only: "Local",
  ask_before_cloud: "Ask",
  cloud_allowed: "Cloud",
};
const strictness: DomainPolicy[] = ["cloud_allowed", "ask_before_cloud", "local_only"];

/**
 * A quiet chip with what the message seems to be about and where it would go, e.g.
 * `Public · Cloud`. Opens a small menu to choose the topic for this message only, or to turn off
 * the search of saved memories and records. Once a turn starts it shows the daemon's decision.
 */
function TopicPill({
  draft,
  start,
  override,
  onOverride,
  useMemory,
  onUseMemory,
  policy,
  local,
  attached = [],
}: {
  draft: string;
  start?: TurnStart;
  override?: Domain;
  onOverride: (domain?: Domain) => void;
  useMemory: boolean;
  onUseMemory: (on: boolean) => void;
  policy?: PrivacyPolicy;
  /** The turn cannot go to the cloud whatever it is about. */
  local: boolean;
  /** The domains of the files attached to the next message (`vision`, `notes`). */
  attached?: Domain[];
}) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onPointer = (event: PointerEvent) => {
      if (!box.current?.contains(event.target as Node)) setOpen(false);
    };
    const onKey = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("pointerdown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const guess = previewTopic(draft);
  if (!start && !override && !draft.trim() && !open && attached.length === 0) return null;

  const typed = override ? [override] : draft.trim() ? guess.domains : [];
  const domains = start?.domains ?? [...new Set([...typed, ...attached])];
  let route: DomainPolicy;
  if (start) {
    route = start.backend === "cloud" ? "cloud_allowed" : "local_only";
  } else if (local) {
    route = "local_only";
  } else {
    // A missing entry is local only, as on the daemon.
    const policies = domains.map((d) => policy?.domain_policies[d] ?? "local_only");
    route = strictness[Math.max(...policies.map((p) => strictness.indexOf(p)))] ?? "local_only";
  }
  const personal = !start && !override && attached.length === 0 && guess.personal;
  const shown = domains.filter((d) => d !== "public" || domains.length === 1);
  const topic = personal
    ? "Personal"
    : shown.slice(0, 2).map((d) => domainLabel[d]).join(" + ") +
      (shown.length > 2 ? ` +${shown.length - 2}` : "");
  const records = start?.retrieved_count
    ? ` (${start.retrieved_count} record${start.retrieved_count === 1 ? "" : "s"})`
    : "";

  return (
    <div ref={box} className="relative">
      <button
        type="button"
        aria-haspopup="true"
        aria-expanded={open}
        title={
          start
            ? "Where this message went, as decided on this machine"
            : "A guess while you type. This machine decides when you send, also from saved records."
        }
        onClick={() => setOpen((value) => !value)}
        className={`inline-flex min-h-8 items-center gap-1 rounded-lg px-2 text-xs font-medium whitespace-nowrap transition-colors hover:bg-raised aria-expanded:bg-raised ${toneText[routeTone[route]]}`}
      >
        {topic}
        <span className="text-muted">·</span>
        {routeLabel[route]}
        {records && <span className="font-normal text-muted">{records}</span>}
        {override && <span className="sr-only">(chosen by you)</span>}
        <ChevronDown aria-hidden className="size-3.5" />
      </button>
      {open && (
        <div
          role="group"
          aria-label="Topic of this message"
          className="absolute bottom-full left-0 z-10 mb-2 flex w-60 flex-col gap-0.5 rounded-xl border border-line-strong bg-panel p-1.5 text-sm shadow-xl"
        >
          {[undefined, ...DOMAINS].map((choice) => (
            <label
              key={choice ?? "auto"}
              className="flex min-h-8 cursor-pointer items-center gap-2 rounded-md px-2 hover:bg-raised"
            >
              <input
                type="radio"
                name="topic"
                className="accent-local"
                checked={override === choice}
                onChange={() => {
                  onOverride(choice);
                  setOpen(false);
                }}
              />
              {choice ? domainLabel[choice] : "Auto (decided on this machine)"}
            </label>
          ))}
          <label className="mt-1 flex min-h-8 cursor-pointer items-center gap-2 border-t border-line px-2 pt-2 text-muted">
            <input
              type="checkbox"
              className="size-4 accent-local"
              checked={useMemory}
              onChange={(event) => onUseMemory(event.target.checked)}
            />
            Search saved memories &amp; records
          </label>
        </div>
      )}
    </div>
  );
}

/** Lets a turn use another installed local model. Hidden while there is nothing to choose. */
export function LocalModelSelect({
  models,
  value,
  onChange,
  hidden,
  wrap,
}: {
  models?: LocalModels;
  value: string;
  onChange: (model: string) => void;
  hidden: boolean;
  /** Issue #94: shown as a labelled 44px field row (the phone's options sheet). */
  wrap?: (select: ReactNode) => ReactNode;
}) {
  const choices = models?.models.filter((model) => model.name !== models.default_model) ?? [];
  if (hidden || !models?.reachable || choices.length === 0) return null;
  const select = (
    <Select
      look={wrap ? "field" : "ghost"}
      aria-label={wrap ? undefined : "Local model"}
      title="Model on this machine, for answers that stay local"
      className={wrap ? "max-w-[60%] font-mono" : "max-w-44 font-mono"}
      value={value}
      onChange={(event) => onChange(event.target.value)}
    >
      <option value="">{models.default_model} (default)</option>
      {choices.map((model) => (
        <option key={model.name} value={model.name}>
          {model.name}
          {model.size_bytes ? ` · ${(model.size_bytes / 1e9).toFixed(1)} GB` : ""}
        </option>
      ))}
    </Select>
  );
  return wrap ? wrap(select) : select;
}

const supportRank: Record<EffortSupport, number> = { none: 0, toggle: 1, levels: 2 };

/** The more controllable of two supports (an `auto` turn may go either way). */
function richer(a?: EffortSupport, b?: EffortSupport): EffortSupport | undefined {
  if (!a) return b;
  if (!b) return a;
  return supportRank[a] >= supportRank[b] ? a : b;
}

const effortChoices: Record<Exclude<EffortSupport, "none">, [ReasoningEffort, string][]> = {
  toggle: [
    ["auto", "Thinking: auto"],
    ["off", "Thinking: off"],
    ["high", "Thinking: on"],
  ],
  levels: [
    ["auto", "Thinking: auto"],
    ["low", "Thinking: low"],
    ["medium", "Thinking: medium"],
    ["high", "Thinking: high"],
  ],
};

/**
 * How hard the model thinks about the next message. Not there at all for a model whose thinking
 * cannot be controlled. Goes back to `auto` after every message.
 */
export function EffortSelect({
  support,
  value,
  onChange,
  wrap,
}: {
  support?: EffortSupport;
  value: ReasoningEffort;
  onChange: (effort: ReasoningEffort) => void;
  /** Issue #94: shown as a labelled 44px field row (the phone's options sheet). */
  wrap?: (select: ReactNode) => ReactNode;
}) {
  if (!support || support === "none") return null;
  const select = (
    <Select
      look={wrap ? "field" : "ghost"}
      aria-label={wrap ? undefined : "Thinking"}
      className={wrap ? "max-w-[60%]" : ""}
      title="How hard the model thinks about this message"
      value={value}
      onChange={(event) => onChange(event.target.value as ReasoningEffort)}
    >
      {effortChoices[support].map(([choice, label]) => (
        <option key={choice} value={choice}>
          {label}
        </option>
      ))}
    </Select>
  );
  return wrap ? wrap(select) : select;
}

/** A thinking model's progress: a live line while it thinks, a collapsed note once it answers. */
export function Reasoning({ text, thinking }: { text: string; thinking: boolean }) {
  return (
    <details className="group mb-2 text-sm text-muted">
      <summary className="cursor-pointer list-none select-none">
        <span className="flex items-center gap-1.5">
          <Brain aria-hidden className="size-3.5" />
          <span className={thinking ? "motion-safe:animate-pulse" : ""}>
            {thinking ? "Thinking…" : "Thought it over"}
          </span>
          <span className="text-xs underline group-open:hidden">show</span>
        </span>
        {/* The latest words, so a long think never looks frozen. */}
        {thinking && (
          <span aria-hidden className="mt-0.5 block truncate text-xs group-open:hidden">
            {text.slice(-160)}
          </span>
        )}
      </summary>
      <p className="mt-1 max-h-40 overflow-y-auto border-l-2 border-line pl-3 text-xs whitespace-pre-wrap">
        {text}
      </p>
    </details>
  );
}

/** Says where this conversation is processed, as decided by the daemon. */
export function PrivacyPill({
  locked,
  start,
  lastModel,
  cloudModel,
  cloudModels,
  target,
  compact = false,
}: {
  locked: boolean;
  start?: TurnStart;
  lastModel?: string | null;
  cloudModel: string | null;
  /** Any of these answering means the cloud answered, whichever profile it was. */
  cloudModels: readonly string[];
  target: RouteTarget;
  /**
   * Inside an `@container` (Quick Chat's narrow window): the secondary text appears only once the
   * container is 520px wide, so the pill never crowds the header at the 420px minimum.
   */
  compact?: boolean;
}) {
  const model = start?.model ?? lastModel;
  const detail = compact ? "hidden @[520px]:inline" : "";
  const badgeClass = compact ? "min-w-0 max-w-full overflow-hidden" : "";
  const cloud = start
    ? start.backend === "cloud"
    : Boolean(lastModel) && (lastModel === cloudModel || cloudModels.includes(lastModel ?? ""));
  let pill: ReactNode;
  if (locked) {
    pill = (
      <Badge tone="local" className={badgeClass}>
        <Lock aria-hidden className="size-3.5 shrink-0" />
        Local
        <span className={`font-normal ${detail}`}>Privacy locked</span>
      </Badge>
    );
  } else if (!model) {
    // Nothing has been decided yet.
    const local = target === "force_local" || !cloudModel;
    pill = (
      <Badge tone={local ? "local" : "neutral"} className={badgeClass}>
        {local ? "Local" : "Local or cloud"}
      </Badge>
    );
  } else {
    const Icon = cloud ? Cloud : HardDrive;
    pill = (
      <Badge tone={cloud ? "cloud" : "local"} className={badgeClass}>
        <Icon aria-hidden className="size-3.5 shrink-0" />
        {cloud ? "Cloud" : "Local"}
        <span className={`min-w-0 max-w-40 truncate font-normal ${compact ? detail : "max-sm:hidden"}`}>
          {model}
        </span>
      </Badge>
    );
  }
  return (
    <span role="status" className={compact ? "min-w-0 max-w-full" : "shrink-0"}>
      {pill}
    </span>
  );
}

/**
 * Changes when the user sends a message or opens another chat, and stays put when a finished
 * answer moves from the live turn into the stored messages, so that the end of a stream never
 * yanks back a reader who scrolled up.
 */
export function followKey(threadId: string | undefined, messages: Message[], turn?: Turn): string {
  const sent = messages.filter((message) => message.role === "user").length + (turn ? 1 : 0);
  return `${threadId ?? ""}:${sent}`;
}

/** Within this many pixels of the end, the transcript counts as pinned to the bottom. */
export const PIN_SLACK_PX = 40;

/** Whether a scroll box is close enough to its end to keep following new text. */
export function isPinned(el: { scrollHeight: number; scrollTop: number; clientHeight: number }) {
  return el.scrollHeight - el.scrollTop - el.clientHeight < PIN_SLACK_PX;
}

/**
 * Scrolls along with new text while pinned to the bottom, and stops fighting the user once they
 * scroll up: then a quiet "Jump to latest" pill brings them back. Sending a message (`follow`
 * changes) pins it again.
 *
 * Growth is noticed by a `ResizeObserver` on the content, not by watching props: streaming tokens
 * never reach this component, and `scrollHeight` is read at most once per frame, only while pinned.
 */
export function Transcript({
  active,
  follow,
  children,
}: {
  active: boolean;
  /** Changes when the user sends or opens another chat: re-pins to the bottom. */
  follow?: string;
  children: ReactNode;
}) {
  const box = useRef<HTMLDivElement>(null);
  const content = useRef<HTMLDivElement>(null);
  const pinnedRef = useRef(true);
  const [pinned, setPinned] = useState(true);
  const pin = (value: boolean) => {
    pinnedRef.current = value;
    setPinned(value);
  };
  useEffect(() => {
    pin(true);
  }, [follow]);
  useEffect(() => {
    if (pinnedRef.current) box.current?.scrollTo({ top: box.current.scrollHeight });
  }, [active, follow]);
  useEffect(() => {
    const el = box.current;
    const inner = content.current;
    if (!el || !inner || typeof ResizeObserver === "undefined") return;
    let frame: number | undefined;
    const observer = new ResizeObserver(() => {
      if (!pinnedRef.current || frame !== undefined) return;
      // One snap per frame however many resizes arrive; skipped if the user scrolled up since.
      frame = requestAnimationFrame(() => {
        frame = undefined;
        if (pinnedRef.current) el.scrollTop = el.scrollHeight;
      });
    });
    // The content grows as text streams; the box shrinks when the composer or window does.
    observer.observe(inner);
    observer.observe(el);
    return () => {
      observer.disconnect();
      if (frame !== undefined) cancelAnimationFrame(frame);
    };
  }, []);
  return (
    <div className="relative flex min-h-0 flex-1 flex-col">
      <div
        ref={box}
        onScroll={({ currentTarget }) => pin(isPinned(currentTarget))}
        className="min-h-0 flex-1 overflow-y-auto"
      >
        <div
          ref={content}
          className="mx-auto flex min-h-full max-w-3xl flex-col gap-6 px-4 py-6"
        >
          {children}
        </div>
      </div>
      {!pinned && (
        <button
          type="button"
          onClick={() => {
            pin(true);
            // Instant, not smooth: a smooth scroll fires onScroll mid-way and would unpin again
            // while an answer is still streaming.
            box.current?.scrollTo({ top: box.current.scrollHeight });
          }}
          className="absolute bottom-3 left-1/2 inline-flex min-h-8 -translate-x-1/2 items-center gap-1.5 rounded-full border border-line-strong bg-panel/90 px-3 text-xs font-medium text-muted shadow-lg backdrop-blur transition-colors hover:text-text"
        >
          <ArrowDown aria-hidden className="size-3.5" />
          Jump to latest
        </button>
      )}
    </div>
  );
}

/**
 * One message. The user's own is a compact right-aligned pill; an answer sits unboxed on the
 * reading canvas, with its model and a copy button underneath that show on hover (always on touch).
 */
export function Bubble({
  anchor,
  mine = false,
  note,
  copyText,
  speakText,
  speakKey,
  actions,
  header,
  latest = true,
  children,
}: {
  mine?: boolean;
  note?: string | null;
  /** The message's text, for the copy button (and an answer's Share). No button without it. */
  copyText?: string;
  /** What Read aloud reads, when not `copyText` (which may end with a summary of the cards). */
  speakText?: string;
  /** A stable key for the Read aloud button (the message id). No button without it. */
  speakKey?: string;
  /** More buttons for the action row (Edit & resend, Retry). */
  actions?: ReactNode;
  /** Above an answer: its turn activity pill. */
  header?: ReactNode;
  /** Issue #68: the element id a search hit scrolls to (`msg-<message id>`). */
  anchor?: string;
  /**
   * Issue #94: on a touchscreen the action row shows by default only under the latest reply; a
   * tap on an older message toggles it.
   */
  latest?: boolean;
  children: ReactNode;
}) {
  const [toggled, setToggled] = useState(false);
  /** The kind of pointer that pressed last: a click carries no reliable `pointerType` everywhere. */
  const pressedWith = useRef<string>(undefined);
  // Touch only: hidden (not merely transparent, so nothing invisible takes a tap) until shown.
  const touchRow = touchActionsShown(latest, toggled) ? "" : "[@media(hover:none)]:hidden";
  const onTap = (event: MouseEvent<HTMLElement>) => {
    if (latest) {
      pressedWith.current = undefined;
      return;
    }
    const target = event.target as Element;
    if (
      tapTogglesActions({
        pointerType: pressedWith.current,
        onInteractive: Boolean(target.closest?.(INTERACTIVE_SELECTOR)),
        selecting: Boolean(window.getSelection?.()?.toString()),
      })
    ) {
      setToggled((value) => !value);
    }
    pressedWith.current = undefined;
  };
  const onPress = (event: ReactPointerEvent<HTMLElement>) => {
    pressedWith.current = event.pointerType;
  };
  if (mine) {
    const bubble = (
      <article
        id={copyText || actions ? undefined : anchor}
        className="max-w-[85%] self-end rounded-2xl border border-accent/15 bg-[color-mix(in_oklab,var(--raised)_94%,var(--accent))] px-3.5 py-2 text-[0.9375rem] leading-[1.6] whitespace-pre-wrap wrap-anywhere"
      >
        {children}
      </article>
    );
    if (!copyText && !actions) return bubble;
    return (
      <div id={anchor} className="group/answer flex flex-col items-end" onPointerDown={onPress} onClick={onTap}>
        {bubble}
        <div className={`mt-1 flex min-h-7 items-center gap-0.5 ${touchRow}`}>
          {copyText && <CopyButton text={copyText} label="Copy message" />}
          {actions}
        </div>
      </div>
    );
  }
  return (
    <article
      id={anchor}
      className="group/answer"
      onPointerDown={copyText || actions ? onPress : undefined}
      onClick={copyText || actions ? onTap : undefined}
    >
      {header}
      <div className="text-[0.9375rem] leading-[1.6] wrap-anywhere">{children}</div>
      {(note || copyText || actions) && (
        <div className="mt-1.5 flex min-h-7 min-w-0 items-center gap-0.5">
          {note && <p className="mr-1.5 min-w-0 truncate font-mono text-xs text-muted">{note}</p>}
          <div className={`flex min-w-0 items-center gap-0.5 ${touchRow}`}>
            {copyText && <CopyButton text={copyText} label="Copy reply" />}
            {copyText && <ShareButton text={copyText} />}
            {copyText && (speakText ?? copyText).trim() && speakKey && (
              <ReadAloudButton speakKey={speakKey} text={speakText ?? copyText} />
            )}
            {actions}
          </div>
        </div>
      )}
      {speakKey && <ReadAloudNotice speakKey={speakKey} />}
    </article>
  );
}

/** A quiet icon button of a message's action row: shown on hover and focus, always on touch. */
const messageAction =
  "inline-flex size-7 shrink-0 items-center justify-center rounded-md text-muted opacity-0 [@media(hover:none)]:size-9 transition-[opacity,color,background-color] group-hover/answer:opacity-100 hover:bg-raised hover:text-text focus-visible:opacity-100 disabled:cursor-not-allowed disabled:text-muted/40 disabled:hover:bg-transparent [@media(hover:none)]:opacity-100";

/**
 * Issue #54: the 1-click "Ask Cloud" chip under the latest local reply. Always visible (not only on
 * hover), quiet, and the same fail-closed "Retry on cloud" path underneath: the daemon still
 * decides, and asks before anything it keeps behind consent leaves this machine.
 */
function AskCloudChip({ disabled, onClick }: { disabled: boolean; onClick: () => void }) {
  return (
    <button
      type="button"
      title={
        disabled
          ? "Ask the cloud model (after the current answer)"
          : "Ask the cloud model this again. Private topics ask you first."
      }
      disabled={disabled}
      onClick={onClick}
      className="ml-1 inline-flex h-7 shrink-0 items-center [@media(hover:none)]:h-9 gap-1 rounded-full border border-line px-2.5 text-xs font-medium text-muted transition-colors hover:border-line-strong hover:bg-raised hover:text-text disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-transparent"
    >
      <Cloud aria-hidden className="size-3.5" />
      Ask Cloud
    </button>
  );
}

function MessageActionButton({
  label,
  title,
  disabled,
  onClick,
  children,
}: {
  label: string;
  title: string;
  disabled: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={disabled ? `${title} (after the current answer)` : title}
      disabled={disabled}
      onClick={onClick}
      className={messageAction}
    >
      {children}
    </button>
  );
}

/**
 * A turn's behind-the-scenes work in one quiet pill, e.g. `Recalled 2 memories · 1 tool · Stayed
 * local`. Collapsed by default; opens a short breakdown of the route, privacy, memory and tools.
 * Everything in it is rendered as text.
 */
function TurnActivityPill({ activity }: { activity: TurnActivity }) {
  const [open, setOpen] = useState(false);
  const [forgotten, setForgotten] = useState<ReadonlySet<string>>(() => new Set());
  const id = useId();
  const summary = activitySummary(activity);
  if (!summary) return null;
  const locked = stayedLocal(activity);
  const Icon = locked ? Lock : activity.backend === "cloud" ? Cloud : ListChecks;
  return (
    <div className="mb-2 flex min-w-0 flex-col items-start">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        title={open ? "Hide what this turn did" : "Show what this turn did"}
        onClick={() => setOpen((value) => !value)}
        className="inline-flex min-h-7 max-w-full items-center gap-1.5 rounded-full border border-line px-2.5 text-xs text-muted transition-colors hover:bg-raised hover:text-text aria-expanded:bg-raised aria-expanded:text-text"
      >
        <Icon
          aria-hidden
          className={`size-3.5 shrink-0 ${locked ? "text-local" : ""}`}
        />
        <span className="min-w-0 truncate">{summary}</span>
        <ChevronDown
          aria-hidden
          className={`size-3.5 shrink-0 transition-transform ${open ? "rotate-180" : ""}`}
        />
      </button>
      {open && (
        <div
          id={id}
          className="mt-1.5 w-full max-w-md rounded-xl border border-line bg-panel px-3 py-2 text-xs"
        >
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1">
            {activityRows(activity).map((row, index) => (
              <Fragment key={`${row.label}-${index}`}>
                <dt className="text-muted">{row.label}</dt>
                <dd className="wrap-anywhere">{row.value}</dd>
              </Fragment>
            ))}
          </dl>
          {activity.recalled && (
            <RecalledList
              items={activity.recalled}
              forgotten={forgotten}
              onForgotten={(memId) => setForgotten((ids) => new Set(ids).add(memId))}
            />
          )}
          {activity.reasoning && (
            <div className="mt-2 border-t border-line pt-2">
              <p className="flex items-center gap-1.5 text-muted">
                <Brain aria-hidden className="size-3.5" />
                How it thought it over (the latest part)
              </p>
              <p className="mt-1 max-h-40 overflow-y-auto border-l-2 border-line pl-3 whitespace-pre-wrap text-muted">
                {activity.reasoning}
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/**
 * Issue #65: the records a turn recalled, each with its topic, and a 1-click `[Forget]` on a
 * memory, which deletes it for good and marks it forgotten here. Rendered as text.
 */
function RecalledList({
  items,
  forgotten,
  onForgotten,
}: {
  items: readonly RecalledItem[];
  forgotten: ReadonlySet<string>;
  onForgotten: (id: string) => void;
}) {
  const [pending, setPending] = useState<string>();
  const pendingRef = useRef<string | undefined>(undefined);
  const [error, setError] = useState<string>();

  async function forget(id: string) {
    if (pendingRef.current !== undefined || forgotten.has(id)) return;
    pendingRef.current = id;
    setPending(id);
    setError(undefined);
    try {
      await api.deleteMemory(id);
      onForgotten(id);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      pendingRef.current = undefined;
      setPending(undefined);
    }
  }

  return (
    <div className="mt-2 border-t border-line pt-2">
      <p className="text-muted">What it recalled</p>
      <ul aria-label="What this turn recalled" className="mt-1 flex flex-col gap-1">
        {items.map((item, index) => {
          const gone = item.id !== null && forgotten.has(item.id);
          return (
            <li key={`${item.id ?? item.label}-${index}`} className="flex min-w-0 items-center gap-1.5">
              <DomainBadge domain={item.domain} />
              <span className={`min-w-0 flex-1 truncate ${gone ? "text-muted line-through" : ""}`}>
                {item.label}
              </span>
              {canForget(item) &&
                (gone ? (
                  <span className="shrink-0 text-muted">Forgotten</span>
                ) : (
                  <button
                    type="button"
                    aria-label={`Forget the memory ${item.label}`}
                    title="Forget this memory for good"
                    disabled={pending !== undefined}
                    aria-busy={pending === item.id || undefined}
                    onClick={() => void forget(item.id)}
                    className="shrink-0 rounded-md px-1.5 py-0.5 text-muted hover:bg-raised hover:text-text disabled:opacity-50"
                  >
                    Forget
                  </button>
                ))}
            </li>
          );
        })}
      </ul>
      <ErrorNote>{error}</ErrorNote>
    </div>
  );
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(timer);
  }, [copied]);
  return (
    <button
      type="button"
      aria-label={copied ? "Copied" : label}
      title={copied ? "Copied" : label}
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(
          () => setCopied(true),
          () => {},
        );
      }}
      className="inline-flex size-7 shrink-0 items-center justify-center rounded-md text-muted opacity-0 [@media(hover:none)]:size-9 transition-[opacity,color,background-color] group-hover/answer:opacity-100 hover:bg-raised hover:text-text focus-visible:opacity-100 [@media(hover:none)]:opacity-100"
    >
      {copied ? (
        <Check aria-hidden className="size-3.5 text-local" />
      ) : (
        <Copy aria-hidden className="size-3.5" />
      )}
    </button>
  );
}

/**
 * Issue #71: hands a reply to the system share sheet (Web Share API). Rendered only where the
 * browser has one, so there is never a dead button. Closing the sheet is not an error.
 */
function ShareButton({ text }: { text: string }) {
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!failed) return;
    const timer = setTimeout(() => setFailed(false), 3000);
    return () => clearTimeout(timer);
  }, [failed]);
  if (!canNativeShare()) return null;
  const label = failed ? "Could not share" : "Share reply";
  return (
    <>
      <button
        type="button"
        aria-label={label}
        title={label}
        onClick={() => {
          setFailed(false);
          shareText({ text }).catch(() => setFailed(true));
        }}
        className={failed ? `${messageAction} opacity-100 text-danger` : messageAction}
      >
        <Share2 aria-hidden className="size-3.5" />
      </button>
      {failed && (
        <span role="status" className="text-xs text-danger">
          Could not share
        </span>
      )}
    </>
  );
}

/** Reads a reply aloud through the daemon's local voice, or stops it. */
function ReadAloudButton({ speakKey, text }: { speakKey: string; text: string }) {
  const player = useSyncExternalStore(replyPlayer.subscribe, replyPlayer.getSnapshot);
  const mine = player.key === speakKey ? player.phase : "idle";
  const label =
    mine === "playing" ? "Stop reading aloud" : mine === "loading" ? "Preparing audio…" : "Read aloud";
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      aria-pressed={mine !== "idle"}
      onClick={() => void replyPlayer.toggle(speakKey, text)}
      className={`inline-flex size-7 shrink-0 items-center justify-center rounded-md transition-[opacity,color,background-color] [@media(hover:none)]:size-9 hover:bg-raised hover:text-text focus-visible:opacity-100 [@media(hover:none)]:opacity-100 ${mine === "idle" ? "text-muted opacity-0 group-hover/answer:opacity-100" : "text-text opacity-100"}`}
    >
      {mine === "playing" ? (
        <Square aria-hidden className="size-3 fill-current" />
      ) : (
        <Volume2
          aria-hidden
          className={`size-3.5 ${mine === "loading" ? "motion-safe:animate-pulse" : ""}`}
        />
      )}
    </button>
  );
}

/**
 * Issue #66: what to do when the local model server is not running: send the prompt again, or (on
 * this machine) pick another model in Settings → Models & Voice.
 */
function LocalServerRecovery({
  busy,
  isRemote,
  onRetry,
}: {
  busy: boolean;
  isRemote: boolean;
  onRetry?: () => void;
}) {
  if (!onRetry && isRemote) return null;
  return (
    <div role="group" aria-label="Recover from the local model error" className="flex flex-wrap gap-2">
      {onRetry && (
        <Button disabled={busy} onClick={onRetry}>
          <RotateCcw aria-hidden className="size-4" /> Retry
        </Button>
      )}
      {!isRemote && (
        <Button onClick={() => openSettings("models")}>Open Models &amp; Voice</Button>
      )}
    </div>
  );
}

/**
 * Issue #95: calm recovery under `<ErrorNote>` when an image turn fails with `vision_unsupported`.
 * Desktop loopback with Ollama offers an explicit, owner-clicked 1-click install of the
 * recommended local vision model (never automatic) plus Settings → Models & Voice; paired devices
 * show the exact `ollama pull` command to run on the hub computer with a copy button.
 */
function VisionModelRecovery({
  isRemote,
  backend,
  recommendedModel,
  onInstalled,
}: {
  isRemote: boolean;
  backend?: LocalBackend;
  recommendedModel: string;
  onInstalled: () => void;
}) {
  const [pull, setPull] = useState<PullStatus | null>(null);
  const [pullBusy, setPullBusy] = useState(false);
  const [pullError, setPullError] = useState<string>();
  const [copied, setCopied] = useState(false);
  const onInstalledRef = useRef(onInstalled);
  onInstalledRef.current = onInstalled;

  useEffect(() => {
    if (pull?.state !== "running") return;
    let active = true;
    const timer = setInterval(() => {
      api.pullStatus().then(
        ({ pull: next }) => {
          if (!active) return;
          setPull(next);
          if (next?.state === "done") onInstalledRef.current();
        },
        () => {},
      );
    }, 1000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [pull?.state]);

  const command = `ollama pull ${recommendedModel}`;

  if (isRemote) {
    if (backend === "llama_server") {
      return (
        <div
          role="group"
          aria-label="Enable a local vision model on your computer"
          className="text-sm text-muted"
        >
          Load a vision-capable local model on your computer, then send the image again.
        </div>
      );
    }
    return (
      <div
        role="group"
        aria-label="Install a local vision model on your computer"
        className="flex flex-wrap items-center gap-2 text-sm text-muted"
      >
        <span>
          Run on your computer:{" "}
          <code className="rounded bg-raised px-1.5 py-0.5 font-mono text-xs text-text">
            {command}
          </code>
        </span>
        <Button
          onClick={() => {
            void navigator.clipboard?.writeText(command).then(
              () => {
                setCopied(true);
                setTimeout(() => setCopied(false), 2000);
              },
              () => {},
            );
          }}
        >
          {copied ? <Check aria-hidden className="size-4" /> : <Copy aria-hidden className="size-4" />}
          {copied ? "Copied" : "Copy command"}
        </Button>
      </div>
    );
  }

  const percent =
    pull?.total_bytes && pull.completed_bytes
      ? Math.round((100 * pull.completed_bytes) / pull.total_bytes)
      : null;

  async function installModel() {
    setPullBusy(true);
    setPullError(undefined);
    try {
      const { pull: started } = await api.pullModel(recommendedModel);
      setPull(started);
      if (started?.state === "done") onInstalledRef.current();
    } catch (cause) {
      setPullError(errorMessage(cause));
    } finally {
      setPullBusy(false);
    }
  }

  return (
    <div
      role="group"
      aria-label="Install a local vision model"
      className="flex flex-col items-start gap-2"
    >
      <div className="flex flex-wrap gap-2">
        {backend === "ollama" && (
          <Button
            disabled={pullBusy || pull?.state === "running" || pull?.state === "done"}
            onClick={() => void installModel()}
          >
            <Download aria-hidden className="size-4" />
            Install {recommendedModel}
          </Button>
        )}
        <Button onClick={() => openSettings("models")}>Open Models &amp; Voice</Button>
      </div>
      {pull?.state === "running" && (
        <p role="status" className="text-xs text-muted">
          Installing {pull.model}…
          {percent !== null ? ` ${percent}%` : pull.detail ? ` ${pull.detail}` : ""}
        </p>
      )}
      {pull?.state === "done" && (
        <p role="status" className="text-xs text-muted">
          Installed {pull.model}. Send your message again to view the image.
        </p>
      )}
      {(pullError || (pull?.state === "failed" && pull.detail)) && (
        <p role="alert" className="text-xs text-danger">
          {pullError ?? pull?.detail}
        </p>
      )}
    </div>
  );
}

/** The calm line under a reply that could not be read aloud (for example, the voice is off). */
function ReadAloudNotice({ speakKey }: { speakKey: string }) {
  const player = useSyncExternalStore(replyPlayer.subscribe, replyPlayer.getSnapshot);
  if (player.notice?.key !== speakKey) return null;
  return (
    <p role="status" className="mt-1 flex items-start gap-2 text-xs text-muted">
      <span className="min-w-0 flex-1">{player.notice.text}</span>
      <button
        type="button"
        aria-label="Dismiss"
        onClick={() => replyPlayer.dismiss()}
        className="inline-flex size-5 shrink-0 items-center justify-center rounded text-muted hover:bg-raised hover:text-text"
      >
        <X aria-hidden className="size-3" />
      </button>
    </p>
  );
}

const STARTER_ICONS: Record<StarterKind, LucideIcon> = {
  email: Mail,
  calendar: Calendar,
  finance: Wallet,
  smart_home: Lightbulb,
  media: Music,
  tasks: CheckSquare,
  notes: FileText,
  images: ImageIcon,
  general: MessageCircle,
};

/**
 * Issue #66: the domains connected on this hub, from the connection status routes. A route that
 * fails (or is not offered to a paired device) counts as nothing connected there.
 */
async function loadConnectedDomains(): Promise<Set<ConnectableDomain>> {
  const [connectors, google, hue, spotify] = await Promise.allSettled([
    api.connectorStatus(),
    api.googleStatus(),
    api.hueStatus(),
    api.spotifyStatus(),
  ]);
  const value = <T,>(result: PromiseSettledResult<T>) =>
    result.status === "fulfilled" ? result.value : undefined;
  return connectedDomains({
    connectors: value(connectors),
    google: value(google),
    hue: value(hue),
    spotify: value(spotify),
  });
}

/**
 * One-tap first questions for an empty chat. They are sent like any typed message. Issue #66: only
 * starters of connected domains, plus ones that work on any hub (shown once the status is read).
 */
export function StarterPrompts({ onPick }: { onPick: (prompt: string) => void }) {
  const isRemote = useRemote().mode === "remote";
  const connected = useResource(
    () => (isRemote ? Promise.resolve(new Set<ConnectableDomain>()) : loadConnectedDomains()),
    isRemote ? "remote" : "local",
    "starters",
  );
  const domains = isRemote ? new Set<ConnectableDomain>() : connected.data;
  if (!domains) return null;
  return (
    <ul aria-label="Suggestions" className="grid w-full grid-cols-1 gap-2 text-left sm:grid-cols-2">
      {pickStarters(domains).map(({ kind, label, prompt }) => {
        const Icon = STARTER_ICONS[kind];
        return (
          <li key={prompt}>
            <button
              type="button"
              onClick={() => onPick(prompt)}
              className="hairline-top flex w-full flex-col gap-1 rounded-xl border border-line bg-panel px-3.5 py-3 text-left transition-colors hover:border-line-strong hover:bg-raised"
            >
              <span className="flex items-center gap-1.5 text-xs font-medium text-muted">
                <span className={`grid size-5 shrink-0 place-items-center rounded-md ${INK_WELL[kindInk(kind)]}`}>
                  <Icon aria-hidden className="size-3.5" />
                </span>
                {label}
              </span>
              <span className="text-text">{prompt}</span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}

export function ConsentCard({
  question,
  onAnswer,
  onCancel,
}: {
  question: ConsentQuestion;
  onAnswer: (allow: boolean) => void;
  onCancel: () => void;
}) {
  const left = useSecondsLeft(question.expires_at);
  const cost = question.est_cost_usd < 0.001 ? "<$0.001" : `~$${question.est_cost_usd.toFixed(3)}`;
  return (
    <section
      aria-label="Permission to use the cloud"
      className="flex flex-col gap-3 rounded-xl border border-ask/50 bg-panel p-4"
    >
      <div>
        <h2 className="font-semibold">
          Send this conversation to {question.cloud_model ?? "the cloud model"}?
        </h2>
        <p className="mt-1 text-muted">
          It touches{" "}
          <strong className="font-medium text-text">
            {question.domains.map((domain) => domainLabel[domain]).join(", ")}
          </strong>
          , which your settings keep here unless you agree. Nothing has been sent yet.
        </p>
        {question.retrieved_count > 0 && (
          <p className="mt-1 text-muted">
            {question.retrieved_count} saved record{question.retrieved_count === 1 ? "" : "s"} from
            this machine would go along with it.
          </p>
        )}
        {question.trust === "untrusted_external" && (
          <p className="mt-1 text-ask">It also contains text from external sources.</p>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button look="primary" onClick={() => onAnswer(false)}>
          <HardDrive aria-hidden className="size-4" />
          Keep local
        </Button>
        <Button disabled={left === 0} onClick={() => onAnswer(true)}>
          <Cloud aria-hidden className="size-4 text-cloud" />
          Allow cloud once ({cost})
        </Button>
        <Button look="ghost" onClick={onCancel}>
          Edit message
        </Button>
      </div>
      {left === 0 && (
        <p className="text-muted">This question has expired. Edit the message to ask again.</p>
      )}
    </section>
  );
}

function Composer({
  draft,
  onDraft,
  inputRef,
  editing,
  onCancelEdit,
  onRecallLast,
  onSubmit,
  onStop,
  waiting,
  files,
  onRemoveFile,
  onFiles,
  canSend,
  notice,
  trailing,
  options,
  children,
}: {
  draft: string;
  onDraft: (draft: string) => void;
  inputRef: RefObject<HTMLTextAreaElement | null>;
  /** An earlier message is loaded for "Edit & resend". */
  editing: boolean;
  onCancelEdit: () => void;
  /** Issue #82: ↑ in an empty composer; loads the last sent message, `false` if there is none. */
  onRecallLast?: () => boolean;
  onSubmit: () => void;
  onStop?: () => void;
  waiting: boolean;
  files: readonly PendingAttachment[];
  onRemoveFile: (id: string) => void;
  /** Files pasted or picked here (images and text attach; `.wav` memos are transcribed). */
  onFiles: (files: File[]) => void;
  canSend: boolean;
  notice?: string;
  /** The live mic, once for the phone's row (`mobile`) and once for the wide bar. */
  trailing?: (mobile: boolean) => ReactNode;
  /**
   * Issue #94: the phone's `+` options, in a bottom sheet of 44px rows (clear of the keyboard,
   * never a clipped popover). `close` dismisses the sheet.
   */
  options: (close: () => void) => ReactNode;
  /** The wide composer bar's inline controls. */
  children: ReactNode;
}) {
  const [optionsOpen, setOptionsOpen] = useState(false);
  const closeOptions = () => setOptionsOpen(false);

  function onKeyDown(event: KeyboardEvent) {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      onSubmit();
    } else if (event.key === "Escape" && editing) {
      event.preventDefault();
      onCancelEdit();
    } else if (
      onRecallLast &&
      recallsLastMessage(
        {
          key: event.key,
          altKey: event.altKey,
          ctrlKey: event.ctrlKey,
          metaKey: event.metaKey,
          shiftKey: event.shiftKey,
          isComposing: event.nativeEvent.isComposing,
        },
        { draft, files: files.length, busy: waiting, editing },
      ) &&
      onRecallLast()
    ) {
      event.preventDefault();
    }
  }
  return (
    <>
      <form
        // Issue #64: on a phone the conversation hides the tab bar, so the composer is the bottom
        // edge and clears the gesture bar itself.
        className="mx-auto w-full max-w-3xl px-2.5 pt-1 pb-[calc(0.5rem+var(--safe-bottom))] md:px-4 md:pb-4"
        onSubmit={(event) => {
          event.preventDefault();
          onSubmit();
        }}
      >
        {editing && (
          <div
            role="status"
            className="mb-1.5 flex items-center gap-2 rounded-xl border border-line bg-panel py-1 pr-1 pl-3 text-xs text-muted"
          >
            <Pencil aria-hidden className="size-3.5 shrink-0" />
            <span className="min-w-0 grow">
              Editing an earlier message. It sends as a new message; the original stays.
            </span>
            <button
              type="button"
              onClick={onCancelEdit}
              className="inline-flex min-h-7 shrink-0 items-center rounded-md px-2 font-medium text-text transition-colors hover:bg-raised"
            >
              Cancel
            </button>
          </div>
        )}
        {notice && (
          <p role="status" className="mb-1.5 px-2 text-xs text-ask">
            {notice}
          </p>
        )}
        <div className="rounded-[24px] border border-line bg-panel shadow-lg transition-colors focus-within:border-accent/45 md:rounded-2xl">
          <AttachmentChips files={files} onRemove={onRemoveFile} className="px-2.5 pt-2 md:px-3" />
          <div className="flex items-end gap-1 px-1.5 py-1 md:block md:p-0">
            <button
              type="button"
              onClick={() => setOptionsOpen((open) => !open)}
              aria-label="Chat options"
              aria-haspopup="dialog"
              aria-expanded={optionsOpen}
              className={`inline-flex size-8 shrink-0 items-center justify-center rounded-full text-muted transition-colors hover:bg-raised hover:text-text md:hidden ${optionsOpen ? "bg-raised text-text" : ""}`}
            >
              <Plus
                aria-hidden
                className={`size-4 transition-transform duration-150 ${optionsOpen ? "rotate-45" : ""}`}
              />
            </button>
            <textarea
              ref={inputRef}
              aria-label="Message"
              placeholder="Ask anything…"
              rows={1}
              className="field-sizing-content max-h-36 min-h-8 w-full flex-1 resize-none bg-transparent px-1.5 py-1 text-[0.9375rem] leading-[1.5] outline-none placeholder:text-muted md:max-h-48 md:min-h-[3.25rem] md:px-4 md:pt-3 md:pb-1 md:leading-[1.6]"
              value={draft}
              onChange={(event) => onDraft(event.target.value)}
              onKeyDown={onKeyDown}
              onPaste={(event) => {
                // Only a paste of files (a screenshot, a copied image or file) attaches; text pastes.
                const pasted = pastedFiles(event.clipboardData);
                if (pasted.length === 0) return;
                event.preventDefault();
                onFiles(pasted);
              }}
            />
            <div className="flex shrink-0 items-center gap-0.5 md:hidden">
              <AttachButton onFiles={onFiles} />
              {trailing?.(true)}
              <SendButton onStop={onStop} disabled={waiting || !canSend} />
            </div>
          </div>
          <div className="hidden flex-wrap items-center gap-0.5 px-2 pb-2 md:flex">
            {children}
            <AttachButton onFiles={onFiles} />
            {trailing?.(false)}
            <SendButton onStop={onStop} disabled={waiting || !canSend} />
          </div>
        </div>
      </form>
      <BottomSheet
        open={optionsOpen}
        onClose={closeOptions}
        title="Chat options"
        actions={
          <Button look="primary" onClick={closeOptions}>
            Done
          </Button>
        }
      >
        <div className="flex flex-col divide-y divide-line">{options(closeOptions)}</div>
      </BottomSheet>
    </>
  );
}

/** Issue #94: one 44px row of the phone's chat options sheet: a label and its control. */
function OptionRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="flex min-h-11 items-center justify-between gap-3 py-1">
      <span className="shrink-0 text-sm text-muted">{label}</span>
      {children}
    </label>
  );
}

/** The round `↑` send button, or `■` stop while an answer streams. */
export function SendButton({
  onStop,
  disabled,
  small = false,
}: {
  onStop?: () => void;
  disabled: boolean;
  small?: boolean;
}) {
  const size = small ? "size-7" : "size-8";
  return onStop ? (
    <button
      key="stop"
      type="button"
      aria-label="Stop"
      onClick={onStop}
      className={`ml-auto inline-flex ${size} shrink-0 items-center justify-center rounded-full border border-line-strong bg-raised text-text transition-colors hover:bg-panel`}
    >
      <Square aria-hidden className="size-3 fill-current" />
    </button>
  ) : (
    <button
      key="send"
      type="submit"
      aria-label="Send"
      disabled={disabled}
      className={`ml-auto inline-flex ${size} shrink-0 items-center justify-center rounded-full bg-text text-bg shadow-xs transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-25`}
    >
      <ArrowUp aria-hidden className={small ? "size-3.5" : "size-4"} strokeWidth={2.5} />
    </button>
  );
}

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
function LiveMicButton({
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

/**
 * The files attached to the next message (Issue #45; Quick Chat too since #51), as a
 * `useSyncExternalStore` source. Image thumbnails are object URLs, revoked when a chip is removed,
 * when the message is sent, when the chat is left and when the view goes away.
 */
export function useAttachmentTray() {
  const [tray] = useState(() =>
    createAttachmentTray({
      createUrl: (blob) => URL.createObjectURL(blob),
      revokeUrl: (url) => URL.revokeObjectURL(url),
    }),
  );
  // Revokes the thumbnails' object URLs on unmount. `clear`, not `dispose`: the listeners belong to
  // `useSyncExternalStore`, which unsubscribes itself (and resubscribes after a StrictMode remount).
  useEffect(() => () => void tray.clear(), [tray]);
  const files = useSyncExternalStore(tray.subscribe, tray.getSnapshot);
  return { tray, files };
}

/**
 * A drop zone for files: spread `handlers` on its element and show `<DropOverlay />` while
 * `dropping`. Drags of text or links pass through untouched. `onFiles` may change every render.
 */
export function useFileDrop(onFiles: (files: File[]) => void) {
  const dragDepth = useRef(createDragCounter());
  const [dropping, setDropping] = useState(false);
  const latest = useRef(onFiles);
  latest.current = onFiles;
  // A drag can end without a `dragleave`/`drop` on the zone (dropped elsewhere, Esc, the window
  // losing focus): the overlay must not stay up then.
  useEffect(() => {
    if (!dropping) return;
    const reset = () => setDropping(dragDepth.current.reset());
    const events = ["blur", "dragend", "drop"] as const;
    for (const name of events) window.addEventListener(name, reset);
    return () => {
      for (const name of events) window.removeEventListener(name, reset);
    };
  }, [dropping]);
  const handlers = {
    onDragEnter(event: DragEvent) {
      if (!dragHasFiles(event.dataTransfer?.types)) return;
      event.preventDefault();
      setDropping(dragDepth.current.enter());
    },
    onDragOver(event: DragEvent) {
      if (!dragHasFiles(event.dataTransfer?.types)) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = "copy";
    },
    onDragLeave(event: DragEvent) {
      if (dragHasFiles(event.dataTransfer?.types)) setDropping(dragDepth.current.leave());
    },
    onDrop(event: DragEvent) {
      if (!dragHasFiles(event.dataTransfer?.types)) return;
      event.preventDefault();
      setDropping(dragDepth.current.reset());
      latest.current(filesOf(event.dataTransfer));
    },
  };
  return { dropping, handlers };
}

/** Covers a drop zone (a `relative` element) while files are dragged over it. */
export function DropOverlay() {
  return (
    <div
      role="status"
      className="pointer-events-none absolute inset-2 z-20 flex items-center justify-center gap-2 rounded-2xl border-2 border-dashed border-local/60 bg-bg/85 px-6 text-center text-sm font-medium text-local backdrop-blur-sm"
    >
      <Paperclip aria-hidden className="size-4 shrink-0" />
      {DROP_HINT}
    </div>
  );
}

/** The composer's removable file chips, with a thumbnail for each image. */
export function AttachmentChips({
  files,
  onRemove,
  className = "",
}: {
  files: readonly PendingAttachment[];
  onRemove: (id: string) => void;
  className?: string;
}) {
  if (files.length === 0) return null;
  return (
    <ul aria-label="Files to send" className={`flex flex-wrap gap-1.5 ${className}`}>
      {files.map((file) => (
        <li
          key={file.id}
          className="flex max-w-60 min-w-0 items-center gap-1.5 rounded-xl border border-line bg-raised py-1 pr-1 pl-1 text-xs"
        >
          {file.previewUrl ? (
            <img src={file.previewUrl} alt="" className="size-7 shrink-0 rounded-md object-cover" />
          ) : (
            <FileText aria-hidden className="ml-1 size-4 shrink-0 text-muted" />
          )}
          <span className="min-w-0 truncate" title={file.name}>
            {file.name}
          </span>
          <span className="shrink-0 text-muted tabular-nums">{formatSize(file.size)}</span>
          <button
            type="button"
            aria-label={`Remove ${file.name}`}
            title="Remove"
            onClick={() => onRemove(file.id)}
            className="inline-flex size-6 shrink-0 items-center justify-center rounded-md text-muted transition-colors hover:bg-panel hover:text-text"
          >
            <X aria-hidden className="size-3.5" />
          </button>
        </li>
      ))}
    </ul>
  );
}

/** The paperclip: picks images, text files or `.wav` memos to add to the next message. */
export function AttachButton({ onFiles }: { onFiles: (files: File[]) => void }) {
  const input = useRef<HTMLInputElement>(null);
  return (
    <>
      <input
        ref={input}
        type="file"
        multiple
        accept="image/png,image/jpeg,image/webp,application/pdf,.pdf,text/*,.md,.csv,.tsv,.json,.txt,.wav,audio/wav"
        hidden
        onChange={(event) => {
          const picked = Array.from(event.target.files ?? []);
          event.target.value = "";
          onFiles(picked);
        }}
      />
      <button
        type="button"
        aria-label="Attach files"
        title="Attach images, PDFs or text files. They stay on this machine."
        onClick={() => input.current?.click()}
        className="inline-flex size-8 items-center justify-center rounded-full text-muted transition-colors hover:bg-raised hover:text-text"
      >
        <Paperclip aria-hidden className="size-4" />
      </button>
    </>
  );
}

/** Picks a WAV file and hands it over. */
function MemoButton({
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

function MemoNote({ memo, onClose }: { memo: MemoState; onClose: () => void }) {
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
