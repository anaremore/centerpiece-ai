import { lazy, Suspense, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { flushSync } from "react-dom";
import {
  api,
  type ChatRequest,
  type Domain,
  type Failover,
  type Message,
  type ReasoningEffort,
  type RouteTarget,
  type SearchHit,
  type Space,
  type Thread,
} from "../api";
import {
  ATTACHMENT_ONLY_PROMPT,
  attachmentDomains,
  encodeAttachments,
  type PendingAttachment,
  sortFiles,
} from "../attachments";
import {
  clearFocusMessage,
  FOCUS_MESSAGE_EVENT,
  requestFocusMessage,
  takeFocusMessage,
} from "../components/chatSearch";
import {
  ARCHIVE_CHAT_EVENT,
  NEW_CHAT_EVENT,
  OPEN_THREAD_EVENT,
  takePendingOpenThread,
} from "../components/commandPaletteModel";
import type { ApprovalPrompt } from "../components/inlineApprovalModel";
import { ProposalStrip, useProfileInline } from "../components/profile";
import { message as errorMessage, openSettings, useResource } from "../hooks";
import { canNativeShare } from "../lib/share";
import { appendTranscript } from "../micRecorder";
import { useRemote } from "../relay/remote";
import { cameFromChatList, type ChatRoute } from "../settingsRoute";
import { createStreamStore } from "../streamStore";
import { withoutThread } from "./chatListModel";
import {
  activityFromTurn,
  canRetryOnCloud,
  canStartTurn,
  editableText,
  isRetryablePrompt,
  lastUserMessage,
  promptBefore,
  retryTarget,
  type TurnActivity,
  type TurnOrigin,
} from "./turnActivity";
import { composerRoute } from "./turnRouting";
import { DropOverlay, useAttachmentTray, useFileDrop } from "./chat/Attachments";
import { ChatHeader } from "./chat/ChatHeader";
import { ChatTranscript } from "./chat/ChatTranscript";
import { ChatComposer } from "./chat/ComposerBar";
import { PrivacyPill, richer } from "./chat/PrivacyControls";
import { replyPlayer } from "./chat/replyPlayer";
import { isSpaceLocalOnly } from "./chat/spacesModel";
import {
  ArchivedUndoToast,
  ChatList,
  DeleteThreadSheet,
  DesktopThreadRail,
  ThreadActionsSheet,
} from "./chat/ThreadSidebar";
import { flashMessage } from "./chat/Transcript";
import { type MessageAction, NO_MODELS, type Turn } from "./chat/types";
import { useThreadList } from "./chat/useThreadList";
import { type Unsettled, useTurnStream } from "./chat/useTurnStream";
import { useVoiceMemo } from "./chat/useVoiceMemo";

const SpaceModal = lazy(() => import("./chat/SpaceModal"));
const AskCloudModal = lazy(() => import("./chat/AskCloudModal"));

/** The browser's own idea of whether it is online. */
function subscribeOnline(onChange: () => void) {
  window.addEventListener("online", onChange);
  window.addEventListener("offline", onChange);
  return () => {
    window.removeEventListener("online", onChange);
    window.removeEventListener("offline", onChange);
  };
}

/** Top-level, so the memoized messages that receive it never re-render for a new callback. */
function openConnections() {
  openSettings("connections");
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
  // Issue #107 (`ADR-072`): taint-scoped Spaces & lazy modal state.
  const spaces = useResource(api.listSpaces);
  const [selectedSpaceId, setSelectedSpaceId] = useState<string>();
  const [spaceModal, setSpaceModal] = useState<{ open: true; space?: Space }>();
  // Issue #91 (`ADR-074`): lazy modal state for "Ask Cloud (De-identified)…".
  const [askCloudTarget, setAskCloudTarget] = useState<{ threadId: string; message: Message }>();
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
  const online = useSyncExternalStore(subscribeOnline, () => navigator.onLine);
  const unsettled = useRef<Unsettled>(undefined);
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

  const [draft, setDraft] = useState("");
  const { memo, setMemo, transcribeWav, sendMemo } = useVoiceMemo(setDraft);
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

  const list = useThreadList({
    thread,
    setThread,
    messages,
    setError,
    setActivities,
    startClean,
    leftChat,
  });

  /** Attaches images and text files; `.wav` memos are transcribed in RAM into the draft instead. */
  function addFiles(listFiles: readonly File[]) {
    if (listFiles.length === 0) return;
    const { attach, wav, rejected } = sortFiles(listFiles);
    const refused = [...rejected, ...tray.add(attach).rejected];
    setFileNote(refused.length > 0 ? refused.join(" ") : undefined);
    for (const file of wav) void transcribeWav(file);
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
   * Issue #68: opens a search hit's chat, scrolled to its message (a title hit just opens it).
   */
  function openHit(hit: SearchHit) {
    if (hit.message_id) requestFocusMessage(hit.thread_id, hit.message_id);
    else clearFocusMessage();
    if (hit.thread_id !== shownId.current) openByIdRef.current(hit.thread_id);
    onRoute(hit.thread_id);
  }

  // "Archive current chat" from the command palette.
  const archiveCurrentRef = useRef(() => {});
  archiveCurrentRef.current = () => {
    if (thread) void list.archiveThread(thread);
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
    setThread(
      list.activeThreads.find((t) => t.id === id) ?? list.archived.data?.find((t) => t.id === id),
    );
    setMessages([]);
    void refresh(id, signal);
    list.reloadRail();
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
    if (!canStartTurn(Boolean(turn), sending) || cloudBlocked || encoding.current) return;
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
    sentFiles?: readonly PendingAttachment[],
  ) {
    const text = request.message;
    const signal = shown.current.signal;
    profile.setUpdate(undefined);
    setError(undefined);
    setUnreachable(undefined);
    setVisionRecovery(false);
    stream.reset();
    setTurn({ request, origin, files: sentFiles });
    if (!thread) {
      const title = text || (sentFiles ?? []).map((file) => file.name).join(", ");
      try {
        const created = await api.createThread(
          title.replace(/\s+/g, " ").slice(0, 60),
          selectedSpaceId,
        );
        if (signal.aborted) return;
        request.thread_id = created.id;
        shownId.current = created.id;
        setThread(created);
        list.threads.mutate((page) => ({
          threads: [created, ...withoutThread(page?.threads ?? [], created.id)],
          next_cursor: page?.next_cursor ?? null,
          has_more: page?.has_more ?? false,
        }));
        // `/chat/new` becomes `/chat/<id>` in place, so Back returns to the list in one step.
        if (routeRef.current === "new") onRouteRef.current(created.id, true);
      } catch (cause) {
        if (signal.aborted) return;
        setError(errorMessage(cause));
        takeBack(request, origin, sentFiles);
        return;
      }
    }
    await run(request, origin, sentFiles);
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
    if (origin === "retry_cloud" && headerSpaceLocalOnly) return;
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
    else if (action.kind === "ask_cloud_deidentified") {
      if (thread && !turn) setAskCloudTarget({ threadId: thread.id, message: action.message });
    } else retry(action.message, action.origin);
  };
  const [onMessageAction] = useState(
    () => (action: MessageAction) => messageActionRef.current(action),
  );

  const { run, checkNow, reconnecting } = useTurnStream({
    shown,
    unsettled,
    stream,
    turn,
    setTurn,
    setError,
    setUnreachable,
    setVisionRecovery,
    setApprovals,
    setFailover,
    setActivities,
    profile,
    reloadThreads: list.reloadThreads,
    refresh,
    takeBack,
  });

  async function stop(id: string) {
    // Issue #67: closing the stream no longer stops the hub's answer; this does. If it cannot
    // reach the hub, the answer is finished and stored instead.
    const cancelled = api.cancelThread(id).catch(() => undefined);
    const signal = leave({ keepFiles: true });
    await cancelled;
    // Gives the daemon a moment to notice and to store what was written so far.
    await new Promise((resolve) => setTimeout(resolve, 300));
    await refresh(id, signal);
    list.reloadThreads();
  }

  function answerConsent({ request, question, origin, files: sentFiles }: Turn, allow: boolean) {
    void run(
      allow
        ? { ...request, consent_token: question?.consent_token }
        : { ...request, consent_token: undefined, target: "force_local" },
      origin,
      sentFiles,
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
  // Attached files keep the message on this machine: the preview says so before it is sent.
  const attachedDomains = attachmentDomains(files);
  const filesBlocked = files.length > 0 && target === "force_cloud";

  const spaceItems = spaces.data?.spaces ?? [];
  const headerSpace = thread
    ? spaceItems.find((s) => s.id === thread.space_id)
    : spaceItems.find((s) => s.id === selectedSpaceId);
  const headerSpaceLocalOnly = headerSpace ? isSpaceLocalOnly(headerSpace, policy.data) : false;
  const spaceBlocksCloud = headerSpaceLocalOnly && target === "force_cloud";
  const cloudBlocked = filesBlocked || spaceBlocksCloud;

  const replyingId = turn && !turn.question ? thread?.id : undefined;
  // Issue #94: a touchscreen shows the action row of this reply alone until another is tapped.
  const latestReply = messages.findLastIndex((message) => message.role === "assistant");
  const privacyPill = (
    <PrivacyPill
      locked={composer.pillLocked || headerSpaceLocalOnly || (!turn && files.length > 0)}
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
      <DesktopThreadRail
        hidden={threadsHidden}
        spaces={spaceItems}
        selectedSpaceId={selectedSpaceId}
        policy={policy.data}
        onSelectSpace={setSelectedSpaceId}
        onCreateSpace={isRemote ? undefined : () => setSpaceModal({ open: true })}
        onEditSpace={isRemote ? undefined : (space) => setSpaceModal({ open: true, space })}
        activeThreads={list.activeThreads}
        archivedThreads={list.archived.data ?? []}
        currentId={thread?.id}
        renaming={list.renaming}
        railQuery={list.railQuery}
        onRailQuery={list.setRailQuery}
        railSearchQuery={list.railSearch.query}
        railHits={list.railHits}
        canLoadMore={Boolean(list.moreCursor)}
        loadingMore={list.loadingMore}
        archivedOpen={list.archivedOpen}
        onToggleArchived={() => list.setArchivedOpen((open) => !open)}
        error={list.threads.error ?? list.railError}
        onNew={() => newChat()}
        onOpen={openFromList}
        onOpenHit={openHit}
        onLoadMore={() => void list.loadMore()}
        onStartRename={list.setRenaming}
        onRename={(item, title) => void list.renameThread(item, title)}
        onCancelRename={() => list.setRenaming(undefined)}
        onArchive={(item) => void list.archiveThread(item)}
        onUnarchive={(item) => void list.unarchiveThread(item)}
        onDelete={list.setDeleting}
      />
      <ChatList
        className={onList ? "flex md:hidden" : "hidden"}
        spaces={spaceItems}
        selectedSpaceId={selectedSpaceId}
        policy={policy.data}
        onSelectSpace={setSelectedSpaceId}
        onCreateSpace={isRemote ? undefined : () => setSpaceModal({ open: true })}
        onEditSpace={isRemote ? undefined : (space) => setSpaceModal({ open: true, space })}
        active={list.activeThreads}
        canLoadMore={Boolean(list.moreCursor)}
        loadingMore={list.loadingMore}
        onLoadMore={() => void list.loadMore()}
        onOpenHit={openHit}
        archived={list.archived.data ?? []}
        currentId={thread?.id}
        replyingId={replyingId}
        error={list.threads.error ?? list.railError}
        onOpen={openFromList}
        onMore={list.setActionsFor}
        onArchive={(item) =>
          void (item.archived_at ? list.unarchiveThread(item) : list.archiveThread(item))
        }
        onDelete={list.setDeleting}
        onNew={() => newChat()}
        onSpeak={() => newChat(true)}
      />
      <ThreadActionsSheet
        key={list.actionsFor?.id ?? ""}
        item={list.actionsFor}
        onClose={() => list.setActionsFor(undefined)}
        onRename={(item, title) => {
          list.setActionsFor(undefined);
          void list.renameThread(item, title);
        }}
        onArchive={(item) => {
          list.setActionsFor(undefined);
          void (item.archived_at ? list.unarchiveThread(item) : list.archiveThread(item));
        }}
        onExport={(item) => {
          list.setActionsFor(undefined);
          void list.exportThread(item);
        }}
        onShare={
          list.actionsFor && list.loadedChat(list.actionsFor) && canNativeShare()
            ? (item) => {
                list.setActionsFor(undefined);
                list.shareThread(item);
              }
            : undefined
        }
        onDelete={(item) => {
          list.setActionsFor(undefined);
          list.setDeleting(item);
        }}
      />
      <DeleteThreadSheet
        deleting={list.deleting}
        busy={list.deleteBusy}
        onCancel={() => list.setDeleting(undefined)}
        onConfirm={(item) => void list.deleteThread(item)}
      />

      <section
        aria-label="Conversation"
        className={`relative flex min-h-0 min-w-0 flex-1 flex-col ${onList ? "max-md:hidden" : ""}`}
        {...drop.handlers}
      >
        {drop.dropping && <DropOverlay />}
        <ChatHeader
          thread={thread}
          activeSpace={headerSpace}
          spaceLocalOnly={headerSpaceLocalOnly}
          onEditSpace={isRemote ? undefined : (space) => setSpaceModal({ open: true, space })}
          hasMessages={messages.length > 0}
          threadsHidden={threadsHidden}
          isRemote={isRemote}
          online={online}
          reconnecting={reconnecting}
          privacyPill={privacyPill}
          onBack={backToList}
          onToggleThreads={toggleThreads}
          onNewChat={() => newChat()}
          onExport={(item) => void list.exportThread(item)}
          onOpenActions={list.setActionsFor}
        />

        <ChatTranscript
          active={active}
          thread={thread}
          messages={messages}
          turn={turn}
          stream={stream}
          liveActivity={liveActivity}
          activities={activities}
          latestReply={latestReply}
          busy={busy}
          cloudModel={cloudModel}
          cloudModels={cloudModels}
          policy={policy.data}
          localModels={localModels.data}
          isRemote={isRemote}
          error={error}
          unreachable={unreachable}
          visionRecovery={visionRecovery}
          approvals={approvals}
          failover={failover}
          memo={memo}
          profile={profile}
          onOpenSettings={openConnections}
          onOpenApprovals={openApprovals}
          onPickStarter={(prompt) => void submit(prompt)}
          onMessageAction={onMessageAction}
          onAnswerConsent={answerConsent}
          onCancelConsent={(currentTurn) =>
            takeBack(currentTurn.request, currentTurn.origin, currentTurn.files)
          }
          onCheckNow={() => void checkNow()}
          onDismissFailover={() => setFailover(undefined)}
          onDismissMemo={() => setMemo(undefined)}
          onRetryUnreachable={(request) => void begin({ ...request, consent_token: undefined })}
          onVisionModelInstalled={() => void localModels.reload()}
        />

        {profile.proposal && (
          <ProposalStrip
            proposal={profile.proposal}
            busy={profile.busy}
            onDecide={(decision) =>
              profile.proposal && void profile.decide(profile.proposal.id, decision)
            }
          />
        )}

        <ChatComposer
          active={active}
          onList={onList}
          draft={draft}
          onDraft={setDraft}
          inputRef={composerInput}
          micStart={micStart}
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
          canSend={(Boolean(draft.trim()) || files.length > 0) && !cloudBlocked}
          notice={
            filesBlocked
              ? "Attached files stay on this machine, so this message can't go to the cloud model. Choose Auto or Local model."
              : spaceBlocksCloud
                ? "This Space stays on this machine, so messages can't go to the cloud model. Choose Auto or Local model."
                : fileNote
          }
          spaceLocalOnly={headerSpaceLocalOnly}
          onTranscript={(text) => setDraft((current) => appendTranscript(current, text))}
          onMicError={(message) => setMemo({ kind: "failed", name: "recording", message })}
          override={override}
          onOverride={setOverride}
          useMemory={useMemory}
          onUseMemory={setUseMemory}
          composerTarget={composer.target}
          pickerDisabled={composer.pickerDisabled}
          target={target}
          onTarget={setTarget}
          cloudModel={cloudModel}
          localModels={localModels.data}
          localModel={localModel}
          onLocalModel={setLocalModel}
          effortSupport={effortSupport}
          effort={effort}
          onEffort={setEffort}
          memo={memo}
          onSendMemo={(file) => void sendMemo(file)}
          turnStart={turn?.start}
          policy={policy.data}
          attachedDomains={attachedDomains}
        />
      </section>
      <ArchivedUndoToast archivedUndo={list.archivedUndo} onUndo={list.undoArchive} />
      {askCloudTarget && (
        <Suspense fallback={null}>
          <AskCloudModal
            key={`${askCloudTarget.threadId}:${askCloudTarget.message.id}`}
            open
            threadId={askCloudTarget.threadId}
            message={askCloudTarget.message}
            onClose={() => setAskCloudTarget(undefined)}
            onCompleted={(result) => {
              setAskCloudTarget(undefined);
              setMessages((prev) =>
                prev.some((m) => m.id === result.message.id) ? prev : [...prev, result.message],
              );
              list.reloadRail();
            }}
          />
        </Suspense>
      )}
      {!isRemote && spaceModal && (
        <Suspense fallback={null}>
          <SpaceModal
            key={spaceModal.space?.id ?? "new"}
            open
            space={spaceModal.space}
            availableSources={spaces.data?.available_sources ?? []}
            policy={policy.data}
            onClose={() => setSpaceModal(undefined)}
            onSaved={(saved, created) => {
              setSpaceModal(undefined);
              if (created) setSelectedSpaceId(saved.id);
              void spaces.reload();
            }}
            onDeleted={(deletedId) => {
              setSpaceModal(undefined);
              if (selectedSpaceId === deletedId) setSelectedSpaceId(undefined);
              setThread((prev) =>
                prev && prev.space_id === deletedId ? { ...prev, space_id: null } : prev,
              );
              void spaces.reload();
              list.reloadRail();
            }}
          />
        </Suspense>
      )}
    </div>
  );
}
