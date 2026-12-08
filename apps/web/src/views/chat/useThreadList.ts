import { type Dispatch, type SetStateAction, useEffect, useRef, useState } from "react";
import { api, type Message, type Thread } from "../../api";
import { useBrand } from "../../brand";
import { message as errorMessage, useResource } from "../../hooks";
import { formatThreadAsMarkdown, markdownFileName } from "../../lib/exportModel";
import { downloadText, shareText } from "../../lib/share";
import { createUndoSlot } from "../archiveUndo";
import { filterThreads, mergeThreadPages, visibleHits, withoutThread } from "../chatListModel";
import type { TurnActivity } from "../turnActivity";
import { useChatSearch } from "./ThreadSidebar";

/** Issue #68: the first page of active chats; older pages load on demand (`Load more`). */
const loadActiveThreads = () => api.threadPage();
const loadArchivedThreads = () => api.threads({ archived: true });

/**
 * Manages the active/archived thread lists, desktop rail search, pagination, undo-able archive,
 * rename, permanent delete, and Markdown export/share.
 */
export function useThreadList({
  thread,
  setThread,
  messages,
  setError,
  setActivities,
  startClean,
  leftChat,
}: {
  thread?: Thread;
  setThread: Dispatch<SetStateAction<Thread | undefined>>;
  messages: Message[];
  setError: Dispatch<SetStateAction<string | undefined>>;
  setActivities: Dispatch<SetStateAction<ReadonlyMap<string, TurnActivity>>>;
  startClean: () => void;
  leftChat: (id: string) => void;
}) {
  const brand = useBrand();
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

  const railShown = filterThreads(activeThreads, [], "all", railQuery);
  // Issue #68: archived chats too, as the rail's drawer holds them.
  const railHits = visibleHits(railSearch.hits, undefined, railShown);

  return {
    threads,
    activeThreads,
    moreCursor,
    loadingMore,
    archived,
    archivedOpen,
    setArchivedOpen,
    railQuery,
    setRailQuery,
    railSearch,
    railHits,
    renaming,
    setRenaming,
    deleting,
    setDeleting,
    deleteBusy,
    railError,
    archivedUndo,
    actionsFor,
    setActionsFor,
    reloadThreads,
    reloadRail,
    loadMore,
    archiveThread,
    undoArchive,
    unarchiveThread,
    renameThread,
    deleteThread,
    loadedChat,
    exportThread,
    shareThread,
  };
}
