import {
  Archive,
  ArchiveRestore,
  ChevronDown,
  Command as CommandIcon,
  Download,
  Lock,
  Mic,
  Pencil,
  Plus,
  Search,
  Share2,
  Trash2,
  X,
} from "lucide-react";
import { useEffect, useId, useMemo, useState } from "react";
import {
  api,
  type PrivacyPolicy,
  type SearchHit,
  type Space,
  type Thread,
  type ThreadArchiveFilter,
} from "../../api";
import { useBrand } from "../../brand";
import { BottomSheet } from "../../components/BottomSheet";
import { createDebouncedSearch } from "../../components/chatSearch";
import { OPEN_PALETTE_EVENT, recencyGroups } from "../../components/commandPaletteModel";
import { Highlight } from "../../components/PaletteChatSearch";
import { Button, ErrorNote, Input } from "../../components/ui";
import {
  CHAT_FILTERS,
  type ChatFilter,
  filterThreads,
  relativeTime,
  visibleHits,
} from "../chatListModel";
import { filterThreadsBySpace, isSpaceLocalOnly } from "./spacesModel";
import { ChatListRow, ThreadRow } from "./ThreadRow";

/**
 * Issue #68: chat search as the user types (debounced, latest query only). An empty or one-letter
 * query has no hits.
 */
export function useChatSearch(query: string, archived?: ThreadArchiveFilter) {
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

/** Compact Spaces filter bar for desktop rail and mobile chat list (Issue #107, `ADR-072`). */
function SpaceFilterBar({
  spaces,
  selectedSpaceId,
  policy,
  onSelect,
  onCreate,
  onEdit,
}: {
  spaces: readonly Space[];
  selectedSpaceId?: string;
  policy?: PrivacyPolicy;
  onSelect: (spaceId: string | undefined) => void;
  onCreate?: () => void;
  onEdit?: (space: Space) => void;
}) {
  const selected = spaces.find((s) => s.id === selectedSpaceId);
  return (
    <div role="group" aria-label="Spaces" className="flex flex-wrap items-center gap-1">
      <button
        type="button"
        aria-pressed={selectedSpaceId === undefined}
        onClick={() => onSelect(undefined)}
        className="inline-flex min-h-7 items-center rounded-full border border-line px-2.5 text-xs font-medium text-muted transition-colors hover:text-text aria-pressed:border-transparent aria-pressed:bg-text aria-pressed:text-bg"
      >
        All chats
      </button>
      {spaces.map((space) => {
        const local = isSpaceLocalOnly(space, policy);
        return (
          <button
            key={space.id}
            type="button"
            aria-pressed={selectedSpaceId === space.id}
            onClick={() => onSelect(space.id)}
            title={space.name}
            className="inline-flex min-h-7 max-w-[9.5rem] items-center gap-1 rounded-full border border-line px-2.5 text-xs font-medium text-muted transition-colors hover:text-text aria-pressed:border-transparent aria-pressed:bg-text aria-pressed:text-bg"
          >
            {local && <Lock aria-hidden className="size-3 shrink-0" />}
            <span className="truncate">{space.name}</span>
          </button>
        );
      })}
      {selected && onEdit && (
        <button
          type="button"
          onClick={() => onEdit(selected)}
          aria-label={`Edit Space ${selected.name}`}
          title={`Edit ${selected.name}`}
          className="inline-flex size-7 items-center justify-center rounded-full border border-line text-muted transition-colors hover:bg-raised hover:text-text"
        >
          <Pencil aria-hidden className="size-3" />
        </button>
      )}
      {onCreate && (
        <button
          type="button"
          onClick={onCreate}
          aria-label="New Space"
          title="New Space"
          className="inline-flex min-h-7 items-center gap-0.5 rounded-full border border-dashed border-line px-2 text-xs text-muted transition-colors hover:border-line-strong hover:text-text"
        >
          <Plus aria-hidden className="size-3" />
          Space
        </button>
      )}
    </div>
  );
}

/** The desktop thread sidebar rail, with Spaces filter, search, recency groups, pagination, and archived drawer. */
export function DesktopThreadRail({
  hidden,
  spaces,
  selectedSpaceId,
  policy,
  onSelectSpace,
  onCreateSpace,
  onEditSpace,
  activeThreads,
  archivedThreads,
  currentId,
  renaming,
  railQuery,
  onRailQuery,
  railSearchQuery,
  railHits,
  canLoadMore,
  loadingMore,
  archivedOpen,
  onToggleArchived,
  error,
  onNew,
  onOpen,
  onOpenHit,
  onLoadMore,
  onStartRename,
  onRename,
  onCancelRename,
  onArchive,
  onUnarchive,
  onDelete,
}: {
  hidden: boolean;
  spaces: readonly Space[];
  selectedSpaceId?: string;
  policy?: PrivacyPolicy;
  onSelectSpace: (spaceId: string | undefined) => void;
  onCreateSpace?: () => void;
  onEditSpace?: (space: Space) => void;
  activeThreads: readonly Thread[];
  archivedThreads: readonly Thread[];
  currentId?: string;
  renaming?: string;
  railQuery: string;
  onRailQuery: (query: string) => void;
  railSearchQuery: string;
  railHits: readonly SearchHit[];
  canLoadMore: boolean;
  loadingMore: boolean;
  archivedOpen: boolean;
  onToggleArchived: () => void;
  error?: string;
  onNew: () => void;
  onOpen: (item: Thread) => void;
  onOpenHit: (hit: SearchHit) => void;
  onLoadMore: () => void;
  onStartRename: (id: string) => void;
  onRename: (item: Thread, title: string) => void;
  onCancelRename: () => void;
  onArchive: (item: Thread) => void;
  onUnarchive: (item: Thread) => void;
  onDelete: (item: Thread) => void;
}) {
  const selectedSpace = spaces.find((s) => s.id === selectedSpaceId);
  const spaceThreads = filterThreadsBySpace(activeThreads, selectedSpaceId);
  const railShown = filterThreads(spaceThreads, [], "all", railQuery);
  const groups = recencyGroups(railShown);

  return (
    <aside
      className={`hidden shrink-0 flex-col items-stretch gap-2 border-r border-line p-3 md:w-60 ${hidden ? "" : "md:flex"}`}
    >
      <Button onClick={onNew}>
        <Plus aria-hidden className="size-4 shrink-0" />
        <span className="truncate">
          {selectedSpace ? `New in ${selectedSpace.name}` : "New clean chat"}
        </span>
      </Button>
      <SpaceFilterBar
        spaces={spaces}
        selectedSpaceId={selectedSpaceId}
        policy={policy}
        onSelect={onSelectSpace}
        onCreate={onCreateSpace}
        onEdit={onEditSpace}
      />
      <Input
        type="search"
        aria-label="Search chats"
        placeholder="Search chats"
        value={railQuery}
        onChange={(event) => onRailQuery(event.target.value)}
        onKeyDown={(event) => {
          if (event.key === "Escape") onRailQuery("");
        }}
        className="min-h-9 text-sm"
      />
      <div className="-mx-1 flex min-h-0 flex-col gap-3 overflow-y-auto px-1">
        {!railQuery.trim() && selectedSpace && groups.length === 0 && (
          <p className="px-2.5 py-6 text-center text-sm text-muted">
            No chats in this Space yet.
          </p>
        )}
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
                  current={item.id === currentId}
                  renaming={renaming === item.id}
                  onOpen={() => onOpen(item)}
                  onStartRename={() => onStartRename(item.id)}
                  onRename={(title) => onRename(item, title)}
                  onCancelRename={onCancelRename}
                  onArchive={() => onArchive(item)}
                  onDelete={() => onDelete(item)}
                />
              ))}
            </ul>
          </section>
        ))}
        <SearchHits hits={railHits} query={railSearchQuery} onOpen={onOpenHit} />
        {canLoadMore && !railQuery.trim() && (
          <LoadMoreButton busy={loadingMore} onClick={onLoadMore} />
        )}
        {archivedThreads.length > 0 && (
          <section aria-label="Archived" className="mt-auto border-t border-line pt-2">
            <button
              type="button"
              aria-expanded={archivedOpen}
              onClick={onToggleArchived}
              className="flex min-h-8 w-full items-center gap-1.5 rounded-lg px-2.5 text-left text-[11px] font-medium tracking-wide text-muted/80 uppercase transition-colors hover:bg-raised/60 hover:text-text"
            >
              <ChevronDown
                aria-hidden
                className={`size-3.5 transition-transform ${archivedOpen ? "" : "-rotate-90"}`}
              />
              Archived ({archivedThreads.length})
            </button>
            {archivedOpen && (
              <ul aria-label="Archived chats" className="flex flex-col gap-px pt-1">
                {archivedThreads.map((item) => (
                  <ThreadRow
                    key={item.id}
                    item={item}
                    current={item.id === currentId}
                    renaming={renaming === item.id}
                    onOpen={() => onOpen(item)}
                    onStartRename={() => onStartRename(item.id)}
                    onRename={(title) => onRename(item, title)}
                    onCancelRename={onCancelRename}
                    onUnarchive={() => onUnarchive(item)}
                    onDelete={() => onDelete(item)}
                  />
                ))}
              </ul>
            )}
          </section>
        )}
      </div>
      <ErrorNote>{error}</ErrorNote>
    </aside>
  );
}

export function ChatList({
  className,
  spaces,
  selectedSpaceId,
  policy,
  onSelectSpace,
  onCreateSpace,
  onEditSpace,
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
  spaces: readonly Space[];
  selectedSpaceId?: string;
  policy?: PrivacyPolicy;
  onSelectSpace: (spaceId: string | undefined) => void;
  onCreateSpace?: () => void;
  onEditSpace?: (space: Space) => void;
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
  const spaceActive = filterThreadsBySpace(active, selectedSpaceId);
  const spaceArchived = filterThreadsBySpace(archived, selectedSpaceId);
  const shown = filterThreads(spaceActive, spaceArchived, filter, searching ? query : "");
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
        <SpaceFilterBar
          spaces={spaces}
          selectedSpaceId={selectedSpaceId}
          policy={policy}
          onSelect={(id) => {
            closeSwipe();
            onSelectSpace(id);
          }}
          onCreate={onCreateSpace}
          onEdit={onEditSpace}
        />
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

/**
 * A chat's actions on a phone, in a bottom sheet: Rename (in place), Archive or Unarchive, and
 * Delete (which asks again in its own sheet). Keyed by the chat, so Rename starts fresh each time.
 */
export function ThreadActionsSheet({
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

/** Confirmation sheet for permanently deleting a chat thread. */
export function DeleteThreadSheet({
  deleting,
  busy,
  onCancel,
  onConfirm,
}: {
  deleting?: Thread;
  busy: boolean;
  onCancel: () => void;
  onConfirm: (item: Thread) => void;
}) {
  return (
    <BottomSheet
      open={deleting !== undefined}
      onClose={() => !busy && onCancel()}
      title="Delete this chat permanently?"
      description="Deletes this chat and its messages permanently. Any memories or tasks already extracted stay in Tasks & Memory."
      actions={
        <>
          <Button disabled={busy} onClick={onCancel}>
            Cancel
          </Button>
          <Button
            look="danger"
            disabled={busy}
            onClick={() => deleting && onConfirm(deleting)}
          >
            Delete permanently
          </Button>
        </>
      }
    />
  );
}

/** Issue #70: always-mounted live region offering `[Undo]` right after archiving a chat. */
export function ArchivedUndoToast({
  archivedUndo,
  onUndo,
}: {
  archivedUndo?: Thread;
  onUndo: () => void;
}) {
  return (
    <div
      aria-live="polite"
      className="pointer-events-none fixed inset-x-0 bottom-20 z-40 flex justify-center px-4 md:bottom-6"
    >
      {archivedUndo && (
        <div className="pointer-events-auto flex max-w-full items-center gap-2 rounded-xl border border-line bg-panel py-1 pr-1 pl-3 text-sm shadow-lg">
          <span>Chat archived.</span>
          <Button look="ghost" className="min-h-8 px-2 font-medium" onClick={onUndo}>
            Undo
          </Button>
        </div>
      )}
    </div>
  );
}

