import {
  ArrowLeft,
  Download,
  Ellipsis,
  Lock,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
} from "lucide-react";
import type { ReactNode } from "react";
import type { Space, Thread } from "../../api";

/** Top bar of the conversation pane: navigation, title, Space pill, privacy pill, export and mobile actions. */
export function ChatHeader({
  thread,
  activeSpace,
  spaceLocalOnly,
  onEditSpace,
  hasMessages,
  threadsHidden,
  isRemote,
  online,
  reconnecting,
  privacyPill,
  onBack,
  onToggleThreads,
  onNewChat,
  onExport,
  onOpenActions,
}: {
  thread?: Thread;
  activeSpace?: Space;
  spaceLocalOnly?: boolean;
  onEditSpace?: (space: Space) => void;
  hasMessages: boolean;
  threadsHidden: boolean;
  isRemote: boolean;
  online: boolean;
  reconnecting: boolean;
  privacyPill: ReactNode;
  onBack: () => void;
  onToggleThreads: () => void;
  onNewChat: () => void;
  onExport: (thread: Thread) => void;
  onOpenActions: (thread: Thread) => void;
}) {
  return (
    <header className="flex min-h-12 min-w-0 items-center justify-between gap-3 border-b border-line px-3 py-1.5 sm:px-4">
      <div className="flex min-w-0 items-center gap-2">
        <button
          type="button"
          onClick={onBack}
          aria-label="Back to chats"
          title="Back to chats"
          className="-ml-1.5 flex size-11 shrink-0 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text md:hidden"
        >
          <ArrowLeft aria-hidden className="size-5" />
        </button>
        <button
          type="button"
          onClick={onToggleThreads}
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
            onClick={onNewChat}
            aria-label="New clean chat"
            title="New clean chat"
            className="hidden size-8 shrink-0 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text md:flex"
          >
            <Plus aria-hidden className="size-4" />
          </button>
        )}
        <div className="flex min-w-0 flex-col">
          <div className="flex min-w-0 items-center gap-2">
            <h1 className="min-w-0 truncate font-medium">{thread?.title ?? "New chat"}</h1>
            {activeSpace &&
              (onEditSpace ? (
                <button
                  type="button"
                  onClick={() => onEditSpace(activeSpace)}
                  title={
                    spaceLocalOnly
                      ? `${activeSpace.name} (Local-only Space)`
                      : `${activeSpace.name} Space`
                  }
                  className="inline-flex max-w-[10rem] shrink-0 items-center gap-1 rounded-full border border-line bg-raised/70 px-2 py-0.5 text-[11px] font-medium text-muted transition-colors hover:border-line-strong hover:text-text"
                >
                  {spaceLocalOnly && <Lock aria-hidden className="size-3 shrink-0" />}
                  <span className="truncate">{activeSpace.name}</span>
                </button>
              ) : (
                <span
                  title={
                    spaceLocalOnly
                      ? `${activeSpace.name} (Local-only Space)`
                      : `${activeSpace.name} Space`
                  }
                  className="inline-flex max-w-[10rem] shrink-0 items-center gap-1 rounded-full border border-line bg-raised/70 px-2 py-0.5 text-[11px] font-medium text-muted"
                >
                  {spaceLocalOnly && <Lock aria-hidden className="size-3 shrink-0" />}
                  <span className="truncate">{activeSpace.name}</span>
                </span>
              ))}
          </div>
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
        {thread && hasMessages && (
          <button
            type="button"
            onClick={() => onExport(thread)}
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
            onClick={() => onOpenActions(thread)}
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
  );
}
