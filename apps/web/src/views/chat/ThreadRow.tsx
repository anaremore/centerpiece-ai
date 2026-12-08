import {
  Activity,
  Archive,
  ArchiveRestore,
  Calendar,
  CheckSquare,
  Ellipsis,
  FileAudio,
  FileText,
  HeartPulse,
  ImageIcon,
  Lightbulb,
  Lock,
  type LucideIcon,
  Mail,
  MessageCircle,
  Music,
  Pencil,
  Trash2,
  Wallet,
} from "lucide-react";
import { useEffect, useRef } from "react";
import { flushSync } from "react-dom";
import type { Domain, Thread } from "../../api";
import { DOMAIN_INK, INK_WELL } from "../../components/domainInk";
import { Badge } from "../../components/ui";
import { domainLabel } from "../../labels";
import { threadTopics } from "../chatListModel";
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
} from "../chatSwipeModel";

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
export function ChatListRow({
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

/** Quiet icon buttons of a rail row: hidden until the row is hovered or focused. */
const rowAction =
  "flex size-7 items-center justify-center rounded-md text-muted transition-colors hover:bg-panel hover:text-text focus-visible:text-text";

/**
 * One chat in the rail. Rename, Archive (or Unarchive) and Delete appear on hover and on keyboard
 * focus; Archive acts at once, Delete asks first (in the parent's sheet).
 */
export function ThreadRow({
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
