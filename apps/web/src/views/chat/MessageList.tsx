import {
  Brain,
  Check,
  ChevronDown,
  Cloud,
  Copy,
  ListChecks,
  Lock,
  Pencil,
  RotateCcw,
  Share2,
  Square,
  Volume2,
  X,
} from "lucide-react";
import {
  Fragment,
  memo,
  type MouseEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
  useEffect,
  useId,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { api, type HydratedCard, type Message, type RecalledItem } from "../../api";
import { DomainCards } from "../../components/cards";
import { Markdown } from "../../components/Markdown";
import { DomainBadge, ErrorNote } from "../../components/ui";
import { message as errorMessage } from "../../hooks";
import { formatMessageForCopy } from "../../lib/exportModel";
import { canNativeShare, shareText } from "../../lib/share";
import { statusLabel, type StreamStore } from "../../streamStore";
import { INTERACTIVE_SELECTOR, tapTogglesActions, touchActionsShown } from "../messageActionsModel";
import {
  activityFromMessage,
  activityRows,
  activitySummary,
  canForget,
  editableText,
  hasActivity,
  splitActionBreadcrumbs,
  stayedLocal,
  type TurnActivity,
} from "../turnActivity";
import { UserText } from "./Attachments";
import { replyPlayer } from "./replyPlayer";
import { type MessageAction, NO_MODELS } from "./types";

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
  askCloudDeidentified = false,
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
  /** Issue #91 (`ADR-074`): show "Ask Cloud (De-identified)…" on LocalOnly/pinned replies. */
  askCloudDeidentified?: boolean;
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
  } else if (onAction && (canRetry || askCloudDeidentified)) {
    actions = (
      <>
        {canRetry && (
          <MessageActionButton
            label="Retry locally"
            title="Retry on this machine"
            disabled={busy}
            onClick={() => onAction({ kind: "retry", message, origin: "retry_local" })}
          >
            <RotateCcw aria-hidden className="size-3.5" />
          </MessageActionButton>
        )}
        {askCloud ? (
          <AskCloudChip
            disabled={busy}
            onClick={() => onAction({ kind: "retry", message, origin: "retry_cloud" })}
          />
        ) : (
          canRetry &&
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
        {askCloudDeidentified && (
          <AskCloudDeidentifiedButton
            disabled={busy}
            onClick={() => onAction({ kind: "ask_cloud_deidentified", message })}
          />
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

/**
 * Issue #91 (`ADR-074`): subtle action button on `LocalOnly` / pinned assistant replies that opens
 * the de-identified Cloud Consultant approval modal.
 */
function AskCloudDeidentifiedButton({
  disabled,
  onClick,
}: {
  disabled: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      title={
        disabled
          ? "Ask Cloud (De-identified)… (after the current answer)"
          : "Draft a short de-identified question to ask the cloud model with 0 history and join the answer locally."
      }
      disabled={disabled}
      onClick={onClick}
      className="ml-1 inline-flex h-7 shrink-0 items-center [@media(hover:none)]:h-9 gap-1 rounded-full border border-line px-2.5 text-xs font-medium text-muted transition-colors hover:border-line-strong hover:bg-raised hover:text-text disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-transparent"
    >
      <Cloud aria-hidden className="size-3.5" />
      Ask Cloud (De-identified)…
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
