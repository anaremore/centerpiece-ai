import { ArrowDown } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import type { Message } from "../../api";
import type { Turn } from "./types";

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
export function flashMessage(id: string): () => void {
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

